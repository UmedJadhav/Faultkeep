//! Project isolation, quota, and audit integrity.

use faultkeep_services::access::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};
fn project(value: &str) -> ProjectId {
    ProjectId(value.into())
}
fn claims(subject: &str, project_id: &str, role: Role) -> Claims {
    Claims {
        issuer: "https://issuer".into(),
        audience: "faultkeep".into(),
        subject: SubjectId(subject.into()),
        expires_at: 100,
        identity_version: 1,
        global_roles: BTreeSet::new(),
        roles: BTreeMap::from([(project(project_id), BTreeSet::from([role]))]),
        node_id: None,
    }
}

struct VerifiedToken(Claims);
impl OidcVerifier for VerifiedToken {
    fn verify(&mut self, token: &str, _now_epoch: u64) -> Result<Claims, AccessError> {
        if token != "signed-token" {
            return Err(AccessError::InvalidToken);
        }
        Ok(self.0.clone())
    }
}

#[test]
fn oidc_boundary_and_global_platform_role_authorize_server_side() {
    let mut auth = Authorizer::new("https://issuer", "faultkeep");
    auth.register(SubjectId("operator".into()), 1);
    let mut token = claims("operator", "red", Role::Viewer);
    token.global_roles.insert(Role::PlatformAdmin);
    let mut verifier = VerifiedToken(token);
    assert!(
        auth.authenticate_and_authorize(
            &mut verifier,
            "signed-token",
            &project("blue"),
            Action::Delete,
            10
        )
        .is_ok()
    );
    assert_eq!(
        auth.authenticate_and_authorize(
            &mut verifier,
            "forged",
            &project("blue"),
            Action::Delete,
            10
        ),
        Err(AccessError::InvalidToken)
    );
}

#[test]
fn project_boundary_and_confused_deputy_are_denied_and_collections_filtered() {
    let mut auth = Authorizer::new("https://issuer", "faultkeep");
    auth.register(SubjectId("alice".into()), 1);
    let token = claims("alice", "red", Role::Deployer);
    assert!(
        auth.authorize(&token, &project("red"), Action::Mutate, 10)
            .is_ok()
    );
    assert_eq!(
        auth.authorize(&token, &project("blue"), Action::Mutate, 10),
        Err(AccessError::Denied)
    );
    let red = project("red");
    let blue = project("blue");
    let rows = auth.filter(
        &token,
        [(&red, "visible"), (&blue, "hidden")],
        Action::List,
        10,
    );
    assert_eq!(rows, vec!["visible"]);
}

#[test]
fn expiry_deleted_identity_and_node_impersonation_fail_closed() {
    let mut auth = Authorizer::new("https://issuer", "faultkeep");
    let subject = SubjectId("alice".into());
    auth.register(subject.clone(), 1);
    let token = claims("alice", "red", Role::Node);
    assert_eq!(
        auth.authorize(&token, &project("red"), Action::NodeReport, 10),
        Err(AccessError::Denied)
    );
    assert_eq!(
        auth.authorize(&token, &project("red"), Action::Get, 100),
        Err(AccessError::ExpiredToken)
    );
    auth.delete(&subject);
    assert_eq!(
        auth.authorize(&token, &project("red"), Action::Get, 10),
        Err(AccessError::DeletedIdentity)
    );
}

fn amount(replicas: u64) -> QuotaUsage {
    QuotaUsage {
        replicas,
        cpu_units: replicas,
        memory_bytes: replicas,
        services: 0,
        ports: 0,
        rollouts: 0,
        artifact_bytes: 0,
    }
}
#[test]
fn quota_reservation_serializes_races_and_rolls_back_failed_transaction() {
    let mut ledger = QuotaLedger::default();
    ledger.set_limit(project("red"), amount(3));
    let first = ledger
        .reserve(
            project("red"),
            RequestId("one".into()),
            NonZeroU64::new(1).expect("version"),
            amount(2),
        )
        .expect("first");
    let recovered = ledger.clone();
    assert_eq!(
        recovered.used_for(&project("red")),
        amount(2),
        "failover retains the pending transactional reservation"
    );
    assert_eq!(
        ledger.reserve(
            project("red"),
            RequestId("two".into()),
            NonZeroU64::new(2).expect("version"),
            amount(2)
        ),
        Err(AccessError::QuotaExceeded)
    );
    ledger.rollback(&first).expect("rollback");
    ledger
        .reserve(
            project("red"),
            RequestId("two".into()),
            NonZeroU64::new(2).expect("version"),
            amount(2),
        )
        .expect("retry");
}

#[test]
fn committed_deletion_frees_quota_and_duplicate_release_is_fenced() {
    let mut ledger = QuotaLedger::default();
    ledger.set_limit(project("red"), amount(2));
    let reservation = ledger
        .reserve(
            project("red"),
            RequestId("create".into()),
            NonZeroU64::new(1).expect("version"),
            amount(2),
        )
        .expect("reserve");
    ledger.commit(&reservation).expect("commit create");
    ledger
        .release_committed(&project("red"), amount(2))
        .expect("commit delete");
    assert_eq!(ledger.used_for(&project("red")), QuotaUsage::default());
    assert_eq!(
        ledger.release_committed(&project("red"), amount(1)),
        Err(AccessError::ReservationConflict)
    );
    ledger
        .reserve(
            project("red"),
            RequestId("replacement".into()),
            NonZeroU64::new(2).expect("version"),
            amount(2),
        )
        .expect("freed capacity is reusable");
}

#[derive(Default)]
struct Sink {
    sequences: Vec<u64>,
}
impl AuditSink for Sink {
    fn export(&mut self, record: &AuditRecord) -> Result<(), AccessError> {
        self.sequences.push(record.sequence);
        Ok(())
    }
}
fn event(action: &str) -> AuditEvent {
    AuditEvent {
        actor: SubjectId("alice".into()),
        action: action.into(),
        resource: "service/api".into(),
        old_version: Some(1),
        new_version: Some(2),
        decision: Decision::Allowed,
        request: RequestId("req-1".into()),
        timestamp_epoch: 9,
    }
}
#[test]
fn audit_is_redacted_hash_chained_and_recoverable_after_failover() {
    let mut chain = AuditChain::new(Sink::default(), 4).expect("chain");
    chain.append(event("update")).expect("append");
    chain.append(event("rollback")).expect("append");
    assert!(chain.verify());
    let persisted = chain.records().to_vec();
    let mut recovered = AuditChain::recover(Sink::default(), 4, persisted).expect("recover");
    recovered
        .append(event("resume"))
        .expect("append after failover");
    assert!(recovered.verify());
    assert_eq!(
        recovered.append(event("secret=plaintext")),
        Err(AccessError::AuditRejected)
    );
}
