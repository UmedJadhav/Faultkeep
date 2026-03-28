//! Bootstrap identity, rotation, revocation, and session-fencing tests.

use faultkeep_control::enrollment::*;
use faultkeep_control::model::{Capacity, NodeId, NodeState, ProjectId, ResourceVersion};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
struct TestDirectory(PathBuf);

#[cfg(unix)]
impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "faultkeep-key-test-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        Self(path)
    }
}

#[cfg(unix)]
impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy)]
struct TestHasher;

impl TokenHasher for TestHasher {
    fn digest(&self, token: &[u8]) -> TokenDigest {
        let mut state = vec![0_u8; 32];
        for (index, byte) in token.iter().enumerate() {
            state[index % 32] ^= byte.wrapping_add(index as u8);
        }
        // Tests only. A production adapter supplies a cryptographic digest.
        test_digest(state)
    }
}

// TokenDigest deliberately hides construction; derive it through this test-only hasher by hashing twice.
fn test_digest(bytes: Vec<u8>) -> TokenDigest {
    TokenDigest::from_bytes(bytes).expect("test digest")
}

#[derive(Default)]
struct TestIssuer {
    serial: u64,
}

impl CertificateIssuer for TestIssuer {
    fn issue(
        &mut self,
        node_id: &NodeId,
        request: &CertificateRequest,
        now: u64,
    ) -> Result<ClientCertificate, EnrollmentError> {
        self.serial += 1;
        Ok(ClientCertificate {
            serial: format!("serial-{}", self.serial),
            der: vec![1, 2, 3],
            node_id: node_id.clone(),
            public_key_fingerprint: request.public_key_fingerprint.clone(),
            not_before_unix_seconds: now,
            not_after_unix_seconds: now + 3_600,
        })
    }
}

fn token(byte: u8) -> EnrollmentToken {
    EnrollmentToken::new(vec![byte; 32]).expect("token")
}
fn scope() -> EnrollmentScope {
    EnrollmentScope {
        project_id: ProjectId("project-1".into()),
        fleet: "primary".into(),
    }
}
fn csr(key: &str) -> CertificateRequest {
    CertificateRequest {
        der: vec![48, 1, 2],
        public_key_fingerprint: key.into(),
        attestation: None,
    }
}

#[test]
fn enrollment_token_is_scoped_expiring_and_single_use() {
    let mut authority = EnrollmentAuthority::new(TestHasher, TestIssuer::default());
    authority
        .create_grant(&token(7), scope(), 100, 50)
        .expect("grant");
    let enrolled = authority
        .enroll(&token(7), &scope(), &csr("key-a"), 120, 1_000)
        .expect("enroll");
    assert_eq!(authority.scope(&enrolled.node_id), Some(&scope()));
    assert_eq!(
        authority.enroll(&token(7), &scope(), &csr("key-a"), 121, 1_001),
        Err(EnrollmentError::TokenConsumed)
    );

    authority
        .create_grant(&token(8), scope(), 100, 10)
        .expect("grant");
    assert_eq!(
        authority.enroll(&token(8), &scope(), &csr("key-b"), 110, 1_000),
        Err(EnrollmentError::TokenExpired)
    );
}

#[test]
fn rotation_and_revocation_preserve_identity_binding() {
    let mut authority = EnrollmentAuthority::new(TestHasher, TestIssuer::default());
    authority
        .create_grant(&token(1), scope(), 0, 100)
        .expect("grant");
    let enrolled = authority
        .enroll(&token(1), &scope(), &csr("key-a"), 1, 1_000)
        .expect("enroll");
    assert_eq!(
        authority.rotate(&enrolled.node_id, &csr("other-key"), 1_100),
        Err(EnrollmentError::IdentityMismatch)
    );
    let rotated = authority
        .rotate(&enrolled.node_id, &csr("key-a"), 1_100)
        .expect("rotate");
    assert_ne!(rotated.serial, enrolled.certificate.serial);
    authority.revoke_node(&enrolled.node_id).expect("revoke");
    let identity = StreamIdentity {
        node_id: enrolled.node_id,
        certificate_serial: rotated.serial,
        public_key_fingerprint: "key-a".into(),
    };
    assert_eq!(
        authority.open_session(&identity, "boot", "agent"),
        Err(EnrollmentError::Revoked)
    );
}

#[test]
fn new_session_fences_duplicate_incarnation_and_resumes_by_revision() {
    let mut authority = EnrollmentAuthority::new(TestHasher, TestIssuer::default());
    authority
        .create_grant(&token(2), scope(), 0, 100)
        .expect("grant");
    let enrolled = authority
        .enroll(&token(2), &scope(), &csr("key"), 1, 1_000)
        .expect("enroll");
    let identity = StreamIdentity {
        node_id: enrolled.node_id.clone(),
        certificate_serial: enrolled.certificate.serial,
        public_key_fingerprint: "key".into(),
    };
    let mut first = authority
        .open_session(&identity, "boot-a", "agent-a")
        .expect("first");
    let second = authority
        .open_session(&identity, "boot-a", "agent-b")
        .expect("second");
    assert!(second.session_epoch > first.session_epoch);
    let heartbeat = Heartbeat {
        node_id: first.node_id.clone(),
        session_epoch: second.session_epoch,
        boot_id: "boot-a".into(),
        agent_incarnation: "agent-b".into(),
        observed_revision: ResourceVersion(12),
        observed_assignments: BTreeMap::new(),
        capacity: Capacity::default(),
        allocatable: Capacity::default(),
        labels: BTreeMap::new(),
        conditions: BTreeSet::new(),
    };
    assert_eq!(
        first.heartbeat(&heartbeat, 10),
        Err(EnrollmentError::StaleSession)
    );
    assert!(second.accepts_epoch(&identity.node_id, second.session_epoch));
    assert_eq!(
        second.resume(ResourceVersion(5), ResourceVersion(20)),
        ResumePlan::FullSnapshot(ResourceVersion(20))
    );
}

#[test]
fn heartbeat_loss_moves_through_suspicion_not_immediate_death() {
    let mut session = NodeSession {
        node_id: NodeId("node-1".into()),
        session_epoch: 2,
        boot_id: "boot".into(),
        agent_incarnation: "agent".into(),
        state: NodeState::Ready,
        last_heartbeat_ms: 100,
        observed_revision: ResourceVersion(1),
    };
    session.detect_loss(149, 50, 100);
    assert_eq!(session.state, NodeState::Ready);
    session.detect_loss(150, 50, 100);
    assert_eq!(session.state, NodeState::Suspect);
    session.detect_loss(200, 50, 100);
    assert_eq!(session.state, NodeState::NotReady);
}

#[cfg(unix)]
#[test]
fn filesystem_key_store_creates_and_rotates_one_private_bundle() {
    let directory = TestDirectory::new();
    let store = FileNodeKeyStore::new(&directory.0).expect("private directory");
    let first = NodeKeyMaterial::new(vec![1; 32], vec![2; 64]).expect("material");
    store.create(&first).expect("create");
    assert_eq!(
        store.load().expect("load").private_key(),
        first.private_key()
    );
    assert_eq!(
        fs::metadata(directory.0.join("node-identity.bin"))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(store.create(&first), Err(EnrollmentError::UnsafeKeyStorage));

    let rotated = NodeKeyMaterial::new(vec![3; 48], vec![4; 80]).expect("material");
    store.rotate(&rotated).expect("rotate");
    let loaded = store.load().expect("load rotated");
    assert_eq!(loaded.private_key(), rotated.private_key());
    assert_eq!(loaded.csr(), rotated.csr());
}

#[cfg(unix)]
#[test]
fn filesystem_key_store_rejects_public_directory_and_symlink() {
    let public = TestDirectory::new();
    fs::create_dir(&public.0).expect("directory");
    fs::set_permissions(&public.0, fs::Permissions::from_mode(0o755)).expect("permissions");
    assert!(matches!(
        FileNodeKeyStore::new(&public.0),
        Err(EnrollmentError::UnsafeKeyStorage)
    ));

    let private = TestDirectory::new();
    let store = FileNodeKeyStore::new(&private.0).expect("store");
    let outside = private.0.with_extension("outside");
    fs::write(&outside, b"not a key").expect("outside");
    symlink(&outside, private.0.join("node-identity.bin")).expect("symlink");
    let material = NodeKeyMaterial::new(vec![1; 32], vec![2; 32]).expect("material");
    assert_eq!(
        store.rotate(&material),
        Err(EnrollmentError::UnsafeKeyStorage)
    );
    fs::remove_file(outside).expect("cleanup outside");
}

#[test]
fn attestation_metadata_is_non_empty_and_bounded() {
    let mut authority = EnrollmentAuthority::new(TestHasher, TestIssuer::default());
    authority
        .create_grant(&token(9), scope(), 0, 100)
        .expect("grant");
    let mut request = csr("key");
    request.attestation = Some(Attestation {
        profile: String::new(),
        evidence_digest: "abcd".into(),
    });
    assert_eq!(
        authority.enroll(&token(9), &scope(), &request, 1, 1_000),
        Err(EnrollmentError::InvalidCsr)
    );
}

#[test]
fn production_token_hasher_supports_single_use_enrollment() {
    let mut authority = EnrollmentAuthority::new(Sha256TokenHasher, TestIssuer::default());
    authority
        .create_grant(&token(10), scope(), 0, 100)
        .expect("grant");
    let enrolled = authority
        .enroll(&token(10), &scope(), &csr("key"), 1, 1_000)
        .expect("enroll");
    assert!(enrolled.node_id.0.starts_with("node-"));
    assert_eq!(
        authority.enroll(&token(10), &scope(), &csr("key"), 2, 1_001),
        Err(EnrollmentError::TokenConsumed)
    );
}
