//! Authenticated real-lab evidence contract and release gate.

use crate::report::{RecoveryBudgets, ReportMode, ReportVersion};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
};

const REQUIRED_FAILURES: [&str; 8] = [
    "failure-db-primary",
    "failure-network-partition",
    "failure-object-provider",
    "failure-secret-provider",
    "failure-router-restart",
    "failure-control-outage",
    "failure-controller-upgrade",
    "failure-stale-assignment",
];

/// Real-lab topology whose identities must each contribute signed evidence.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct LabTopology {
    /// Controller VM identities behind the load balancer.
    pub controllers: Vec<String>,
    /// Worker VM identities.
    pub workers: Vec<String>,
    /// Workers observed using systemd scopes and cgroup v2.
    pub systemd_cgroup_v2_workers: BTreeSet<String>,
    /// Database primary/standby VM identities.
    pub databases: Vec<String>,
    /// Immutable artifact provider identity.
    pub object_provider: String,
    /// Secret provider identity.
    pub secret_provider: String,
    /// Router identity.
    pub router: String,
    /// Load balancer identity.
    pub load_balancer: String,
    /// Operator-observable logs/metrics/audit sink identity.
    pub observability_sink: String,
    /// Workload profiles exercised.
    pub workloads: BTreeSet<String>,
}

/// One signed observation from a real lab component.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct SignedObservation {
    /// Required criterion or failure identifier.
    pub case_id: String,
    /// Authenticated topology source identity.
    pub source_id: String,
    /// Unix timestamp from the evidence collector.
    pub observed_at_epoch: u64,
    /// Measured scenario duration.
    pub elapsed_millis: u64,
    /// Optional measured recovery-point loss.
    pub rpo_millis: Option<u64>,
    /// Optional measured recovery time.
    pub rto_millis: Option<u64>,
    /// Endpoint withdrawal measurement where applicable.
    pub endpoint_withdrawal_millis: Option<u64>,
    /// Whether the real observation passed.
    pub passed: bool,
    /// Non-secret evidence digest or artifact reference.
    pub artifact_digest: String,
    /// Trusted signing key identity.
    pub key_id: String,
    /// Lowercase hexadecimal HMAC-SHA256 authentication tag.
    pub authentication: String,
}

/// Complete real-lab input contract.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct LabEvidenceBundle {
    /// Evidence schema version.
    pub version: ReportVersion,
    /// Unique run identity.
    pub run_id: String,
    /// Run start timestamp.
    pub started_at_epoch: u64,
    /// Run completion timestamp.
    pub finished_at_epoch: u64,
    /// Explicit reference recovery budgets.
    pub budgets: RecoveryBudgets,
    /// Observed topology.
    pub topology: LabTopology,
    /// Signed case observations.
    pub observations: Vec<SignedObservation>,
}

/// Trusted key material supplied separately from evidence.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct TrustKey {
    /// Stable signing identity.
    pub key_id: String,
    /// Exact topology source authorized to use this key.
    pub source_id: String,
    /// Exactly 32 bytes encoded as lowercase hexadecimal.
    pub key_hex: String,
}
/// Separate trust input for the executable gate.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct TrustBundle {
    /// Trusted evidence signing keys.
    pub keys: Vec<TrustKey>,
}

impl TrustBundle {
    /// Parses unique fixed-size trust keys.
    ///
    /// # Errors
    /// Rejects duplicates and malformed key material.
    pub fn verifier(&self, max_age_seconds: u64) -> Result<LabEvidenceVerifier, EvidenceError> {
        let mut keys = BTreeMap::new();
        for item in &self.keys {
            if item.key_id.is_empty()
                || keys
                    .insert(
                        item.key_id.clone(),
                        (item.source_id.clone(), decode_32(&item.key_hex)?),
                    )
                    .is_some()
            {
                return Err(EvidenceError::InvalidTrust);
            }
        }
        if keys.is_empty() || max_age_seconds == 0 {
            return Err(EvidenceError::InvalidTrust);
        }
        Ok(LabEvidenceVerifier {
            keys,
            max_age_seconds,
        })
    }
}

/// Successful authenticated real-lab gate report.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LabGateReport {
    /// Evidence schema version.
    pub version: ReportVersion,
    /// Always real-lab for this report.
    pub mode: ReportMode,
    /// True only after the complete gate succeeds.
    pub release_eligible: bool,
    /// Verified run identity.
    pub run_id: String,
    /// Number of authenticated required cases.
    pub verified_cases: usize,
    /// Number of authenticated topology sources.
    pub verified_sources: usize,
}
impl fmt::Display for LabGateReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Faultkeep real-lab gate {}.{}\nmode: real-lab; release-eligible={}\nrun: {}\nverified-cases: {}\nverified-sources: {}\nresult: PASS",
            self.version.major,
            self.version.minor,
            self.release_eligible,
            self.run_id,
            self.verified_cases,
            self.verified_sources
        )
    }
}

/// Verifies signatures, topology, freshness, completeness, and recovery budgets.
pub struct LabEvidenceVerifier {
    keys: BTreeMap<String, (String, [u8; 32])>,
    max_age_seconds: u64,
}
impl LabEvidenceVerifier {
    /// Validates a complete evidence bundle against a trusted wall-clock time.
    ///
    /// # Errors
    /// Rejects missing, duplicate, stale, unauthenticated, failed, or over-budget evidence.
    pub fn verify(
        &self,
        bundle: &LabEvidenceBundle,
        now_epoch: u64,
    ) -> Result<LabGateReport, EvidenceError> {
        if bundle.version.major != 1
            || bundle.run_id.is_empty()
            || bundle.finished_at_epoch < bundle.started_at_epoch
            || bundle.finished_at_epoch > now_epoch
            || now_epoch.saturating_sub(bundle.finished_at_epoch) > self.max_age_seconds
        {
            return Err(EvidenceError::StaleEvidence);
        }
        validate_topology(&bundle.topology)?;
        let required = required_cases();
        let sources = topology_sources(&bundle.topology);
        let mut seen_cases = BTreeSet::new();
        let mut seen_sources = BTreeSet::new();
        for observation in &bundle.observations {
            if !required.contains(observation.case_id.as_str())
                || !seen_cases.insert(observation.case_id.clone())
            {
                return Err(EvidenceError::DuplicateOrUnexpectedCase);
            }
            if !sources.contains(&observation.source_id)
                || !valid_case_source(&bundle.topology, observation)
                || observation.observed_at_epoch < bundle.started_at_epoch
                || observation.observed_at_epoch > bundle.finished_at_epoch
            {
                return Err(EvidenceError::StaleEvidence);
            }
            let (authorized_source, key) = self
                .keys
                .get(&observation.key_id)
                .ok_or(EvidenceError::Unauthenticated)?;
            if authorized_source != &observation.source_id {
                return Err(EvidenceError::Unauthenticated);
            }
            let expected = authentication_tag(key, &canonical_bytes(&bundle.run_id, observation));
            let supplied = decode_32(&observation.authentication)
                .map_err(|_| EvidenceError::Unauthenticated)?;
            if !constant_time_equal(&expected, &supplied) {
                return Err(EvidenceError::Unauthenticated);
            }
            if !observation.passed
                || observation.artifact_digest.len() != 64
                || !observation
                    .artifact_digest
                    .bytes()
                    .all(|value| value.is_ascii_hexdigit())
            {
                return Err(EvidenceError::FailedObservation);
            }
            enforce_budget(observation, bundle.budgets)?;
            seen_sources.insert(observation.source_id.clone());
        }
        if seen_cases.len() != required.len() || !sources.is_subset(&seen_sources) {
            return Err(EvidenceError::MissingEvidence);
        }
        Ok(LabGateReport {
            version: bundle.version,
            mode: ReportMode::RealLab,
            release_eligible: true,
            run_id: bundle.run_id.clone(),
            verified_cases: seen_cases.len(),
            verified_sources: seen_sources.len(),
        })
    }
}

fn valid_case_source(topology: &LabTopology, observation: &SignedObservation) -> bool {
    match observation.case_id.as_str() {
        "criterion-01" => observation.source_id == topology.load_balancer,
        "criterion-03" | "criterion-13" | "criterion-14" | "failure-router-restart" => {
            observation.source_id == topology.router
        }
        "criterion-04"
        | "criterion-05"
        | "criterion-07"
        | "criterion-15"
        | "failure-stale-assignment" => topology.workers.contains(&observation.source_id),
        "criterion-09" | "failure-secret-provider" => {
            observation.source_id == topology.secret_provider
        }
        "criterion-11" | "failure-db-primary" => {
            topology.databases.contains(&observation.source_id)
        }
        "failure-object-provider" => observation.source_id == topology.object_provider,
        "criterion-06"
        | "criterion-10"
        | "criterion-12"
        | "failure-network-partition"
        | "failure-controller-upgrade" => topology.controllers.contains(&observation.source_id),
        "failure-control-outage" => observation.source_id == topology.load_balancer,
        _ => true,
    }
}

/// Produces an authentication tag for a trusted evidence collector.
///
/// This helper permits external lab tooling to emit the exact canonical contract.
#[must_use]
pub fn sign_observation(key: &[u8; 32], run_id: &str, observation: &SignedObservation) -> String {
    encode_hex(&authentication_tag(
        key,
        &canonical_bytes(run_id, observation),
    ))
}

fn validate_topology(topology: &LabTopology) -> Result<(), EvidenceError> {
    if topology.controllers.len() < 3
        || topology.workers.len() < 3
        || topology.databases.len() < 2
        || topology.systemd_cgroup_v2_workers
            != topology.workers.iter().cloned().collect::<BTreeSet<_>>()
        || topology.observability_sink.is_empty()
    {
        return Err(EvidenceError::InvalidTopology);
    }
    let required_workloads = BTreeSet::from([
        "http-service".to_owned(),
        "background-worker".to_owned(),
        "actor-plugin".to_owned(),
    ]);
    if !required_workloads.is_subset(&topology.workloads) {
        return Err(EvidenceError::InvalidTopology);
    }
    let sources = topology_sources(topology);
    let expected = topology
        .controllers
        .len()
        .checked_add(topology.workers.len())
        .and_then(|count| count.checked_add(topology.databases.len()))
        .and_then(|count| count.checked_add(4))
        .ok_or(EvidenceError::InvalidTopology)?;
    if sources.len() != expected || sources.iter().any(|source| source.is_empty()) {
        return Err(EvidenceError::InvalidTopology);
    }
    Ok(())
}
fn topology_sources(topology: &LabTopology) -> BTreeSet<String> {
    topology
        .controllers
        .iter()
        .chain(&topology.workers)
        .chain(&topology.databases)
        .cloned()
        .chain([
            topology.object_provider.clone(),
            topology.secret_provider.clone(),
            topology.router.clone(),
            topology.load_balancer.clone(),
        ])
        .collect()
}
fn required_cases() -> BTreeSet<String> {
    (1..=15)
        .map(|number| format!("criterion-{number:02}"))
        .chain(REQUIRED_FAILURES.map(str::to_owned))
        .collect()
}
fn enforce_budget(item: &SignedObservation, budgets: RecoveryBudgets) -> Result<(), EvidenceError> {
    let within = match item.case_id.as_str() {
        "criterion-04" => item.elapsed_millis <= budgets.process_recovery_millis,
        "criterion-05" => {
            item.elapsed_millis <= budgets.node_loss_recovery_millis
                && item
                    .endpoint_withdrawal_millis
                    .is_some_and(|value| value <= budgets.endpoint_withdrawal_millis)
        }
        "criterion-10" | "failure-controller-upgrade" => {
            item.elapsed_millis <= budgets.leader_failover_millis
        }
        "criterion-11" => {
            item.rpo_millis
                .is_some_and(|value| value <= budgets.control_state_rpo_millis)
                && item
                    .rto_millis
                    .is_some_and(|value| value <= budgets.control_state_rto_millis)
        }
        _ => true,
    };
    if within {
        Ok(())
    } else {
        Err(EvidenceError::BudgetExceeded)
    }
}
fn canonical_bytes(run_id: &str, item: &SignedObservation) -> Vec<u8> {
    let mut output = Vec::new();
    for value in [
        run_id,
        item.case_id.as_str(),
        item.source_id.as_str(),
        item.artifact_digest.as_str(),
        item.key_id.as_str(),
    ] {
        output.extend_from_slice(&(value.len() as u64).to_be_bytes());
        output.extend_from_slice(value.as_bytes());
    }
    for value in [
        item.observed_at_epoch,
        item.elapsed_millis,
        item.rpo_millis.unwrap_or(u64::MAX),
        item.rto_millis.unwrap_or(u64::MAX),
        item.endpoint_withdrawal_millis.unwrap_or(u64::MAX),
        u64::from(item.passed),
    ] {
        output.extend_from_slice(&value.to_be_bytes());
    }
    output
}
fn authentication_tag(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut inner = [0x36_u8; 64];
    let mut outer = [0x5c_u8; 64];
    for (index, value) in key.iter().enumerate() {
        inner[index] ^= *value;
        outer[index] ^= *value;
    }
    let inner_hash = Sha256::new()
        .chain_update(inner)
        .chain_update(message)
        .finalize();
    let result = Sha256::new()
        .chain_update(outer)
        .chain_update(inner_hash)
        .finalize();
    result.into()
}
fn constant_time_equal(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}
fn encode_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(64);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}
fn decode_32(value: &str) -> Result<[u8; 32], EvidenceError> {
    if value.len() != 64 {
        return Err(EvidenceError::InvalidTrust);
    }
    let mut output = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        output[index] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(output)
}
fn nibble(value: u8) -> Result<u8, EvidenceError> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        _ => Err(EvidenceError::InvalidTrust),
    }
}

/// Real-lab evidence rejection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EvidenceError {
    /// Trust material is invalid.
    InvalidTrust,
    /// Required topology or workload is absent.
    InvalidTopology,
    /// Evidence is outside its run or freshness window.
    StaleEvidence,
    /// A case is duplicated or unknown.
    DuplicateOrUnexpectedCase,
    /// Signature/key verification failed.
    Unauthenticated,
    /// Observation failed or artifact reference is malformed.
    FailedObservation,
    /// Required case or topology source is absent.
    MissingEvidence,
    /// Measured recovery exceeded its objective.
    BudgetExceeded,
}
impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidTrust => "invalid lab evidence trust material",
            Self::InvalidTopology => "real lab topology is incomplete",
            Self::StaleEvidence => "lab evidence is stale",
            Self::DuplicateOrUnexpectedCase => "duplicate or unexpected lab case",
            Self::Unauthenticated => "lab evidence authentication failed",
            Self::FailedObservation => "lab observation failed integrity or scenario checks",
            Self::MissingEvidence => "required lab evidence is missing",
            Self::BudgetExceeded => "real lab recovery budget exceeded",
        })
    }
}
impl Error for EvidenceError {}
