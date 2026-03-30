//! Evidence-only release-candidate gate that cannot self-certify missing work.

use crate::{
    performance::{PerformanceGateError, PerformanceQualification},
    security::{SecurityGateError, SecurityQualification},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
};

/// Mandatory acceptance or release prerequisite.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceRequirement {
    /// Three authenticated controllers and workers.
    MultiNodeEnrollment,
    /// Declarative three-replica deployment.
    DeclarativeDeployment,
    /// Healthy routing plus logs, metrics, and audit.
    HealthyRoutingObservability,
    /// Fenced process recovery.
    ProcessRecovery,
    /// Node-loss replacement.
    NodeLossRecovery,
    /// Rolling update failure and automatic rollback.
    RollingRollback,
    /// Disruption-budget-aware drain.
    HostDrain,
    /// Resource, identity, port, and project quota enforcement.
    PolicyEnforcement,
    /// Secret/config rotation without disclosure.
    SecretRotation,
    /// Controller failover without assignment corruption.
    ControllerFailover,
    /// Backup restore without duplicate ownership.
    RestoreReconciliation,
    /// Product upgrade and rollback.
    ProductUpgradeRollback,
    /// Scale-to-zero synchronous invocation.
    SynchronousFunction,
    /// Async retry and dead-letter correctness.
    AsynchronousFunction,
    /// NUMA plus identical backend conformance.
    NumaAndIoConformance,
    /// Previous stable compatibility evidence.
    PreviousStableCompatibility,
    /// Clean install.
    CleanInstall,
    /// Clean operational rollback.
    CleanRollback,
    /// Clean restore.
    CleanRestore,
    /// Clean uninstall.
    CleanUninstall,
    /// API documentation and compiled examples.
    ApiDocsAndExamples,
    /// Checksummed artifacts.
    Checksums,
    /// Generated SBOM.
    Sbom,
    /// Artifact signatures.
    Signatures,
    /// Build provenance.
    Provenance,
    /// Independent security assessment.
    IndependentSecurityAssessment,
    /// Operator dry run.
    OperatorDryRun,
    /// Published support envelope and limitations.
    SupportLimits,
    /// External open-source release documents forbidden from this code-only change.
    ExternalReleaseDocuments,
}

/// Evidence verification state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceStatus {
    /// Evidence was independently produced and verified.
    Verified,
    /// Evidence is explicitly absent.
    Missing,
    /// Evidence failed verification.
    Failed,
}

/// One immutable evidence reference.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRecord {
    /// Requirement proved by the artifact.
    pub requirement: EvidenceRequirement,
    /// Verification state.
    pub status: EvidenceStatus,
    /// External artifact URI or CI job identifier.
    pub artifact: String,
    /// Lowercase SHA-256 digest of immutable evidence.
    pub sha256: String,
    /// Distinct verifier identity.
    pub verifier: String,
}

/// Complete release-candidate qualification input.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseCandidateQualification {
    /// Security qualification evaluated directly.
    pub security: SecurityQualification,
    /// Performance and 24–72 hour soak qualification evaluated directly.
    pub performance: PerformanceQualification,
    /// External acceptance evidence.
    pub evidence: Vec<EvidenceRecord>,
}

impl ReleaseCandidateQualification {
    /// Requires every acceptance criterion and prerequisite to carry verified immutable evidence.
    ///
    /// # Errors
    ///
    /// Fails explicitly for missing, duplicate, failed, malformed, or self-verified evidence,
    /// as well as a failing security or performance gate.
    pub fn evaluate(&self) -> Result<(), Box<ReleaseCandidateError>> {
        let security = self.security.evaluate().err();
        let performance = self.performance.evaluate().err();
        let mut counts = BTreeMap::new();
        for record in &self.evidence {
            *counts.entry(record.requirement).or_insert(0_usize) += 1;
        }
        let present = counts.keys().copied().collect::<BTreeSet<_>>();
        let missing = all_requirements()
            .into_iter()
            .filter(|requirement| !present.contains(requirement))
            .collect::<Vec<_>>();
        let invalid = self
            .evidence
            .iter()
            .filter(|record| {
                record.status != EvidenceStatus::Verified
                    || record.artifact.is_empty()
                    || record.verifier.is_empty()
                    || record.verifier.eq_ignore_ascii_case("self")
                    || record.sha256.len() != 64
                    || !record.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
                    || counts.get(&record.requirement) != Some(&1)
            })
            .map(|record| record.requirement)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        if security.is_none() && performance.is_none() && missing.is_empty() && invalid.is_empty() {
            Ok(())
        } else {
            Err(Box::new(ReleaseCandidateError {
                security,
                performance,
                missing,
                invalid,
            }))
        }
    }
}

/// Release-candidate evidence failure.
#[derive(Debug)]
pub struct ReleaseCandidateError {
    /// Security gate failure.
    pub security: Option<SecurityGateError>,
    /// Performance/soak gate failure.
    pub performance: Option<PerformanceGateError>,
    /// Requirements without evidence.
    pub missing: Vec<EvidenceRequirement>,
    /// Requirements with failed, duplicate, malformed, or self-certified evidence.
    pub invalid: Vec<EvidenceRequirement>,
}

impl fmt::Display for ReleaseCandidateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("release candidate lacks verified evidence")
    }
}

impl Error for ReleaseCandidateError {}

/// Every acceptance criterion and external prerequisite.
#[must_use]
pub fn all_requirements() -> [EvidenceRequirement; 29] {
    use EvidenceRequirement as E;
    [
        E::MultiNodeEnrollment,
        E::DeclarativeDeployment,
        E::HealthyRoutingObservability,
        E::ProcessRecovery,
        E::NodeLossRecovery,
        E::RollingRollback,
        E::HostDrain,
        E::PolicyEnforcement,
        E::SecretRotation,
        E::ControllerFailover,
        E::RestoreReconciliation,
        E::ProductUpgradeRollback,
        E::SynchronousFunction,
        E::AsynchronousFunction,
        E::NumaAndIoConformance,
        E::PreviousStableCompatibility,
        E::CleanInstall,
        E::CleanRollback,
        E::CleanRestore,
        E::CleanUninstall,
        E::ApiDocsAndExamples,
        E::Checksums,
        E::Sbom,
        E::Signatures,
        E::Provenance,
        E::IndependentSecurityAssessment,
        E::OperatorDryRun,
        E::SupportLimits,
        E::ExternalReleaseDocuments,
    ]
}
