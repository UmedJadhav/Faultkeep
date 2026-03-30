//! Typed threat register and automated security release gate.

use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, error::Error, fmt};

/// Trust boundary crossed by a threat.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustBoundary {
    /// Artifact registry to controller metadata.
    RegistryController,
    /// Controller intent to artifact synchronization.
    ArtifactSync,
    /// Privileged process to durable filesystem.
    Filesystem,
    /// Controller or synchronization process to node agent.
    NodeAgent,
    /// Local Unix-domain socket peer boundary.
    LocalSocket,
    /// Node agent to executed plugin.
    Plugin,
    /// Remote caller to external proxy.
    ExternalProxy,
    /// Controller to relational database.
    Database,
    /// Controller to endpoint router.
    Router,
    /// Node or controller to secret provider.
    SecretProvider,
    /// Invocation gateway to queue and worker.
    Invocation,
    /// Source dependency to build output.
    BuildSupplyChain,
}

/// Required security-review topic.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThreatTopic {
    /// Archive traversal, decompression bombs, and symlink races.
    ArchiveExtraction,
    /// Executable replacement between validation and execution.
    ExecutableReplacement,
    /// Socket permissions and peer-credential races.
    LocalSocketCredentials,
    /// Stale process, generation, and request confusion.
    StaleIdentityConfusion,
    /// Privilege, capability, and environment leakage.
    PrivilegeLeakage,
    /// Queue, log, metric, request, restart, and download denial.
    ResourceDenial,
    /// Unsafe task, waker, and I/O implementation.
    UnsafeRust,
    /// Dependency and build-script compromise.
    DependencyBuildRisk,
    /// Rollback to a known vulnerable artifact.
    VulnerableRollback,
    /// Secrets in logs, dumps, and process environment.
    SecretExposure,
    /// Enrollment theft, certificate lifecycle, and stale sessions.
    EnrollmentAndCertificates,
    /// Authorization, project isolation, quota races, and audit tampering.
    AuthorizationAndAudit,
    /// Stale leadership, placement replay, and partition duplicates.
    LeadershipAndPlacement,
    /// Injection, migration privilege, backup exposure, and watch denial.
    DatabaseSecurity,
    /// Endpoint poisoning, advertised addresses, and router rollback.
    EndpointIntegrity,
    /// Secret-provider confused deputy and material lifetime.
    SecretProviderLifetime,
    /// Payload abuse, cross-project calls, retries, disclosure, and autoscaling denial.
    InvocationAbuse,
}

/// Finding severity.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational observation.
    Informational,
    /// Low operational risk.
    Low,
    /// Medium risk requiring explicit ownership.
    Medium,
    /// High risk that blocks release while unresolved.
    High,
    /// Critical risk that blocks release while unresolved.
    Critical,
}

/// Resolution state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingStatus {
    /// Mitigation is implemented and verified.
    Resolved,
    /// Lower risk is accepted with owner and rationale.
    Accepted,
    /// Finding remains open.
    Unresolved,
}

/// One owned, reviewable threat finding.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RiskFinding {
    /// Stable finding identifier.
    pub id: String,
    /// Required review topic.
    pub topic: ThreatTopic,
    /// Primary trust boundary.
    pub boundary: TrustBoundary,
    /// Severity.
    pub severity: Severity,
    /// Accountable team or role.
    pub owner: String,
    /// Risk or acceptance rationale.
    pub rationale: String,
    /// Current resolution state.
    pub status: FindingStatus,
    /// Machine-addressable verification command or artifact.
    pub evidence: String,
}

/// Automated security capability.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityCapability {
    /// RustSec dependency audit.
    CargoAudit,
    /// Cargo deny policy.
    CargoDeny,
    /// Secret scanning.
    SecretScan,
    /// License policy review.
    LicenseReview,
    /// Manifest parser fuzzing.
    ManifestFuzz,
    /// Protocol parser fuzzing.
    ProtocolFuzz,
    /// Archive parser fuzzing.
    ArchiveFuzz,
    /// API and wire-schema fuzzing.
    ApiWireFuzz,
    /// Authorization matrix tests.
    AuthorizationMatrix,
    /// Miri for owned unsafe code.
    Miri,
    /// Loom synchronization exploration.
    Loom,
    /// Supported sanitizer builds.
    Sanitizers,
    /// Generated software bill of materials.
    Sbom,
    /// Signed provenance attestation.
    Provenance,
    /// Tested private disclosure exercise.
    PrivateDisclosureExercise,
}

/// Automation availability state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CapabilityStatus {
    /// Automation is configured and required.
    Ready,
    /// Capability does not apply, with a non-empty rationale.
    NotApplicable,
    /// Required automation is absent.
    Missing,
}

/// One executable automation declaration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationCapability {
    /// Capability type.
    pub capability: SecurityCapability,
    /// Availability.
    pub status: CapabilityStatus,
    /// Deterministic command or workflow selector.
    pub command: String,
    /// Evidence output path or job name.
    pub evidence: String,
    /// Explanation, mandatory when not applicable.
    pub rationale: String,
}

/// Complete security qualification input.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityQualification {
    /// Review findings.
    pub findings: Vec<RiskFinding>,
    /// Automation manifest.
    pub automation: Vec<AutomationCapability>,
}

impl SecurityQualification {
    /// Evaluates coverage, ownership, automation, and unresolved blocking risks.
    ///
    /// # Errors
    ///
    /// Returns every release-blocking defect in stable order.
    pub fn evaluate(&self) -> Result<(), SecurityGateError> {
        let topics = self
            .findings
            .iter()
            .map(|finding| finding.topic)
            .collect::<BTreeSet<_>>();
        let missing_topics = all_topics()
            .into_iter()
            .filter(|topic| !topics.contains(topic))
            .collect::<Vec<_>>();
        let capabilities = self
            .automation
            .iter()
            .map(|entry| entry.capability)
            .collect::<BTreeSet<_>>();
        let missing_capabilities = all_capabilities()
            .into_iter()
            .filter(|capability| !capabilities.contains(capability))
            .collect::<Vec<_>>();
        let invalid_findings = self
            .findings
            .iter()
            .filter(|finding| {
                finding.id.is_empty()
                    || finding.owner.is_empty()
                    || finding.rationale.is_empty()
                    || finding.evidence.is_empty()
                    || (finding.status == FindingStatus::Accepted
                        && finding.severity >= Severity::High)
            })
            .map(|finding| finding.id.clone())
            .collect::<Vec<_>>();
        let unresolved_blockers = self
            .findings
            .iter()
            .filter(|finding| {
                finding.status == FindingStatus::Unresolved && finding.severity >= Severity::High
            })
            .map(|finding| finding.id.clone())
            .collect::<Vec<_>>();
        let invalid_automation = self
            .automation
            .iter()
            .filter(|entry| {
                entry.status == CapabilityStatus::Missing
                    || entry.evidence.is_empty()
                    || (entry.status == CapabilityStatus::Ready && entry.command.is_empty())
                    || (entry.status == CapabilityStatus::NotApplicable
                        && entry.rationale.is_empty())
            })
            .map(|entry| entry.capability)
            .collect::<Vec<_>>();
        if missing_topics.is_empty()
            && missing_capabilities.is_empty()
            && invalid_findings.is_empty()
            && unresolved_blockers.is_empty()
            && invalid_automation.is_empty()
        {
            Ok(())
        } else {
            Err(SecurityGateError {
                missing_topics,
                missing_capabilities,
                invalid_findings,
                unresolved_blockers,
                invalid_automation,
            })
        }
    }
}

/// Security release-gate failure report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecurityGateError {
    /// Review topics without a finding.
    pub missing_topics: Vec<ThreatTopic>,
    /// Automation types without a declaration.
    pub missing_capabilities: Vec<SecurityCapability>,
    /// Findings missing required ownership or rationale.
    pub invalid_findings: Vec<String>,
    /// Unresolved high or critical findings.
    pub unresolved_blockers: Vec<String>,
    /// Missing or invalid automation declarations.
    pub invalid_automation: Vec<SecurityCapability>,
}

impl fmt::Display for SecurityGateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("security qualification gate failed")
    }
}

impl Error for SecurityGateError {}

/// Returns all mandatory threat topics.
#[must_use]
pub fn all_topics() -> [ThreatTopic; 17] {
    use ThreatTopic as T;
    [
        T::ArchiveExtraction,
        T::ExecutableReplacement,
        T::LocalSocketCredentials,
        T::StaleIdentityConfusion,
        T::PrivilegeLeakage,
        T::ResourceDenial,
        T::UnsafeRust,
        T::DependencyBuildRisk,
        T::VulnerableRollback,
        T::SecretExposure,
        T::EnrollmentAndCertificates,
        T::AuthorizationAndAudit,
        T::LeadershipAndPlacement,
        T::DatabaseSecurity,
        T::EndpointIntegrity,
        T::SecretProviderLifetime,
        T::InvocationAbuse,
    ]
}

/// Returns all mandatory automation capabilities.
#[must_use]
pub fn all_capabilities() -> [SecurityCapability; 15] {
    use SecurityCapability as C;
    [
        C::CargoAudit,
        C::CargoDeny,
        C::SecretScan,
        C::LicenseReview,
        C::ManifestFuzz,
        C::ProtocolFuzz,
        C::ArchiveFuzz,
        C::ApiWireFuzz,
        C::AuthorizationMatrix,
        C::Miri,
        C::Loom,
        C::Sanitizers,
        C::Sbom,
        C::Provenance,
        C::PrivateDisclosureExercise,
    ]
}

/// Builds the repository's review register without claiming unresolved work is complete.
#[must_use]
pub fn review_register() -> Vec<RiskFinding> {
    use ThreatTopic as T;
    use TrustBoundary as B;
    let mappings = [
        (T::ArchiveExtraction, B::ArtifactSync, Severity::Critical),
        (T::ExecutableReplacement, B::Filesystem, Severity::Critical),
        (T::LocalSocketCredentials, B::LocalSocket, Severity::High),
        (T::StaleIdentityConfusion, B::NodeAgent, Severity::High),
        (T::PrivilegeLeakage, B::Plugin, Severity::Critical),
        (T::ResourceDenial, B::ExternalProxy, Severity::High),
        (T::UnsafeRust, B::BuildSupplyChain, Severity::High),
        (T::DependencyBuildRisk, B::BuildSupplyChain, Severity::High),
        (T::VulnerableRollback, B::RegistryController, Severity::High),
        (T::SecretExposure, B::SecretProvider, Severity::Critical),
        (
            T::EnrollmentAndCertificates,
            B::NodeAgent,
            Severity::Critical,
        ),
        (
            T::AuthorizationAndAudit,
            B::ExternalProxy,
            Severity::Critical,
        ),
        (
            T::LeadershipAndPlacement,
            B::RegistryController,
            Severity::High,
        ),
        (T::DatabaseSecurity, B::Database, Severity::Critical),
        (T::EndpointIntegrity, B::Router, Severity::High),
        (
            T::SecretProviderLifetime,
            B::SecretProvider,
            Severity::Critical,
        ),
        (T::InvocationAbuse, B::Invocation, Severity::High),
    ];
    mappings
        .into_iter()
        .enumerate()
        .map(|(index, (topic, boundary, severity))| RiskFinding {
            id: format!("SEC-{index:03}"),
            topic,
            boundary,
            severity,
            owner: "security-review".to_owned(),
            rationale: "release requires independent mitigation evidence for this boundary"
                .to_owned(),
            status: FindingStatus::Unresolved,
            evidence: format!("evidence/security/SEC-{index:03}.json"),
        })
        .collect()
}

/// Builds the automation manifest from repository jobs without fabricating job results.
#[must_use]
pub fn automation_manifest() -> Vec<AutomationCapability> {
    use SecurityCapability as C;
    let entries = [
        (
            C::CargoAudit,
            "cargo audit --deny warnings",
            "dependency-and-secret-policy",
        ),
        (
            C::CargoDeny,
            "cargo deny check",
            "dependency-and-secret-policy",
        ),
        (
            C::SecretScan,
            "./scripts/secret-scan.sh",
            "dependency-and-secret-policy",
        ),
        (
            C::LicenseReview,
            "cargo deny check licenses",
            "dependency-and-secret-policy",
        ),
        (
            C::ManifestFuzz,
            "cargo fuzz build --fuzz-dir fuzz",
            "parser-fuzz-build",
        ),
        (
            C::ProtocolFuzz,
            "cargo fuzz build --fuzz-dir fuzz",
            "parser-fuzz-build",
        ),
        (
            C::ArchiveFuzz,
            "cargo fuzz build --fuzz-dir fuzz",
            "parser-fuzz-build",
        ),
        (
            C::ApiWireFuzz,
            "cargo fuzz build --fuzz-dir fuzz",
            "parser-fuzz-build",
        ),
        (
            C::AuthorizationMatrix,
            "cargo test --workspace authorization",
            "authorization-matrix",
        ),
        (
            C::Miri,
            "cargo miri test -p faultkeep-io-uring --lib",
            "unsafe-interpreter",
        ),
        (
            C::Loom,
            "cargo test -p faultkeep-runtime-kernel --test multi_executor_loom",
            "synchronization-models",
        ),
        (C::Sanitizers, "cargo test --workspace", "address-sanitizer"),
        (
            C::Sbom,
            "./scripts/release-artifacts.sh",
            "release-artifacts/sbom.cdx.json",
        ),
        (
            C::Provenance,
            "./scripts/release-artifacts.sh",
            "release-artifacts/provenance.json",
        ),
        (
            C::PrivateDisclosureExercise,
            "",
            "external/security-disclosure-exercise.json",
        ),
    ];
    entries
        .into_iter()
        .map(|(capability, command, evidence)| AutomationCapability {
            capability,
            status: if capability == C::PrivateDisclosureExercise {
                CapabilityStatus::Missing
            } else {
                CapabilityStatus::Ready
            },
            command: command.to_owned(),
            evidence: evidence.to_owned(),
            rationale: if capability == C::PrivateDisclosureExercise {
                "an external exercise must produce immutable evidence before release".to_owned()
            } else {
                "repository automation is configured; each release still requires job evidence"
                    .to_owned()
            },
        })
        .collect()
}
