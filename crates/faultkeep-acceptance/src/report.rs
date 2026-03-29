//! Versioned machine-readable and operator-readable acceptance reports.

use serde::{Deserialize, Serialize};
use std::{error::Error, fmt};

/// Acceptance contract version.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ReportVersion {
    /// Breaking report schema version.
    pub major: u16,
    /// Additive report schema version.
    pub minor: u16,
}

/// Explicit recovery objectives for the reference environment.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RecoveryBudgets {
    /// Maximum controller leader failover in milliseconds.
    pub leader_failover_millis: u64,
    /// Maximum process replacement in milliseconds.
    pub process_recovery_millis: u64,
    /// Maximum confirmed node-loss replacement in milliseconds.
    pub node_loss_recovery_millis: u64,
    /// Maximum endpoint withdrawal after confirmed loss in milliseconds.
    pub endpoint_withdrawal_millis: u64,
    /// Maximum recoverable control-state loss in milliseconds.
    pub control_state_rpo_millis: u64,
    /// Maximum control-state recovery time in milliseconds.
    pub control_state_rto_millis: u64,
}

impl Default for RecoveryBudgets {
    fn default() -> Self {
        Self {
            leader_failover_millis: 30_000,
            process_recovery_millis: 60_000,
            node_loss_recovery_millis: 120_000,
            endpoint_withdrawal_millis: 15_000,
            control_state_rpo_millis: 300_000,
            control_state_rto_millis: 60_000,
        }
    }
}

/// Reference environment captured by the acceptance run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EnvironmentSummary {
    /// Controller count behind the simulated load balancer.
    pub controllers: usize,
    /// Whether controllers are exposed through a load balancer.
    pub controller_load_balancer: bool,
    /// Worker count.
    pub workers: usize,
    /// Whether every worker uses systemd scope and cgroup-v2 isolation.
    pub worker_systemd_cgroup_v2: bool,
    /// Whether the database has a failover replica.
    pub database_failover: bool,
    /// Whether immutable artifact and secret providers are present.
    pub external_providers: bool,
    /// Whether a healthy-endpoint router is present.
    pub router: bool,
    /// Whether logs, metrics, and audit observations have a configured sink.
    pub observability_sink: bool,
    /// Workload profiles exercised.
    pub workloads: Vec<String>,
}

/// One deterministic acceptance observation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CaseResult {
    /// Stable case identifier.
    pub id: String,
    /// Operator-facing case name.
    pub name: String,
    /// Whether all assertions passed.
    pub passed: bool,
    /// Deterministic simulated duration.
    pub elapsed_millis: u64,
    /// Non-secret evidence codes.
    pub evidence: Vec<String>,
}

/// Complete versioned acceptance report.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AcceptanceReport {
    /// Report schema version.
    pub version: ReportVersion,
    /// Deterministic scenario suite version.
    pub suite: String,
    /// Evidence provenance. Simulation is an oracle, never lab certification.
    pub mode: ReportMode,
    /// Whether this report may satisfy the release acceptance gate.
    pub release_eligible: bool,
    /// Reference environment.
    pub environment: EnvironmentSummary,
    /// Explicit recovery budgets.
    pub budgets: RecoveryBudgets,
    /// Results in stable execution order.
    pub cases: Vec<CaseResult>,
}

/// Acceptance evidence provenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportMode {
    /// Deterministic model/oracle with no real-host evidence.
    ModelOnly,
    /// Authenticated real-lab observations.
    RealLab,
}

impl AcceptanceReport {
    /// Whether every required case passed.
    #[must_use]
    pub fn passed(&self) -> bool {
        !self.cases.is_empty() && self.cases.iter().all(|case| case.passed)
    }

    /// Encodes the versioned report as JSON.
    ///
    /// # Errors
    /// Returns an error if serialization unexpectedly fails.
    pub fn to_json(&self) -> Result<String, ReportError> {
        serde_json::to_string_pretty(self).map_err(ReportError::Serialize)
    }
}

impl fmt::Display for AcceptanceReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            formatter,
            "Faultkeep acceptance {}.{} ({})",
            self.version.major, self.version.minor, self.suite
        )?;
        writeln!(formatter, "mode: model-only; release-eligible=false")?;
        writeln!(
            formatter,
            "environment: {} controllers, {} workers, load-balancer={}, systemd-cgroup-v2={}, db-failover={}, providers={}, router={}, observability={}",
            self.environment.controllers,
            self.environment.workers,
            self.environment.controller_load_balancer,
            self.environment.worker_systemd_cgroup_v2,
            self.environment.database_failover,
            self.environment.external_providers,
            self.environment.router,
            self.environment.observability_sink
        )?;
        for case in &self.cases {
            writeln!(
                formatter,
                "{} {} {}ms [{}]",
                if case.passed { "PASS" } else { "FAIL" },
                case.id,
                case.elapsed_millis,
                case.evidence.join(",")
            )?;
        }
        write!(
            formatter,
            "result: {}",
            if self.passed() { "PASS" } else { "FAIL" }
        )
    }
}

/// Report encoding failure.
#[derive(Debug)]
pub enum ReportError {
    /// JSON serialization failure.
    Serialize(serde_json::Error),
}

impl fmt::Display for ReportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("acceptance report serialization failed")
    }
}
impl Error for ReportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Serialize(error) => Some(error),
        }
    }
}
