//! Controlled-hardware performance, capacity, and soak qualification.

use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, error::Error, fmt};

/// Required capacity or latency budget.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BudgetKind {
    /// Mailbox and pending-request memory.
    MailboxRequestMemory,
    /// Actor spawn overhead.
    ActorSpawnOverhead,
    /// Actor steady-state overhead.
    ActorSteadyStateOverhead,
    /// Scheduler p99 wake-to-poll latency.
    SchedulerWakeToPollP99,
    /// IPC p99 excluding plugin work.
    IpcRequestP99,
    /// Plugin restart and readiness time.
    PluginRestartReadiness,
    /// Reconciliation duration at maximum plugin count.
    ReconciliationDuration,
    /// Reconciliation memory at maximum plugin count.
    ReconciliationMemory,
    /// API, scheduler, rollout, and watch throughput.
    ControlPlaneThroughput,
    /// Controller failover and node-loss recovery latency.
    FailoverRecoveryLatency,
    /// Database size and query latency.
    DatabaseSizeQueryLatency,
    /// Endpoint-router convergence.
    RouterConvergence,
    /// Warm and cold invocation latency.
    InvocationLatency,
    /// Scale convergence.
    ScaleConvergence,
    /// Queue throughput and retry/dead-letter pressure.
    QueueRetryPressure,
}

/// Unit attached to a numeric budget.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MeasurementUnit {
    /// Bytes.
    Bytes,
    /// Microseconds.
    Microseconds,
    /// Milliseconds.
    Milliseconds,
    /// Operations per second.
    OperationsPerSecond,
    /// Count.
    Count,
}

/// Declared budget and safely lower production hard limit.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PerformanceBudget {
    /// Dimension.
    pub kind: BudgetKind,
    /// Unit.
    pub unit: MeasurementUnit,
    /// Maximum observed value, or minimum when `higher_is_better`.
    pub target: u64,
    /// Configured hard limit.
    pub hard_limit: u64,
    /// Measured collapse point.
    pub collapse_point: u64,
    /// Whether larger values are preferable.
    pub higher_is_better: bool,
    /// Required headroom from hard limit to collapse point, in basis points.
    pub minimum_headroom_basis_points: u16,
}

/// Reproducibility metadata for a controlled observation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TestEnvironment {
    /// Stable hardware description.
    pub hardware: String,
    /// Kernel release.
    pub kernel: String,
    /// Compiler release.
    pub compiler: String,
    /// Configuration digest.
    pub configuration_digest: String,
}

/// One measured result, explicitly not a universal guarantee.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    /// Budget dimension.
    pub kind: BudgetKind,
    /// Measured value.
    pub value: u64,
    /// Number of target nodes.
    pub nodes: u32,
    /// Number of target replicas.
    pub replicas: u32,
    /// Number of concurrent watches.
    pub watches: u32,
    /// Versioned workload scenario.
    pub workload_version: u32,
    /// I/O backend, when applicable.
    pub backend: Option<IoBackend>,
    /// Controlled environment.
    pub environment: TestEnvironment,
}

/// I/O backend under conformance comparison.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IoBackend {
    /// Readiness-based backend.
    Epoll,
    /// Submission/completion backend.
    IoUring,
}

/// One bounded soak sample.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SoakSample {
    /// Elapsed minutes since soak start.
    pub elapsed_minutes: u32,
    /// Resident set size.
    pub rss_bytes: u64,
    /// Open descriptor count.
    pub file_descriptors: u32,
    /// Thread count.
    pub threads: u32,
    /// Cumulative errors.
    pub errors: u64,
}

/// Soak limits and observations.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SoakRun {
    /// Intended duration, constrained to 24–72 hours.
    pub duration_hours: u8,
    /// Maximum allowed RSS growth.
    pub maximum_rss_growth_bytes: u64,
    /// Maximum allowed FD growth.
    pub maximum_fd_growth: u32,
    /// Maximum allowed thread growth.
    pub maximum_thread_growth: u32,
    /// Maximum cumulative error count.
    pub maximum_errors: u64,
    /// Chronological samples.
    pub samples: Vec<SoakSample>,
}

/// Complete performance gate input.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PerformanceQualification {
    /// Predeclared budgets.
    pub budgets: Vec<PerformanceBudget>,
    /// Controlled observations.
    pub observations: Vec<Observation>,
    /// Long-running soak.
    pub soak: SoakRun,
}

impl PerformanceQualification {
    /// Evaluates budget coverage, collapse-point headroom, reproducibility, backend parity, and soak limits.
    ///
    /// # Errors
    ///
    /// Returns a stable set of failed dimensions and global invariants.
    pub fn evaluate(&self) -> Result<(), PerformanceGateError> {
        let by_kind = self
            .budgets
            .iter()
            .map(|budget| (budget.kind, budget))
            .collect::<BTreeMap<_, _>>();
        let missing_budgets = all_budget_kinds()
            .into_iter()
            .filter(|kind| !by_kind.contains_key(kind))
            .collect::<Vec<_>>();
        let mut failed_budgets = Vec::new();
        for budget in &self.budgets {
            let headroom = budget
                .collapse_point
                .saturating_sub(budget.hard_limit)
                .saturating_mul(10_000)
                .checked_div(budget.collapse_point)
                .unwrap_or(0);
            let headroom = u16::try_from(headroom).unwrap_or(u16::MAX);
            let values = self
                .observations
                .iter()
                .filter(|observation| observation.kind == budget.kind)
                .collect::<Vec<_>>();
            let observations_pass = !values.is_empty()
                && values.iter().all(|observation| {
                    valid_environment(&observation.environment)
                        && observation.workload_version > 0
                        && if budget.higher_is_better {
                            observation.value >= budget.target
                        } else {
                            observation.value <= budget.target
                        }
                });
            if budget.target == 0
                || budget.hard_limit == 0
                || budget.hard_limit >= budget.collapse_point
                || headroom < budget.minimum_headroom_basis_points
                || !observations_pass
            {
                failed_budgets.push(budget.kind);
            }
        }
        let io_comparison_present = identical_backend_pair(&self.observations);
        let soak_valid = evaluate_soak(&self.soak);
        if missing_budgets.is_empty()
            && failed_budgets.is_empty()
            && io_comparison_present
            && soak_valid
        {
            Ok(())
        } else {
            Err(PerformanceGateError {
                missing_budgets,
                failed_budgets,
                io_comparison_present,
                soak_valid,
            })
        }
    }
}

fn valid_environment(environment: &TestEnvironment) -> bool {
    !environment.hardware.is_empty()
        && !environment.kernel.is_empty()
        && !environment.compiler.is_empty()
        && environment.configuration_digest.len() == 64
        && environment
            .configuration_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
}

fn identical_backend_pair(observations: &[Observation]) -> bool {
    observations.iter().any(|left| {
        left.backend == Some(IoBackend::Epoll)
            && observations.iter().any(|right| {
                right.backend == Some(IoBackend::IoUring)
                    && right.kind == left.kind
                    && right.nodes == left.nodes
                    && right.replicas == left.replicas
                    && right.watches == left.watches
                    && right.workload_version == left.workload_version
                    && right.environment == left.environment
            })
    })
}

fn evaluate_soak(soak: &SoakRun) -> bool {
    if !(24..=72).contains(&soak.duration_hours) || soak.samples.len() < 2 {
        return false;
    }
    let Some(first) = soak.samples.first() else {
        return false;
    };
    let Some(last) = soak.samples.last() else {
        return false;
    };
    let duration_minutes = u32::from(soak.duration_hours) * 60;
    last.elapsed_minutes >= duration_minutes
        && soak
            .samples
            .windows(2)
            .all(|pair| pair[0].elapsed_minutes < pair[1].elapsed_minutes)
        && last.rss_bytes.saturating_sub(first.rss_bytes) <= soak.maximum_rss_growth_bytes
        && last.file_descriptors.saturating_sub(first.file_descriptors) <= soak.maximum_fd_growth
        && last.threads.saturating_sub(first.threads) <= soak.maximum_thread_growth
        && last.errors <= soak.maximum_errors
}

/// Performance gate failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PerformanceGateError {
    /// Required budget dimensions absent from the input.
    pub missing_budgets: Vec<BudgetKind>,
    /// Budget, headroom, observation, or metadata failures.
    pub failed_budgets: Vec<BudgetKind>,
    /// Whether both backends ran an identical conformance workload.
    pub io_comparison_present: bool,
    /// Whether the 24–72 hour soak stayed within limits.
    pub soak_valid: bool,
}

impl fmt::Display for PerformanceGateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("performance qualification gate failed")
    }
}

impl Error for PerformanceGateError {}

/// All mandatory performance dimensions.
#[must_use]
pub fn all_budget_kinds() -> [BudgetKind; 15] {
    use BudgetKind as B;
    [
        B::MailboxRequestMemory,
        B::ActorSpawnOverhead,
        B::ActorSteadyStateOverhead,
        B::SchedulerWakeToPollP99,
        B::IpcRequestP99,
        B::PluginRestartReadiness,
        B::ReconciliationDuration,
        B::ReconciliationMemory,
        B::ControlPlaneThroughput,
        B::FailoverRecoveryLatency,
        B::DatabaseSizeQueryLatency,
        B::RouterConvergence,
        B::InvocationLatency,
        B::ScaleConvergence,
        B::QueueRetryPressure,
    ]
}
