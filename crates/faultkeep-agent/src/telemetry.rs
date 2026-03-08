//! Bounded, low-cardinality telemetry and agent health aggregation.

use std::{
    collections::{BTreeMap, VecDeque},
    error::Error,
    fmt,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// Stable metric names exported by the node agent.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MetricName {
    /// Number of runnable runtime tasks.
    RuntimeRunnable,
    /// Current aggregate mailbox depth.
    RuntimeMailboxDepth,
    /// Runtime poll latency in microseconds.
    RuntimePollLatencyMicros,
    /// Completed task or actor exits.
    RuntimeExitsTotal,
    /// Runtime restart attempts.
    RuntimeRestartsTotal,
    /// In-flight driver operations.
    DriverInFlight,
    /// Driver submissions.
    DriverSubmissionsTotal,
    /// Driver cancellations.
    DriverCancellationsTotal,
    /// Driver completions.
    DriverCompletionsTotal,
    /// Desired plugin generation.
    PluginDesiredGeneration,
    /// Current plugin generation.
    PluginCurrentGeneration,
    /// Plugin lifecycle state.
    PluginLifecycleState,
    /// Plugin restart count.
    PluginRestartsTotal,
    /// Plugin exit count grouped by bounded cause.
    PluginExitsTotal,
    /// Plugin readiness latency in milliseconds.
    PluginReadinessLatencyMillis,
    /// Connected IPC peers.
    IpcConnections,
    /// Pending IPC requests.
    IpcPendingRequests,
    /// Rejected IPC requests.
    IpcRejectedTotal,
    /// Stale IPC messages.
    IpcStaleTotal,
    /// Timed-out IPC requests.
    IpcTimeoutTotal,
    /// Artifact synchronization attempts.
    SyncAttemptsTotal,
    /// Artifact bytes received.
    SyncBytesTotal,
    /// Artifact digest failures.
    SyncDigestFailuresTotal,
    /// Artifact publication results.
    SyncPublishTotal,
    /// Artifact rollback results.
    SyncRollbackTotal,
    /// Reconciliation duration in milliseconds.
    AgentReconciliationDurationMillis,
    /// Reconciliation errors.
    AgentReconciliationErrorsTotal,
    /// One-hot agent health state using only the bounded state label.
    AgentHealthStatus,
}

impl MetricName {
    /// Returns the stable external metric name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RuntimeRunnable => "faultkeep_runtime_runnable",
            Self::RuntimeMailboxDepth => "faultkeep_runtime_mailbox_depth",
            Self::RuntimePollLatencyMicros => "faultkeep_runtime_poll_latency_microseconds",
            Self::RuntimeExitsTotal => "faultkeep_runtime_exits_total",
            Self::RuntimeRestartsTotal => "faultkeep_runtime_restarts_total",
            Self::DriverInFlight => "faultkeep_driver_in_flight",
            Self::DriverSubmissionsTotal => "faultkeep_driver_submissions_total",
            Self::DriverCancellationsTotal => "faultkeep_driver_cancellations_total",
            Self::DriverCompletionsTotal => "faultkeep_driver_completions_total",
            Self::PluginDesiredGeneration => "faultkeep_plugin_desired_generation",
            Self::PluginCurrentGeneration => "faultkeep_plugin_current_generation",
            Self::PluginLifecycleState => "faultkeep_plugin_lifecycle_state",
            Self::PluginRestartsTotal => "faultkeep_plugin_restarts_total",
            Self::PluginExitsTotal => "faultkeep_plugin_exits_total",
            Self::PluginReadinessLatencyMillis => "faultkeep_plugin_readiness_latency_milliseconds",
            Self::IpcConnections => "faultkeep_ipc_connections",
            Self::IpcPendingRequests => "faultkeep_ipc_pending_requests",
            Self::IpcRejectedTotal => "faultkeep_ipc_rejected_total",
            Self::IpcStaleTotal => "faultkeep_ipc_stale_total",
            Self::IpcTimeoutTotal => "faultkeep_ipc_timeout_total",
            Self::SyncAttemptsTotal => "faultkeep_sync_attempts_total",
            Self::SyncBytesTotal => "faultkeep_sync_bytes_total",
            Self::SyncDigestFailuresTotal => "faultkeep_sync_digest_failures_total",
            Self::SyncPublishTotal => "faultkeep_sync_publish_total",
            Self::SyncRollbackTotal => "faultkeep_sync_rollback_total",
            Self::AgentReconciliationDurationMillis => {
                "faultkeep_agent_reconciliation_duration_milliseconds"
            }
            Self::AgentReconciliationErrorsTotal => "faultkeep_agent_reconciliation_errors_total",
            Self::AgentHealthStatus => "faultkeep_agent_health_status",
        }
    }
}

/// Bounded label keys. Request IDs and other high-cardinality identifiers are absent.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LabelKey {
    /// Plugin name from the finite desired-state set.
    Plugin,
    /// Bounded lifecycle-state value.
    State,
    /// Bounded exit-cause value.
    Cause,
    /// Bounded success/error result.
    Outcome,
    /// Driver implementation.
    Driver,
}

impl LabelKey {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Plugin => "plugin",
            Self::State => "state",
            Self::Cause => "cause",
            Self::Outcome => "outcome",
            Self::Driver => "driver",
        }
    }
}

/// One validated stable label.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Label {
    key: LabelKey,
    value: String,
}

impl Label {
    /// Creates a bounded metric label.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidLabel`] for empty, oversized, non-ASCII, or control values.
    pub fn new(key: LabelKey, value: &str) -> Result<Self, TelemetryError> {
        if value.is_empty()
            || value.len() > 63
            || !value.is_ascii()
            || value.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(TelemetryError::InvalidLabel);
        }
        Ok(Self {
            key,
            value: value.to_owned(),
        })
    }

    /// Label key.
    #[must_use]
    pub const fn key(&self) -> LabelKey {
        self.key
    }

    /// Label value.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// Immutable metric sample produced by a collector.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetricSample {
    /// Stable metric name.
    pub name: MetricName,
    /// Sorted, unique bounded labels.
    pub labels: Vec<Label>,
    /// Integer value.
    pub value: i64,
}

impl MetricSample {
    /// Validates and constructs a sample.
    ///
    /// # Errors
    ///
    /// Rejects duplicate labels or more labels than the configured bound.
    pub fn new(
        name: MetricName,
        mut labels: Vec<Label>,
        value: i64,
        maximum_labels: usize,
    ) -> Result<Self, TelemetryError> {
        if labels.len() > maximum_labels {
            return Err(TelemetryError::TooManyLabels);
        }
        labels.sort();
        if labels.windows(2).any(|pair| pair[0].key == pair[1].key) {
            return Err(TelemetryError::DuplicateLabel);
        }
        Ok(Self {
            name,
            labels,
            value,
        })
    }
}

/// Fixed limits for telemetry collection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TelemetryLimits {
    /// Maximum registered collectors.
    pub maximum_collectors: NonZeroUsize,
    /// Maximum simultaneously executing collectors across scrapes.
    pub maximum_concurrency: NonZeroUsize,
    /// Maximum samples in one scrape.
    pub maximum_samples: NonZeroUsize,
    /// Maximum labels on one sample.
    pub maximum_labels_per_sample: usize,
    /// Per-scrape deadline.
    pub deadline: Duration,
}

/// A deadline-aware telemetry collector.
pub trait Collector: Send + Sync + 'static {
    /// Produces at most `remaining` samples and should stop by `deadline`.
    fn collect(&self, deadline: Instant, remaining: usize) -> Result<Vec<MetricSample>, String>;
}

/// Result for one collector invocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CollectorOutcome {
    /// Collector completed successfully.
    Collected,
    /// Collector exceeded the scrape deadline.
    TimedOut,
    /// Collector returned an error.
    Failed,
    /// Global concurrency was exhausted without starting the collector.
    Overloaded,
    /// Sample capacity was exhausted.
    CapacityReached,
}

/// Bounded scrape result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Scrape {
    /// Samples accepted before the bound or deadline.
    pub samples: Vec<MetricSample>,
    /// Outcome for each registered collector in registration order.
    pub outcomes: Vec<CollectorOutcome>,
}

/// Registry that prevents collectors from exhausting the agent.
pub struct TelemetryRegistry {
    limits: TelemetryLimits,
    collectors: Vec<Arc<dyn Collector>>,
    in_flight: Arc<AtomicUsize>,
}

impl fmt::Debug for TelemetryRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TelemetryRegistry")
            .field("limits", &self.limits)
            .field("collector_count", &self.collectors.len())
            .field("in_flight", &self.in_flight.load(Ordering::Relaxed))
            .finish()
    }
}

impl TelemetryRegistry {
    /// Creates an empty bounded registry.
    ///
    /// # Errors
    ///
    /// Rejects a zero deadline.
    pub fn new(limits: TelemetryLimits) -> Result<Self, TelemetryError> {
        if limits.deadline.is_zero() {
            return Err(TelemetryError::ZeroDeadline);
        }
        Ok(Self {
            limits,
            collectors: Vec::new(),
            in_flight: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Registers a collector without exceeding the fixed registry bound.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::CollectorCapacity`] when full.
    pub fn register(&mut self, collector: Arc<dyn Collector>) -> Result<(), TelemetryError> {
        if self.collectors.len() >= self.limits.maximum_collectors.get() {
            return Err(TelemetryError::CollectorCapacity);
        }
        self.collectors.push(collector);
        Ok(())
    }

    /// Collects metrics with a global deadline, sample bound, and concurrency limit.
    #[must_use]
    pub fn scrape(&self) -> Scrape {
        let deadline = Instant::now() + self.limits.deadline;
        let (sender, receiver) = mpsc::sync_channel(self.limits.maximum_concurrency.get());
        let mut outcomes = vec![CollectorOutcome::Overloaded; self.collectors.len()];
        let mut waiting = VecDeque::new();

        for (index, collector) in self.collectors.iter().enumerate() {
            if !claim_slot(&self.in_flight, self.limits.maximum_concurrency.get()) {
                continue;
            }
            let sender = sender.clone();
            let collector = Arc::clone(collector);
            let in_flight = Arc::clone(&self.in_flight);
            let maximum = self.limits.maximum_samples.get();
            outcomes[index] = CollectorOutcome::TimedOut;
            waiting.push_back(index);
            let _handle = thread::spawn(move || {
                struct Release(Arc<AtomicUsize>);
                impl Drop for Release {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _release = Release(in_flight);
                let result = collector.collect(deadline, maximum);
                let _send_result = sender.send((index, result));
            });
        }
        drop(sender);

        let mut samples = Vec::with_capacity(self.limits.maximum_samples.get());
        while !waiting.is_empty() && samples.len() < self.limits.maximum_samples.get() {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let Ok((index, result)) = receiver.recv_timeout(remaining) else {
                break;
            };
            waiting.retain(|pending| *pending != index);
            match result {
                Ok(mut produced) => {
                    if produced
                        .iter()
                        .any(|sample| sample.labels.len() > self.limits.maximum_labels_per_sample)
                    {
                        outcomes[index] = CollectorOutcome::Failed;
                        continue;
                    }
                    let remaining = self.limits.maximum_samples.get() - samples.len();
                    if produced.len() > remaining {
                        produced.truncate(remaining);
                        outcomes[index] = CollectorOutcome::CapacityReached;
                    } else {
                        outcomes[index] = CollectorOutcome::Collected;
                    }
                    samples.extend(produced);
                }
                Err(_) => outcomes[index] = CollectorOutcome::Failed,
            }
        }
        Scrape { samples, outcomes }
    }

    /// Number of collector calls currently executing.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }
}

fn claim_slot(counter: &AtomicUsize, maximum: usize) -> bool {
    counter
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            (current < maximum).then_some(current + 1)
        })
        .is_ok()
}

/// Liveness/readiness facts supplied by the event loop and reconciler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AgentHealth {
    /// Most recent observed event-loop progress.
    pub last_progress: Instant,
    /// Whether initial reconciliation completed.
    pub initial_reconciliation_complete: bool,
    /// Whether the IPC listener can accept peers.
    pub ipc_listener_usable: bool,
    /// Number of unhealthy desired plugins.
    pub unhealthy_plugins: usize,
}

/// External health classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HealthStatus {
    /// Event loop has not progressed within the allowed interval.
    NotLive,
    /// Live but not ready to serve control traffic.
    NotReady,
    /// Control traffic is served while plugins are degraded.
    Degraded,
    /// Agent and all desired plugins are healthy.
    Ready,
}

impl AgentHealth {
    /// Evaluates liveness, readiness, and degraded service semantics.
    #[must_use]
    pub fn status(self, now: Instant, progress_timeout: Duration) -> HealthStatus {
        if now.saturating_duration_since(self.last_progress) > progress_timeout {
            HealthStatus::NotLive
        } else if !self.initial_reconciliation_complete || !self.ipc_listener_usable {
            HealthStatus::NotReady
        } else if self.unhealthy_plugins > 0 {
            HealthStatus::Degraded
        } else {
            HealthStatus::Ready
        }
    }
}

/// Renders validated samples in deterministic Prometheus text format.
#[must_use]
pub fn render_prometheus(samples: &[MetricSample]) -> String {
    use std::fmt::Write as _;
    let mut output = String::new();
    for (name, grouped) in group_samples(samples) {
        for sample in grouped {
            let _ = write!(output, "{}", name.as_str());
            if !sample.labels.is_empty() {
                output.push('{');
                for (index, label) in sample.labels.iter().enumerate() {
                    if index > 0 {
                        output.push(',');
                    }
                    let _ = write!(output, "{}=\"", label.key().as_str());
                    escape_label_value(&mut output, label.value());
                    output.push('"');
                }
                output.push('}');
            }
            let _ = writeln!(output, " {}", sample.value);
        }
    }
    output
}

fn escape_label_value(output: &mut String, value: &str) {
    for character in value.chars() {
        match character {
            '\\' => output.push_str("\\\\"),
            '"' => output.push_str("\\\""),
            _ => output.push(character),
        }
    }
}

/// Stable per-plugin health facts without unbounded diagnostic labels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PluginHealth {
    /// Desired generation.
    pub desired_generation: u64,
    /// Authenticated current generation, when connected.
    pub authenticated_generation: Option<u64>,
    /// Whether all declared checks pass.
    pub checks_pass: bool,
}

impl PluginHealth {
    /// Returns true only for the authenticated desired generation with passing checks.
    #[must_use]
    pub fn is_healthy(self) -> bool {
        self.authenticated_generation == Some(self.desired_generation) && self.checks_pass
    }
}

/// Telemetry validation or capacity error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TelemetryError {
    /// Label text is not safely bounded.
    InvalidLabel,
    /// A label key appeared more than once.
    DuplicateLabel,
    /// A sample exceeds its label bound.
    TooManyLabels,
    /// Registry contains its maximum collector count.
    CollectorCapacity,
    /// Collection deadline must be non-zero.
    ZeroDeadline,
    /// Dashboard or alert definition exceeds fixed bounds.
    InvalidCatalog,
    /// Production observation violates fixed bounds.
    InvalidProductionState,
    /// A bounded production collection did not complete.
    CollectionFailed,
}

impl fmt::Display for TelemetryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLabel => "metric label is invalid",
            Self::DuplicateLabel => "metric label key is duplicated",
            Self::TooManyLabels => "metric sample has too many labels",
            Self::CollectorCapacity => "telemetry collector capacity is exhausted",
            Self::ZeroDeadline => "telemetry deadline must be non-zero",
            Self::InvalidCatalog => "observability catalog is invalid",
            Self::InvalidProductionState => "production telemetry state is invalid",
            Self::CollectionFailed => "production telemetry collection failed",
        })
    }
}

impl Error for TelemetryError {}

/// Groups samples deterministically for a Prometheus-style exporter.
#[must_use]
pub fn group_samples(samples: &[MetricSample]) -> BTreeMap<MetricName, Vec<&MetricSample>> {
    let mut grouped = BTreeMap::new();
    for sample in samples {
        grouped
            .entry(sample.name)
            .or_insert_with(Vec::new)
            .push(sample);
    }
    grouped
}
