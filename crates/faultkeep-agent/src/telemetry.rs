//! Bounded, low-cardinality telemetry and agent health aggregation.

use std::{
    collections::{BTreeMap, VecDeque},
    error::Error,
    fmt,
    num::NonZeroUsize,
    sync::{
        Arc, Mutex,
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

/// Mutable production observations sampled by the bounded exporter.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProductionObservation {
    /// Runnable runtime tasks.
    pub runtime_runnable: usize,
    /// Aggregate bounded mailbox depth.
    pub runtime_mailbox_depth: usize,
    /// Most recent runtime poll latency.
    pub runtime_poll_latency_micros: u64,
    /// In-flight completion-driver operations.
    pub driver_in_flight: usize,
    /// Connected authenticated IPC peers.
    pub ipc_connections: usize,
    /// Pending bounded IPC requests.
    pub ipc_pending_requests: usize,
    /// Desired plugin records.
    pub desired_plugins: Vec<PluginObservation>,
}

/// Bounded per-plugin observation exposed without diagnostic or request identifiers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginObservation {
    /// Validated plugin identifier from desired state.
    pub plugin: String,
    /// Desired generation.
    pub desired_generation: u64,
    /// Authenticated current generation, if any.
    pub current_generation: Option<u64>,
    /// Stable lifecycle state.
    pub state: PluginState,
    /// Whether the declared health policy passes.
    pub healthy: bool,
}

/// Stable, bounded plugin lifecycle label.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PluginState {
    /// Desired process is ready.
    Ready,
    /// Desired process is being started or restarted.
    Starting,
    /// Desired process is disabled.
    Disabled,
    /// Desired process failed its declared health policy.
    Failed,
}

impl PluginState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Starting => "starting",
            Self::Disabled => "disabled",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Default)]
struct ProductionCounters {
    runtime_exits: u64,
    runtime_restarts: u64,
    driver_submissions: u64,
    driver_cancellations: u64,
    driver_completions: u64,
    plugin_restarts: u64,
    plugin_exits: u64,
    ipc_rejected: u64,
    ipc_stale: u64,
    ipc_timeout: u64,
    sync_attempts: u64,
    sync_bytes: u64,
    sync_digest_failures: u64,
    sync_publish: u64,
    sync_rollback: u64,
    reconciliation_errors: u64,
}

#[derive(Debug)]
struct ProductionState {
    observation: ProductionObservation,
    reconciliation_duration_millis: u64,
    counters: ProductionCounters,
    health: AgentHealth,
}

/// Thread-safe production collector shared by reconciliation, probes, and export.
#[derive(Clone, Debug)]
pub struct ProductionTelemetry {
    maximum_plugins: usize,
    progress_timeout: Duration,
    state: Arc<Mutex<ProductionState>>,
}

impl ProductionTelemetry {
    /// Creates a fail-closed production telemetry state.
    ///
    /// # Errors
    ///
    /// Rejects zero bounds and deadlines.
    pub fn new(maximum_plugins: usize, progress_timeout: Duration) -> Result<Self, TelemetryError> {
        if maximum_plugins == 0 || progress_timeout.is_zero() {
            return Err(TelemetryError::InvalidProductionState);
        }
        Ok(Self {
            maximum_plugins,
            progress_timeout,
            state: Arc::new(Mutex::new(ProductionState {
                observation: ProductionObservation::default(),
                reconciliation_duration_millis: 0,
                counters: ProductionCounters::default(),
                health: AgentHealth {
                    last_progress: Instant::now(),
                    initial_reconciliation_complete: false,
                    ipc_listener_usable: false,
                    unhealthy_plugins: 0,
                },
            })),
        })
    }

    /// Marks the local control listener usable or unusable.
    pub fn set_listener_usable(&self, usable: bool) {
        self.lock().health.ipc_listener_usable = usable;
    }

    /// Publishes one successful, bounded reconciliation snapshot.
    ///
    /// # Errors
    ///
    /// Rejects excessive or unsafe plugin identities.
    pub fn record_reconciliation(
        &self,
        mut observation: ProductionObservation,
        duration: Duration,
    ) -> Result<(), TelemetryError> {
        if observation.desired_plugins.len() > self.maximum_plugins
            || observation
                .desired_plugins
                .iter()
                .any(|plugin| Label::new(LabelKey::Plugin, &plugin.plugin).is_err())
        {
            return Err(TelemetryError::InvalidProductionState);
        }
        observation
            .desired_plugins
            .sort_by(|left, right| left.plugin.cmp(&right.plugin));
        let unhealthy = observation
            .desired_plugins
            .iter()
            .filter(|plugin| !plugin.healthy)
            .count();
        let mut state = self.lock();
        state.observation = observation;
        state.reconciliation_duration_millis =
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        state.health.last_progress = Instant::now();
        state.health.initial_reconciliation_complete = true;
        state.health.unhealthy_plugins = unhealthy;
        Ok(())
    }

    /// Records a reconciliation failure without refreshing progress freshness.
    pub fn record_reconciliation_failure(&self) {
        let mut state = self.lock();
        state.counters.reconciliation_errors =
            state.counters.reconciliation_errors.saturating_add(1);
    }

    /// Adds bounded cumulative lifecycle events.
    pub fn record_plugin_exit(&self, restarting: bool) {
        let mut state = self.lock();
        state.counters.runtime_exits = state.counters.runtime_exits.saturating_add(1);
        state.counters.plugin_exits = state.counters.plugin_exits.saturating_add(1);
        if restarting {
            state.counters.runtime_restarts = state.counters.runtime_restarts.saturating_add(1);
            state.counters.plugin_restarts = state.counters.plugin_restarts.saturating_add(1);
        }
    }

    /// Current health classification using the configured freshness deadline.
    #[must_use]
    pub fn health(&self, now: Instant) -> HealthStatus {
        self.lock().health.status(now, self.progress_timeout)
    }

    /// Runs the bounded registry and renders its accepted samples.
    ///
    /// # Errors
    ///
    /// Returns an error if registry construction or collection fails.
    pub fn render_prometheus(&self) -> Result<String, TelemetryError> {
        let mut registry = TelemetryRegistry::new(TelemetryLimits {
            maximum_collectors: NonZeroUsize::new(1)
                .ok_or(TelemetryError::InvalidProductionState)?,
            maximum_concurrency: NonZeroUsize::new(1)
                .ok_or(TelemetryError::InvalidProductionState)?,
            maximum_samples: NonZeroUsize::new(
                32usize.saturating_add(self.maximum_plugins.saturating_mul(4)),
            )
            .ok_or(TelemetryError::InvalidProductionState)?,
            maximum_labels_per_sample: 2,
            deadline: Duration::from_millis(250),
        })?;
        registry.register(Arc::new(self.clone()))?;
        let scrape = registry.scrape();
        if scrape.outcomes != [CollectorOutcome::Collected] {
            return Err(TelemetryError::CollectionFailed);
        }
        Ok(render_prometheus(&scrape.samples))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ProductionState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Collector for ProductionTelemetry {
    fn collect(&self, deadline: Instant, remaining: usize) -> Result<Vec<MetricSample>, String> {
        if Instant::now() >= deadline {
            return Err("collection deadline expired".to_owned());
        }
        let state = self.lock();
        let health = state.health.status(Instant::now(), self.progress_timeout);
        let mut samples = Vec::with_capacity(
            remaining.min(32 + state.observation.desired_plugins.len().saturating_mul(4)),
        );
        let mut push = |name, labels, value| {
            if samples.len() < remaining {
                samples.push(
                    MetricSample::new(name, labels, value, 2).map_err(|error| error.to_string())?,
                );
            }
            Ok::<(), String>(())
        };
        push(
            MetricName::RuntimeRunnable,
            vec![],
            integer(state.observation.runtime_runnable),
        )?;
        push(
            MetricName::RuntimeMailboxDepth,
            vec![],
            integer(state.observation.runtime_mailbox_depth),
        )?;
        push(
            MetricName::RuntimePollLatencyMicros,
            vec![],
            integer(state.observation.runtime_poll_latency_micros),
        )?;
        push(
            MetricName::RuntimeExitsTotal,
            vec![],
            integer(state.counters.runtime_exits),
        )?;
        push(
            MetricName::RuntimeRestartsTotal,
            vec![],
            integer(state.counters.runtime_restarts),
        )?;
        let driver =
            vec![Label::new(LabelKey::Driver, "completion").map_err(|error| error.to_string())?];
        push(
            MetricName::DriverInFlight,
            driver.clone(),
            integer(state.observation.driver_in_flight),
        )?;
        push(
            MetricName::DriverSubmissionsTotal,
            driver.clone(),
            integer(state.counters.driver_submissions),
        )?;
        push(
            MetricName::DriverCancellationsTotal,
            driver.clone(),
            integer(state.counters.driver_cancellations),
        )?;
        push(
            MetricName::DriverCompletionsTotal,
            driver,
            integer(state.counters.driver_completions),
        )?;
        push(
            MetricName::PluginRestartsTotal,
            vec![],
            integer(state.counters.plugin_restarts),
        )?;
        push(
            MetricName::PluginExitsTotal,
            vec![Label::new(LabelKey::Cause, "health_or_exit").map_err(|error| error.to_string())?],
            integer(state.counters.plugin_exits),
        )?;
        push(
            MetricName::IpcConnections,
            vec![],
            integer(state.observation.ipc_connections),
        )?;
        push(
            MetricName::IpcPendingRequests,
            vec![],
            integer(state.observation.ipc_pending_requests),
        )?;
        push(
            MetricName::IpcRejectedTotal,
            vec![],
            integer(state.counters.ipc_rejected),
        )?;
        push(
            MetricName::IpcStaleTotal,
            vec![],
            integer(state.counters.ipc_stale),
        )?;
        push(
            MetricName::IpcTimeoutTotal,
            vec![],
            integer(state.counters.ipc_timeout),
        )?;
        push(
            MetricName::SyncAttemptsTotal,
            vec![],
            integer(state.counters.sync_attempts),
        )?;
        push(
            MetricName::SyncBytesTotal,
            vec![],
            integer(state.counters.sync_bytes),
        )?;
        push(
            MetricName::SyncDigestFailuresTotal,
            vec![],
            integer(state.counters.sync_digest_failures),
        )?;
        push(
            MetricName::SyncPublishTotal,
            vec![Label::new(LabelKey::Outcome, "success").map_err(|error| error.to_string())?],
            integer(state.counters.sync_publish),
        )?;
        push(
            MetricName::SyncRollbackTotal,
            vec![Label::new(LabelKey::Outcome, "rollback").map_err(|error| error.to_string())?],
            integer(state.counters.sync_rollback),
        )?;
        push(
            MetricName::AgentReconciliationDurationMillis,
            vec![],
            integer(state.reconciliation_duration_millis),
        )?;
        push(
            MetricName::AgentReconciliationErrorsTotal,
            vec![],
            integer(state.counters.reconciliation_errors),
        )?;
        for status in [
            HealthStatus::NotLive,
            HealthStatus::NotReady,
            HealthStatus::Degraded,
            HealthStatus::Ready,
        ] {
            push(
                MetricName::AgentHealthStatus,
                vec![
                    Label::new(LabelKey::State, health_name(status))
                        .map_err(|error| error.to_string())?,
                ],
                i64::from(status == health),
            )?;
        }
        for plugin in &state.observation.desired_plugins {
            let plugin_label =
                Label::new(LabelKey::Plugin, &plugin.plugin).map_err(|error| error.to_string())?;
            push(
                MetricName::PluginDesiredGeneration,
                vec![plugin_label.clone()],
                integer(plugin.desired_generation),
            )?;
            push(
                MetricName::PluginCurrentGeneration,
                vec![plugin_label.clone()],
                integer(plugin.current_generation.unwrap_or(0)),
            )?;
            push(
                MetricName::PluginLifecycleState,
                vec![
                    plugin_label.clone(),
                    Label::new(LabelKey::State, plugin.state.as_str())
                        .map_err(|error| error.to_string())?,
                ],
                1,
            )?;
            push(
                MetricName::PluginReadinessLatencyMillis,
                vec![plugin_label],
                0,
            )?;
        }
        Ok(samples)
    }
}

fn health_name(status: HealthStatus) -> &'static str {
    match status {
        HealthStatus::NotLive => "not_live",
        HealthStatus::NotReady => "not_ready",
        HealthStatus::Degraded => "degraded",
        HealthStatus::Ready => "ready",
    }
}

fn integer(value: impl TryInto<i64>) -> i64 {
    value.try_into().unwrap_or(i64::MAX)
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

/// Aggregation applied by an executable dashboard or alert query.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueryAggregation {
    /// Latest gauge value.
    Latest,
    /// Per-second counter increase over a bounded window.
    Rate,
    /// Maximum observed value over a bounded window.
    Maximum,
}

/// Typed dashboard panel that can only reference a stable metric.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DashboardPanel {
    /// Stable, bounded panel identifier.
    pub name: &'static str,
    /// Metric queried by the panel.
    pub metric: MetricName,
    /// Query aggregation.
    pub aggregation: QueryAggregation,
    /// Bounded lookback window.
    pub window: Duration,
}

/// Comparison used by an alert rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AlertComparison {
    /// Alert when a value exceeds the threshold.
    GreaterThan,
    /// Alert when a value is below the threshold.
    LessThan,
}

/// Typed alert rule over a stable metric and bounded evaluation window.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlertRule {
    /// Stable, bounded rule identifier.
    pub name: &'static str,
    /// Metric evaluated by the rule.
    pub metric: MetricName,
    /// Query aggregation.
    pub aggregation: QueryAggregation,
    /// Threshold comparison.
    pub comparison: AlertComparison,
    /// Integer threshold.
    pub threshold: i64,
    /// Bounded evaluation window.
    pub window: Duration,
}

/// Executable default observability catalog.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservabilityCatalog {
    /// Dashboard panels.
    pub panels: Vec<DashboardPanel>,
    /// Alert rules.
    pub alerts: Vec<AlertRule>,
}

impl ObservabilityCatalog {
    /// Builds the bounded default operational catalog.
    ///
    /// # Errors
    ///
    /// Returns an error if a name or evaluation window exceeds fixed bounds.
    pub fn defaults() -> Result<Self, TelemetryError> {
        let minute = Duration::from_secs(60);
        let five_minutes = Duration::from_secs(300);
        let catalog = Self {
            panels: vec![
                panel(
                    "runtime-saturation",
                    MetricName::RuntimeRunnable,
                    QueryAggregation::Maximum,
                    minute,
                ),
                panel(
                    "ipc-timeout-stale",
                    MetricName::IpcTimeoutTotal,
                    QueryAggregation::Rate,
                    five_minutes,
                ),
                panel(
                    "sync-publish-rollback",
                    MetricName::SyncRollbackTotal,
                    QueryAggregation::Rate,
                    five_minutes,
                ),
                panel(
                    "reconciliation-errors",
                    MetricName::AgentReconciliationErrorsTotal,
                    QueryAggregation::Rate,
                    five_minutes,
                ),
                panel(
                    "readiness-degraded",
                    MetricName::AgentHealthStatus,
                    QueryAggregation::Latest,
                    minute,
                ),
            ],
            alerts: vec![
                alert(
                    "runtime-saturation-sustained",
                    MetricName::RuntimeRunnable,
                    QueryAggregation::Maximum,
                    AlertComparison::GreaterThan,
                    10_000,
                    five_minutes,
                ),
                alert(
                    "ipc-timeouts",
                    MetricName::IpcTimeoutTotal,
                    QueryAggregation::Rate,
                    AlertComparison::GreaterThan,
                    0,
                    five_minutes,
                ),
                alert(
                    "ipc-stale-messages",
                    MetricName::IpcStaleTotal,
                    QueryAggregation::Rate,
                    AlertComparison::GreaterThan,
                    0,
                    five_minutes,
                ),
                alert(
                    "sync-rollbacks",
                    MetricName::SyncRollbackTotal,
                    QueryAggregation::Rate,
                    AlertComparison::GreaterThan,
                    0,
                    five_minutes,
                ),
                alert(
                    "reconciliation-errors",
                    MetricName::AgentReconciliationErrorsTotal,
                    QueryAggregation::Rate,
                    AlertComparison::GreaterThan,
                    0,
                    five_minutes,
                ),
                alert(
                    "agent-not-ready",
                    MetricName::AgentHealthStatus,
                    QueryAggregation::Latest,
                    AlertComparison::LessThan,
                    1,
                    minute,
                ),
            ],
        };
        catalog.validate()?;
        Ok(catalog)
    }

    fn validate(&self) -> Result<(), TelemetryError> {
        const MAXIMUM_WINDOW: Duration = Duration::from_secs(86_400);
        let valid = self
            .panels
            .iter()
            .map(|panel| (panel.name, panel.window))
            .chain(self.alerts.iter().map(|alert| (alert.name, alert.window)))
            .all(|(name, window)| {
                !name.is_empty()
                    && name.len() <= 63
                    && name.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
                    && !window.is_zero()
                    && window <= MAXIMUM_WINDOW
            });
        if valid {
            Ok(())
        } else {
            Err(TelemetryError::InvalidCatalog)
        }
    }
}

fn panel(
    name: &'static str,
    metric: MetricName,
    aggregation: QueryAggregation,
    window: Duration,
) -> DashboardPanel {
    DashboardPanel {
        name,
        metric,
        aggregation,
        window,
    }
}

fn alert(
    name: &'static str,
    metric: MetricName,
    aggregation: QueryAggregation,
    comparison: AlertComparison,
    threshold: i64,
    window: Duration,
) -> AlertRule {
    AlertRule {
        name,
        metric,
        aggregation,
        comparison,
        threshold,
        window,
    }
}
