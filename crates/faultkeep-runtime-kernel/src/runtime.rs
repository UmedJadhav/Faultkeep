//! Independently bounded notification lanes with per-tick work budgets.
//!
//! Course stage: lifecycle methods stand in for the runtime owner. The
//! composition lesson replaces them with frozen runtime construction/shutdown.
//! Callbacks run outside the queue lock, but must stay short and not panic.

use crate::async_actor::AsyncActorRef;
#[cfg(target_os = "linux")]
use crate::completion_backend::{
    BackendChoice, BackendSelectionError, CapabilityReport, SelectedBackend, select_backend,
};
#[cfg(target_os = "linux")]
use crate::completion_io::{CompletionIoBuildError, CompletionIoShutdown};
#[cfg(target_os = "linux")]
use crate::epoll_reactor::{EpollConfig, ReactorBuildError, RegisterError};
#[cfg(target_os = "linux")]
use crate::executor::{ExecutorConfig, SpawnError};
use crate::executor::{JoinError, JoinHandle};
#[cfg(target_os = "linux")]
use crate::io_driver::ShutdownReport;
#[cfg(target_os = "linux")]
use crate::io_driver::{BlockingIoConfig, DriverBuildError};
#[cfg(target_os = "linux")]
use crate::io_uring_driver::{KernelReleaseRange, ProbeConfigError};
#[cfg(target_os = "linux")]
use crate::placement::{
    CpuSet, LinuxTopologyProvider, PlacementError, PlacementPolicy, PortableTopologyProvider,
    ThreadRole, TopologyProvider, resolve_placement,
};
use crate::supervision::{SupervisedExit, SupervisionError, SupervisorHandle};
#[cfg(target_os = "linux")]
use crate::work_stealing::{
    InjectionPriority, LocalOrder, StealingSpawnError, WorkStealingConfig, WorkStealingExecutor,
    WorkerBinding, WorkerPlacement, WorkerPlacementStatus,
};
use crate::work_stealing::{StealingJoinError, StealingJoinHandle};
use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::Instant;

type DispatchJob = Box<dyn FnOnce() + Send + 'static>;

/// Ordered runtime shutdown checkpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(target_os = "linux")]
pub enum ShutdownStage {
    /// Close task and dispatcher admission.
    RejectNewSpawns,
    /// Signal every runtime-owned supervisor.
    CancelTopology,
    /// Join stopped actor incarnations.
    DrainActorDeadlines,
    /// Close asynchronous resource admission.
    RejectNewIo,
    /// Complete or cancel driver-owned operations.
    SettleOperations,
    /// Stop readiness and notification drivers.
    StopDrivers,
    /// Stop the timer/executor worker last.
    JoinWorkers,
}

/// Evidence returned by deadline-bounded runtime shutdown.
#[derive(Debug)]
#[cfg(target_os = "linux")]
pub struct RuntimeShutdownReport {
    /// Checkpoints reached in their execution order.
    pub stages: Vec<ShutdownStage>,
    /// Blocking operation shutdown details.
    pub io: ShutdownReport,
    /// Completion operation shutdown details when that backend was activated.
    pub completion_io: Option<CompletionIoShutdown>,
    /// Whether the readiness driver joined before the deadline.
    pub reactor_joined: bool,
    /// Readiness registrations remaining at the deadline.
    pub unfinished_registrations: usize,
    /// Notification jobs discarded after admission closed.
    pub discarded_notifications: usize,
    /// Whether every registered supervision loop joined by the deadline.
    pub supervisors_joined: bool,
    /// Whether the notification dispatcher joined.
    pub dispatcher_joined: bool,
    /// Whether the executor and its timer thread joined.
    pub executor_joined: bool,
    /// Whether every shutdown stage completed by the requested deadline.
    pub deadline_expired: bool,
}

#[cfg(target_os = "linux")]
impl RuntimeShutdownReport {
    /// Reports whether drivers, workers, registrations, and operations ended cleanly.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.io.workers_joined
            && self.io.unfinished.is_empty()
            && self
                .completion_io
                .is_none_or(|report| report.driver_joined && report.unfinished_operations == 0)
            && self.reactor_joined
            && self.unfinished_registrations == 0
            && self.dispatcher_joined
            && self.executor_joined
            && self.supervisors_joined
            && !self.deadline_expired
    }
}

/// Integrated runtime sizing and fairness configuration.
#[derive(Clone, Debug)]
#[cfg(target_os = "linux")]
pub struct RuntimeConfig {
    /// Cooperative executor configuration.
    pub executor: ExecutorConfig,
    /// Workload scheduling mode. Production uses topology-aware work stealing.
    pub execution: RuntimeExecution,
    /// Completion-versus-readiness backend policy and probe bounds.
    pub backend: RuntimeBackendConfig,
    /// Linux readiness driver configuration.
    pub reactor: EpollConfig,
    /// Blocking file and name-resolution driver configuration.
    pub blocking_io: BlockingIoConfig,
    /// Per-source work admitted in one dispatcher tick.
    pub fairness: FairnessBudgets,
    /// Maximum pending notifications in each source lane.
    pub notification_capacity: usize,
}

/// Public workload scheduler selection.
#[derive(Clone, Debug)]
#[cfg(target_os = "linux")]
pub enum RuntimeExecution {
    /// Explicit single-worker development and deterministic-debug mode.
    SingleThread,
    /// Bounded multi-worker execution with topology-aware placement.
    Production(ProductionExecutorConfig),
}

/// Production scheduler and placement policy.
#[derive(Clone, Debug)]
#[cfg(target_os = "linux")]
pub struct ProductionExecutorConfig {
    /// Validated local-queue and stealing policy.
    pub scheduler: WorkStealingConfig,
    /// CPU or NUMA policy applied only to workload workers.
    pub placement: PlacementPolicy,
    /// Whether affinity application failure prevents runtime readiness.
    pub strict_affinity: bool,
    /// Failed same-node steal attempts before cross-node stealing is permitted.
    pub cross_node_after: usize,
}

/// Startup completion-backend selection policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(target_os = "linux")]
pub struct RuntimeBackendConfig {
    /// Automatic fallback, strict completion, or explicit readiness mode.
    pub choice: BackendChoice,
    /// Disposable ring size used by the startup capability probe.
    pub probe_entries: u32,
    /// Published kernel range eligible for automatic completion selection.
    pub supported_kernels: KernelReleaseRange,
}

/// Runtime choices established before readiness is reported.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(target_os = "linux")]
pub struct RuntimeReadiness {
    /// Scheduler mode that accepted workload tasks.
    pub execution: RuntimeExecutionKind,
    /// I/O backend selected after probing and policy evaluation.
    pub backend: SelectedBackend,
    /// Complete startup probe evidence.
    pub backend_capabilities: CapabilityReport,
    /// Observable reason automatic backend or placement policy fell back.
    pub fallback_reason: Option<String>,
    /// Applied affinity or permitted affinity fallback for each worker.
    pub worker_placement: Vec<WorkerPlacementStatus>,
}

/// Scheduler mode selected at runtime startup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(target_os = "linux")]
pub enum RuntimeExecutionKind {
    /// One development worker.
    SingleThread,
    /// Topology-aware work-stealing workers.
    WorkStealing,
}

#[cfg(target_os = "linux")]
impl Default for RuntimeConfig {
    fn default() -> Self {
        let workers = thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        Self {
            executor: ExecutorConfig::default(),
            execution: RuntimeExecution::Production(ProductionExecutorConfig {
                scheduler: WorkStealingConfig {
                    workers,
                    maximum_backlog: 1_024,
                    local_order: LocalOrder::Lifo,
                    steal_batch_size: 4,
                    fairness_budget: 64,
                    injection_priority: InjectionPriority::LocalFirst,
                },
                placement: PlacementPolicy::Any,
                strict_affinity: false,
                cross_node_after: 4,
            }),
            backend: RuntimeBackendConfig {
                choice: BackendChoice::Auto,
                probe_entries: 8,
                supported_kernels: KernelReleaseRange {
                    minimum: (6, 1),
                    maximum: (6, 12),
                },
            },
            reactor: EpollConfig {
                command_capacity: 1_024,
                maximum_registrations: 1_024,
                events_per_wait: 256,
            },
            blocking_io: BlockingIoConfig {
                workers: 2,
                queue_capacity: 256,
                maximum_operations: 512,
            },
            fairness: FairnessBudgets::default(),
            notification_capacity: 1_024,
        }
    }
}

// Temporary lifecycle helpers replaced by Runtime::supervise/shutdown_inner.
impl<M, E> RuntimeSupervisor<M, E>
where
    M: Send + 'static,
    E: Error + Send + Sync + 'static,
{
    /// Adopts an already-started supervisor's single join capability.
    #[must_use]
    pub fn course_manage(supervisor: SupervisorHandle<M, E>) -> Self {
        Self {
            inner: Arc::new(ManagedSupervisorState {
                inner: Mutex::new(Some(supervisor)),
            }),
        }
    }

    /// Stops the owned supervisor and waits only until the given deadline.
    pub fn course_stop_and_drain(&self, deadline: Instant) -> bool {
        ManagedSupervisor::stop(self.inner.as_ref());
        self.inner.join_until(deadline)
    }
}

/// Cloneable supervision control owned jointly by a caller and the runtime.
pub struct RuntimeSupervisor<M, E> {
    inner: Arc<ManagedSupervisorState<M, E>>,
}

impl<M, E> RuntimeSupervisor<M, E> {
    /// Returns the current actor reference, if an incarnation is running.
    #[must_use]
    pub fn current(&self) -> Option<AsyncActorRef<M>> {
        lock(&self.inner.inner)
            .as_ref()
            .and_then(SupervisorHandle::current)
    }

    /// Signals the current incarnation and prevents another restart.
    pub fn stop(&self) {
        if let Some(supervisor) = lock(&self.inner.inner).as_ref() {
            supervisor.stop();
        }
    }

    /// Joins the supervision loop unless runtime shutdown already joined it.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeSupervisorError::AlreadyJoined`] after either this call
    /// or runtime shutdown has consumed the underlying join capability.
    pub fn join(self) -> Result<SupervisedExit<E>, RuntimeSupervisorError> {
        lock(&self.inner.inner)
            .take()
            .ok_or(RuntimeSupervisorError::AlreadyJoined)?
            .join()
            .map_err(RuntimeSupervisorError::Supervision)
    }
}

struct ManagedSupervisorState<M, E> {
    inner: Mutex<Option<SupervisorHandle<M, E>>>,
}

trait ManagedSupervisor: Send + Sync {
    fn stop(&self);
    fn join_until(&self, deadline: Instant) -> bool;
}

impl<M, E> ManagedSupervisor for ManagedSupervisorState<M, E>
where
    M: Send + 'static,
    E: Error + Send + Sync + 'static,
{
    fn stop(&self) {
        if let Some(supervisor) = lock(&self.inner).as_ref() {
            supervisor.stop();
        }
    }

    fn join_until(&self, deadline: Instant) -> bool {
        let Some(supervisor) = lock(&self.inner).take() else {
            return true;
        };
        let (finished_tx, finished_rx) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("faultkeep-supervisor-drain".into())
            .spawn(move || {
                let _ = supervisor.join();
                let _ = finished_tx.send(());
            });
        let Ok(worker) = worker else {
            return false;
        };
        let completed = finished_rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .is_ok();
        if completed {
            worker.join().is_ok()
        } else {
            false
        }
    }
}

/// Runtime-supervisor ownership failure.
#[derive(Debug)]
pub enum RuntimeSupervisorError {
    /// Runtime shutdown or an earlier caller already joined this supervisor.
    AlreadyJoined,
    /// The underlying supervision thread failed.
    Supervision(SupervisionError),
}

impl fmt::Display for RuntimeSupervisorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl Error for RuntimeSupervisorError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Supervision(error) => Some(error),
            Self::AlreadyJoined => None,
        }
    }
}

/// Join capability for a task running in either configured scheduler mode.
pub enum RuntimeJoinHandle<T> {
    /// Task owned by the explicit single-thread development scheduler.
    SingleThread(JoinHandle<T>),
    /// Task owned by the production work-stealing scheduler.
    WorkStealing(StealingJoinHandle<T>),
}

impl<T> RuntimeJoinHandle<T> {
    /// Requests task cancellation.
    pub fn cancel(&self) {
        match self {
            Self::SingleThread(handle) => handle.cancel(),
            Self::WorkStealing(handle) => handle.cancel(),
        }
    }

    /// Detaches the task so it may complete independently.
    pub fn detach(self) {
        match self {
            Self::SingleThread(handle) => handle.detach(),
            Self::WorkStealing(handle) => handle.detach(),
        }
    }

    /// Waits for the task's terminal result.
    pub fn join(self) -> Result<T, JoinError> {
        match self {
            Self::SingleThread(handle) => handle.join(),
            Self::WorkStealing(handle) => handle.join().map_err(|error| match error {
                StealingJoinError::Cancelled | StealingJoinError::Panicked => JoinError::Cancelled,
            }),
        }
    }
}

/// Maximum work performed from each source during one dispatcher tick.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FairnessBudgets {
    /// Mailbox notifications processed per tick.
    pub mailboxes: usize,
    /// Timer notifications processed per tick.
    pub timers: usize,
    /// I/O completion notifications processed per tick.
    pub completions: usize,
}

impl Default for FairnessBudgets {
    fn default() -> Self {
        Self {
            mailboxes: 64,
            timers: 64,
            completions: 64,
        }
    }
}

/// Source lane for bounded notification work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkClass {
    /// Actor mailbox progress.
    Mailbox,
    /// Monotonic timer progress.
    Timer,
    /// Readiness or completion progress.
    Completion,
}

/// Cloneable endpoint for fair, bounded notification dispatch.
#[derive(Clone)]
pub struct FairDispatcher {
    inner: Arc<DispatchInner>,
}

struct DispatchInner {
    state: Mutex<DispatchState>,
    changed: Condvar,
    capacity: usize,
    budgets: FairnessBudgets,
}

struct DispatchState {
    accepting: bool,
    stopped: bool,
    mailboxes: VecDeque<DispatchJob>,
    timers: VecDeque<DispatchJob>,
    completions: VecDeque<DispatchJob>,
    metrics: FairnessMetrics,
}

/// Snapshot of fair notification progress.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FairnessMetrics {
    /// Dispatcher ticks that performed at least one job.
    pub ticks: u64,
    /// Mailbox jobs completed.
    pub mailboxes: u64,
    /// Timer jobs completed.
    pub timers: u64,
    /// Completion jobs completed.
    pub completions: u64,
    /// Jobs still queued across all lanes.
    pub pending: usize,
}

impl FairDispatcher {
    /// Enqueues short notification work without blocking.
    ///
    /// A lane has its own fixed capacity, so a completion storm cannot consume
    /// the capacity reserved for mailbox or timer progress.
    ///
    /// # Errors
    ///
    /// Returns [`DispatchError::Full`] when the selected lane is full, or
    /// [`DispatchError::Closed`] after runtime shutdown starts.
    pub fn dispatch(
        &self,
        class: WorkClass,
        job: impl FnOnce() + Send + 'static,
    ) -> Result<(), DispatchError> {
        let mut state = lock(&self.inner.state);
        if !state.accepting {
            return Err(DispatchError::Closed);
        }
        let queue = queue_mut(&mut state, class);
        if queue.len() == self.inner.capacity {
            return Err(DispatchError::Full(class));
        }
        queue.push_back(Box::new(job));
        self.inner.changed.notify_one();
        Ok(())
    }

    /// Returns cumulative progress and current queue depth.
    #[must_use]
    pub fn metrics(&self) -> FairnessMetrics {
        let state = lock(&self.inner.state);
        FairnessMetrics {
            pending: pending(&state),
            ..state.metrics
        }
    }
}

/// Notification admission failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DispatchError {
    /// Runtime shutdown has closed dispatcher admission.
    Closed,
    /// The selected source lane reached its independent capacity.
    Full(WorkClass),
}

impl fmt::Display for DispatchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl Error for DispatchError {}

/// Failure to bridge a runtime source into its fair notification lane.
#[derive(Debug)]
#[cfg(target_os = "linux")]
pub enum RuntimeScheduleError {
    /// Readiness registration was rejected.
    Register(RegisterError),
    /// The adapter task could not be admitted.
    Spawn(SpawnError),
}

#[cfg(target_os = "linux")]
impl fmt::Display for RuntimeScheduleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

#[cfg(target_os = "linux")]
impl Error for RuntimeScheduleError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Register(error) => Some(error),
            Self::Spawn(error) => Some(error),
        }
    }
}

/// Runtime construction failure.
#[derive(Debug)]
#[cfg(target_os = "linux")]
pub enum RuntimeBuildError {
    /// A fairness budget or queue capacity was zero.
    InvalidFairness,
    /// Executor construction failed.
    Executor(SpawnError),
    /// Work-stealing scheduler or affinity startup failed.
    WorkStealing(StealingSpawnError),
    /// Host topology discovery or placement resolution failed.
    Placement(PlacementError),
    /// Completion probe configuration was invalid.
    ProbeConfig(ProbeConfigError),
    /// Strict completion policy could not be satisfied.
    BackendSelection(BackendSelectionError),
    /// Completion ring activation or owner-thread startup failed.
    CompletionIo(CompletionIoBuildError),
    /// Readiness reactor construction failed.
    Reactor(ReactorBuildError),
    /// Blocking driver construction failed.
    BlockingIo(DriverBuildError),
    /// Timer access failed.
    Timer(crate::timer::TimerError),
    /// Notification dispatcher thread creation failed.
    DispatchThread(std::io::Error),
}

#[cfg(target_os = "linux")]
impl fmt::Display for RuntimeBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

#[cfg(target_os = "linux")]
impl Error for RuntimeBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Executor(error) => Some(error),
            Self::WorkStealing(error) => Some(error),
            Self::Placement(error) => Some(error),
            Self::ProbeConfig(error) => Some(error),
            Self::BackendSelection(error) => Some(error),
            Self::CompletionIo(error) => Some(error),
            Self::Reactor(error) => Some(error),
            Self::BlockingIo(error) => Some(error),
            Self::Timer(error) => Some(error),
            Self::DispatchThread(error) => Some(error),
            Self::InvalidFairness => None,
        }
    }
}

/// Runtime supervision admission failure.
#[derive(Debug)]
#[cfg(target_os = "linux")]
pub enum RuntimeSuperviseError {
    /// Runtime shutdown has closed actor admission.
    Closed,
    /// The supervision layer rejected the request.
    Supervision(SupervisionError),
}

#[cfg(target_os = "linux")]
impl fmt::Display for RuntimeSuperviseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

#[cfg(target_os = "linux")]
impl Error for RuntimeSuperviseError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Supervision(error) => Some(error),
            Self::Closed => None,
        }
    }
}

#[cfg(target_os = "linux")]
enum WorkloadExecutor {
    SingleThread,
    WorkStealing(Option<Arc<WorkStealingExecutor>>),
}

#[cfg(target_os = "linux")]
fn build_workload_executor(
    execution: &RuntimeExecution,
) -> Result<
    (
        WorkloadExecutor,
        RuntimeExecutionKind,
        Vec<WorkerPlacementStatus>,
        Option<String>,
    ),
    RuntimeBuildError,
> {
    let RuntimeExecution::Production(config) = execution else {
        return Ok((
            WorkloadExecutor::SingleThread,
            RuntimeExecutionKind::SingleThread,
            Vec::new(),
            None,
        ));
    };
    let native: Arc<dyn TopologyProvider> = Arc::new(LinuxTopologyProvider::default());
    let (provider, topology, discovery_fallback): (Arc<dyn TopologyProvider>, _, Option<String>) =
        match native.discover() {
            Ok(topology) => (native, topology, None),
            Err(error) if config.strict_affinity => {
                return Err(RuntimeBuildError::Placement(error));
            }
            Err(error) => {
                let portable = Arc::new(
                    PortableTopologyProvider::system().map_err(RuntimeBuildError::Placement)?,
                );
                let topology = portable.discover().map_err(RuntimeBuildError::Placement)?;
                (
                    portable,
                    topology,
                    Some(format!("native topology unavailable: {error}")),
                )
            }
        };
    let decision = resolve_placement(&topology, &config.placement, None, ThreadRole::Workload)
        .map_err(RuntimeBuildError::Placement)?;
    let placement_fallback =
        combine_fallbacks(discovery_fallback, decision.fallback_reason.clone());
    let cpus = decision.cpus.iter().collect::<Vec<_>>();
    let mut bindings = Vec::with_capacity(config.scheduler.workers);
    for worker in 0..config.scheduler.workers {
        let cpu = cpus[worker % cpus.len()];
        let cpus = CpuSet::new([cpu]).map_err(RuntimeBuildError::Placement)?;
        let node = topology
            .node_for_cpu(cpu)
            .ok_or(RuntimeBuildError::Placement(PlacementError::CpuMissingNode))?;
        bindings.push(WorkerBinding { node, cpus });
    }
    let placement = WorkerPlacement::new(
        bindings,
        config.cross_node_after,
        config.strict_affinity,
        move |cpus| {
            provider
                .bind_current(cpus)
                .map_err(|error| error.to_string())
        },
    )
    .map_err(RuntimeBuildError::WorkStealing)?;
    let executor = WorkStealingExecutor::new_placed(config.scheduler, placement)
        .map_err(RuntimeBuildError::WorkStealing)?;
    let worker_placement = executor.placement_status();
    let affinity_fallback = worker_placement
        .iter()
        .find_map(|status| status.fallback_reason.clone());
    Ok((
        WorkloadExecutor::WorkStealing(Some(Arc::new(executor))),
        RuntimeExecutionKind::WorkStealing,
        worker_placement,
        combine_fallbacks(placement_fallback, affinity_fallback),
    ))
}

/// Temporary workload-owner adapter, replaced by integrated runtime startup.
#[cfg(target_os = "linux")]
pub fn course_workload(
    execution: &RuntimeExecution,
) -> Result<
    (
        Option<Arc<WorkStealingExecutor>>,
        RuntimeExecutionKind,
        Vec<WorkerPlacementStatus>,
        Option<String>,
    ),
    RuntimeBuildError,
> {
    let (workload, kind, placement, fallback) = build_workload_executor(execution)?;
    let executor = match workload {
        WorkloadExecutor::SingleThread => None,
        WorkloadExecutor::WorkStealing(executor) => executor,
    };
    Ok((executor, kind, placement, fallback))
}

#[cfg(target_os = "linux")]
fn backend_fallback_reason(report: &CapabilityReport) -> String {
    report.failure.clone().unwrap_or_else(|| {
        format!(
            "completion backend unsupported: ring_available={}, published_kernel={}, missing_opcodes={:?}, missing_features={:?}",
            report.ring_available,
            report.published_kernel,
            report.missing_opcodes,
            report.missing_features
        )
    })
}

#[cfg(target_os = "linux")]
fn select_runtime_backend(
    choice: BackendChoice,
    report: &CapabilityReport,
) -> Result<(SelectedBackend, Option<String>), RuntimeBuildError> {
    let selected = select_backend(choice, report).map_err(RuntimeBuildError::BackendSelection)?;
    let fallback = (choice == BackendChoice::Auto && selected == SelectedBackend::Epoll)
        .then(|| backend_fallback_reason(report));
    Ok((selected, fallback))
}

#[cfg(target_os = "linux")]
fn combine_fallbacks(first: Option<String>, second: Option<String>) -> Option<String> {
    match (first, second) {
        (Some(first), Some(second)) => Some(format!("{first}; {second}")),
        (Some(reason), None) | (None, Some(reason)) => Some(reason),
        (None, None) => None,
    }
}

/// Temporary pure policy adapter, replaced by runtime startup composition.
#[cfg(target_os = "linux")]
pub fn course_backend_policy(
    choice: BackendChoice,
    report: &CapabilityReport,
    placement_fallback: Option<String>,
) -> Result<(SelectedBackend, Option<String>), RuntimeBuildError> {
    let (selected, fallback) = select_runtime_backend(choice, report)?;
    Ok((selected, combine_fallbacks(fallback, placement_fallback)))
}

fn dispatch_loop(inner: &Arc<DispatchInner>) {
    loop {
        let jobs = {
            let mut state = lock(&inner.state);
            while !state.stopped && pending(&state) == 0 {
                state = wait(&inner.changed, state);
            }
            if state.stopped {
                return;
            }
            let mut jobs = Vec::with_capacity(
                inner
                    .budgets
                    .mailboxes
                    .saturating_add(inner.budgets.timers)
                    .saturating_add(inner.budgets.completions),
            );
            drain_lane(
                &mut state.mailboxes,
                inner.budgets.mailboxes,
                WorkClass::Mailbox,
                &mut jobs,
            );
            drain_lane(
                &mut state.timers,
                inner.budgets.timers,
                WorkClass::Timer,
                &mut jobs,
            );
            drain_lane(
                &mut state.completions,
                inner.budgets.completions,
                WorkClass::Completion,
                &mut jobs,
            );
            state.metrics.ticks = state.metrics.ticks.saturating_add(1);
            jobs
        };
        for (class, job) in jobs {
            job();
            let mut state = lock(&inner.state);
            match class {
                WorkClass::Mailbox => {
                    state.metrics.mailboxes = state.metrics.mailboxes.saturating_add(1);
                }
                WorkClass::Timer => {
                    state.metrics.timers = state.metrics.timers.saturating_add(1);
                }
                WorkClass::Completion => {
                    state.metrics.completions = state.metrics.completions.saturating_add(1);
                }
            }
        }
    }
}

fn drain_lane(
    queue: &mut VecDeque<DispatchJob>,
    budget: usize,
    class: WorkClass,
    jobs: &mut Vec<(WorkClass, DispatchJob)>,
) {
    for _ in 0..budget {
        let Some(job) = queue.pop_front() else {
            break;
        };
        jobs.push((class, job));
    }
}

fn queue_mut(state: &mut DispatchState, class: WorkClass) -> &mut VecDeque<DispatchJob> {
    match class {
        WorkClass::Mailbox => &mut state.mailboxes,
        WorkClass::Timer => &mut state.timers,
        WorkClass::Completion => &mut state.completions,
    }
}

fn pending(state: &DispatchState) -> usize {
    state
        .mailboxes
        .len()
        .saturating_add(state.timers.len())
        .saturating_add(state.completions.len())
}

fn close_dispatch_admission(inner: &DispatchInner) {
    lock(&inner.state).accepting = false;
}

fn stop_dispatcher(inner: &DispatchInner) -> usize {
    let mut state = lock(&inner.state);
    state.accepting = false;
    state.stopped = true;
    let discarded = pending(&state);
    state.mailboxes.clear();
    state.timers.clear();
    state.completions.clear();
    inner.changed.notify_all();
    discarded
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn wait<'a, T>(condvar: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    condvar
        .wait(guard)
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// Temporary course lifecycle, replaced by the integrated Runtime owner.
impl FairDispatcher {
    /// Creates independently bounded lanes, rejecting zero capacity/budgets.
    #[must_use]
    pub fn course_new(capacity: usize, budgets: FairnessBudgets) -> Option<Self> {
        if capacity == 0
            || budgets.mailboxes == 0
            || budgets.timers == 0
            || budgets.completions == 0
        {
            return None;
        }
        Some(Self {
            inner: Arc::new(DispatchInner {
                state: Mutex::new(DispatchState {
                    accepting: true,
                    stopped: false,
                    mailboxes: VecDeque::new(),
                    timers: VecDeque::new(),
                    completions: VecDeque::new(),
                    metrics: FairnessMetrics::default(),
                }),
                changed: Condvar::new(),
                capacity,
                budgets,
            }),
        })
    }

    /// Runs callbacks on the caller until another endpoint stops dispatch.
    pub fn course_run(&self) {
        dispatch_loop(&self.inner);
    }

    /// Closes admission without discarding queued callbacks.
    pub fn course_close_admission(&self) {
        close_dispatch_admission(&self.inner);
    }

    /// Discards queued callbacks and wakes a waiting runner.
    pub fn course_stop(&self) -> usize {
        stop_dispatcher(&self.inner)
    }
}
