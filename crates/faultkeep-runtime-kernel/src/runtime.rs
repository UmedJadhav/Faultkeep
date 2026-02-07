//! Independently bounded notification lanes with per-tick work budgets.
//!
//! Course stage: lifecycle methods stand in for the runtime owner. The
//! composition lesson replaces them with frozen runtime construction/shutdown.
//! Callbacks run outside the queue lock, but must stay short and not panic.

#[cfg(target_os = "linux")]
use crate::actor::ActorId;
use crate::async_actor::AsyncActorRef;
#[cfg(target_os = "linux")]
use crate::async_actor::{Actor, ActorFactory, AsyncActorConfig};
#[cfg(target_os = "linux")]
use crate::async_resource::ResourceContext;
#[cfg(target_os = "linux")]
use crate::completion_backend::CapabilityProbe;
#[cfg(target_os = "linux")]
use crate::completion_backend::{
    BackendChoice, BackendSelectionError, CapabilityReport, SelectedBackend, select_backend,
};
#[cfg(target_os = "linux")]
use crate::completion_io::CompletionIoDriver;
#[cfg(target_os = "linux")]
use crate::completion_io::{CompletionIoBuildError, CompletionIoShutdown};
#[cfg(target_os = "linux")]
use crate::epoll_reactor::{EpollConfig, ReactorBuildError, RegisterError};
#[cfg(target_os = "linux")]
use crate::epoll_reactor::{EpollHandle, EpollReactor, Interest};
#[cfg(target_os = "linux")]
use crate::executor::{BlockOnError, Executor};
#[cfg(target_os = "linux")]
use crate::executor::{ExecutorConfig, SpawnError};
use crate::executor::{JoinError, JoinHandle};
#[cfg(target_os = "linux")]
use crate::io_driver::ShutdownReport;
#[cfg(target_os = "linux")]
use crate::io_driver::{BlockingIoConfig, DriverBuildError};
#[cfg(target_os = "linux")]
use crate::io_driver::{BlockingIoDriver, IoDriver};
#[cfg(target_os = "linux")]
use crate::io_uring_driver::{KernelReleaseRange, ProbeConfigError};
#[cfg(target_os = "linux")]
use crate::io_uring_driver::{LinuxIoUringProbe, RingConfig};
#[cfg(target_os = "linux")]
use crate::placement::{
    CpuSet, LinuxTopologyProvider, PlacementError, PlacementPolicy, PortableTopologyProvider,
    ThreadRole, TopologyProvider, resolve_placement,
};
#[cfg(target_os = "linux")]
use crate::supervision::{RestartPolicy, RestartRuntime, SupervisorExecutor, supervise_on};
use crate::supervision::{SupervisedExit, SupervisionError, SupervisorHandle};
#[cfg(target_os = "linux")]
use crate::timer::TimerHandle;
#[cfg(target_os = "linux")]
use crate::work_stealing::{
    InjectionPriority, LocalOrder, StealingSpawnError, WorkStealingConfig, WorkStealingExecutor,
    WorkerBinding, WorkerPlacement, WorkerPlacementStatus,
};
use crate::work_stealing::{StealingJoinError, StealingJoinHandle};
use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
#[cfg(target_os = "linux")]
use std::future::Future;
#[cfg(target_os = "linux")]
use std::os::fd::AsFd;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
#[cfg(target_os = "linux")]
use std::thread::JoinHandle as ThreadHandle;
#[cfg(target_os = "linux")]
use std::time::Duration;
use std::time::Instant;

type DispatchJob = Box<dyn FnOnce() + Send + 'static>;

#[cfg(target_os = "linux")]
/// Owner of the internal runtime release and all of its driver threads.
pub struct Runtime {
    accepting: Arc<AtomicBool>,
    executor: Option<Arc<Executor>>,
    workload: WorkloadExecutor,
    reactor: Option<EpollReactor>,
    blocking: Arc<BlockingIoDriver>,
    completion: Option<CompletionIoDriver>,
    resources: ResourceContext,
    timer: TimerHandle,
    readiness: EpollHandle,
    dispatcher: FairDispatcher,
    dispatch_worker: Option<ThreadHandle<()>>,
    supervisors: Mutex<Vec<Arc<dyn ManagedSupervisor>>>,
    readiness_report: RuntimeReadiness,
    shutdown: bool,
}

#[cfg(target_os = "linux")]
impl Runtime {
    /// Starts all runtime drivers with validated, bounded capacities.
    ///
    /// # Errors
    ///
    /// Returns the originating driver error, or rejects a zero notification
    /// capacity or fairness budget.
    pub fn new(config: RuntimeConfig) -> Result<Self, RuntimeBuildError> {
        let probe = LinuxIoUringProbe::new(
            config.backend.probe_entries,
            config.backend.supported_kernels,
        )
        .map_err(RuntimeBuildError::ProbeConfig)?;
        Self::new_with_backend_probe(config, &probe)
    }

    /// Starts a runtime using an injected capability probe.
    ///
    /// This boundary permits deterministic startup-policy conformance tests and
    /// embedders that already own an equivalent, cached host capability probe.
    pub fn new_with_backend_probe(
        config: RuntimeConfig,
        probe: &impl CapabilityProbe,
    ) -> Result<Self, RuntimeBuildError> {
        if config.notification_capacity == 0
            || config.fairness.mailboxes == 0
            || config.fairness.timers == 0
            || config.fairness.completions == 0
        {
            return Err(RuntimeBuildError::InvalidFairness);
        }
        let backend_capabilities = probe.probe();
        let (mut selected_backend, mut backend_fallback) =
            select_runtime_backend(config.backend.choice, &backend_capabilities)?;
        let completion = if selected_backend == SelectedBackend::IoUring {
            match CompletionIoDriver::new(RingConfig {
                entries: config.backend.probe_entries,
                maximum_operations: config.blocking_io.maximum_operations,
            }) {
                Ok(driver) => Some(driver),
                Err(error) if config.backend.choice == BackendChoice::Auto => {
                    selected_backend = SelectedBackend::Epoll;
                    backend_fallback = combine_fallbacks(
                        backend_fallback,
                        Some(format!("completion driver activation failed: {error}")),
                    );
                    None
                }
                Err(error) => return Err(RuntimeBuildError::CompletionIo(error)),
            }
        } else {
            None
        };

        let executor =
            Arc::new(Executor::new(config.executor).map_err(RuntimeBuildError::Executor)?);
        let (workload, execution, worker_placement, placement_fallback) =
            build_workload_executor(&config.execution)?;
        let reactor = EpollReactor::new(config.reactor).map_err(RuntimeBuildError::Reactor)?;
        let blocking = Arc::new(
            BlockingIoDriver::new(config.blocking_io).map_err(RuntimeBuildError::BlockingIo)?,
        );
        let readiness = reactor.handle();
        let timer = executor.timer().map_err(RuntimeBuildError::Timer)?;
        let resources = completion.as_ref().map_or_else(
            || {
                ResourceContext::new(
                    readiness.clone(),
                    timer.clone(),
                    Arc::clone(&blocking) as Arc<dyn IoDriver>,
                )
            },
            |completion| {
                ResourceContext::with_completion(
                    readiness.clone(),
                    timer.clone(),
                    Arc::clone(&blocking) as Arc<dyn IoDriver>,
                    completion.handle(),
                )
            },
        );
        let dispatch_inner = Arc::new(DispatchInner {
            state: Mutex::new(DispatchState {
                accepting: true,
                stopped: false,
                mailboxes: VecDeque::with_capacity(config.notification_capacity),
                timers: VecDeque::with_capacity(config.notification_capacity),
                completions: VecDeque::with_capacity(config.notification_capacity),
                metrics: FairnessMetrics::default(),
            }),
            changed: Condvar::new(),
            capacity: config.notification_capacity,
            budgets: config.fairness,
        });
        let worker_inner = Arc::clone(&dispatch_inner);
        let dispatch_worker = thread::Builder::new()
            .name("faultkeep-runtime-events".into())
            .spawn(move || dispatch_loop(&worker_inner))
            .map_err(RuntimeBuildError::DispatchThread)?;
        Ok(Self {
            accepting: Arc::new(AtomicBool::new(true)),
            executor: Some(executor),
            workload,
            reactor: Some(reactor),
            blocking,
            completion,
            resources,
            timer,
            readiness,
            dispatcher: FairDispatcher {
                inner: dispatch_inner,
            },
            dispatch_worker: Some(dispatch_worker),
            supervisors: Mutex::new(Vec::new()),
            readiness_report: RuntimeReadiness {
                execution,
                backend: selected_backend,
                backend_capabilities,
                fallback_reason: combine_fallbacks(backend_fallback, placement_fallback),
                worker_placement,
            },
            shutdown: false,
        })
    }

    /// Returns scheduler, backend, capability, and fallback startup evidence.
    #[must_use]
    pub fn readiness(&self) -> &RuntimeReadiness {
        &self.readiness_report
    }

    /// Returns the shared cancellation-safe resource facade.
    #[must_use]
    pub fn resources(&self) -> ResourceContext {
        self.resources.clone()
    }

    /// Returns the bounded fair-notification endpoint.
    #[must_use]
    pub fn dispatcher(&self) -> FairDispatcher {
        self.dispatcher.clone()
    }

    /// Delivers one message through the mailbox lane's per-tick budget.
    ///
    /// Delivery is best-effort after admission: a stopped actor or a full actor
    /// mailbox rejects the message when the budgeted callback runs.
    ///
    /// # Errors
    ///
    /// Returns a dispatcher admission error if the runtime is closing or the
    /// independently bounded mailbox lane is full.
    pub fn dispatch_message<M>(
        &self,
        actor: AsyncActorRef<M>,
        message: M,
    ) -> Result<(), DispatchError>
    where
        M: Send + 'static,
    {
        self.dispatcher
            .dispatch(WorkClass::Mailbox, move || drop(actor.try_send(message)))
    }

    /// Registers a common-driver timer whose callback enters the timer lane.
    ///
    /// The timer wait itself is a cooperative executor task. Once it expires,
    /// callback execution remains subject to [`FairnessBudgets::timers`].
    ///
    /// # Errors
    ///
    /// Returns an executor admission failure if runtime shutdown or task
    /// capacity prevents registering the timer adapter.
    pub fn dispatch_after(
        &self,
        delay: Duration,
        callback: impl FnOnce() + Send + 'static,
    ) -> Result<(), SpawnError> {
        let sleep = self.timer.sleep(delay);
        let dispatcher = self.dispatcher();
        self.spawn(async move {
            if sleep.await.is_ok() {
                let _ = dispatcher.dispatch(WorkClass::Timer, callback);
            }
        })?
        .detach();
        Ok(())
    }

    /// Registers one epoll readiness delivery whose callback enters the
    /// completion lane.
    ///
    /// The descriptor is duplicated by the reactor at registration time, so the
    /// caller may release its descriptor after this method returns.
    ///
    /// # Errors
    ///
    /// Returns readiness registration or executor admission failure.
    pub fn dispatch_readiness(
        &self,
        descriptor: impl AsFd,
        interest: Interest,
        callback: impl FnOnce() + Send + 'static,
    ) -> Result<(), RuntimeScheduleError> {
        let readiness = self
            .readiness
            .register(descriptor, interest)
            .map_err(RuntimeScheduleError::Register)?;
        let dispatcher = self.dispatcher();
        self.spawn(async move {
            if readiness.await.is_ok() {
                let _ = dispatcher.dispatch(WorkClass::Completion, callback);
            }
        })
        .map_err(RuntimeScheduleError::Spawn)?
        .detach();
        Ok(())
    }

    /// Spawns one cooperative future while runtime admission is open.
    ///
    /// # Errors
    ///
    /// Returns [`SpawnError::Closed`] during shutdown and otherwise forwards
    /// executor admission errors.
    pub fn spawn<F>(&self, future: F) -> Result<RuntimeJoinHandle<F::Output>, SpawnError>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        if !self.accepting.load(Ordering::Acquire) {
            return Err(SpawnError::Closed);
        }
        match &self.workload {
            WorkloadExecutor::SingleThread => self
                .executor
                .as_ref()
                .ok_or(SpawnError::Closed)?
                .spawn(future)
                .map(RuntimeJoinHandle::SingleThread),
            WorkloadExecutor::WorkStealing(executor) => executor
                .as_ref()
                .ok_or(SpawnError::Closed)?
                .spawn(future)
                .map(RuntimeJoinHandle::WorkStealing)
                .map_err(map_stealing_spawn_error),
        }
    }

    /// Runs one future to completion without exposing executor ownership.
    ///
    /// # Errors
    ///
    /// Returns a closed spawn error during shutdown and otherwise forwards
    /// executor failures.
    pub fn block_on<F>(&self, future: F) -> Result<F::Output, BlockOnError>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        if !self.accepting.load(Ordering::Acquire) {
            return Err(BlockOnError::Spawn(SpawnError::Closed));
        }
        match &self.workload {
            WorkloadExecutor::SingleThread => self
                .executor
                .as_ref()
                .ok_or(BlockOnError::Spawn(SpawnError::Closed))?
                .block_on(future),
            WorkloadExecutor::WorkStealing(executor) => executor
                .as_ref()
                .ok_or(BlockOnError::Spawn(SpawnError::Closed))?
                .spawn(future)
                .map_err(map_stealing_spawn_error)
                .map_err(BlockOnError::Spawn)?
                .join()
                .map_err(|_| BlockOnError::Join(JoinError::Cancelled)),
        }
    }

    /// Starts and registers a restart-supervised actor.
    ///
    /// The factory should clone [`Runtime::resources`] into fresh actor state.
    /// Dropping an incarnation's I/O future cancels its readiness registration
    /// or detaches its blocking result, so a replacement cannot receive it.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeSuperviseError::Supervision`] for invalid policy or
    /// thread startup failure, and [`RuntimeSuperviseError::Closed`] during
    /// runtime shutdown.
    pub fn supervise<A, F>(
        &self,
        id: ActorId,
        actor_config: AsyncActorConfig,
        policy: RestartPolicy,
        restart_runtime: Arc<dyn RestartRuntime>,
        factory: F,
    ) -> Result<RuntimeSupervisor<A::Message, A::Error>, RuntimeSuperviseError>
    where
        A: Actor,
        F: ActorFactory<A>,
    {
        if !self.accepting.load(Ordering::Acquire) {
            return Err(RuntimeSuperviseError::Closed);
        }
        let executor = match &self.workload {
            WorkloadExecutor::SingleThread => SupervisorExecutor::SingleThread(
                self.executor
                    .as_ref()
                    .cloned()
                    .ok_or(RuntimeSuperviseError::Closed)?,
            ),
            WorkloadExecutor::WorkStealing(executor) => SupervisorExecutor::WorkStealing(
                executor
                    .as_ref()
                    .cloned()
                    .ok_or(RuntimeSuperviseError::Closed)?,
            ),
        };
        let supervisor = supervise_on(executor, id, actor_config, policy, restart_runtime, factory)
            .map_err(RuntimeSuperviseError::Supervision)?;
        let managed = Arc::new(ManagedSupervisorState {
            inner: Mutex::new(Some(supervisor)),
        });
        lock(&self.supervisors).push(Arc::clone(&managed) as Arc<dyn ManagedSupervisor>);
        Ok(RuntimeSupervisor { inner: managed })
    }

    /// Executes the documented shutdown order and waits no later than `deadline`
    /// for cooperative driver work.
    #[must_use]
    pub fn shutdown(mut self, deadline: Instant) -> RuntimeShutdownReport {
        self.shutdown_inner(deadline)
    }

    fn shutdown_inner(&mut self, deadline: Instant) -> RuntimeShutdownReport {
        if self.shutdown {
            return empty_shutdown_report(true);
        }
        self.shutdown = true;
        let mut stages = Vec::with_capacity(7);

        stages.push(ShutdownStage::RejectNewSpawns);
        self.accepting.store(false, Ordering::Release);
        close_dispatch_admission(&self.dispatcher.inner);

        stages.push(ShutdownStage::CancelTopology);
        let supervisors = std::mem::take(&mut *lock(&self.supervisors));
        for supervisor in &supervisors {
            supervisor.stop();
        }

        stages.push(ShutdownStage::DrainActorDeadlines);
        let mut supervisors_joined = true;
        for supervisor in &supervisors {
            supervisors_joined &= supervisor.join_until(deadline);
        }

        stages.push(ShutdownStage::RejectNewIo);
        self.resources.begin_shutdown();

        stages.push(ShutdownStage::SettleOperations);
        let io = self.blocking.shutdown(deadline);
        let completion_io = self
            .completion
            .as_ref()
            .map(|completion| completion.shutdown(deadline));

        stages.push(ShutdownStage::StopDrivers);
        let reactor = self.reactor.as_ref().map_or_else(
            || crate::epoll_reactor::ReactorShutdown {
                driver_joined: true,
                unfinished_registrations: 0,
            },
            |reactor| reactor.shutdown(deadline),
        );
        self.reactor.take();
        let discarded_notifications = stop_dispatcher(&self.dispatcher.inner);
        let dispatcher_joined = self
            .dispatch_worker
            .take()
            .is_none_or(|worker| worker.join().is_ok());

        stages.push(ShutdownStage::JoinWorkers);
        let workload_joined = match &mut self.workload {
            WorkloadExecutor::SingleThread => true,
            WorkloadExecutor::WorkStealing(executor) => executor.take().is_none_or(|executor| {
                Arc::try_unwrap(executor).is_ok_and(|executor| executor.shutdown().is_ok())
            }),
        };
        let executor_joined = workload_joined
            && self.executor.take().is_none_or(|executor| {
                Arc::try_unwrap(executor).is_ok_and(|executor| {
                    executor
                        .shutdown_timeout(deadline.saturating_duration_since(Instant::now()))
                        .is_ok()
                })
            });
        let deadline_expired = Instant::now() > deadline
            || io.deadline_expired
            || completion_io
                .is_some_and(|report| !report.driver_joined || report.unfinished_operations != 0)
            || !supervisors_joined
            || !reactor.driver_joined
            || !dispatcher_joined
            || !executor_joined;
        RuntimeShutdownReport {
            stages,
            io,
            completion_io,
            reactor_joined: reactor.driver_joined,
            unfinished_registrations: reactor.unfinished_registrations,
            discarded_notifications,
            supervisors_joined,
            dispatcher_joined,
            executor_joined,
            deadline_expired,
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for Runtime {
    fn drop(&mut self) {
        if !self.shutdown {
            let deadline = Instant::now()
                .checked_add(Duration::from_secs(5))
                .unwrap_or_else(Instant::now);
            let _ = self.shutdown_inner(deadline);
        }
    }
}

#[cfg(target_os = "linux")]
fn map_stealing_spawn_error(error: StealingSpawnError) -> SpawnError {
    match error {
        StealingSpawnError::Full => SpawnError::Full,
        StealingSpawnError::Closed => SpawnError::Closed,
        StealingSpawnError::InvalidConfig
        | StealingSpawnError::Thread(_)
        | StealingSpawnError::Placement(_) => SpawnError::Closed,
    }
}

#[cfg(target_os = "linux")]
fn empty_shutdown_report(deadline_expired: bool) -> RuntimeShutdownReport {
    RuntimeShutdownReport {
        stages: Vec::new(),
        io: ShutdownReport {
            unfinished: Vec::new(),
            terminal_operations: 0,
            deadline_expired,
            workers_joined: true,
        },
        completion_io: None,
        reactor_joined: true,
        unfinished_registrations: 0,
        discarded_notifications: 0,
        supervisors_joined: true,
        dispatcher_joined: true,
        executor_joined: true,
        deadline_expired,
    }
}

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
