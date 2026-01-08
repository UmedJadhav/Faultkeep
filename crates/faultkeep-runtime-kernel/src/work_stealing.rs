//! Work-stealing policy and explicit worker placement outcomes.

use crate::placement::{CpuSet, NumaNodeId, steal_order};
use crossbeam_channel::{Receiver, Sender, bounded};
use crossbeam_deque::{Injector, Steal, Stealer, Worker};
use std::cell::Cell;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, JoinHandle as ThreadHandle};
use std::time::Instant;

thread_local! { static CURRENT_WORKER: Cell<Option<usize>> = const { Cell::new(None) }; }

/// Pop order for a worker's own deque.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalOrder {
    /// Recently woken local work runs first.
    Lifo,
    /// Older local work runs first.
    Fifo,
}

/// Whether a worker checks external injection before its local deque.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InjectionPriority {
    /// Check externally injected work first.
    ExternalFirst,
    /// Prefer local work until the fairness budget expires.
    LocalFirst,
}

/// Explicit work-stealing scheduler policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkStealingConfig {
    /// Fixed number of worker threads.
    pub workers: usize,
    /// Maximum admitted tasks and runnable backlog.
    pub maximum_backlog: usize,
    /// Local pop order.
    pub local_order: LocalOrder,
    /// Maximum victims sampled after a successful steal.
    pub steal_batch_size: usize,
    /// Local polls permitted before injection is mandatory.
    pub fairness_budget: usize,
    /// Normal injection priority.
    pub injection_priority: InjectionPriority,
}

impl WorkStealingConfig {
    fn validate(self) -> Result<Self, StealingSpawnError> {
        if self.workers == 0
            || self.maximum_backlog == 0
            || self.steal_batch_size == 0
            || self.fairness_budget == 0
        {
            Err(StealingSpawnError::InvalidConfig)
        } else {
            Ok(self)
        }
    }
}

/// Work-stealing operational counters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StealingMetrics {
    /// Successful steals.
    pub steals: u64,
    /// Empty or contended steal attempts.
    pub failed_steals: u64,
    /// Total worker park time in nanoseconds.
    pub park_nanos: u64,
    /// Current global injection depth.
    pub injection_depth: usize,
    /// Sum of per-worker local injection depths.
    pub local_depth: usize,
    /// Contained task panics.
    pub panics: u64,
    /// Steals crossing a NUMA-node boundary.
    pub cross_node_steals: u64,
    /// Tasks observed on a different worker than their preceding poll.
    pub migrations: u64,
    /// Worker affinity failures accepted by fallback policy.
    pub placement_fallbacks: usize,
}

/// CPU and node assignment for one workload worker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerBinding {
    /// Explicit NUMA node.
    pub node: NumaNodeId,
    /// CPU set applied to the worker.
    pub cpus: CpuSet,
}

/// Result of applying one worker binding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerPlacementStatus {
    /// Worker index.
    pub worker: usize,
    /// Requested binding.
    pub binding: WorkerBinding,
    /// Fallback reason when affinity could not be applied.
    pub fallback_reason: Option<String>,
}

/// Topology-aware worker startup and stealing policy.
pub struct WorkerPlacement {
    bindings: Vec<WorkerBinding>,
    cross_node_after: usize,
    strict: bool,
    apply: Arc<AffinityApply>,
}

type AffinityApply = dyn Fn(&CpuSet) -> Result<(), String> + Send + Sync;

impl WorkerPlacement {
    /// Creates a placement policy. Strict failures prevent executor readiness.
    pub fn new<F>(
        bindings: Vec<WorkerBinding>,
        cross_node_after: usize,
        strict: bool,
        apply: F,
    ) -> Result<Self, StealingSpawnError>
    where
        F: Fn(&CpuSet) -> Result<(), String> + Send + Sync + 'static,
    {
        if bindings.is_empty() || cross_node_after == 0 {
            return Err(StealingSpawnError::InvalidConfig);
        }
        Ok(Self {
            bindings,
            cross_node_after,
            strict,
            apply: Arc::new(apply),
        })
    }
}

impl WorkerPlacement {
    /// Applies this policy to one worker during the course's manual stage.
    pub fn apply_worker(&self, worker: usize) -> Result<WorkerPlacementStatus, String> {
        apply_worker_placement(worker, Some(self)).map(|status| status.expect("policy supplied"))
    }
}

fn apply_worker_placement(
    worker: usize,
    placement: Option<&WorkerPlacement>,
) -> Result<Option<WorkerPlacementStatus>, String> {
    let Some(placement) = placement else {
        return Ok(None);
    };
    let binding = placement
        .bindings
        .get(worker)
        .cloned()
        .ok_or_else(|| "worker binding is missing".to_owned())?;
    match (placement.apply)(&binding.cpus) {
        Ok(()) => Ok(Some(WorkerPlacementStatus {
            worker,
            binding,
            fallback_reason: None,
        })),
        Err(reason) if placement.strict => Err(reason),
        Err(reason) => Ok(Some(WorkerPlacementStatus {
            worker,
            binding,
            fallback_reason: Some(reason),
        })),
    }
}

/// Bounded task pool with owned workers and a shared injector.
pub struct WorkStealingExecutor {
    scheduler: Arc<Scheduler>,
    workers: Vec<ThreadHandle<()>>,
}

impl WorkStealingExecutor {
    /// Starts worker-local queues and the global injector.
    pub fn new(config: WorkStealingConfig) -> Result<Self, StealingSpawnError> {
        Self::new_inner(config, None)
    }

    /// Starts workers with explicit CPU/node bindings and local-first stealing.
    pub fn new_placed(
        config: WorkStealingConfig,
        placement: WorkerPlacement,
    ) -> Result<Self, StealingSpawnError> {
        Self::new_inner(config, Some(placement))
    }

    fn new_inner(
        config: WorkStealingConfig,
        placement: Option<WorkerPlacement>,
    ) -> Result<Self, StealingSpawnError> {
        let config = config.validate()?;
        if placement
            .as_ref()
            .is_some_and(|placement| placement.bindings.len() != config.workers)
        {
            return Err(StealingSpawnError::InvalidConfig);
        }
        let worker_nodes = placement
            .as_ref()
            .map(|placement| {
                placement
                    .bindings
                    .iter()
                    .map(|binding| binding.node)
                    .collect()
            })
            .unwrap_or_else(|| vec![NumaNodeId::new(0); config.workers]);
        let cross_node_after = placement
            .as_ref()
            .map_or(1, |placement| placement.cross_node_after);
        let mut locals = Vec::with_capacity(config.workers);
        let mut stealers = Vec::with_capacity(config.workers);
        let mut local_txs = Vec::with_capacity(config.workers);
        let mut local_rxs = Vec::with_capacity(config.workers);
        for _ in 0..config.workers {
            let local = match config.local_order {
                LocalOrder::Lifo => Worker::new_lifo(),
                LocalOrder::Fifo => Worker::new_fifo(),
            };
            stealers.push(local.stealer());
            locals.push(local);
            let (tx, rx) = bounded(config.maximum_backlog);
            local_txs.push(tx);
            local_rxs.push(rx);
        }
        let scheduler = Arc::new(Scheduler {
            config,
            injector: Injector::new(),
            stealers,
            local_txs,
            local_depths: (0..config.workers).map(|_| AtomicUsize::new(0)).collect(),
            worker_nodes,
            cross_node_after,
            placement_status: Mutex::new(Vec::with_capacity(config.workers)),
            accepting: AtomicBool::new(true),
            stopping: AtomicBool::new(false),
            next_id: AtomicU64::new(1),
            tasks: Mutex::new(HashMap::new()),
            signal_epoch: Mutex::new(0),
            signal: Condvar::new(),
            metrics: Metrics::default(),
        });
        let placement = placement.map(Arc::new);
        let (startup_tx, startup_rx) = bounded(config.workers);
        let mut workers = Vec::with_capacity(config.workers);
        for (worker_id, (local, local_rx)) in locals.into_iter().zip(local_rxs).enumerate() {
            let scheduler = Arc::clone(&scheduler);
            let placement = placement.clone();
            let startup_tx = startup_tx.clone();
            workers.push(
                thread::Builder::new()
                    .name(format!("faultkeep-steal-{worker_id}"))
                    .spawn(move || {
                        let ready = apply_worker_placement(worker_id, placement.as_deref());
                        let may_run = ready.is_ok();
                        if let Ok(Some(status)) = &ready {
                            lock(&scheduler.placement_status).push(status.clone());
                        }
                        // Publish readiness only after its placement evidence is visible.
                        // The constructor's receive barrier then guarantees callers see a
                        // complete status set as soon as startup returns.
                        let _ = startup_tx.send(ready);
                        if may_run {
                            worker_loop(worker_id, local, local_rx, scheduler);
                        }
                    })
                    .map_err(StealingSpawnError::Thread)?,
            );
        }
        drop(startup_tx);
        for _ in 0..config.workers {
            let status = startup_rx.recv().map_err(|_| {
                StealingSpawnError::Placement("worker exited before readiness".into())
            })?;
            if let Err(reason) = status {
                scheduler.stopping.store(true, Ordering::Release);
                scheduler.signal.notify_all();
                for worker in workers {
                    let _ = worker.join();
                }
                return Err(StealingSpawnError::Placement(reason));
            }
        }
        Ok(Self { scheduler, workers })
    }

    /// Injects a task or reports bounded admission failure.
    pub fn spawn<F>(&self, future: F) -> Result<StealingJoinHandle<F::Output>, StealingSpawnError>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        if !self.scheduler.accepting.load(Ordering::Acquire) {
            return Err(StealingSpawnError::Closed);
        }
        let mut tasks = lock(&self.scheduler.tasks);
        if !self.scheduler.accepting.load(Ordering::Acquire) {
            return Err(StealingSpawnError::Closed);
        }
        if tasks.len() >= self.scheduler.config.maximum_backlog {
            return Err(StealingSpawnError::Full);
        }
        let id = self.scheduler.next_id.fetch_add(1, Ordering::Relaxed);
        let completion = Arc::new(Completion::new());
        let output = Arc::clone(&completion);
        let wrapped = async move {
            let value = future.await;
            output.finish(Outcome::Completed(value));
        };
        let task = Arc::new(Task {
            id,
            future: Mutex::new(Some(Box::pin(wrapped))),
            scheduler: Arc::downgrade(&self.scheduler),
            queued: AtomicBool::new(true),
            completion: Arc::clone(&completion) as Arc<dyn CancelCompletion>,
            last_worker: AtomicUsize::new(usize::MAX),
        });
        tasks.insert(id, Arc::clone(&task));
        drop(tasks);
        let task_handle = Arc::downgrade(&task);
        self.scheduler.injector.push(task);
        self.scheduler.notify_one();
        Ok(StealingJoinHandle {
            completion,
            task: task_handle,
        })
    }

    /// Returns steal, park, depth, and panic counters.
    pub fn metrics(&self) -> StealingMetrics {
        self.scheduler.metrics.snapshot(&self.scheduler)
    }

    /// Reports applied affinity or explicit fallback for every worker.
    pub fn placement_status(&self) -> Vec<WorkerPlacementStatus> {
        lock(&self.scheduler.placement_status).clone()
    }

    /// Cancels all tasks and joins every worker.
    pub fn shutdown(mut self) -> Result<(), StealingShutdownError> {
        self.shutdown_inner()
    }

    fn shutdown_inner(&mut self) -> Result<(), StealingShutdownError> {
        self.scheduler.accepting.store(false, Ordering::Release);
        self.scheduler.stopping.store(true, Ordering::Release);
        let tasks: Vec<_> = lock(&self.scheduler.tasks).values().cloned().collect();
        for task in tasks {
            task.cancel();
        }
        self.scheduler.signal.notify_all();
        let mut panicked = false;
        for worker in self.workers.drain(..) {
            panicked |= worker.join().is_err();
        }
        if panicked {
            Err(StealingShutdownError::WorkerPanicked)
        } else {
            Ok(())
        }
    }
}

impl Drop for WorkStealingExecutor {
    fn drop(&mut self) {
        if !self.workers.is_empty() {
            let _ = self.shutdown_inner();
        }
    }
}

struct Scheduler {
    config: WorkStealingConfig,
    injector: Injector<Arc<Task>>,
    stealers: Vec<Stealer<Arc<Task>>>,
    worker_nodes: Vec<NumaNodeId>,
    cross_node_after: usize,
    placement_status: Mutex<Vec<WorkerPlacementStatus>>,
    local_txs: Vec<Sender<Arc<Task>>>,
    local_depths: Vec<AtomicUsize>,
    accepting: AtomicBool,
    stopping: AtomicBool,
    next_id: AtomicU64,
    tasks: Mutex<HashMap<u64, Arc<Task>>>,
    signal_epoch: Mutex<u64>,
    signal: Condvar,
    metrics: Metrics,
}

impl Scheduler {
    fn notify_one(&self) {
        let mut epoch = lock(&self.signal_epoch);
        *epoch = epoch.wrapping_add(1);
        drop(epoch);
        self.signal.notify_one();
    }

    fn complete(&self, id: u64) {
        lock(&self.tasks).remove(&id);
    }
}

struct Task {
    id: u64,
    future: Mutex<Option<Pin<Box<dyn Future<Output = ()> + Send>>>>,
    scheduler: Weak<Scheduler>,
    queued: AtomicBool,
    completion: Arc<dyn CancelCompletion>,
    last_worker: AtomicUsize,
}

impl Task {
    fn schedule(self: &Arc<Self>) {
        if self.queued.swap(true, Ordering::AcqRel) {
            return;
        }
        let Some(scheduler) = self.scheduler.upgrade() else {
            return;
        };
        let local = CURRENT_WORKER
            .get()
            .and_then(|worker| scheduler.local_txs[worker].try_send(Arc::clone(self)).ok());
        if local.is_none() {
            scheduler.injector.push(Arc::clone(self));
        }
        scheduler.notify_one();
    }

    fn cancel(&self) {
        if lock(&self.future).take().is_some() {
            self.completion.cancel();
            if let Some(scheduler) = self.scheduler.upgrade() {
                scheduler.complete(self.id);
            }
        }
    }
}

impl Wake for Task {
    fn wake(self: Arc<Self>) {
        self.schedule();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.schedule();
    }
}

fn worker_loop(
    worker_id: usize,
    local: Worker<Arc<Task>>,
    local_rx: Receiver<Arc<Task>>,
    scheduler: Arc<Scheduler>,
) {
    CURRENT_WORKER.set(Some(worker_id));
    let mut local_polls = 0;
    let mut failed_local_steals = 0;
    while !scheduler.stopping.load(Ordering::Acquire) {
        while let Ok(task) = local_rx.try_recv() {
            scheduler.local_depths[worker_id].fetch_add(1, Ordering::Relaxed);
            local.push(task);
        }
        let force_external = local_polls >= scheduler.config.fairness_budget;
        let task =
            if force_external {
                local_polls = 0;
                steal_injector(&scheduler).or_else(|| pop_local(&scheduler, worker_id, &local))
            } else {
                match scheduler.config.injection_priority {
                    InjectionPriority::ExternalFirst => steal_injector(&scheduler)
                        .or_else(|| pop_local(&scheduler, worker_id, &local)),
                    InjectionPriority::LocalFirst => pop_local(&scheduler, worker_id, &local)
                        .or_else(|| steal_injector(&scheduler)),
                }
            }
            .or_else(|| steal_peer(&scheduler, worker_id, &local, failed_local_steals));
        if let Some(task) = task {
            failed_local_steals = 0;
            local_polls += 1;
            poll_task(&scheduler, worker_id, task);
            continue;
        }
        failed_local_steals = failed_local_steals.saturating_add(1);
        let started = Instant::now();
        let epoch = *lock(&scheduler.signal_epoch);
        if scheduler.injector.is_empty()
            && local.is_empty()
            && local_rx.is_empty()
            && !scheduler.stopping.load(Ordering::Acquire)
        {
            let guard = lock(&scheduler.signal_epoch);
            if *guard == epoch {
                let _ = scheduler
                    .signal
                    .wait_timeout(guard, std::time::Duration::from_millis(10))
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }
        scheduler.metrics.park_nanos.fetch_add(
            u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }
    CURRENT_WORKER.set(None);
}

fn steal_injector(scheduler: &Scheduler) -> Option<Arc<Task>> {
    loop {
        match scheduler.injector.steal() {
            Steal::Success(task) => return Some(task),
            Steal::Empty => return None,
            Steal::Retry => thread::yield_now(),
        }
    }
}

fn pop_local(
    scheduler: &Scheduler,
    worker_id: usize,
    local: &Worker<Arc<Task>>,
) -> Option<Arc<Task>> {
    let task = local.pop();
    if task.is_some() {
        scheduler.local_depths[worker_id].fetch_sub(1, Ordering::Relaxed);
    }
    task
}

fn steal_peer(
    scheduler: &Scheduler,
    worker_id: usize,
    local: &Worker<Arc<Task>>,
    failed_local_steals: usize,
) -> Option<Arc<Task>> {
    let order = steal_order(
        worker_id,
        &scheduler.worker_nodes,
        failed_local_steals,
        scheduler.cross_node_after,
    )
    .unwrap_or_default();
    for index in order {
        match scheduler.stealers[index].steal() {
            Steal::Success(task) => {
                scheduler.metrics.steals.fetch_add(1, Ordering::Relaxed);
                if scheduler.worker_nodes[index] != scheduler.worker_nodes[worker_id] {
                    scheduler
                        .metrics
                        .cross_node_steals
                        .fetch_add(1, Ordering::Relaxed);
                }
                scheduler.local_depths[index].fetch_sub(1, Ordering::Relaxed);
                for _ in 1..scheduler.config.steal_batch_size {
                    match scheduler.stealers[index].steal() {
                        Steal::Success(extra) => {
                            scheduler.metrics.steals.fetch_add(1, Ordering::Relaxed);
                            scheduler.local_depths[index].fetch_sub(1, Ordering::Relaxed);
                            scheduler.local_depths[worker_id].fetch_add(1, Ordering::Relaxed);
                            local.push(extra);
                        }
                        Steal::Empty | Steal::Retry => break,
                    }
                }
                return Some(task);
            }
            Steal::Empty | Steal::Retry => {
                scheduler
                    .metrics
                    .failed_steals
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    None
}

fn poll_task(scheduler: &Scheduler, worker_id: usize, task: Arc<Task>) {
    task.queued.store(false, Ordering::Release);
    let previous = task.last_worker.swap(worker_id, Ordering::AcqRel);
    if previous != usize::MAX && previous != worker_id {
        scheduler.metrics.migrations.fetch_add(1, Ordering::Relaxed);
    }
    let poll = {
        let mut future = lock(&task.future);
        let Some(future) = future.as_mut() else {
            return;
        };
        let waker = Waker::from(Arc::clone(&task));
        let mut context = Context::from_waker(&waker);
        catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(&mut context)))
    };
    match poll {
        Ok(Poll::Ready(())) => {
            lock(&task.future).take();
            scheduler.complete(task.id);
        }
        Ok(Poll::Pending) => {}
        Err(_) => {
            lock(&task.future).take();
            task.completion.panic();
            scheduler.metrics.panics.fetch_add(1, Ordering::Relaxed);
            scheduler.complete(task.id);
        }
    }
}

#[derive(Default)]
struct Metrics {
    steals: AtomicU64,
    failed_steals: AtomicU64,
    park_nanos: AtomicU64,
    panics: AtomicU64,
    cross_node_steals: AtomicU64,
    migrations: AtomicU64,
}

impl Metrics {
    fn snapshot(&self, scheduler: &Scheduler) -> StealingMetrics {
        StealingMetrics {
            steals: self.steals.load(Ordering::Relaxed),
            failed_steals: self.failed_steals.load(Ordering::Relaxed),
            park_nanos: self.park_nanos.load(Ordering::Relaxed),
            injection_depth: scheduler.injector.len(),
            local_depth: scheduler
                .local_depths
                .iter()
                .map(|depth| depth.load(Ordering::Relaxed))
                .sum::<usize>()
                + scheduler.local_txs.iter().map(Sender::len).sum::<usize>(),
            panics: self.panics.load(Ordering::Relaxed),
            cross_node_steals: self.cross_node_steals.load(Ordering::Relaxed),
            migrations: self.migrations.load(Ordering::Relaxed),
            placement_fallbacks: lock(&scheduler.placement_status)
                .iter()
                .filter(|status| status.fallback_reason.is_some())
                .count(),
        }
    }
}

/// Work-stealing admission error.
#[derive(Debug)]
pub enum StealingSpawnError {
    /// Configuration contains a zero or inconsistent bound.
    InvalidConfig,
    /// The task backlog is full.
    Full,
    /// Shutdown has begun.
    Closed,
    /// A worker could not be started.
    Thread(std::io::Error),
    /// Strict worker placement prevented readiness.
    Placement(String),
}

/// Work-stealing task outcome error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StealingJoinError {
    /// Shutdown cancelled the task.
    Cancelled,
    /// Task panic was contained.
    Panicked,
}

/// Work-stealing shutdown failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StealingShutdownError {
    /// A worker unwound outside the task boundary.
    WorkerPanicked,
}

macro_rules! error_display {
    ($type:ty) => {
        impl fmt::Display for $type {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{self:?}")
            }
        }
        impl std::error::Error for $type {}
    };
}
error_display!(StealingSpawnError);
error_display!(StealingJoinError);
error_display!(StealingShutdownError);

trait CancelCompletion: Send + Sync {
    fn cancel(&self);
    fn panic(&self);
}

struct Completion<T> {
    outcome: Mutex<Option<Outcome<T>>>,
    ready: Condvar,
}

impl<T> Completion<T> {
    fn new() -> Self {
        Self {
            outcome: Mutex::new(None),
            ready: Condvar::new(),
        }
    }
    fn finish(&self, outcome: Outcome<T>) {
        let mut current = lock(&self.outcome);
        if current.is_none() {
            *current = Some(outcome);
            self.ready.notify_all();
        }
    }
}

impl<T: Send> CancelCompletion for Completion<T> {
    fn cancel(&self) {
        self.finish(Outcome::Cancelled);
    }
    fn panic(&self) {
        self.finish(Outcome::Panicked);
    }
}

enum Outcome<T> {
    Completed(T),
    Cancelled,
    Panicked,
}

/// Join capability for a work-stealing task.
pub struct StealingJoinHandle<T> {
    completion: Arc<Completion<T>>,
    task: Weak<Task>,
}

impl<T> StealingJoinHandle<T> {
    /// Cancels the task if it has not already reached a terminal outcome.
    pub fn cancel(&self) {
        if let Some(task) = self.task.upgrade() {
            task.cancel();
        }
    }

    /// Detaches the task, which is the default behavior when this handle drops.
    pub fn detach(self) {}

    /// Waits for the task's terminal outcome.
    pub fn join(self) -> Result<T, StealingJoinError> {
        let mut outcome = lock(&self.completion.outcome);
        while outcome.is_none() {
            outcome = self
                .completion
                .ready
                .wait(outcome)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        match outcome.take().expect("checked above") {
            Outcome::Completed(value) => Ok(value),
            Outcome::Cancelled => Err(StealingJoinError::Cancelled),
            Outcome::Panicked => Err(StealingJoinError::Panicked),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> WorkStealingConfig {
        WorkStealingConfig {
            workers: 2,
            maximum_backlog: 8,
            local_order: LocalOrder::Lifo,
            steal_batch_size: 4,
            fairness_budget: 8,
            injection_priority: InjectionPriority::LocalFirst,
        }
    }

    #[test]
    fn each_zero_bound_is_rejected_independently() {
        assert_eq!(config().validate().unwrap(), config());
        for field in 0..4 {
            let mut candidate = config();
            match field {
                0 => candidate.workers = 0,
                1 => candidate.maximum_backlog = 0,
                2 => candidate.steal_batch_size = 0,
                _ => candidate.fairness_budget = 0,
            }
            assert!(matches!(
                candidate.validate(),
                Err(StealingSpawnError::InvalidConfig)
            ));
        }
    }

    fn binding() -> WorkerBinding {
        WorkerBinding {
            node: NumaNodeId::new(0),
            cpus: CpuSet::new([crate::placement::CpuId::new(0)]).unwrap(),
        }
    }

    #[test]
    fn placement_rejects_empty_bindings_and_zero_threshold() {
        assert!(matches!(
            WorkerPlacement::new(vec![], 1, true, |_| Ok(())),
            Err(StealingSpawnError::InvalidConfig)
        ));
        assert!(matches!(
            WorkerPlacement::new(vec![binding()], 0, true, |_| Ok(())),
            Err(StealingSpawnError::InvalidConfig)
        ));
    }

    #[test]
    fn affinity_success_strict_failure_and_fallback_are_distinct() {
        assert!(apply_worker_placement(0, None).unwrap().is_none());
        let success = WorkerPlacement::new(vec![binding()], 1, true, |_| Ok(())).unwrap();
        let status = success.apply_worker(0).unwrap();
        assert_eq!(status.worker, 0);
        assert_eq!(status.binding, binding());
        assert_eq!(status.fallback_reason, None);
        assert!(success.apply_worker(1).is_err());
        let strict =
            WorkerPlacement::new(vec![binding()], 1, true, |_| Err("denied".into())).unwrap();
        assert_eq!(strict.apply_worker(0).unwrap_err(), "denied");
        let fallback =
            WorkerPlacement::new(vec![binding()], 1, false, |_| Err("denied".into())).unwrap();
        assert_eq!(
            fallback.apply_worker(0).unwrap().fallback_reason.as_deref(),
            Some("denied")
        );
    }
}

#[cfg(test)]
mod worker_tests {
    use super::*;

    fn config() -> WorkStealingConfig {
        WorkStealingConfig {
            workers: 2,
            maximum_backlog: 16,
            local_order: LocalOrder::Lifo,
            steal_batch_size: 1,
            fairness_budget: 1,
            injection_priority: InjectionPriority::LocalFirst,
        }
    }

    #[test]
    fn owned_workers_run_woken_tasks_and_contain_panics() {
        let pool = WorkStealingExecutor::new(config()).unwrap();
        let mut polls = 0;
        let woken = pool
            .spawn(std::future::poll_fn(move |cx| {
                polls += 1;
                if polls == 3 {
                    Poll::Ready(polls)
                } else {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }))
            .unwrap();
        assert_eq!(woken.join(), Ok(3));
        let joins: Vec<_> = (0..16)
            .map(|value| pool.spawn(async move { value * value }).unwrap())
            .collect();
        for (value, join) in joins.into_iter().enumerate() {
            assert_eq!(join.join(), Ok(value * value));
        }
        let failed = pool.spawn(async { panic!("contained") }).unwrap();
        assert_eq!(failed.join(), Err(StealingJoinError::Panicked));
        assert_eq!(pool.spawn(async { 42 }).unwrap().join(), Ok(42));
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        while pool.metrics().panics != 1 && Instant::now() < deadline {
            thread::yield_now();
        }
        let metrics = pool.metrics();
        assert_eq!(metrics.panics, 1);
        assert_eq!(metrics.local_depth, 0);
        assert_eq!(metrics.placement_fallbacks, 0);
        pool.shutdown().unwrap();
    }

    #[test]
    fn explicit_cancel_and_drop_both_finish_pending_joins() {
        let pool = WorkStealingExecutor::new(config()).unwrap();
        let cancelled = pool.spawn(std::future::pending::<()>()).unwrap();
        cancelled.cancel();
        assert_eq!(cancelled.join(), Err(StealingJoinError::Cancelled));
        let pending = pool.spawn(std::future::pending::<()>()).unwrap();
        drop(pool);
        assert_eq!(pending.join(), Err(StealingJoinError::Cancelled));
    }
}

#[cfg(test)]
mod peer_tests {
    use super::*;

    #[test]
    fn remote_steal_waits_for_threshold_and_transfers_a_bounded_batch() {
        let locals: Vec<Worker<Arc<Task>>> = (0..3).map(|_| Worker::new_fifo()).collect();
        let scheduler = Arc::new(Scheduler {
            config: WorkStealingConfig {
                workers: 3,
                maximum_backlog: 8,
                local_order: LocalOrder::Fifo,
                steal_batch_size: 2,
                fairness_budget: 4,
                injection_priority: InjectionPriority::LocalFirst,
            },
            injector: Injector::new(),
            stealers: locals.iter().map(Worker::stealer).collect(),
            worker_nodes: vec![NumaNodeId::new(0), NumaNodeId::new(0), NumaNodeId::new(1)],
            cross_node_after: 2,
            placement_status: Mutex::new(Vec::new()),
            local_txs: Vec::new(),
            local_depths: (0..3).map(|_| AtomicUsize::new(0)).collect(),
            accepting: AtomicBool::new(true),
            stopping: AtomicBool::new(false),
            next_id: AtomicU64::new(1),
            tasks: Mutex::new(HashMap::new()),
            signal_epoch: Mutex::new(0),
            signal: Condvar::new(),
            metrics: Metrics::default(),
        });
        for id in 1..=3 {
            locals[2].push(Arc::new(Task {
                id,
                future: Mutex::new(Some(Box::pin(std::future::pending()))),
                scheduler: Arc::downgrade(&scheduler),
                queued: AtomicBool::new(true),
                completion: Arc::new(Completion::<()>::new()),
                last_worker: AtomicUsize::new(usize::MAX),
            }));
        }
        scheduler.local_depths[2].store(3, Ordering::Relaxed);
        assert!(steal_peer(&scheduler, 0, &locals[0], 1).is_none());
        assert_eq!(locals[2].len(), 3);
        assert!(steal_peer(&scheduler, 0, &locals[0], 2).is_some());
        assert_eq!(locals[2].len(), 1);
        assert_eq!(locals[0].len(), 1);
        let metrics = scheduler.metrics.snapshot(&scheduler);
        assert_eq!(metrics.steals, 2);
        assert_eq!(metrics.cross_node_steals, 1);
        assert_eq!(metrics.local_depth, 2);
        assert!(metrics.failed_steals >= 2);
        assert!(pop_local(&scheduler, 0, &locals[0]).is_some());
        assert_eq!(scheduler.local_depths[0].load(Ordering::Relaxed), 0);
    }
}
