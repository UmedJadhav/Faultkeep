//! Work-stealing policy and explicit worker placement outcomes.

use crate::placement::{CpuSet, NumaNodeId};
use crossbeam_deque::{Injector, Steal};
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;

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

/// Manually driven bounded task pool used before the worker-thread lesson.
pub struct WorkStealingExecutor {
    scheduler: Arc<Scheduler>,
}

impl WorkStealingExecutor {
    /// Validates policy and creates a bounded admission registry.
    pub fn new(config: WorkStealingConfig) -> Result<Self, StealingSpawnError> {
        let config = config.validate()?;
        Ok(Self {
            scheduler: Arc::new(Scheduler {
                config,
                injector: Injector::new(),
                accepting: AtomicBool::new(true),
                next_id: AtomicU64::new(1),
                tasks: Mutex::new(HashMap::new()),
            }),
        })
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
        });
        tasks.insert(id, Arc::clone(&task));
        drop(tasks);
        let task_handle = Arc::downgrade(&task);
        self.scheduler.injector.push(task);
        Ok(StealingJoinHandle {
            completion,
            task: task_handle,
        })
    }

    /// Polls at most one injected task on the caller's thread.
    pub fn tick(&self) -> bool {
        let Some(task) = steal_injector(&self.scheduler) else {
            return false;
        };
        poll_task(&self.scheduler, task);
        true
    }

    /// Closes admission and cancels all remaining tasks.
    pub fn shutdown(self) {
        self.scheduler.accepting.store(false, Ordering::Release);
        let tasks: Vec<_> = lock(&self.scheduler.tasks).values().cloned().collect();
        for task in tasks {
            task.cancel();
        }
    }
}

struct Scheduler {
    config: WorkStealingConfig,
    injector: Injector<Arc<Task>>,
    accepting: AtomicBool,
    next_id: AtomicU64,
    tasks: Mutex<HashMap<u64, Arc<Task>>>,
}

impl Scheduler {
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
}

impl Task {
    fn schedule(self: &Arc<Self>) {
        if self.queued.swap(true, Ordering::AcqRel) {
            return;
        }
        let Some(scheduler) = self.scheduler.upgrade() else {
            return;
        };
        scheduler.injector.push(Arc::clone(self));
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

fn steal_injector(scheduler: &Scheduler) -> Option<Arc<Task>> {
    loop {
        match scheduler.injector.steal() {
            Steal::Success(task) => return Some(task),
            Steal::Empty => return None,
            Steal::Retry => thread::yield_now(),
        }
    }
}

fn poll_task(scheduler: &Scheduler, task: Arc<Task>) {
    task.queued.store(false, Ordering::Release);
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
            scheduler.complete(task.id);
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
mod task_tests {
    use super::*;

    fn config() -> WorkStealingConfig {
        WorkStealingConfig {
            workers: 1,
            maximum_backlog: 1,
            local_order: LocalOrder::Lifo,
            steal_batch_size: 1,
            fairness_budget: 1,
            injection_priority: InjectionPriority::LocalFirst,
        }
    }

    struct WakeTwice(bool);
    impl Future for WakeTwice {
        type Output = u32;
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u32> {
            if self.0 {
                return Poll::Ready(42);
            }
            self.0 = true;
            cx.waker().wake_by_ref();
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    #[test]
    fn manual_poll_coalesces_wakes_and_releases_admission() {
        let pool = WorkStealingExecutor::new(config()).unwrap();
        let join = pool.spawn(WakeTwice(false)).unwrap();
        assert!(matches!(
            pool.spawn(async {}),
            Err(StealingSpawnError::Full)
        ));
        assert!(pool.tick());
        assert_eq!(pool.scheduler.injector.len(), 1);
        assert!(pool.tick());
        assert_eq!(join.join(), Ok(42));
        assert!(!pool.tick());
        let join = pool.spawn(async { 7 }).unwrap();
        assert!(pool.tick());
        assert_eq!(join.join(), Ok(7));
        pool.shutdown();
    }

    #[test]
    fn cancellation_and_panic_publish_terminal_outcomes() {
        let pool = WorkStealingExecutor::new(config()).unwrap();
        let join = pool.spawn(std::future::pending::<()>()).unwrap();
        pool.tick();
        join.cancel();
        assert_eq!(join.join(), Err(StealingJoinError::Cancelled));
        let join = pool.spawn(async { panic!("contained") }).unwrap();
        pool.tick();
        assert_eq!(join.join(), Err(StealingJoinError::Panicked));
        let join = pool.spawn(std::future::pending::<()>()).unwrap();
        pool.shutdown();
        assert_eq!(join.join(), Err(StealingJoinError::Cancelled));
    }
}
