//! Fixed-worker executor with a bounded shared ready queue.

use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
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

/// Validated shared-executor limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MultiExecutorConfig {
    /// Number of long-lived worker threads.
    pub workers: usize,
    /// Maximum admitted tasks.
    pub max_tasks: usize,
    /// Ready queue slots; must be at least `max_tasks` to make wakes lossless.
    pub ready_capacity: usize,
}

impl MultiExecutorConfig {
    fn validate(self) -> Result<Self, MultiSpawnError> {
        if self.workers == 0 || self.max_tasks == 0 || self.ready_capacity < self.max_tasks {
            Err(MultiSpawnError::InvalidConfig)
        } else {
            Ok(self)
        }
    }
}

/// Snapshot of scheduler counters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutorMetrics {
    /// Task wake requests.
    pub wakes: u64,
    /// Future polls.
    pub polls: u64,
    /// Panics contained without losing a worker.
    pub panics: u64,
    /// Tasks polled by a different worker than their previous poll.
    pub migrations: u64,
    /// Nanoseconds spent queued, accumulated across polls.
    pub queue_delay_nanos: u64,
    /// Nanoseconds spent polling futures.
    pub poll_nanos: u64,
    /// Workers currently waiting for work.
    pub idle_workers: usize,
    /// Current ready queue depth.
    pub ready_depth: usize,
}

/// Bounded fixed-worker executor.
pub struct MultiExecutor {
    scheduler: Arc<Scheduler>,
    workers: Vec<ThreadHandle<()>>,
}

impl MultiExecutor {
    /// Starts the configured workers.
    pub fn new(config: MultiExecutorConfig) -> Result<Self, MultiSpawnError> {
        let config = config.validate()?;
        let (ready_tx, ready_rx) = bounded(config.ready_capacity);
        let scheduler = Arc::new(Scheduler {
            ready_tx,
            max_tasks: config.max_tasks,
            accepting: AtomicBool::new(true),
            next_id: AtomicU64::new(1),
            tasks: Mutex::new(HashMap::new()),
            idle: Condvar::new(),
            origin: Instant::now(),
            metrics: Metrics::default(),
        });
        let mut workers = Vec::with_capacity(config.workers);
        for worker_id in 0..config.workers {
            let scheduler = Arc::clone(&scheduler);
            let ready_rx = ready_rx.clone();
            let worker = thread::Builder::new()
                .name(format!("faultkeep-worker-{worker_id}"))
                .spawn(move || worker_loop(worker_id, &scheduler, &ready_rx))
                .map_err(MultiSpawnError::Thread)?;
            workers.push(worker);
        }
        Ok(Self { scheduler, workers })
    }

    /// Admits a future or rejects it immediately when bounded capacity is full.
    pub fn spawn<F>(&self, future: F) -> Result<MultiJoinHandle<F::Output>, MultiSpawnError>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        if !self.scheduler.accepting.load(Ordering::Acquire) {
            return Err(MultiSpawnError::Closed);
        }
        let mut tasks = lock(&self.scheduler.tasks);
        if !self.scheduler.accepting.load(Ordering::Acquire) {
            return Err(MultiSpawnError::Closed);
        }
        if tasks.len() >= self.scheduler.max_tasks {
            return Err(MultiSpawnError::Full);
        }
        let id = self.scheduler.next_id.fetch_add(1, Ordering::Relaxed);
        let completion = Arc::new(Completion::new());
        let output = Arc::clone(&completion);
        let wrapped = async move {
            let value = future.await;
            output.finish(TaskOutcome::Completed(value));
        };
        let task = Arc::new(Task {
            id,
            future: Mutex::new(Some(Box::pin(wrapped))),
            scheduler: Arc::downgrade(&self.scheduler),
            queued: AtomicBool::new(true),
            enqueued_at: AtomicU64::new(self.scheduler.tick()),
            last_worker: AtomicUsize::new(usize::MAX),
            completion: Arc::clone(&completion) as Arc<dyn CancelCompletion>,
        });
        tasks.insert(id, Arc::clone(&task));
        drop(tasks);
        self.scheduler
            .ready_tx
            .try_send(Ready::Task(task))
            .map_err(|error| match error {
                TrySendError::Full(_) => MultiSpawnError::Full,
                TrySendError::Disconnected(_) => MultiSpawnError::Closed,
            })?;
        Ok(MultiJoinHandle { completion })
    }

    /// Returns an atomic snapshot of operational counters.
    pub fn metrics(&self) -> ExecutorMetrics {
        self.scheduler
            .metrics
            .snapshot(self.scheduler.ready_tx.len())
    }

    /// Cancels admitted tasks, joins every worker, and rejects new work.
    pub fn shutdown(mut self) -> Result<(), MultiShutdownError> {
        self.shutdown_inner()
    }

    fn shutdown_inner(&mut self) -> Result<(), MultiShutdownError> {
        self.scheduler.accepting.store(false, Ordering::Release);
        let tasks: Vec<_> = lock(&self.scheduler.tasks).values().cloned().collect();
        for task in tasks {
            task.cancel();
        }
        for _ in 0..self.workers.len() {
            let _ = self.scheduler.ready_tx.send(Ready::Stop);
        }
        let mut panicked = false;
        for worker in self.workers.drain(..) {
            panicked |= worker.join().is_err();
        }
        if panicked {
            Err(MultiShutdownError::WorkerPanicked)
        } else {
            Ok(())
        }
    }
}

impl Drop for MultiExecutor {
    fn drop(&mut self) {
        if !self.workers.is_empty() {
            let _ = self.shutdown_inner();
        }
    }
}

enum Ready {
    Task(Arc<Task>),
    Stop,
}

struct Scheduler {
    ready_tx: Sender<Ready>,
    max_tasks: usize,
    accepting: AtomicBool,
    next_id: AtomicU64,
    tasks: Mutex<HashMap<u64, Arc<Task>>>,
    idle: Condvar,
    origin: Instant,
    metrics: Metrics,
}

impl Scheduler {
    fn tick(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn complete(&self, id: u64) {
        lock(&self.tasks).remove(&id);
        self.idle.notify_all();
    }
}

struct Task {
    id: u64,
    future: Mutex<Option<Pin<Box<dyn Future<Output = ()> + Send>>>>,
    scheduler: Weak<Scheduler>,
    queued: AtomicBool,
    enqueued_at: AtomicU64,
    last_worker: AtomicUsize,
    completion: Arc<dyn CancelCompletion>,
}

impl Task {
    fn schedule(self: &Arc<Self>) {
        let Some(scheduler) = self.scheduler.upgrade() else {
            return;
        };
        scheduler.metrics.wakes.fetch_add(1, Ordering::Relaxed);
        if !self.queued.swap(true, Ordering::AcqRel) {
            self.enqueued_at.store(scheduler.tick(), Ordering::Release);
            if scheduler
                .ready_tx
                .try_send(Ready::Task(Arc::clone(self)))
                .is_err()
            {
                self.queued.store(false, Ordering::Release);
                self.cancel();
            }
        }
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

fn worker_loop(worker_id: usize, scheduler: &Arc<Scheduler>, receiver: &Receiver<Ready>) {
    loop {
        scheduler
            .metrics
            .idle_workers
            .fetch_add(1, Ordering::AcqRel);
        let ready = receiver.recv();
        scheduler
            .metrics
            .idle_workers
            .fetch_sub(1, Ordering::AcqRel);
        match ready {
            Ok(Ready::Task(task)) => poll_task(worker_id, scheduler, task),
            Ok(Ready::Stop) | Err(_) => break,
        }
    }
}

fn poll_task(worker_id: usize, scheduler: &Arc<Scheduler>, task: Arc<Task>) {
    task.queued.store(false, Ordering::Release);
    let queued_at = task.enqueued_at.load(Ordering::Acquire);
    scheduler.metrics.queue_delay_nanos.fetch_add(
        scheduler.tick().saturating_sub(queued_at),
        Ordering::Relaxed,
    );
    let previous = task.last_worker.swap(worker_id, Ordering::AcqRel);
    if previous != usize::MAX && previous != worker_id {
        scheduler.metrics.migrations.fetch_add(1, Ordering::Relaxed);
    }
    let started = Instant::now();
    scheduler.metrics.polls.fetch_add(1, Ordering::Relaxed);
    let poll = {
        let mut future = lock(&task.future);
        let Some(future) = future.as_mut() else {
            return;
        };
        let waker = Waker::from(Arc::clone(&task));
        let mut context = Context::from_waker(&waker);
        catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(&mut context)))
    };
    scheduler.metrics.poll_nanos.fetch_add(
        u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    match poll {
        Ok(Poll::Ready(())) => {
            lock(&task.future).take();
            scheduler.complete(task.id);
        }
        Ok(Poll::Pending) => {}
        Err(_) => {
            scheduler.metrics.panics.fetch_add(1, Ordering::Relaxed);
            lock(&task.future).take();
            task.completion.panic();
            scheduler.complete(task.id);
        }
    }
}

#[derive(Default)]
struct Metrics {
    wakes: AtomicU64,
    polls: AtomicU64,
    panics: AtomicU64,
    migrations: AtomicU64,
    queue_delay_nanos: AtomicU64,
    poll_nanos: AtomicU64,
    idle_workers: AtomicUsize,
}

impl Metrics {
    fn snapshot(&self, ready_depth: usize) -> ExecutorMetrics {
        ExecutorMetrics {
            wakes: self.wakes.load(Ordering::Relaxed),
            polls: self.polls.load(Ordering::Relaxed),
            panics: self.panics.load(Ordering::Relaxed),
            migrations: self.migrations.load(Ordering::Relaxed),
            queue_delay_nanos: self.queue_delay_nanos.load(Ordering::Relaxed),
            poll_nanos: self.poll_nanos.load(Ordering::Relaxed),
            idle_workers: self.idle_workers.load(Ordering::Relaxed),
            ready_depth,
        }
    }
}

trait CancelCompletion: Send + Sync {
    fn cancel(&self);
    fn panic(&self);
}

struct Completion<T> {
    value: Mutex<Option<TaskOutcome<T>>>,
    ready: Condvar,
}

impl<T> Completion<T> {
    fn new() -> Self {
        Self {
            value: Mutex::new(None),
            ready: Condvar::new(),
        }
    }

    fn finish(&self, outcome: TaskOutcome<T>) {
        let mut value = lock(&self.value);
        if value.is_none() {
            *value = Some(outcome);
            self.ready.notify_all();
        }
    }
}

impl<T: Send> CancelCompletion for Completion<T> {
    fn cancel(&self) {
        self.finish(TaskOutcome::Cancelled);
    }
    fn panic(&self) {
        self.finish(TaskOutcome::Panicked);
    }
}

enum TaskOutcome<T> {
    Completed(T),
    Cancelled,
    Panicked,
}

/// Blocking task join capability.
pub struct MultiJoinHandle<T> {
    completion: Arc<Completion<T>>,
}

impl<T> MultiJoinHandle<T> {
    /// Waits for completion, cancellation, or a contained panic.
    pub fn join(self) -> Result<T, MultiJoinError> {
        let mut value = lock(&self.completion.value);
        while value.is_none() {
            value = self
                .completion
                .ready
                .wait(value)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        match value.take().expect("checked above") {
            TaskOutcome::Completed(value) => Ok(value),
            TaskOutcome::Cancelled => Err(MultiJoinError::Cancelled),
            TaskOutcome::Panicked => Err(MultiJoinError::Panicked),
        }
    }
}

/// Executor admission failure.
#[derive(Debug)]
pub enum MultiSpawnError {
    /// Worker or capacity values violate scheduler invariants.
    InvalidConfig,
    /// The admitted-task bound was reached.
    Full,
    /// Shutdown has begun.
    Closed,
    /// A worker could not be started.
    Thread(std::io::Error),
}

/// Task terminal failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MultiJoinError {
    /// Shutdown cancelled the task.
    Cancelled,
    /// The task unwound; its worker remained available.
    Panicked,
}

/// Worker shutdown failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MultiShutdownError {
    /// A runtime worker itself unwound outside the task boundary.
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
error_display!(MultiSpawnError);
error_display!(MultiJoinError);
error_display!(MultiShutdownError);

/// Fixed-size pool for code that may block an operating-system thread.
pub struct BlockingPool {
    sender: Sender<BlockingJob>,
    workers: Vec<ThreadHandle<()>>,
}

type BlockingJob = Box<dyn FnOnce() + Send>;

impl BlockingPool {
    /// Starts a bounded blocking pool.
    pub fn new(workers: usize, queue_capacity: usize) -> Result<Self, MultiSpawnError> {
        if workers == 0 || queue_capacity == 0 {
            return Err(MultiSpawnError::InvalidConfig);
        }
        let (sender, receiver) = bounded::<BlockingJob>(queue_capacity);
        let mut handles = Vec::with_capacity(workers);
        for worker_id in 0..workers {
            let receiver = receiver.clone();
            handles.push(
                thread::Builder::new()
                    .name(format!("faultkeep-blocking-{worker_id}"))
                    .spawn(move || {
                        while let Ok(job) = receiver.recv() {
                            let _ = catch_unwind(AssertUnwindSafe(job));
                        }
                    })
                    .map_err(MultiSpawnError::Thread)?,
            );
        }
        Ok(Self {
            sender,
            workers: handles,
        })
    }

    /// Enqueues blocking work without ever blocking the caller.
    pub fn spawn<F, T>(&self, work: F) -> Result<MultiJoinHandle<T>, MultiSpawnError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let completion = Arc::new(Completion::new());
        let output = Arc::clone(&completion);
        let job = Box::new(move || match catch_unwind(AssertUnwindSafe(work)) {
            Ok(value) => output.finish(TaskOutcome::Completed(value)),
            Err(_) => output.finish(TaskOutcome::Panicked),
        });
        self.sender.try_send(job).map_err(|error| match error {
            TrySendError::Full(_) => MultiSpawnError::Full,
            TrySendError::Disconnected(_) => MultiSpawnError::Closed,
        })?;
        Ok(MultiJoinHandle { completion })
    }
}

impl Drop for BlockingPool {
    fn drop(&mut self) {
        let (replacement, _) = bounded(1);
        drop(std::mem::replace(&mut self.sender, replacement));
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
