//! A bounded, single-threaded future executor.

use crate::cancellation::CancellationToken;
use crate::timer::{TimerDriver, TimerError, TimerHandle};
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded, select_biased};
use std::cell::Cell;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, JoinHandle as ThreadHandle};
use std::time::{Duration, Instant};

thread_local! { static IN_WORKER: Cell<bool> = const { Cell::new(false) }; }

/// Executor sizing parameters.
#[derive(Clone, Copy, Debug)]
pub struct ExecutorConfig {
    /// Maximum number of tasks admitted at once.
    pub max_tasks: usize,
}

impl Default for ExecutorConfig {
    fn default() -> Self {
        Self { max_tasks: 1_024 }
    }
}

/// A stable task identifier for the life of an executor.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TaskId(u64);

/// A bounded single-worker executor.
pub struct Executor {
    scheduler: Arc<Scheduler>,
    worker: Option<ThreadHandle<()>>,
    cancellation: CancellationToken,
    timer: Option<TimerDriver>,
}

impl Executor {
    /// Starts an executor. At least one task slot is required.
    pub fn new(config: ExecutorConfig) -> Result<Self, SpawnError> {
        if config.max_tasks == 0 {
            return Err(SpawnError::InvalidCapacity);
        }
        let cancellation =
            CancellationToken::new(config.max_tasks).map_err(|_| SpawnError::InvalidCapacity)?;
        let timer = TimerDriver::new(config.max_tasks).map_err(|error| match error {
            TimerError::Thread(error) => SpawnError::Thread(error),
            _ => SpawnError::InvalidCapacity,
        })?;
        let (ready_tx, ready_rx) = bounded(config.max_tasks);
        let (control_tx, control_rx) = bounded(1);
        let scheduler = Arc::new(Scheduler {
            ready_tx,
            control_tx,
            max_tasks: config.max_tasks,
            inner: Mutex::new(SchedulerState {
                accepting: true,
                next_id: 1,
                active: 0,
                tasks: HashMap::new(),
            }),
            idle: Condvar::new(),
        });
        let worker_scheduler = Arc::clone(&scheduler);
        let worker = thread::Builder::new()
            .name("faultkeep-executor".into())
            .spawn(move || worker_loop(worker_scheduler, ready_rx, control_rx))
            .map_err(SpawnError::Thread)?;
        Ok(Self {
            scheduler,
            worker: Some(worker),
            cancellation,
            timer: Some(timer),
        })
    }

    /// Spawns a future, rejecting it when capacity is exhausted or shutdown began.
    pub fn spawn<F>(&self, future: F) -> Result<JoinHandle<F::Output>, SpawnError>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let (completion_tx, completion_rx) = bounded(1);
        let wrapped = async move {
            let result = future.await;
            let _ = completion_tx.send(TaskOutcome::Completed(result));
        };
        let task = self.scheduler.register(Box::pin(wrapped))?;
        Ok(JoinHandle {
            task,
            receiver: completion_rx,
            cancel_on_drop: false,
            cancellation: None,
        })
    }

    /// Spawns work with a child token tied to executor shutdown and handle cancellation.
    pub fn spawn_scoped<F, Fut>(&self, build: F) -> Result<JoinHandle<Fut::Output>, SpawnError>
    where
        F: FnOnce(CancellationToken) -> Fut,
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        let token = self.cancellation.child().map_err(|_| SpawnError::Full)?;
        let future = build(token.clone());
        let mut handle = self.spawn(future)?;
        handle.cancellation = Some(token);
        Ok(handle)
    }

    /// Returns a timer handle owned by this executor.
    pub fn timer(&self) -> Result<TimerHandle, TimerError> {
        self.timer
            .as_ref()
            .map(TimerDriver::handle)
            .ok_or(TimerError::Closed)
    }

    /// Runs a future to completion on this executor.
    pub fn block_on<F>(&self, future: F) -> Result<F::Output, BlockOnError>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        if IN_WORKER.with(Cell::get) {
            return Err(BlockOnError::Reentrant);
        }
        self.spawn(future)
            .map_err(BlockOnError::Spawn)?
            .join()
            .map_err(BlockOnError::Join)
    }

    /// Cancels all tasks and waits for the worker to stop.
    pub fn shutdown(mut self) -> Result<(), ShutdownError> {
        self.shutdown_inner(Duration::from_secs(5))
    }

    /// Cancels descendants, permits cleanup until `grace`, then forces task cancellation.
    pub fn shutdown_timeout(mut self, grace: Duration) -> Result<(), ShutdownError> {
        self.shutdown_inner(grace)
    }

    fn shutdown_inner(&mut self, grace: Duration) -> Result<(), ShutdownError> {
        self.cancellation.cancel();
        self.scheduler.stop_accepting();
        let mut state = lock(&self.scheduler.inner);
        let deadline = Instant::now()
            .checked_add(grace)
            .unwrap_or_else(Instant::now);
        while state.active != 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let result = self
                .scheduler
                .idle
                .wait_timeout(state, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state = result.0;
            if result.1.timed_out() {
                break;
            }
        }
        drop(state);
        self.scheduler.cancel_all();
        let mut state = lock(&self.scheduler.inner);
        while state.active != 0 {
            state = wait(&self.scheduler.idle, state);
        }
        drop(state);
        let _ = self.scheduler.control_tx.try_send(());
        if let Some(worker) = self.worker.take() {
            worker.join().map_err(|_| ShutdownError::WorkerPanicked)?;
        }
        if let Some(timer) = self.timer.take() {
            timer.shutdown().map_err(|_| ShutdownError::TimerFailed)?;
        }
        Ok(())
    }
}

impl Drop for Executor {
    fn drop(&mut self) {
        let _ = self.shutdown_inner(Duration::ZERO);
    }
}

struct Scheduler {
    ready_tx: Sender<Arc<Task>>,
    control_tx: Sender<()>,
    max_tasks: usize,
    inner: Mutex<SchedulerState>,
    idle: Condvar,
}

struct SchedulerState {
    accepting: bool,
    next_id: u64,
    active: usize,
    tasks: HashMap<TaskId, Weak<Task>>,
}

impl Scheduler {
    fn register(
        self: &Arc<Self>,
        future: Pin<Box<dyn Future<Output = ()> + Send>>,
    ) -> Result<Arc<Task>, SpawnError> {
        let id = {
            let mut state = lock(&self.inner);
            if !state.accepting {
                return Err(SpawnError::Closed);
            }
            if state.active == self.max_tasks {
                return Err(SpawnError::Full);
            }
            let id = TaskId(state.next_id);
            state.next_id = state.next_id.wrapping_add(1);
            state.active += 1;
            id
        };
        let task = Arc::new(Task {
            id,
            scheduler: Arc::downgrade(self),
            state: Mutex::new(TaskState {
                future: Some(future),
                queued: true,
                polling: false,
                wake_pending: false,
                cancelled: false,
                terminal: false,
            }),
        });
        lock(&self.inner).tasks.insert(id, Arc::downgrade(&task));
        match self.ready_tx.try_send(Arc::clone(&task)) {
            Ok(()) => Ok(task),
            Err(_) => {
                task.finish();
                Err(SpawnError::Closed)
            }
        }
    }

    fn task_finished(&self, id: TaskId) {
        let mut state = lock(&self.inner);
        if state.tasks.remove(&id).is_some() {
            state.active -= 1;
            if state.active == 0 {
                self.idle.notify_all();
            }
        }
    }

    fn stop_accepting(&self) {
        lock(&self.inner).accepting = false;
    }
    fn cancel_all(&self) {
        let tasks: Vec<_> = lock(&self.inner)
            .tasks
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        for task in tasks {
            task.cancel();
        }
    }
}

struct Task {
    id: TaskId,
    scheduler: Weak<Scheduler>,
    state: Mutex<TaskState>,
}
struct TaskState {
    future: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    queued: bool,
    polling: bool,
    wake_pending: bool,
    cancelled: bool,
    terminal: bool,
}

impl Task {
    fn poll(self: &Arc<Self>) {
        let mut future = {
            let mut state = lock(&self.state);
            state.queued = false;
            if state.terminal {
                return;
            }
            if state.cancelled {
                drop(state);
                self.finish();
                return;
            }
            state.polling = true;
            state.wake_pending = false;
            state.future.take()
        };
        let Some(mut future_value) = future.take() else {
            self.finish();
            return;
        };
        let waker = Waker::from(Arc::clone(self));
        let mut context = Context::from_waker(&waker);
        let result = catch_unwind(AssertUnwindSafe(|| {
            future_value.as_mut().poll(&mut context)
        }));
        let mut reschedule = false;
        let mut finish = false;
        {
            let mut state = lock(&self.state);
            state.polling = false;
            match result {
                Ok(Poll::Pending) if !state.cancelled => {
                    state.future = Some(future_value);
                    if state.wake_pending && !state.queued {
                        state.queued = true;
                        reschedule = true;
                    }
                }
                _ => finish = true,
            }
        }
        if finish {
            self.finish();
        } else if reschedule {
            self.enqueue();
        }
    }

    fn enqueue(self: &Arc<Self>) {
        if let Some(scheduler) = self.scheduler.upgrade()
            && let Err(TrySendError::Disconnected(_) | TrySendError::Full(_)) =
                scheduler.ready_tx.try_send(Arc::clone(self))
        {
            self.finish();
        }
    }

    fn cancel(self: &Arc<Self>) {
        let enqueue = {
            let mut state = lock(&self.state);
            if state.terminal {
                return;
            }
            state.cancelled = true;
            if !state.polling && !state.queued {
                state.queued = true;
                true
            } else {
                false
            }
        };
        if enqueue {
            self.enqueue();
        }
    }

    fn finish(&self) {
        let notify = {
            let mut state = lock(&self.state);
            if state.terminal {
                false
            } else {
                state.terminal = true;
                state.future = None;
                state.queued = false;
                state.polling = false;
                true
            }
        };
        if notify && let Some(scheduler) = self.scheduler.upgrade() {
            scheduler.task_finished(self.id);
        }
    }
}

impl Wake for Task {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        let enqueue = {
            let mut state = lock(&self.state);
            if state.terminal || state.cancelled {
                return;
            }
            if state.polling {
                state.wake_pending = true;
                false
            } else if state.queued {
                false
            } else {
                state.queued = true;
                true
            }
        };
        if enqueue {
            self.enqueue();
        }
    }
}

fn worker_loop(scheduler: Arc<Scheduler>, ready: Receiver<Arc<Task>>, control: Receiver<()>) {
    IN_WORKER.with(|flag| flag.set(true));
    loop {
        select_biased! {
            recv(control) -> _ => break,
            recv(ready) -> message => match message { Ok(task) => task.poll(), Err(_) => break },
        }
    }
    IN_WORKER.with(|flag| flag.set(false));
    scheduler.cancel_all();
}

/// Result of joining a task.
#[derive(Debug, Eq, PartialEq)]
pub enum TaskOutcome<T> {
    /// The future returned a value.
    Completed(T),
    /// The future was cancelled or panicked.
    Cancelled,
}

/// Handle used to observe or cancel a task. Dropping it detaches by default.
pub struct JoinHandle<T> {
    task: Arc<Task>,
    receiver: Receiver<TaskOutcome<T>>,
    cancel_on_drop: bool,
    cancellation: Option<CancellationToken>,
}

impl<T> JoinHandle<T> {
    /// Returns the task identifier.
    pub fn id(&self) -> TaskId {
        self.task.id
    }
    /// Requests cooperative cancellation.
    pub fn cancel(&self) {
        if let Some(token) = &self.cancellation {
            token.cancel();
        }
        self.task.cancel();
    }
    /// Configures this handle to cancel its task when dropped.
    pub fn cancel_on_drop(mut self) -> Self {
        self.cancel_on_drop = true;
        self
    }
    /// Detaches the task, allowing it to continue independently.
    pub fn detach(mut self) {
        self.cancel_on_drop = false;
    }
    /// Waits for completion, cancellation, or panic.
    pub fn join(self) -> Result<T, JoinError> {
        let receiver = self.receiver.clone();
        match receiver.recv() {
            Ok(TaskOutcome::Completed(value)) => Ok(value),
            _ => Err(JoinError::Cancelled),
        }
    }
}

impl<T> Drop for JoinHandle<T> {
    fn drop(&mut self) {
        if self.cancel_on_drop {
            self.task.cancel();
        }
    }
}

/// Cooperatively yields once to the scheduler.
pub async fn yield_now() {
    struct Yield(bool);
    impl Future for Yield {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if self.0 {
                Poll::Ready(())
            } else {
                self.0 = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }
    Yield(false).await
}

#[derive(Debug)]
/// Failure to create or admit a task.
pub enum SpawnError {
    /// The configured task capacity was zero.
    InvalidCapacity,
    /// All task slots are occupied.
    Full,
    /// Executor shutdown has begun.
    Closed,
    /// The worker thread could not be started.
    Thread(std::io::Error),
}
impl fmt::Display for SpawnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for SpawnError {}

#[derive(Debug)]
/// Failure observed while joining a task.
pub enum JoinError {
    /// The task was cancelled or panicked before producing a value.
    Cancelled,
}
impl fmt::Display for JoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "task was cancelled")
    }
}
impl std::error::Error for JoinError {}

#[derive(Debug)]
/// Failure while synchronously driving a future.
pub enum BlockOnError {
    /// `block_on` was called from the executor worker.
    Reentrant,
    /// The future could not be spawned.
    Spawn(SpawnError),
    /// The spawned future did not return a value.
    Join(JoinError),
}
impl fmt::Display for BlockOnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for BlockOnError {}

#[derive(Debug)]
/// Failure while stopping the executor.
pub enum ShutdownError {
    /// The executor worker exited by panicking.
    WorkerPanicked,
    /// The timer driver failed during shutdown.
    TimerFailed,
}
impl fmt::Display for ShutdownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "executor worker panicked")
    }
}
impl std::error::Error for ShutdownError {}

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
