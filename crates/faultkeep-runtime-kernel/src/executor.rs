//! A bounded, single-threaded future executor.

use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll, Wake, Waker};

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

/// Temporary course driver for inspecting scheduler transitions without a worker.
/// Replaced by the threaded executor in the next lesson.
pub struct TaskQueue {
    scheduler: Arc<Scheduler>,
    ready: Receiver<Arc<Task>>,
}

impl TaskQueue {
    /// Creates a manually driven queue with a nonzero task bound.
    pub fn new(max_tasks: usize) -> Result<Self, SpawnError> {
        if max_tasks == 0 {
            return Err(SpawnError::InvalidCapacity);
        }
        let (ready_tx, ready) = bounded(max_tasks);
        Ok(Self {
            scheduler: Arc::new(Scheduler {
                ready_tx,
                max_tasks,
                inner: Mutex::new(SchedulerState {
                    accepting: true,
                    next_id: 1,
                    active: 0,
                    tasks: HashMap::new(),
                }),
                idle: Condvar::new(),
            }),
            ready,
        })
    }

    /// Admits a unit future without waiting for capacity.
    pub fn submit(
        &self,
        future: impl Future<Output = ()> + Send + 'static,
    ) -> Result<QueueTask, SpawnError> {
        self.scheduler.register(Box::pin(future)).map(QueueTask)
    }

    /// Polls at most one ready task; returns false when no work is queued.
    pub fn run_one(&self) -> bool {
        if let Ok(task) = self.ready.try_recv() {
            task.poll();
            true
        } else {
            false
        }
    }

    /// Stops admitting tasks and schedules cancellation of all live tasks.
    pub fn close(&self) {
        self.scheduler.stop_accepting();
        self.scheduler.cancel_all();
    }
}

/// Temporary course handle retaining a manually driven task.
pub struct QueueTask(Arc<Task>);

impl QueueTask {
    /// Returns this task's identity.
    pub fn id(&self) -> TaskId {
        self.0.id
    }
}

struct Scheduler {
    ready_tx: Sender<Arc<Task>>,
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

/// Result of joining a task.
#[derive(Debug, Eq, PartialEq)]
pub enum TaskOutcome<T> {
    /// The future returned a value.
    Completed(T),
    /// The future was cancelled or panicked.
    Cancelled,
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
