//! A bounded, single-threaded future executor.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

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
