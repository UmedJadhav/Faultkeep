//! Bounded blocking work with typed terminal outcomes.

use crossbeam_channel::{Sender, TrySendError, bounded};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle as ThreadHandle};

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

enum TaskOutcome<T> {
    Completed(T),
    #[cfg(test)]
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
            #[cfg(test)]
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

#[cfg(test)]
mod completion_tests {
    use super::*;

    #[test]
    fn first_terminal_outcome_wins() {
        let completion = Arc::new(Completion::new());
        completion.finish(TaskOutcome::<()>::Cancelled);
        completion.finish(TaskOutcome::Completed(()));
        assert_eq!(
            MultiJoinHandle { completion }.join(),
            Err(MultiJoinError::Cancelled)
        );
    }
}
