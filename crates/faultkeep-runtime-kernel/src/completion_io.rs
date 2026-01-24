//! Bounded asynchronous access to the single-owner Linux completion ring.

use faultkeep_io_uring::{Completion, Submission};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

/// Failure to submit or complete an owned ring operation.
#[derive(Debug)]
pub enum CompletionIoError {
    /// The combined queued and active operation budget is exhausted.
    Full(Submission),
    /// Driver shutdown rejected the operation before ownership crossed the boundary.
    Closed(Submission),
    /// The future requested cancellation and the kernel emitted terminal proof.
    Cancelled,
    /// The ring owner encountered an unrecoverable submit error.
    Driver(std::io::Error),
}

impl fmt::Display for CompletionIoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full(_) => write!(formatter, "completion operation capacity is exhausted"),
            Self::Closed(_) => write!(formatter, "completion operation admission is closed"),
            Self::Cancelled => write!(formatter, "completion operation was cancelled"),
            Self::Driver(error) => write!(formatter, "completion driver failed: {error}"),
        }
    }
}

impl std::error::Error for CompletionIoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Driver(error) => Some(error),
            _ => None,
        }
    }
}

/// Future resolving after an operation's terminal CQE.
pub struct CompletionFuture {
    state: Arc<RequestState>,
    consumed: bool,
}

impl CompletionFuture {
    /// Runs `callback` after the driver observes terminal kernel completion.
    ///
    /// The callback remains registered when this future is dropped, so callers
    /// can retain logical ownership while cancellation completes asynchronously.
    pub fn on_terminal(self, callback: impl FnOnce() + Send + 'static) -> Self {
        let callback: Box<dyn FnOnce() + Send> = Box::new(callback);
        let immediate = {
            let mut terminal = lock(&self.state.terminal);
            if terminal.result.is_some() {
                Some(callback)
            } else {
                terminal.on_terminal = Some(callback);
                None
            }
        };
        if let Some(callback) = immediate {
            callback();
        }
        self
    }
}

impl Future for CompletionFuture {
    type Output = Result<Completion, CompletionIoError>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let result = {
            let mut terminal = lock(&self.state.terminal);
            if let Some(result) = terminal.result.take() {
                Some(result)
            } else {
                terminal.waker = Some(context.waker().clone());
                None
            }
        };
        if let Some(result) = result {
            self.consumed = true;
            Poll::Ready(result)
        } else {
            Poll::Pending
        }
    }
}

impl Drop for CompletionFuture {
    fn drop(&mut self) {
        if !self.consumed {
            self.state.cancel_requested.store(true, Ordering::Release);
        }
    }
}

struct RequestState {
    cancel_requested: AtomicBool,
    terminal: Mutex<TerminalState>,
}

struct TerminalState {
    result: Option<Result<Completion, CompletionIoError>>,
    waker: Option<Waker>,
    on_terminal: Option<Box<dyn FnOnce() + Send>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod teaching_tests {
    use super::*;

    fn request() -> Arc<RequestState> {
        Arc::new(RequestState {
            cancel_requested: AtomicBool::new(false),
            terminal: Mutex::new(TerminalState {
                result: None,
                waker: None,
                on_terminal: None,
            }),
        })
    }

    #[test]
    fn dropping_pending_future_requests_cancellation_without_a_result() {
        let state = request();
        drop(CompletionFuture {
            state: Arc::clone(&state),
            consumed: false,
        });
        assert!(state.cancel_requested.load(Ordering::Acquire));
        assert!(lock(&state.terminal).result.is_none());
    }

    #[test]
    fn polling_installs_a_waker_and_consumes_one_result() {
        let state = request();
        let mut future = Box::pin(CompletionFuture {
            state: Arc::clone(&state),
            consumed: false,
        });
        let mut context = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut context).is_pending());
        assert!(lock(&state.terminal).waker.is_some());
        lock(&state.terminal).result = Some(Err(CompletionIoError::Cancelled));
        assert!(matches!(
            future.as_mut().poll(&mut context),
            Poll::Ready(Err(CompletionIoError::Cancelled))
        ));
        assert!(lock(&state.terminal).result.is_none());
        drop(future);
        assert!(!state.cancel_requested.load(Ordering::Acquire));
    }

    #[test]
    fn terminal_callback_is_retained_across_future_drop() {
        let state = request();
        let called = Arc::new(AtomicBool::new(false));
        let callback_called = Arc::clone(&called);
        let future = CompletionFuture {
            state: Arc::clone(&state),
            consumed: false,
        }
        .on_terminal(move || callback_called.store(true, Ordering::Release));
        drop(future);
        assert!(!called.load(Ordering::Acquire));
        let callback = lock(&state.terminal).on_terminal.take().unwrap();
        callback();
        assert!(called.load(Ordering::Acquire));
    }

    #[test]
    fn callback_registered_after_result_runs_immediately() {
        let state = request();
        lock(&state.terminal).result = Some(Err(CompletionIoError::Cancelled));
        let called = Arc::new(AtomicBool::new(false));
        let callback_called = Arc::clone(&called);
        let _future = CompletionFuture {
            state,
            consumed: false,
        }
        .on_terminal(move || callback_called.store(true, Ordering::Release));
        assert!(called.load(Ordering::Acquire));
    }
}
