//! Cancellation-safe asynchronous resources built on the runtime drivers.

use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Instant;

use crate::completion_io::CompletionIoError;
use crate::epoll_reactor::{EpollHandle, Interest, ReactorError, RegisterError};
use crate::io_driver::{IoDriver, Operation, OperationError, OperationOutput, SubmitErrorKind};
use crate::timer::{TimerError, TimerHandle};

/// Shared driver access used by every resource.
///
/// Shutdown is cooperative: calling [`ResourceContext::begin_shutdown`] rejects
/// new operations, while the owners of the reactor, timer, and operation driver
/// retain responsibility for stopping those drivers in that order.
#[derive(Clone)]
pub struct ResourceContext {
    inner: Arc<ContextInner>,
}

struct ContextInner {
    reactor: EpollHandle,
    timer: TimerHandle,
    operations: Arc<dyn IoDriver>,
    accepting: AtomicBool,
}

impl ResourceContext {
    /// Creates a resource context from cloneable driver endpoints.
    pub fn new(reactor: EpollHandle, timer: TimerHandle, operations: Arc<dyn IoDriver>) -> Self {
        Self {
            inner: Arc::new(ContextInner {
                reactor,
                timer,
                operations,
                accepting: AtomicBool::new(true),
            }),
        }
    }

    /// Rejects future operations. Existing futures remain owned by their drivers.
    pub fn begin_shutdown(&self) {
        self.inner.accepting.store(false, Ordering::Release);
    }

    /// Reports whether new operations are accepted.
    pub fn is_accepting(&self) -> bool {
        self.inner.accepting.load(Ordering::Acquire)
    }

    fn ensure_accepting(&self) -> Result<(), ResourceError> {
        self.is_accepting()
            .then_some(())
            .ok_or(ResourceError::ShuttingDown)
    }

    /// Waits for readiness with an optional common-timer deadline.
    pub async fn ready_until(
        &self,
        descriptor: &impl std::os::fd::AsFd,
        interest: Interest,
        deadline: Option<Instant>,
    ) -> Result<(), ResourceError> {
        self.ensure_accepting()?;
        let readiness = self
            .inner
            .reactor
            .register(descriptor, interest)
            .map_err(ResourceError::Register)?;
        let Some(deadline) = deadline else {
            return readiness.await.map(|_| ()).map_err(ResourceError::Reactor);
        };
        let timer = self.inner.timer.sleep_until(deadline);
        let mut readiness = Box::pin(readiness);
        let mut timer = Box::pin(timer);
        poll_fn(move |context| {
            if let Poll::Ready(result) = readiness.as_mut().poll(context) {
                return Poll::Ready(result.map(|_| ()).map_err(ResourceError::Reactor));
            }
            match timer.as_mut().poll(context) {
                Poll::Ready(Ok(())) => Poll::Ready(Err(ResourceError::TimedOut)),
                Poll::Ready(Err(error)) => Poll::Ready(Err(ResourceError::Timer(error))),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }

    /// Executes owned I/O through the bounded blocking driver.
    ///
    /// Admission is bounded by that driver. If this future is dropped after
    /// admission, its operation handle requests cancellation while the driver
    /// retains every owned resource until terminal completion.
    pub async fn execute(&self, operation: Operation) -> Result<OperationOutput, ResourceError> {
        self.execute_until(operation, None).await
    }

    /// Executes owned I/O no later than a monotonic deadline.
    ///
    /// A timeout drops the accepted operation handle, which races cancellation
    /// against terminal completion without releasing driver-owned buffers.
    pub async fn execute_before(
        &self,
        operation: Operation,
        deadline: Instant,
    ) -> Result<OperationOutput, ResourceError> {
        self.execute_until(operation, Some(deadline)).await
    }

    async fn execute_until(
        &self,
        operation: Operation,
        deadline: Option<Instant>,
    ) -> Result<OperationOutput, ResourceError> {
        self.ensure_accepting()?;
        self.execute_blocking(operation, deadline).await
    }

    async fn execute_blocking(
        &self,
        operation: Operation,
        deadline: Option<Instant>,
    ) -> Result<OperationOutput, ResourceError> {
        let handle =
            self.inner
                .operations
                .submit(operation)
                .map_err(|error| ResourceError::Submission {
                    kind: error.kind(),
                    operation: Box::new(error.into_operation()),
                })?;
        let Some(deadline) = deadline else {
            return handle.await.map_err(ResourceError::Blocking);
        };
        let timer = self.inner.timer.sleep_until(deadline);
        let mut handle = Box::pin(handle);
        let mut timer = Box::pin(timer);
        poll_fn(move |context| {
            if let Poll::Ready(result) = handle.as_mut().poll(context) {
                return Poll::Ready(result.map_err(ResourceError::Blocking));
            }
            match timer.as_mut().poll(context) {
                Poll::Ready(Ok(())) => Poll::Ready(Err(ResourceError::TimedOut)),
                Poll::Ready(Err(error)) => Poll::Ready(Err(ResourceError::Timer(error))),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }

    /// Resolves a host through the bounded operation driver.
    pub async fn resolve(&self, host: String, port: u16) -> Result<Vec<SocketAddr>, ResourceError> {
        match self.execute(Operation::Resolve { host, port }).await? {
            OperationOutput::Addresses(addresses) => Ok(addresses),
            _ => Err(ResourceError::UnexpectedOutput),
        }
    }
}

/// Stable resource-operation failure.
#[derive(Debug)]
pub enum ResourceError {
    /// Resource shutdown has started.
    ShuttingDown,
    /// The operation exceeded its monotonic deadline.
    TimedOut,
    /// Another operation in the same direction is already in flight.
    ConcurrentOperation,
    /// A nonblocking syscall failed.
    Io(io::Error),
    /// Readiness registration was rejected.
    Register(RegisterError),
    /// The readiness driver stopped or failed.
    Reactor(ReactorError),
    /// The common timer failed.
    Timer(TimerError),
    /// Bounded operation submission was rejected.
    Submission {
        /// Capacity or shutdown reason.
        kind: SubmitErrorKind,
        /// Caller-owned work, including every supplied buffer.
        operation: Box<Operation>,
    },
    /// An accepted operation failed.
    Blocking(OperationError),
    /// An activated completion backend rejected or failed an operation.
    Completion(CompletionIoError),
    /// A driver returned an output for a different operation kind.
    UnexpectedOutput,
}

impl fmt::Display for ResourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "resource operation failed: {self:?}")
    }
}

impl std::error::Error for ResourceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Register(error) => Some(error),
            Self::Reactor(error) => Some(error),
            Self::Timer(error) => Some(error),
            Self::Blocking(error) => Some(error),
            Self::Completion(error) => Some(error),
            _ => None,
        }
    }
}

impl ResourceError {
    /// Recovers an operation rejected before ownership crossed the driver boundary.
    pub fn into_rejected_operation(self) -> Option<Operation> {
        match self {
            Self::Submission { operation, .. } => Some(*operation),
            _ => None,
        }
    }
}

impl From<io::Error> for ResourceError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
