//! Cancellation-safe asynchronous resources built on the runtime drivers.

use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Instant;

use crate::completion_io::CompletionIoError;
use crate::epoll_reactor::{EpollHandle, Interest, ReactorError, RegisterError};
use crate::io_driver::{
    FileOpenOptions, FileSeek, IoDriver, Operation, OperationError, OperationOutput, SharedFile,
    SubmitErrorKind,
};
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

struct DirectionGuard<'a> {
    flag: &'a AtomicBool,
}

impl<'a> DirectionGuard<'a> {
    fn acquire(flag: &'a AtomicBool) -> Result<Self, ResourceError> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self { flag })
            .map_err(|_| ResourceError::ConcurrentOperation)
    }
}

impl Drop for DirectionGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

/// An asynchronous path-based file facade.
///
/// Whole-file operations run on the bounded blocking driver. Positioned and
/// vectored operations are represented as owned regions and serialized per
/// facade, preserving buffer ownership even when a future is cancelled.
pub struct File {
    file: Arc<SharedFile>,
    context: ResourceContext,
    reading: AtomicBool,
    writing: AtomicBool,
}

impl File {
    /// Opens a file on the bounded blocking driver.
    pub async fn open(
        path: impl AsRef<Path>,
        options: FileOpenOptions,
        context: ResourceContext,
    ) -> Result<Self, ResourceError> {
        let output = context
            .execute(Operation::OpenFile {
                path: path.as_ref().to_path_buf(),
                options,
            })
            .await?;
        let OperationOutput::OpenedFile(file) = output else {
            return Err(ResourceError::UnexpectedOutput);
        };
        Ok(Self {
            file,
            context,
            reading: AtomicBool::new(false),
            writing: AtomicBool::new(false),
        })
    }

    /// Reads once at the serialized cursor and returns the caller-owned buffer.
    pub async fn read(&self, buffer: Vec<u8>) -> Result<OwnedRead, ResourceError> {
        let _guard = DirectionGuard::acquire(&self.reading)?;
        match self
            .context
            .execute(Operation::ReadFileSequential {
                file: Arc::clone(&self.file),
                buffer,
            })
            .await?
        {
            OperationOutput::Read {
                buffer,
                initialized,
            } => Ok(OwnedRead {
                buffer,
                initialized,
            }),
            _ => Err(ResourceError::UnexpectedOutput),
        }
    }

    /// Writes once at the serialized cursor.
    pub async fn write(&self, data: Vec<u8>) -> Result<usize, ResourceError> {
        let _guard = DirectionGuard::acquire(&self.writing)?;
        match self
            .context
            .execute(Operation::WriteFileSequential {
                file: Arc::clone(&self.file),
                data,
            })
            .await?
        {
            OperationOutput::Written(length) => Ok(length),
            _ => Err(ResourceError::UnexpectedOutput),
        }
    }

    /// Moves the serialized cursor. No sequential read or write may overlap it.
    pub async fn seek(&self, position: FileSeek) -> Result<u64, ResourceError> {
        let _read = DirectionGuard::acquire(&self.reading)?;
        let _write = DirectionGuard::acquire(&self.writing)?;
        match self
            .context
            .execute(Operation::SeekFile {
                file: Arc::clone(&self.file),
                position,
            })
            .await?
        {
            OperationOutput::Position(position) => Ok(position),
            _ => Err(ResourceError::UnexpectedOutput),
        }
    }

    /// Reads at an absolute offset without changing the serialized cursor.
    pub async fn read_at(&self, buffer: Vec<u8>, offset: u64) -> Result<OwnedRead, ResourceError> {
        let _guard = DirectionGuard::acquire(&self.reading)?;
        match self
            .context
            .execute(Operation::ReadFileAt {
                file: Arc::clone(&self.file),
                buffer,
                offset,
            })
            .await?
        {
            OperationOutput::Read {
                buffer,
                initialized,
            } => Ok(OwnedRead {
                buffer,
                initialized,
            }),
            _ => Err(ResourceError::UnexpectedOutput),
        }
    }

    /// Writes at an absolute offset without changing the serialized cursor.
    pub async fn write_at(&self, data: Vec<u8>, offset: u64) -> Result<usize, ResourceError> {
        let _guard = DirectionGuard::acquire(&self.writing)?;
        match self
            .context
            .execute(Operation::WriteFileAt {
                file: Arc::clone(&self.file),
                data,
                offset,
            })
            .await?
        {
            OperationOutput::Written(length) => Ok(length),
            _ => Err(ResourceError::UnexpectedOutput),
        }
    }

    /// Reads across owned buffers at an absolute offset.
    pub async fn read_vectored_at(
        &self,
        buffers: Vec<Vec<u8>>,
        offset: u64,
    ) -> Result<OwnedVectoredRead, ResourceError> {
        let _guard = DirectionGuard::acquire(&self.reading)?;
        match self
            .context
            .execute(Operation::ReadFileVectoredAt {
                file: Arc::clone(&self.file),
                buffers,
                offset,
            })
            .await?
        {
            OperationOutput::VectoredRead {
                buffers,
                initialized,
            } => Ok(OwnedVectoredRead {
                buffers,
                initialized,
            }),
            _ => Err(ResourceError::UnexpectedOutput),
        }
    }

    /// Writes owned segments at an absolute offset.
    pub async fn write_vectored_at(
        &self,
        buffers: Vec<Vec<u8>>,
        offset: u64,
    ) -> Result<usize, ResourceError> {
        let _guard = DirectionGuard::acquire(&self.writing)?;
        match self
            .context
            .execute(Operation::WriteFileVectoredAt {
                file: Arc::clone(&self.file),
                buffers,
                offset,
            })
            .await?
        {
            OperationOutput::Written(length) => Ok(length),
            _ => Err(ResourceError::UnexpectedOutput),
        }
    }

    /// Reads metadata on a blocking worker.
    pub async fn metadata(&self) -> Result<std::fs::Metadata, ResourceError> {
        match self
            .context
            .execute(Operation::FileMetadata {
                file: Arc::clone(&self.file),
            })
            .await?
        {
            OperationOutput::Metadata(metadata) => Ok(metadata),
            _ => Err(ResourceError::UnexpectedOutput),
        }
    }

    /// Synchronizes contents and, when requested, metadata.
    pub async fn sync(&self, metadata: bool) -> Result<(), ResourceError> {
        match self
            .context
            .execute(Operation::SyncFile {
                file: Arc::clone(&self.file),
                metadata,
            })
            .await?
        {
            OperationOutput::Synced => Ok(()),
            _ => Err(ResourceError::UnexpectedOutput),
        }
    }
}

/// Owned buffer returned by positioned or sequential file reads.
#[derive(Debug, Eq, PartialEq)]
pub struct OwnedRead {
    /// Storage originally submitted by the caller.
    pub buffer: Vec<u8>,
    /// Valid prefix length.
    pub initialized: usize,
}

impl OwnedRead {
    /// Returns only the initialized prefix.
    pub fn initialized(&self) -> &[u8] {
        &self.buffer[..self.initialized.min(self.buffer.len())]
    }
}

/// Owned segments returned by a vectored file read.
#[derive(Debug, Eq, PartialEq)]
pub struct OwnedVectoredRead {
    /// Storage originally submitted by the caller.
    pub buffers: Vec<Vec<u8>>,
    /// Total initialized bytes, distributed from the first segment onward.
    pub initialized: usize,
}

impl OwnedVectoredRead {
    /// Returns the valid prefix length for one segment.
    pub fn initialized_in(&self, index: usize) -> Option<usize> {
        let before = self.buffers.iter().take(index).map(Vec::len).sum::<usize>();
        self.buffers
            .get(index)
            .map(|buffer| self.initialized.saturating_sub(before).min(buffer.len()))
    }
}

/// Boxes a future for adapters that require a named, sendable operation type.
pub type ResourceFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, ResourceError>> + Send + 'a>>;
