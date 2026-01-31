//! Cancellation-safe asynchronous resources built on the runtime drivers.

use std::fmt;
use std::future::{Future, poll_fn};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Instant;

use crate::completion_io::{CompletionFuture, CompletionIoError, CompletionIoHandle};
use crate::epoll_reactor::{EpollHandle, Interest, ReactorError, RegisterError};
use crate::io_driver::{
    FileOpenOptions, FileSeek, IoDriver, Operation, OperationError, OperationOutput, SharedFile,
    SubmitErrorKind,
};
use crate::timer::{TimerError, TimerHandle};
use faultkeep_io_uring::{Completion, CompletionResult, Submission};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketFlags, SocketType, connect, socket_with};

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
    completion: Option<CompletionIoHandle>,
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
                completion: None,
                accepting: AtomicBool::new(true),
            }),
        }
    }

    /// Creates a resource context that prefers completion I/O for supported
    /// socket and positioned-file operations.
    pub fn with_completion(
        reactor: EpollHandle,
        timer: TimerHandle,
        operations: Arc<dyn IoDriver>,
        completion: CompletionIoHandle,
    ) -> Self {
        Self {
            inner: Arc::new(ContextInner {
                reactor,
                timer,
                operations,
                completion: Some(completion),
                accepting: AtomicBool::new(true),
            }),
        }
    }

    /// Reports whether supported resource operations use completion I/O.
    #[must_use]
    pub fn uses_completion_backend(&self) -> bool {
        self.inner.completion.is_some()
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

    async fn ready_until(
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

    /// Executes owned I/O through the configured completion driver.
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
        if self.inner.completion.is_some() {
            match operation {
                Operation::ReadFileAt {
                    file,
                    buffer,
                    offset,
                } => return self.completion_read(file, buffer, offset, deadline).await,
                Operation::WriteFileAt { file, data, offset } => {
                    return self.completion_write(file, data, offset, deadline).await;
                }
                operation => return self.execute_blocking(operation, deadline).await,
            }
        }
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

    async fn completion_read(
        &self,
        file: Arc<SharedFile>,
        buffer: Vec<u8>,
        offset: u64,
        deadline: Option<Instant>,
    ) -> Result<OperationOutput, ResourceError> {
        let descriptor = rustix::io::dup(file.file()).map_err(errno_error)?;
        let submission = Submission::Read {
            descriptor,
            buffer,
            offset,
        };
        let completion = match self.submit_completion(submission) {
            Ok(future) => self.await_completion(future, deadline).await?,
            Err(error) => {
                return Err(rejected_file_read(error, file, offset));
            }
        };
        let initialized = completed_length(&completion)?;
        let Some(Submission::Read { buffer, .. }) = completion.submission else {
            return Err(ResourceError::UnexpectedOutput);
        };
        Ok(OperationOutput::Read {
            buffer,
            initialized,
        })
    }

    async fn completion_write(
        &self,
        file: Arc<SharedFile>,
        data: Vec<u8>,
        offset: u64,
        deadline: Option<Instant>,
    ) -> Result<OperationOutput, ResourceError> {
        let descriptor = rustix::io::dup(file.file()).map_err(errno_error)?;
        let submission = Submission::Write {
            descriptor,
            buffer: data,
            offset,
        };
        let completion = match self.submit_completion(submission) {
            Ok(future) => self.await_completion(future, deadline).await?,
            Err(error) => {
                return Err(rejected_file_write(error, file, offset));
            }
        };
        Ok(OperationOutput::Written(completed_length(&completion)?))
    }

    fn submit_completion(
        &self,
        submission: Submission,
    ) -> Result<CompletionFuture, CompletionIoError> {
        self.inner
            .completion
            .as_ref()
            .expect("completion submission requires an activated backend")
            .submit(submission)
    }

    async fn await_completion(
        &self,
        future: CompletionFuture,
        deadline: Option<Instant>,
    ) -> Result<Completion, ResourceError> {
        let Some(deadline) = deadline else {
            return future.await.map_err(ResourceError::Completion);
        };
        let timer = self.inner.timer.sleep_until(deadline);
        let mut future = Box::pin(future);
        let mut timer = Box::pin(timer);
        poll_fn(move |context| {
            if let Poll::Ready(result) = future.as_mut().poll(context) {
                return Poll::Ready(result.map_err(ResourceError::Completion));
            }
            match timer.as_mut().poll(context) {
                Poll::Ready(Ok(())) => Poll::Ready(Err(ResourceError::TimedOut)),
                Poll::Ready(Err(error)) => Poll::Ready(Err(ResourceError::Timer(error))),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }

    async fn completion_stream_read(
        &self,
        descriptor: &impl AsFd,
        length: usize,
        deadline: Option<Instant>,
        release: DirectionRelease,
    ) -> Result<(Vec<u8>, usize), ResourceError> {
        self.ensure_accepting()?;
        let descriptor = rustix::io::dup(descriptor).map_err(errno_error)?;
        let future = self
            .submit_completion(Submission::Read {
                descriptor,
                buffer: vec![0; length],
                offset: u64::MAX,
            })
            .map_err(ResourceError::Completion)?
            .on_terminal(release.into_terminal_callback());
        let completion = self.await_completion(future, deadline).await?;
        let initialized = completed_length(&completion)?;
        let Some(Submission::Read { buffer, .. }) = completion.submission else {
            return Err(ResourceError::UnexpectedOutput);
        };
        Ok((buffer, initialized))
    }

    async fn completion_stream_write(
        &self,
        descriptor: &impl AsFd,
        buffer: &[u8],
        deadline: Option<Instant>,
        release: DirectionRelease,
    ) -> Result<usize, ResourceError> {
        self.ensure_accepting()?;
        let descriptor = rustix::io::dup(descriptor).map_err(errno_error)?;
        let future = self
            .submit_completion(Submission::Write {
                descriptor,
                buffer: buffer.to_vec(),
                offset: u64::MAX,
            })
            .map_err(ResourceError::Completion)?
            .on_terminal(release.into_terminal_callback());
        let completion = self.await_completion(future, deadline).await?;
        completed_length(&completion)
    }

    async fn completion_accept(
        &self,
        descriptor: &impl AsFd,
        deadline: Option<Instant>,
    ) -> Result<OwnedFd, ResourceError> {
        self.ensure_accepting()?;
        let descriptor = rustix::io::dup(descriptor).map_err(errno_error)?;
        let completion = self
            .await_completion(
                self.submit_completion(Submission::Accept {
                    descriptor,
                    multishot: false,
                })
                .map_err(ResourceError::Completion)?,
                deadline,
            )
            .await?;
        completed_length(&completion)?;
        completion
            .accepted_descriptor
            .ok_or(ResourceError::UnexpectedOutput)
    }

    async fn completion_connect(
        &self,
        descriptor: OwnedFd,
        address: SocketAddr,
        deadline: Option<Instant>,
    ) -> Result<OwnedFd, ResourceError> {
        self.ensure_accepting()?;
        let completion = self
            .await_completion(
                self.submit_completion(Submission::Connect {
                    descriptor,
                    address,
                })
                .map_err(ResourceError::Completion)?,
                deadline,
            )
            .await?;
        completed_length(&completion)?;
        let Some(Submission::Connect { descriptor, .. }) = completion.submission else {
            return Err(ResourceError::UnexpectedOutput);
        };
        Ok(descriptor)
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

enum DirectionFlag<'a> {
    Borrowed(&'a AtomicBool),
    Shared(Arc<AtomicBool>),
}

impl DirectionFlag<'_> {
    fn get(&self) -> &AtomicBool {
        match self {
            Self::Borrowed(flag) => flag,
            Self::Shared(flag) => flag,
        }
    }
}

struct DirectionGuard<'a> {
    flag: Option<DirectionFlag<'a>>,
}

impl<'a> DirectionGuard<'a> {
    fn acquire(flag: &'a AtomicBool) -> Result<Self, ResourceError> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self {
                flag: Some(DirectionFlag::Borrowed(flag)),
            })
            .map_err(|_| ResourceError::ConcurrentOperation)
    }
}

impl DirectionGuard<'static> {
    fn acquire_shared(flag: &Arc<AtomicBool>) -> Result<Self, ResourceError> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self {
                flag: Some(DirectionFlag::Shared(Arc::clone(flag))),
            })
            .map_err(|_| ResourceError::ConcurrentOperation)
    }

    fn defer_until_terminal(mut self) -> DirectionRelease {
        let Some(DirectionFlag::Shared(flag)) = self.flag.take() else {
            unreachable!("only a shared direction can outlive its operation future");
        };
        DirectionRelease { flag: Some(flag) }
    }
}

impl Drop for DirectionGuard<'_> {
    fn drop(&mut self) {
        if let Some(flag) = self.flag.take() {
            flag.get().store(false, Ordering::Release);
        }
    }
}

struct DirectionRelease {
    flag: Option<Arc<AtomicBool>>,
}

impl DirectionRelease {
    fn into_terminal_callback(mut self) -> impl FnOnce() + Send + 'static {
        let flag = self
            .flag
            .take()
            .expect("direction release owns an acquired flag");
        move || flag.store(false, Ordering::Release)
    }
}

impl Drop for DirectionRelease {
    fn drop(&mut self) {
        if let Some(flag) = self.flag.take() {
            flag.store(false, Ordering::Release);
        }
    }
}

struct StreamState<S> {
    socket: S,
    reading: Arc<AtomicBool>,
    writing: Arc<AtomicBool>,
    context: ResourceContext,
}

impl<S> StreamState<S> {
    fn new(socket: S, context: ResourceContext) -> Self {
        Self {
            socket,
            reading: Arc::new(AtomicBool::new(false)),
            writing: Arc::new(AtomicBool::new(false)),
            context,
        }
    }
}

macro_rules! stream_api {
    ($stream:ident, $read_half:ident, $write_half:ident, $socket:ty) => {
        /// An owned, nonblocking byte stream.
        pub struct $stream {
            inner: Arc<StreamState<$socket>>,
        }

        /// Owned read capability. Only one read may be in flight per stream.
        #[derive(Clone)]
        pub struct $read_half {
            inner: Arc<StreamState<$socket>>,
        }

        /// Owned write capability. Only one write may be in flight per stream.
        #[derive(Clone)]
        pub struct $write_half {
            inner: Arc<StreamState<$socket>>,
        }

        impl $stream {
            fn from_socket(socket: $socket, context: ResourceContext) -> io::Result<Self> {
                socket.set_nonblocking(true)?;
                Ok(Self {
                    inner: Arc::new(StreamState::new(socket, context)),
                })
            }

            /// Splits ownership into independently movable read and write capabilities.
            pub fn into_split(self) -> ($read_half, $write_half) {
                (
                    $read_half {
                        inner: Arc::clone(&self.inner),
                    },
                    $write_half { inner: self.inner },
                )
            }

            /// Reads once, surfacing partial progress and EOF.
            pub async fn read(
                &self,
                buffer: &mut [u8],
                deadline: Option<Instant>,
            ) -> Result<usize, ResourceError> {
                read_stream(&self.inner, buffer, deadline).await
            }

            /// Writes once, surfacing partial progress.
            pub async fn write(
                &self,
                buffer: &[u8],
                deadline: Option<Instant>,
            ) -> Result<usize, ResourceError> {
                write_stream(&self.inner, buffer, deadline).await
            }
        }

        impl $read_half {
            /// Reads once, surfacing partial progress and EOF.
            pub async fn read(
                &self,
                buffer: &mut [u8],
                deadline: Option<Instant>,
            ) -> Result<usize, ResourceError> {
                read_stream(&self.inner, buffer, deadline).await
            }
        }

        impl $write_half {
            /// Writes once, surfacing partial progress.
            pub async fn write(
                &self,
                buffer: &[u8],
                deadline: Option<Instant>,
            ) -> Result<usize, ResourceError> {
                write_stream(&self.inner, buffer, deadline).await
            }
        }
    };
}

async fn read_stream<S>(
    inner: &Arc<StreamState<S>>,
    buffer: &mut [u8],
    deadline: Option<Instant>,
) -> Result<usize, ResourceError>
where
    for<'a> &'a S: Read,
    S: std::os::fd::AsFd,
{
    let guard = DirectionGuard::acquire_shared(&inner.reading)?;
    if inner.context.uses_completion_backend() {
        let (owned, initialized) = inner
            .context
            .completion_stream_read(
                &inner.socket,
                buffer.len(),
                deadline,
                guard.defer_until_terminal(),
            )
            .await?;
        buffer[..initialized].copy_from_slice(&owned[..initialized]);
        return Ok(initialized);
    }
    loop {
        inner.context.ensure_accepting()?;
        let mut socket = &inner.socket;
        match socket.read(buffer) {
            Ok(length) => return Ok(length),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                inner
                    .context
                    .ready_until(&inner.socket, Interest::Readable, deadline)
                    .await?;
            }
            Err(error) => return Err(ResourceError::Io(error)),
        }
    }
}

async fn write_stream<S>(
    inner: &Arc<StreamState<S>>,
    buffer: &[u8],
    deadline: Option<Instant>,
) -> Result<usize, ResourceError>
where
    for<'a> &'a S: Write,
    S: std::os::fd::AsFd,
{
    let guard = DirectionGuard::acquire_shared(&inner.writing)?;
    if inner.context.uses_completion_backend() {
        return inner
            .context
            .completion_stream_write(
                &inner.socket,
                buffer,
                deadline,
                guard.defer_until_terminal(),
            )
            .await;
    }
    loop {
        inner.context.ensure_accepting()?;
        let mut socket = &inner.socket;
        match socket.write(buffer) {
            Ok(length) => return Ok(length),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                inner
                    .context
                    .ready_until(&inner.socket, Interest::Writable, deadline)
                    .await?;
            }
            Err(error) => return Err(ResourceError::Io(error)),
        }
    }
}

stream_api!(TcpStream, TcpReadHalf, TcpWriteHalf, StdTcpStream);

impl TcpStream {
    /// Starts a nonblocking connect. Dropping the future closes the in-progress socket.
    pub async fn connect(
        address: SocketAddr,
        context: ResourceContext,
        deadline: Option<Instant>,
    ) -> Result<Self, ResourceError> {
        context.ensure_accepting()?;
        let family = if address.is_ipv4() {
            AddressFamily::INET
        } else {
            AddressFamily::INET6
        };
        let flags = if context.uses_completion_backend() {
            SocketFlags::CLOEXEC
        } else {
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC
        };
        let descriptor =
            socket_with(family, SocketType::STREAM, flags, None).map_err(errno_error)?;
        if context.uses_completion_backend() {
            let descriptor = context
                .completion_connect(descriptor, address, deadline)
                .await?;
            return Self::from_socket(StdTcpStream::from(descriptor), context)
                .map_err(ResourceError::Io);
        }
        match connect(&descriptor, &address) {
            Ok(()) => {}
            Err(Errno::INPROGRESS | Errno::AGAIN) => {
                context
                    .ready_until(&descriptor, Interest::Writable, deadline)
                    .await?;
                match rustix::net::sockopt::socket_error(&descriptor).map_err(errno_error)? {
                    Ok(()) => {}
                    Err(error) => return Err(ResourceError::Io(errno_error(error))),
                }
            }
            Err(error) => return Err(ResourceError::Io(errno_error(error))),
        }
        Self::from_socket(StdTcpStream::from(descriptor), context).map_err(ResourceError::Io)
    }

    /// Adopts a standard stream and enables nonblocking mode.
    pub fn from_std(socket: StdTcpStream, context: ResourceContext) -> io::Result<Self> {
        Self::from_socket(socket, context)
    }

    /// Returns the peer address.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.socket.peer_addr()
    }

    /// Returns the local socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.socket.local_addr()
    }

    /// Shuts down the selected stream direction without changing shared ownership.
    pub fn shutdown(&self, direction: Shutdown) -> io::Result<()> {
        self.inner.socket.shutdown(direction)
    }

    /// Enables or disables Nagle's algorithm through a typed option.
    pub fn set_nodelay(&self, enabled: bool) -> io::Result<()> {
        self.inner.socket.set_nodelay(enabled)
    }
}

/// A TCP listener with cancellation-safe accept operations.
pub struct TcpListener {
    socket: StdTcpListener,
    accepting: AtomicBool,
    context: ResourceContext,
}

impl TcpListener {
    /// Binds a nonblocking listener without performing name resolution.
    pub fn bind(address: SocketAddr, context: ResourceContext) -> io::Result<Self> {
        Self::from_std(StdTcpListener::bind(address)?, context)
    }

    /// Adopts a standard listener and enables nonblocking mode.
    pub fn from_std(socket: StdTcpListener, context: ResourceContext) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            accepting: AtomicBool::new(false),
            context,
        })
    }

    /// Returns the bound address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Accepts one connection. Dropping the future drops its one-shot registration.
    pub async fn accept(
        &self,
        deadline: Option<Instant>,
    ) -> Result<(TcpStream, SocketAddr), ResourceError> {
        let _guard = DirectionGuard::acquire(&self.accepting)?;
        if self.context.uses_completion_backend() {
            let descriptor = self
                .context
                .completion_accept(&self.socket, deadline)
                .await?;
            let socket = StdTcpStream::from(descriptor);
            let address = socket.peer_addr().map_err(ResourceError::Io)?;
            return TcpStream::from_socket(socket, self.context.clone())
                .map(|stream| (stream, address))
                .map_err(ResourceError::Io);
        }
        loop {
            self.context.ensure_accepting()?;
            match self.socket.accept() {
                Ok((socket, address)) => {
                    return TcpStream::from_socket(socket, self.context.clone())
                        .map(|stream| (stream, address))
                        .map_err(ResourceError::Io);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.context
                        .ready_until(&self.socket, Interest::Readable, deadline)
                        .await?;
                }
                Err(error) => return Err(ResourceError::Io(error)),
            }
        }
    }
}

/// A nonblocking UDP socket. One receive and one send may run concurrently.
pub struct UdpSocket {
    socket: std::net::UdpSocket,
    receiving: AtomicBool,
    sending: AtomicBool,
    context: ResourceContext,
}

impl UdpSocket {
    /// Binds a nonblocking datagram socket without performing name resolution.
    pub fn bind(address: SocketAddr, context: ResourceContext) -> io::Result<Self> {
        Self::from_std(std::net::UdpSocket::bind(address)?, context)
    }

    /// Adopts a standard datagram socket and enables nonblocking mode.
    pub fn from_std(socket: std::net::UdpSocket, context: ResourceContext) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            receiving: AtomicBool::new(false),
            sending: AtomicBool::new(false),
            context,
        })
    }

    /// Returns the bound address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Receives one complete datagram, truncating only as the OS specifies.
    pub async fn recv_from(
        &self,
        buffer: &mut [u8],
        deadline: Option<Instant>,
    ) -> Result<(usize, SocketAddr), ResourceError> {
        let _guard = DirectionGuard::acquire(&self.receiving)?;
        loop {
            self.context.ensure_accepting()?;
            match self.socket.recv_from(buffer) {
                Ok(result) => return Ok(result),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.context
                        .ready_until(&self.socket, Interest::Readable, deadline)
                        .await?;
                }
                Err(error) => return Err(ResourceError::Io(error)),
            }
        }
    }

    /// Sends one datagram; a short successful result is returned unchanged.
    pub async fn send_to(
        &self,
        buffer: &[u8],
        target: SocketAddr,
        deadline: Option<Instant>,
    ) -> Result<usize, ResourceError> {
        let _guard = DirectionGuard::acquire(&self.sending)?;
        loop {
            self.context.ensure_accepting()?;
            match self.socket.send_to(buffer, target) {
                Ok(length) => return Ok(length),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.context
                        .ready_until(&self.socket, Interest::Writable, deadline)
                        .await?;
                }
                Err(error) => return Err(ResourceError::Io(error)),
            }
        }
    }
}

#[cfg(unix)]
stream_api!(
    UnixStream,
    UnixReadHalf,
    UnixWriteHalf,
    std::os::unix::net::UnixStream
);

#[cfg(unix)]
impl UnixStream {
    /// Connects to a local path and exposes the socket in nonblocking mode.
    pub fn connect(path: impl AsRef<Path>, context: ResourceContext) -> io::Result<Self> {
        Self::from_socket(std::os::unix::net::UnixStream::connect(path)?, context)
    }

    /// Adopts a standard Unix stream and enables nonblocking mode.
    pub fn from_std(
        socket: std::os::unix::net::UnixStream,
        context: ResourceContext,
    ) -> io::Result<Self> {
        Self::from_socket(socket, context)
    }
}

/// A nonblocking Unix-domain listener.
#[cfg(unix)]
pub struct UnixListener {
    socket: std::os::unix::net::UnixListener,
    owned_path: Option<PathBuf>,
    accepting: AtomicBool,
    context: ResourceContext,
}

#[cfg(unix)]
impl UnixListener {
    /// Binds a local socket path which is removed when this listener is dropped.
    pub fn bind(path: impl AsRef<Path>, context: ResourceContext) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let socket = std::os::unix::net::UnixListener::bind(&path)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            owned_path: Some(path),
            accepting: AtomicBool::new(false),
            context,
        })
    }

    /// Adopts a standard listener and enables nonblocking mode.
    pub fn from_std(
        socket: std::os::unix::net::UnixListener,
        context: ResourceContext,
    ) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            owned_path: None,
            accepting: AtomicBool::new(false),
            context,
        })
    }

    /// Accepts one connection without retaining readiness after cancellation.
    pub async fn accept(&self, deadline: Option<Instant>) -> Result<UnixStream, ResourceError> {
        let _guard = DirectionGuard::acquire(&self.accepting)?;
        loop {
            self.context.ensure_accepting()?;
            match self.socket.accept() {
                Ok((socket, _)) => {
                    return UnixStream::from_socket(socket, self.context.clone())
                        .map_err(ResourceError::Io);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.context
                        .ready_until(&self.socket, Interest::Readable, deadline)
                        .await?;
                }
                Err(error) => return Err(ResourceError::Io(error)),
            }
        }
    }
}

#[cfg(unix)]
impl Drop for UnixListener {
    fn drop(&mut self) {
        if let Some(path) = self.owned_path.take() {
            let _ = std::fs::remove_file(path);
        }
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

fn completed_length(completion: &Completion) -> Result<usize, ResourceError> {
    match completion.result {
        CompletionResult::Completed(length) => Ok(length as usize),
        CompletionResult::Failed(result) => {
            let errno = result
                .checked_neg()
                .ok_or_else(|| io::Error::other("completion result overflow"))?;
            Err(ResourceError::Io(io::Error::from_raw_os_error(errno)))
        }
        CompletionResult::Cancelled => Err(ResourceError::Completion(CompletionIoError::Cancelled)),
        CompletionResult::Overflow => Err(ResourceError::Io(io::Error::other(
            "completion result capacity overflow",
        ))),
    }
}

fn rejected_file_read(
    error: CompletionIoError,
    file: Arc<SharedFile>,
    offset: u64,
) -> ResourceError {
    match error {
        CompletionIoError::Full(Submission::Read { buffer, .. }) => ResourceError::Submission {
            kind: SubmitErrorKind::Full,
            operation: Box::new(Operation::ReadFileAt {
                file,
                buffer,
                offset,
            }),
        },
        CompletionIoError::Closed(Submission::Read { buffer, .. }) => ResourceError::Submission {
            kind: SubmitErrorKind::Closed,
            operation: Box::new(Operation::ReadFileAt {
                file,
                buffer,
                offset,
            }),
        },
        error => ResourceError::Completion(error),
    }
}

fn rejected_file_write(
    error: CompletionIoError,
    file: Arc<SharedFile>,
    offset: u64,
) -> ResourceError {
    match error {
        CompletionIoError::Full(Submission::Write { buffer, .. }) => ResourceError::Submission {
            kind: SubmitErrorKind::Full,
            operation: Box::new(Operation::WriteFileAt {
                file,
                data: buffer,
                offset,
            }),
        },
        CompletionIoError::Closed(Submission::Write { buffer, .. }) => ResourceError::Submission {
            kind: SubmitErrorKind::Closed,
            operation: Box::new(Operation::WriteFileAt {
                file,
                data: buffer,
                offset,
            }),
        },
        error => ResourceError::Completion(error),
    }
}

fn errno_error(error: Errno) -> io::Error {
    io::Error::from_raw_os_error(error.raw_os_error())
}

#[cfg(test)]
mod completion_direction_tests {
    use super::*;

    #[test]
    fn timed_out_direction_stays_owned_until_terminal_callback() {
        let direction = Arc::new(AtomicBool::new(false));
        let guard =
            DirectionGuard::acquire_shared(&direction).expect("first operation acquires direction");
        let terminal = guard.defer_until_terminal().into_terminal_callback();

        assert!(matches!(
            DirectionGuard::acquire_shared(&direction),
            Err(ResourceError::ConcurrentOperation)
        ));
        terminal();
        assert!(DirectionGuard::acquire_shared(&direction).is_ok());
    }
}

#[cfg(test)]
mod completion_file_teaching_tests {
    use super::*;
    use crate::io_driver::{OperationExecutor, StandardOperationExecutor};

    fn executable_file() -> Arc<SharedFile> {
        let output = StandardOperationExecutor
            .execute(Operation::OpenFile {
                path: std::env::current_exe().unwrap(),
                options: FileOpenOptions::read_only(),
            })
            .unwrap();
        let OperationOutput::OpenedFile(file) = output else {
            panic!("open must return an owned file");
        };
        file
    }

    #[test]
    fn full_read_restores_original_file_buffer_and_offset() {
        let file = executable_file();
        let buffer = vec![7; 8];
        let allocation = buffer.as_ptr();
        let error = rejected_file_read(
            CompletionIoError::Full(Submission::Read {
                descriptor: rustix::io::dup(file.file()).unwrap(),
                buffer,
                offset: 19,
            }),
            Arc::clone(&file),
            19,
        );
        assert!(matches!(
            &error,
            ResourceError::Submission {
                kind: SubmitErrorKind::Full,
                ..
            }
        ));
        let Some(Operation::ReadFileAt {
            file: returned,
            buffer,
            offset,
        }) = error.into_rejected_operation()
        else {
            panic!("read ownership lost")
        };
        assert!(Arc::ptr_eq(&file, &returned));
        assert_eq!(buffer.as_ptr(), allocation);
        assert_eq!(buffer, vec![7; 8]);
        assert_eq!(offset, 19);
    }

    #[test]
    fn closed_write_restores_original_file_data_and_offset() {
        let file = executable_file();
        let data = b"owned".to_vec();
        let allocation = data.as_ptr();
        let error = rejected_file_write(
            CompletionIoError::Closed(Submission::Write {
                descriptor: rustix::io::dup(file.file()).unwrap(),
                buffer: data,
                offset: 23,
            }),
            Arc::clone(&file),
            23,
        );
        assert!(matches!(
            &error,
            ResourceError::Submission {
                kind: SubmitErrorKind::Closed,
                ..
            }
        ));
        let Some(Operation::WriteFileAt {
            file: returned,
            data,
            offset,
        }) = error.into_rejected_operation()
        else {
            panic!("write ownership lost")
        };
        assert!(Arc::ptr_eq(&file, &returned));
        assert_eq!(data.as_ptr(), allocation);
        assert_eq!(data, b"owned");
        assert_eq!(offset, 23);
    }
}
