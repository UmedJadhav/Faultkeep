//! Owned child-process lifecycle contracts for the node agent.

use std::{
    collections::VecDeque,
    ffi::OsString,
    fmt,
    future::poll_fn,
    io,
    num::{NonZeroU32, NonZeroUsize},
    path::PathBuf,
    sync::{Arc, Condvar, Mutex},
    task::Poll,
};

/// A process identifier suitable for diagnostics, but not for signalling.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ProcessId(NonZeroU32);

impl ProcessId {
    /// Returns the operating-system process identifier.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

/// The set of processes affected by termination.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum ProcessScope {
    /// Signal only the directly spawned process.
    Leader,
    /// Signal the dedicated process group created for the child.
    #[default]
    ProcessGroup,
}

/// An explicitly unprivileged identity for a child process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChildIdentity {
    /// User identifier.
    pub uid: u32,
    /// Primary group identifier.
    pub gid: u32,
}

impl ChildIdentity {
    /// Constructs a non-root identity.
    ///
    /// # Errors
    ///
    /// Returns [`SpawnError::PrivilegedIdentity`] when either identifier is
    /// zero.
    pub fn new(uid: u32, gid: u32) -> Result<Self, SpawnError> {
        if uid == 0 || gid == 0 {
            return Err(SpawnError::PrivilegedIdentity);
        }
        Ok(Self { uid, gid })
    }
}

/// Complete inputs for starting one child process.
#[derive(Clone, Debug)]
pub struct SpawnSpec {
    /// Executable path.
    pub executable: PathBuf,
    /// Argument vector excluding argument zero.
    pub arguments: Vec<OsString>,
    /// Optional working directory.
    pub current_dir: Option<PathBuf>,
    /// Explicit environment entries.
    pub environment: Vec<(OsString, OsString)>,
    /// Whether to remove the inherited environment before applying entries.
    pub clear_environment: bool,
    /// Child identity. Root callers must provide a non-root identity.
    pub identity: Option<ChildIdentity>,
    /// Maximum retained bytes per output stream.
    pub output_capacity: NonZeroUsize,
    /// Termination scope.
    pub scope: ProcessScope,
}

impl SpawnSpec {
    /// Creates a specification with bounded 64 KiB stream capture.
    #[must_use]
    pub fn new(executable: impl Into<PathBuf>) -> Self {
        Self {
            executable: executable.into(),
            arguments: Vec::new(),
            current_dir: None,
            environment: Vec::new(),
            clear_environment: false,
            identity: None,
            output_capacity: NonZeroUsize::new(64 * 1024)
                .expect("the default capture capacity is non-zero"),
            scope: ProcessScope::ProcessGroup,
        }
    }
}

/// Stable classification for a failed spawn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SpawnFailureKind {
    /// The operating system rejected or could not complete the operation.
    OperatingSystem(io::ErrorKind),
    /// The requested child identity was privileged.
    PrivilegedIdentity,
    /// The operating system returned an invalid process identifier.
    InvalidProcessId,
    /// Supervisor admission was closed.
    AdmissionClosed,
}

/// Error returned while admitting or starting a process.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SpawnError {
    /// The operating system rejected or could not complete an operation.
    Io {
        /// Operation that failed.
        operation: &'static str,
        /// Stable I/O error category.
        kind: io::ErrorKind,
    },
    /// Root execution is not accepted by the development spawner.
    PrivilegedIdentity,
    /// The operating system returned an invalid process identifier.
    InvalidProcessId,
    /// Shutdown has closed process admission.
    AdmissionClosed,
}

impl SpawnError {
    /// Converts the error into the corresponding lifecycle classification.
    #[must_use]
    pub const fn exit_cause(&self) -> ExitCause {
        let kind = match self {
            Self::Io { kind, .. } => SpawnFailureKind::OperatingSystem(*kind),
            Self::PrivilegedIdentity => SpawnFailureKind::PrivilegedIdentity,
            Self::InvalidProcessId => SpawnFailureKind::InvalidProcessId,
            Self::AdmissionClosed => SpawnFailureKind::AdmissionClosed,
        };
        ExitCause::SpawnFailure(kind)
    }
}

impl fmt::Display for SpawnError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { operation, kind } => write!(formatter, "{operation} failed: {kind}"),
            Self::PrivilegedIdentity => formatter.write_str("child identity must be non-root"),
            Self::InvalidProcessId => {
                formatter.write_str("operating system returned an invalid PID")
            }
            Self::AdmissionClosed => formatter.write_str("process admission is closed"),
        }
    }
}

impl std::error::Error for SpawnError {}

/// Why a process lifecycle ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ExitCause {
    /// Normal exit with a status code.
    Code(i32),
    /// Termination by an operating-system signal.
    Signal(i32),
    /// Process creation failed before a child existed.
    SpawnFailure(SpawnFailureKind),
    /// Readiness was not reached before its external deadline.
    ReadinessTimeout,
    /// The platform did not expose a more precise classification.
    Unknown,
}

/// Lifecycle state observed by the owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum LifecycleState {
    /// Child is running normally.
    Running,
    /// Graceful termination was requested.
    Terminating,
    /// Graceful termination expired and forceful termination was requested.
    Killing,
    /// The child was reaped.
    Exited,
}

/// Process identity mechanism selected by the platform.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum IdentityMechanism {
    /// A Linux pidfd pins the leader's identity.
    PidFd,
    /// The owned, unreaped child reserves the PID while signals are sent.
    OwnedChild,
}

/// Bounded captured bytes and their truncation count.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapturedOutput {
    /// Most recent bytes, up to the configured capacity.
    pub bytes: Vec<u8>,
    /// Number of older bytes discarded to enforce the capacity.
    pub dropped_bytes: u64,
}

impl CapturedOutput {
    /// Runs the bounded capture algorithm on supplied chunks.
    ///
    /// Provisional entry point superseded by live output readers.
    #[must_use]
    pub fn capture_chunks(capacity: NonZeroUsize, chunks: &[&[u8]]) -> Self {
        let buffer = BoundedBuffer::new(capacity);
        for chunk in chunks {
            buffer.push(chunk);
        }
        buffer.snapshot()
    }
}

/// Final, immutable lifecycle record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExitReport {
    /// Classified outcome.
    pub cause: ExitCause,
    /// Captured standard output.
    pub stdout: CapturedOutput,
    /// Captured standard error.
    pub stderr: CapturedOutput,
}

/// Awaitable view of a process's exactly-once reap result.
#[derive(Clone, Debug)]
pub struct ExitMonitor {
    shared: Arc<Shared>,
}

impl ExitMonitor {
    /// Waits without blocking the executor thread.
    pub async fn wait(&self) -> ExitReport {
        poll_fn(|context| {
            let mut state = lock(&self.shared.state);
            if let Some(report) = &state.report {
                return Poll::Ready(report.clone());
            }
            if !state
                .wakers
                .iter()
                .any(|waker| waker.will_wake(context.waker()))
            {
                state.wakers.push(context.waker().clone());
            }
            Poll::Pending
        })
        .await
    }

    /// Waits on the calling thread.
    #[must_use]
    pub fn wait_blocking(&self) -> ExitReport {
        let mut state = lock(&self.shared.state);
        loop {
            if let Some(report) = &state.report {
                return report.clone();
            }
            state = wait(&self.shared.changed, state);
        }
    }

    /// Returns the report when the child has already been reaped.
    #[must_use]
    pub fn try_wait(&self) -> Option<ExitReport> {
        lock(&self.shared.state).report.clone()
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub fn state(&self) -> LifecycleState {
        lock(&self.shared.state).lifecycle
    }

    /// Returns a point-in-time snapshot of bounded standard output.
    #[must_use]
    pub fn stdout(&self) -> CapturedOutput {
        self.shared.stdout.snapshot()
    }

    /// Returns a point-in-time snapshot of bounded standard error.
    #[must_use]
    pub fn stderr(&self) -> CapturedOutput {
        self.shared.stderr.snapshot()
    }
}

#[derive(Debug)]
struct Shared {
    state: Mutex<ProcessState>,
    changed: Condvar,
    stdout: BoundedBuffer,
    stderr: BoundedBuffer,
}

#[derive(Debug)]
struct ProcessState {
    lifecycle: LifecycleState,
    report: Option<ExitReport>,
    wakers: Vec<std::task::Waker>,
}

#[derive(Debug)]
struct BoundedBuffer {
    bytes: Mutex<VecDeque<u8>>,
    capacity: usize,
    dropped: Mutex<u64>,
}

impl BoundedBuffer {
    fn new(capacity: NonZeroUsize) -> Self {
        Self {
            bytes: Mutex::new(VecDeque::with_capacity(capacity.get())),
            capacity: capacity.get(),
            dropped: Mutex::new(0),
        }
    }

    fn push(&self, input: &[u8]) {
        let mut bytes = lock(&self.bytes);
        let discard = bytes
            .len()
            .saturating_add(input.len())
            .saturating_sub(self.capacity);
        let from_existing = discard.min(bytes.len());
        bytes.drain(..from_existing);
        let from_input = discard.saturating_sub(from_existing).min(input.len());
        bytes.extend(&input[from_input..]);
        drop(bytes);
        let discarded = u64::try_from(discard).unwrap_or(u64::MAX);
        let mut dropped = lock(&self.dropped);
        *dropped = dropped.saturating_add(discarded);
    }

    fn snapshot(&self) -> CapturedOutput {
        CapturedOutput {
            bytes: lock(&self.bytes).iter().copied().collect(),
            dropped_bytes: *lock(&self.dropped),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn wait<'a, T>(
    condvar: &Condvar,
    guard: std::sync::MutexGuard<'a, T>,
) -> std::sync::MutexGuard<'a, T> {
    condvar
        .wait(guard)
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod monitor_tests {
    use super::*;
    use std::future::Future;

    #[derive(Default)]
    struct TestWake(std::sync::atomic::AtomicUsize);
    impl std::task::Wake for TestWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    #[test]
    fn monitor_exposes_pending_state_and_replays_one_immutable_report() {
        let capacity = NonZeroUsize::new(4).expect("capacity");
        let shared = Arc::new(Shared {
            state: Mutex::new(ProcessState {
                lifecycle: LifecycleState::Running,
                report: None,
                wakers: Vec::new(),
            }),
            changed: Condvar::new(),
            stdout: BoundedBuffer::new(capacity),
            stderr: BoundedBuffer::new(capacity),
        });
        let monitor = ExitMonitor {
            shared: Arc::clone(&shared),
        };
        assert_eq!(monitor.try_wait(), None);
        assert_eq!(monitor.state(), LifecycleState::Running);
        shared.stdout.push(b"abcdef");
        assert_eq!(monitor.stdout().bytes, b"cdef");
        assert!(monitor.stderr().bytes.is_empty());
        let mut future = std::pin::pin!(monitor.wait());
        let wake = Arc::new(TestWake::default());
        let waker = std::task::Waker::from(Arc::clone(&wake));
        let mut context = std::task::Context::from_waker(&waker);
        assert!(future.as_mut().poll(&mut context).is_pending());
        assert!(future.as_mut().poll(&mut context).is_pending());
        assert_eq!(lock(&shared.state).wakers.len(), 1);
        let report = ExitReport {
            cause: ExitCause::Code(0),
            stdout: monitor.stdout(),
            stderr: monitor.stderr(),
        };
        // Simulate the later reaper's publication, not a real process exit.
        let waiter = monitor.clone();
        let thread = std::thread::spawn(move || waiter.wait_blocking());
        {
            let mut state = lock(&shared.state);
            state.report = Some(report.clone());
            state.lifecycle = LifecycleState::Exited;
        }
        shared.changed.notify_all();
        for waker in std::mem::take(&mut lock(&shared.state).wakers) {
            waker.wake();
        }
        assert_eq!(wake.0.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(thread.join().expect("waiter"), report);
        assert_eq!(
            future.as_mut().poll(&mut context),
            Poll::Ready(report.clone())
        );
        assert_eq!(monitor.try_wait(), Some(report.clone()));
        assert_eq!(monitor.wait_blocking(), report);
        assert_eq!(monitor.state(), LifecycleState::Exited);
    }
}
