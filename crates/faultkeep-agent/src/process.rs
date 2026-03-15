//! Owned child-process lifecycle management for the node agent.
//!
//! A numeric process identifier is exposed for diagnostics only. Signalling is
//! available exclusively through [`TerminationHandle`], which retains the
//! live child ownership used to prevent PID-reuse races.

use std::{
    collections::VecDeque,
    ffi::OsString,
    fmt,
    future::poll_fn,
    io::{self, Read},
    num::{NonZeroU32, NonZeroUsize},
    path::PathBuf,
    process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio},
    sync::{Arc, Condvar, Mutex},
    task::Poll,
    thread,
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};

#[cfg(unix)]
use rustix::process::{Pid, Signal, kill_process, kill_process_group};

#[cfg(target_os = "linux")]
use rustix::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
#[cfg(target_os = "linux")]
use rustix::process::{WaitId, WaitIdOptions, waitid};
#[cfg(target_os = "linux")]
use std::os::fd::AsFd;
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;

const REAPER_POLL_INTERVAL: Duration = Duration::from_millis(5);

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
    fn io(operation: &'static str, error: &io::Error) -> Self {
        Self::Io {
            operation,
            kind: error.kind(),
        }
    }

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

/// Capability-bearing handle for graceful or forceful termination.
#[derive(Clone, Debug)]
pub struct TerminationHandle {
    shared: Arc<Shared>,
}

impl TerminationHandle {
    /// Returns the platform identity mechanism.
    #[must_use]
    pub fn identity_mechanism(&self) -> IdentityMechanism {
        lock(&self.shared.state).identity.mechanism()
    }

    /// Requests graceful termination, escalates at `deadline`, and waits for a
    /// final reap record.
    #[must_use]
    pub fn terminate(&self, deadline: Instant) -> ExitReport {
        self.terminate_inner(deadline, false)
    }

    /// Terminates a process whose readiness deadline expired.
    #[must_use]
    pub fn terminate_for_readiness_timeout(&self, deadline: Instant) -> ExitReport {
        self.terminate_inner(deadline, true)
    }

    fn terminate_inner(&self, deadline: Instant, readiness_timeout: bool) -> ExitReport {
        if let Some(report) = self.shared.monitor().try_wait() {
            return report;
        }

        {
            let mut state = lock(&self.shared.state);
            if readiness_timeout {
                state.cause_override = Some(ExitCause::ReadinessTimeout);
            }
            if state.lifecycle == LifecycleState::Running {
                state.lifecycle = LifecycleState::Terminating;
                signal_locked(&mut state, self.shared.scope, SignalKind::Terminate);
            }
        }

        if let Some(report) = self.shared.wait_until(deadline) {
            return report;
        }

        {
            let mut state = lock(&self.shared.state);
            if state.report.is_none() {
                state.lifecycle = LifecycleState::Killing;
                signal_locked(&mut state, self.shared.scope, SignalKind::Kill);
            }
        }
        self.shared.monitor().wait_blocking()
    }
}

/// Owned result of a successful spawn.
#[derive(Debug)]
pub struct SpawnedPlugin {
    /// Diagnostic process identifier.
    pub pid: ProcessId,
    /// Monotonic start timestamp.
    pub started_at: Instant,
    /// Exactly-once exit monitor.
    pub exit: ExitMonitor,
    /// Capability-bearing termination control.
    pub termination: TerminationHandle,
}

impl SpawnedPlugin {
    /// Suspends the owned process scope while retaining PID-reuse-safe control.
    ///
    /// # Errors
    ///
    /// Returns an error when the process already exited or the operating
    /// system rejects suspension.
    pub fn suspend(&self) -> Result<(), SpawnError> {
        control_process(&self.termination.shared, ControlSignal::Suspend)?;
        #[cfg(target_os = "linux")]
        self.wait_until_suspended(Instant::now() + Duration::from_secs(5), false)?;
        Ok(())
    }

    /// Resumes the owned process scope after resource placement.
    ///
    /// # Errors
    ///
    /// Returns an error when the process already exited or the operating
    /// system rejects resumption.
    pub fn resume(&self) -> Result<(), SpawnError> {
        control_process(&self.termination.shared, ControlSignal::Resume)
    }

    #[cfg(target_os = "linux")]
    fn wait_until_suspended(
        &self,
        deadline: Instant,
        preserve_status: bool,
    ) -> Result<(), SpawnError> {
        loop {
            let stopped = {
                let state = lock(&self.termination.shared.state);
                let child = state.child.as_ref().ok_or(SpawnError::Io {
                    operation: "wait for launcher stop",
                    kind: io::ErrorKind::NotFound,
                })?;
                let wait_id = match &state.identity {
                    ProcessIdentity::PidFd(pidfd) => WaitId::PidFd(pidfd.as_fd()),
                    ProcessIdentity::OwnedChild => WaitId::Pid(Pid::from_child(child)),
                };
                let mut options = WaitIdOptions::STOPPED | WaitIdOptions::NOHANG;
                if preserve_status {
                    options |= WaitIdOptions::NOWAIT;
                }
                waitid(wait_id, options)
                    .map_err(|error| SpawnError::Io {
                        operation: "wait for launcher stop",
                        kind: io::Error::from(error).kind(),
                    })?
                    .is_some_and(|status| status.stopped())
            };
            if stopped {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(SpawnError::Io {
                    operation: "wait for launcher stop",
                    kind: io::ErrorKind::TimedOut,
                });
            }
            thread::sleep(REAPER_POLL_INTERVAL);
        }
    }
}

/// Abstraction over process creation.
#[allow(async_fn_in_trait)]
pub trait ProcessSpawner: Send + Sync {
    /// Starts one process.
    ///
    /// # Errors
    ///
    /// Returns an error when validation or operating-system process creation
    /// fails.
    async fn spawn(&self, spec: SpawnSpec) -> Result<SpawnedPlugin, SpawnError>;
}

/// Development spawner backed by [`std::process::Command`].
#[derive(Clone, Copy, Debug, Default)]
pub struct StdProcessSpawner;

impl ProcessSpawner for StdProcessSpawner {
    async fn spawn(&self, spec: SpawnSpec) -> Result<SpawnedPlugin, SpawnError> {
        spawn_owned(spec, false)
    }
}

/// Starts an internally selected launcher under the agent's current identity.
///
/// The caller must supply a fixed, policy-validated launcher path. This is
/// crate-private so ordinary workloads cannot bypass identity validation.
pub(crate) fn spawn_trusted_launcher(spec: SpawnSpec) -> Result<SpawnedPlugin, SpawnError> {
    if spec.identity.is_some() {
        return Err(SpawnError::PrivilegedIdentity);
    }
    let spawned = spawn_owned(spec, true)?;
    #[cfg(target_os = "linux")]
    if let Err(error) = spawned.wait_until_suspended(Instant::now() + Duration::from_secs(5), true)
    {
        let _ = spawned.termination.terminate(Instant::now());
        return Err(error);
    }
    Ok(spawned)
}

/// Supervisor that closes admission before bounded-parallel shutdown.
#[derive(Debug)]
pub struct ProcessSupervisor<S: ProcessSpawner> {
    spawner: S,
    admission: Arc<(Mutex<Admission>, Condvar)>,
    shutdown_parallelism: NonZeroUsize,
}

impl<S> ProcessSupervisor<S>
where
    S: ProcessSpawner,
{
    /// Creates an accepting supervisor.
    #[must_use]
    pub fn new(spawner: S, shutdown_parallelism: NonZeroUsize) -> Self {
        Self {
            spawner,
            admission: Arc::new((Mutex::new(Admission::default()), Condvar::new())),
            shutdown_parallelism,
        }
    }

    /// Starts and registers a process unless shutdown has begun.
    ///
    /// # Errors
    ///
    /// Returns [`SpawnError::AdmissionClosed`] after shutdown begins, or the
    /// underlying spawn error.
    pub async fn launch(&self, spec: SpawnSpec) -> Result<SpawnedPlugin, SpawnError> {
        {
            let (state, _) = &*self.admission;
            let mut state = lock(state);
            if !state.accepting {
                return Err(SpawnError::AdmissionClosed);
            }
            state.in_flight = state.in_flight.saturating_add(1);
        }

        let spawned = self.spawner.spawn(spec).await;
        let (state, changed) = &*self.admission;
        let mut state = lock(state);
        state.in_flight = state.in_flight.saturating_sub(1);
        let accepted = state.accepting;
        if accepted && let Ok(plugin) = &spawned {
            state.processes.push(plugin.termination.clone());
        }
        changed.notify_all();
        drop(state);

        if !accepted && let Ok(plugin) = &spawned {
            let _ = plugin.termination.terminate(Instant::now());
            return Err(SpawnError::AdmissionClosed);
        }
        spawned
    }

    /// Rejects new launches, waits for racing launches to resolve, terminates
    /// registered processes with bounded parallelism, and reaps every child.
    #[must_use]
    pub fn shutdown(&self, deadline: Instant) -> SupervisorShutdownReport {
        let processes = {
            let (state, changed) = &*self.admission;
            let mut state = lock(state);
            state.accepting = false;
            while state.in_flight != 0 {
                state = wait(changed, state);
            }
            std::mem::take(&mut state.processes)
        };

        if processes.is_empty() {
            return SupervisorShutdownReport { exits: Vec::new() };
        }

        let process_count = processes.len();
        let queue = Arc::new(Mutex::new(
            processes.into_iter().enumerate().collect::<VecDeque<_>>(),
        ));
        let reports = Arc::new(Mutex::new(vec![None; process_count]));
        let workers = self.shutdown_parallelism.get().min(process_count);
        thread::scope(|scope| {
            for _ in 0..workers {
                let queue = Arc::clone(&queue);
                let reports = Arc::clone(&reports);
                scope.spawn(move || {
                    loop {
                        let Some((index, process)) = lock(&queue).pop_front() else {
                            break;
                        };
                        let report = process.terminate(deadline);
                        lock(&reports)[index] = Some(report);
                    }
                });
            }
        });

        let exits = lock(&reports).iter_mut().filter_map(Option::take).collect();
        SupervisorShutdownReport { exits }
    }
}

impl<S: ProcessSpawner> Drop for ProcessSupervisor<S> {
    fn drop(&mut self) {
        let (state, _) = &*self.admission;
        let processes = {
            let mut state = lock(state);
            state.accepting = false;
            std::mem::take(&mut state.processes)
        };
        for process in processes {
            let mut state = lock(&process.shared.state);
            if state.report.is_none() {
                state.lifecycle = LifecycleState::Killing;
                signal_locked(&mut state, process.shared.scope, SignalKind::Kill);
            }
        }
    }
}

/// Results from a completed supervisor shutdown.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SupervisorShutdownReport {
    /// Exit reports in launch-registration order.
    pub exits: Vec<ExitReport>,
}

#[derive(Debug)]
struct Shared {
    state: Mutex<ProcessState>,
    changed: Condvar,
    stdout: BoundedBuffer,
    stderr: BoundedBuffer,
    scope: ProcessScope,
}

impl Shared {
    fn monitor(self: &Arc<Self>) -> ExitMonitor {
        ExitMonitor {
            shared: Arc::clone(self),
        }
    }

    fn wait_until(&self, deadline: Instant) -> Option<ExitReport> {
        let mut state = lock(&self.state);
        loop {
            if let Some(report) = &state.report {
                return Some(report.clone());
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (next, result) = self
                .changed
                .wait_timeout(state, deadline.saturating_duration_since(now))
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
            if result.timed_out() && state.report.is_none() {
                return None;
            }
        }
    }
}

#[derive(Debug)]
struct ProcessState {
    child: Option<Child>,
    identity: ProcessIdentity,
    lifecycle: LifecycleState,
    cause_override: Option<ExitCause>,
    report: Option<ExitReport>,
    wakers: Vec<std::task::Waker>,
}

#[derive(Debug)]
enum ProcessIdentity {
    #[cfg(target_os = "linux")]
    PidFd(OwnedFd),
    OwnedChild,
}

impl ProcessIdentity {
    const fn mechanism(&self) -> IdentityMechanism {
        match self {
            #[cfg(target_os = "linux")]
            Self::PidFd(_) => IdentityMechanism::PidFd,
            Self::OwnedChild => IdentityMechanism::OwnedChild,
        }
    }
}

#[derive(Debug)]
struct Admission {
    accepting: bool,
    in_flight: usize,
    processes: Vec<TerminationHandle>,
}

impl Default for Admission {
    fn default() -> Self {
        Self {
            accepting: true,
            in_flight: 0,
            processes: Vec::new(),
        }
    }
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

#[derive(Clone, Copy)]
enum SignalKind {
    Terminate,
    Kill,
}

#[derive(Clone, Copy)]
enum ControlSignal {
    Suspend,
    Resume,
}

fn control_process(shared: &Shared, control: ControlSignal) -> Result<(), SpawnError> {
    let mut state = lock(&shared.state);
    let child = state.child.as_mut().ok_or(SpawnError::Io {
        operation: "control process",
        kind: io::ErrorKind::NotFound,
    })?;
    match child.try_wait() {
        Ok(None) => {}
        Ok(Some(_)) => {
            return Err(SpawnError::Io {
                operation: "control process",
                kind: io::ErrorKind::NotFound,
            });
        }
        Err(error) => return Err(SpawnError::io("inspect process", &error)),
    }

    #[cfg(unix)]
    {
        let pid = Pid::from_child(child);
        let signal = match control {
            ControlSignal::Suspend => Signal::STOP,
            ControlSignal::Resume => Signal::CONT,
        };
        let result = match shared.scope {
            ProcessScope::Leader => signal_leader(&state.identity, pid, signal),
            ProcessScope::ProcessGroup => kill_process_group(pid, signal),
        };
        result.map_err(|error| SpawnError::Io {
            operation: "control process",
            kind: io::Error::from(error).kind(),
        })
    }

    #[cfg(not(unix))]
    {
        let _ = control;
        Err(SpawnError::Io {
            operation: "control process",
            kind: io::ErrorKind::Unsupported,
        })
    }
}

fn spawn_owned(
    spec: SpawnSpec,
    trusted_current_identity: bool,
) -> Result<SpawnedPlugin, SpawnError> {
    if !trusted_current_identity {
        validate_identity(spec.identity)?;
    }
    let started_at = Instant::now();
    let mut command = Command::new(&spec.executable);
    command.args(&spec.arguments);
    if let Some(current_dir) = &spec.current_dir {
        command.current_dir(current_dir);
    }
    if spec.clear_environment {
        command.env_clear();
    }
    command.envs(spec.environment.iter().map(|(key, value)| (key, value)));
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_unix_command(&mut command, spec.identity, spec.scope);

    let mut child = command
        .spawn()
        .map_err(|error| SpawnError::io("spawn", &error))?;
    let pid = NonZeroU32::new(child.id())
        .map(ProcessId)
        .ok_or(SpawnError::InvalidProcessId)?;
    let stdout = child.stdout.take().ok_or(SpawnError::Io {
        operation: "capture stdout",
        kind: io::ErrorKind::Other,
    })?;
    let stderr = child.stderr.take().ok_or(SpawnError::Io {
        operation: "capture stderr",
        kind: io::ErrorKind::Other,
    })?;
    let identity = process_identity(&child);
    let shared = Arc::new(Shared {
        state: Mutex::new(ProcessState {
            child: Some(child),
            identity,
            lifecycle: LifecycleState::Running,
            cause_override: None,
            report: None,
            wakers: Vec::new(),
        }),
        changed: Condvar::new(),
        stdout: BoundedBuffer::new(spec.output_capacity),
        stderr: BoundedBuffer::new(spec.output_capacity),
        scope: spec.scope,
    });

    start_reaper(&shared, stdout, stderr);
    Ok(SpawnedPlugin {
        pid,
        started_at,
        exit: shared.monitor(),
        termination: TerminationHandle { shared },
    })
}

#[cfg(unix)]
fn validate_identity(identity: Option<ChildIdentity>) -> Result<(), SpawnError> {
    if identity.is_some_and(|identity| identity.uid == 0 || identity.gid == 0) {
        return Err(SpawnError::PrivilegedIdentity);
    }
    if identity.is_none()
        && (rustix::process::geteuid().is_root() || rustix::process::getegid().is_root())
    {
        return Err(SpawnError::PrivilegedIdentity);
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_identity(identity: Option<ChildIdentity>) -> Result<(), SpawnError> {
    if identity.is_some_and(|identity| identity.uid == 0 || identity.gid == 0) {
        Err(SpawnError::PrivilegedIdentity)
    } else {
        Ok(())
    }
}

#[cfg(unix)]
fn configure_unix_command(
    command: &mut Command,
    identity: Option<ChildIdentity>,
    scope: ProcessScope,
) {
    if let Some(identity) = identity {
        command.uid(identity.uid).gid(identity.gid);
    }
    if scope == ProcessScope::ProcessGroup {
        command.process_group(0);
    }
}

#[cfg(not(unix))]
fn configure_unix_command(
    _command: &mut Command,
    _identity: Option<ChildIdentity>,
    _scope: ProcessScope,
) {
}

fn process_identity(child: &Child) -> ProcessIdentity {
    #[cfg(target_os = "linux")]
    {
        let pid = Pid::from_child(child);
        if let Ok(pidfd) = pidfd_open(pid, PidfdFlags::empty()) {
            return ProcessIdentity::PidFd(pidfd);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = child;
    ProcessIdentity::OwnedChild
}

fn start_reaper(shared: &Arc<Shared>, stdout: ChildStdout, stderr: ChildStderr) {
    let stdout_shared = Arc::clone(shared);
    let stdout_reader = thread::spawn(move || drain(stdout, &stdout_shared.stdout));
    let stderr_shared = Arc::clone(shared);
    let stderr_reader = thread::spawn(move || drain(stderr, &stderr_shared.stderr));
    let reaper_shared = Arc::clone(shared);
    thread::spawn(move || {
        let status = loop {
            let status = {
                let mut state = lock(&reaper_shared.state);
                try_reap_locked(&mut state)
            };
            if let Some(status) = status {
                break status;
            }
            thread::sleep(REAPER_POLL_INTERVAL);
        };
        let _ = stdout_reader.join();
        let _ = stderr_reader.join();
        complete_reap(&reaper_shared, status);
    });
}

fn try_reap_locked(state: &mut ProcessState) -> Option<ExitStatus> {
    #[cfg(target_os = "linux")]
    if let ProcessIdentity::PidFd(pidfd) = &state.identity {
        let readiness = waitid(
            WaitId::PidFd(pidfd.as_fd()),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        );
        if matches!(readiness, Ok(None)) {
            return None;
        }
    }

    state
        .child
        .as_mut()
        .and_then(|child| child.try_wait().ok().flatten())
}

fn drain(mut stream: impl Read, buffer: &BoundedBuffer) {
    let mut chunk = [0_u8; 8 * 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => buffer.push(&chunk[..read]),
        }
    }
}

fn complete_reap(shared: &Shared, status: ExitStatus) {
    let mut state = lock(&shared.state);
    if state.report.is_some() {
        return;
    }
    let _ = state.child.take();
    let cause = state
        .cause_override
        .unwrap_or_else(|| classify_status(status));
    state.report = Some(ExitReport {
        cause,
        stdout: shared.stdout.snapshot(),
        stderr: shared.stderr.snapshot(),
    });
    state.lifecycle = LifecycleState::Exited;
    let wakers = std::mem::take(&mut state.wakers);
    drop(state);
    shared.changed.notify_all();
    for waker in wakers {
        waker.wake();
    }
}

fn classify_status(status: ExitStatus) -> ExitCause {
    if let Some(code) = status.code() {
        return ExitCause::Code(code);
    }
    #[cfg(unix)]
    if let Some(signal) = status.signal() {
        return ExitCause::Signal(signal);
    }
    ExitCause::Unknown
}

fn signal_locked(state: &mut ProcessState, scope: ProcessScope, signal: SignalKind) {
    let Some(child) = state.child.as_mut() else {
        return;
    };
    match child.try_wait() {
        Ok(Some(_)) | Err(_) => return,
        Ok(None) => {}
    }

    #[cfg(unix)]
    {
        let pid = Pid::from_child(child);
        let signal = match signal {
            SignalKind::Terminate => Signal::TERM,
            SignalKind::Kill => Signal::KILL,
        };
        let result = match scope {
            ProcessScope::Leader => signal_leader(&state.identity, pid, signal),
            ProcessScope::ProcessGroup => kill_process_group(pid, signal),
        };
        if let Err(error) = result {
            // ESRCH is an expected exit race. The reaper remains authoritative.
            if error != rustix::io::Errno::SRCH {
                // Signal errors are reconciled by escalation and the owned wait.
            }
        }
    }

    #[cfg(not(unix))]
    if matches!(signal, SignalKind::Kill) || scope == ProcessScope::Leader {
        let _ = child.kill();
    }
}

#[cfg(unix)]
fn signal_leader(identity: &ProcessIdentity, pid: Pid, signal: Signal) -> rustix::io::Result<()> {
    #[cfg(target_os = "linux")]
    if let ProcessIdentity::PidFd(pidfd) = identity {
        return pidfd_send_signal(pidfd, signal);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = identity;
    kill_process(pid, signal)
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
mod tests {
    use super::*;

    #[test]
    fn bounded_buffer_keeps_newest_bytes() {
        let buffer = BoundedBuffer::new(NonZeroUsize::new(4).expect("non-zero"));
        buffer.push(b"abc");
        buffer.push(b"def");

        assert_eq!(
            buffer.snapshot(),
            CapturedOutput {
                bytes: b"cdef".to_vec(),
                dropped_bytes: 2,
            }
        );
    }

    #[test]
    fn privileged_identity_is_rejected() {
        assert_eq!(
            ChildIdentity::new(0, 1),
            Err(SpawnError::PrivilegedIdentity)
        );
        assert_eq!(
            ChildIdentity::new(1, 0),
            Err(SpawnError::PrivilegedIdentity)
        );
    }
}
