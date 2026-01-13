//! Backend-neutral operation lifecycle with a bounded blocking implementation.

use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll, Waker};
use std::thread::{self, JoinHandle as ThreadHandle};
use std::time::Instant;

/// Backend-neutral owned blocking operation.
#[derive(Debug)]
pub enum Operation {
    /// Reads an entire file into an owned buffer.
    ReadFile {
        /// File path owned by the operation.
        path: PathBuf,
    },
    /// Writes an owned buffer to a file.
    WriteFile {
        /// Destination path owned by the operation.
        path: PathBuf,
        /// Buffer retained until the operation reaches a terminal state.
        data: Vec<u8>,
    },
    /// Resolves a host and service port.
    Resolve {
        /// Host name owned by the operation.
        host: String,
        /// Service port included in returned socket addresses.
        port: u16,
    },
}

/// Successful operation result.
#[derive(Debug)]
pub enum OperationOutput {
    /// Bytes returned by a file read.
    Bytes(Vec<u8>),
    /// Number of bytes written.
    Written(usize),
    /// Addresses returned by name resolution.
    Addresses(Vec<SocketAddr>),
}

/// Slot and generation identity that prevents ABA reuse.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct OperationId {
    slot: u32,
    generation: u32,
}

impl OperationId {
    /// Returns the stable slot index.
    pub const fn slot(self) -> u32 {
        self.slot
    }

    /// Returns the slot generation.
    pub const fn generation(self) -> u32 {
        self.generation
    }
}

/// Closed operation lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperationState {
    /// Caller owns an operation that has not been accepted.
    Created,
    /// Driver accepted and queued the operation.
    Submitted,
    /// A worker owns and is executing the operation.
    Completing,
    /// Completion won the terminal-state race.
    Completed,
    /// Cancellation requested the terminal-state race.
    Cancelling,
    /// Cancellation won the terminal-state race.
    Cancelled,
}

impl OperationState {
    /// Reports whether no further transition is permitted.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Cancelled)
    }
}

/// Result of racing cancellation against completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancelDisposition {
    /// Cancellation transitioned an accepted operation toward cancellation.
    CancellationWon,
    /// The operation had already reached a terminal state.
    CompletionWon,
    /// The slot or generation is not active.
    Unknown,
}

/// Driver API shared by blocking and future kernel-specific backends.
pub trait IoDriver: Send + Sync {
    /// Submits owned work without blocking.
    fn submit(&self, operation: Operation) -> Result<OperationHandle, SubmitError>;
    /// Races cancellation with completion.
    fn cancel(&self, id: OperationId) -> CancelDisposition;
    /// Stops admission, requests cancellation, and waits until `deadline`.
    fn shutdown(&self, deadline: Instant) -> ShutdownReport;
}

/// Pluggable execution boundary used by the blocking backend and conformance tests.
pub trait OperationExecutor: Send + Sync + 'static {
    /// Performs one owned operation on a blocking worker.
    fn execute(&self, operation: Operation) -> Result<OperationOutput, OperationError>;
}

/// Standard-library file and DNS operation executor.
#[derive(Clone, Copy, Debug, Default)]
pub struct StandardOperationExecutor;

impl OperationExecutor for StandardOperationExecutor {
    fn execute(&self, operation: Operation) -> Result<OperationOutput, OperationError> {
        match operation {
            Operation::ReadFile { path } => std::fs::read(path)
                .map(OperationOutput::Bytes)
                .map_err(OperationError::Io),
            Operation::WriteFile { path, data } => {
                let length = data.len();
                std::fs::write(path, data)
                    .map(|()| OperationOutput::Written(length))
                    .map_err(OperationError::Io)
            }
            Operation::Resolve { host, port } => (host.as_str(), port)
                .to_socket_addrs()
                .map(|addresses| OperationOutput::Addresses(addresses.collect()))
                .map_err(OperationError::Io),
        }
    }
}

/// Validated blocking backend limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockingIoConfig {
    /// Fixed blocking worker count.
    pub workers: usize,
    /// Maximum queued operations.
    pub queue_capacity: usize,
    /// Maximum accepted operations, including executing operations.
    pub maximum_operations: usize,
}

impl BlockingIoConfig {
    fn validate(self) -> Result<Self, DriverBuildError> {
        if self.workers == 0
            || self.queue_capacity == 0
            || self.maximum_operations == 0
            || self.queue_capacity > self.maximum_operations
        {
            Err(DriverBuildError::InvalidConfig)
        } else {
            Ok(self)
        }
    }
}

/// Bounded file and DNS driver backed by dedicated blocking workers.
pub struct BlockingIoDriver {
    inner: Arc<Inner>,
    sender: Mutex<Option<Sender<Job>>>,
    workers: Mutex<Vec<ThreadHandle<()>>>,
}

impl BlockingIoDriver {
    /// Starts the standard file and DNS backend.
    pub fn new(config: BlockingIoConfig) -> Result<Self, DriverBuildError> {
        Self::with_executor(config, Arc::new(StandardOperationExecutor))
    }

    /// Starts a backend with an injected executor for conformance testing.
    pub fn with_executor(
        config: BlockingIoConfig,
        executor: Arc<dyn OperationExecutor>,
    ) -> Result<Self, DriverBuildError> {
        let config = config.validate()?;
        let (sender, receiver) = bounded(config.queue_capacity);
        let slots = (0..config.maximum_operations)
            .map(|_| Slot::unused())
            .collect();
        let inner = Arc::new(Inner {
            state: Mutex::new(DriverState {
                accepting: true,
                active: 0,
                slots,
                free: (0..config.maximum_operations).rev().collect(),
            }),
            changed: Condvar::new(),
        });
        let mut workers = Vec::with_capacity(config.workers);
        for worker_id in 0..config.workers {
            let receiver = receiver.clone();
            let inner = Arc::clone(&inner);
            let executor = Arc::clone(&executor);
            workers.push(
                thread::Builder::new()
                    .name(format!("faultkeep-io-{worker_id}"))
                    .spawn(move || worker_loop(&receiver, &inner, executor.as_ref()))
                    .map_err(DriverBuildError::Thread)?,
            );
        }
        Ok(Self {
            inner,
            sender: Mutex::new(Some(sender)),
            workers: Mutex::new(workers),
        })
    }

    /// Returns the current state when the generation is still active.
    pub fn state(&self, id: OperationId) -> Option<OperationState> {
        state_for(&lock(&self.inner.state), id).map(|slot| slot.state)
    }

    fn close_sender(&self) {
        lock(&self.sender).take();
    }

    fn join_workers(&self) -> bool {
        let workers = std::mem::take(&mut *lock(&self.workers));
        let mut healthy = true;
        for worker in workers {
            healthy &= worker.join().is_ok();
        }
        healthy
    }
}

impl IoDriver for BlockingIoDriver {
    fn submit(&self, operation: Operation) -> Result<OperationHandle, SubmitError> {
        let mut state = lock(&self.inner.state);
        if !state.accepting {
            return Err(SubmitError::new(SubmitErrorKind::Closed, operation));
        }
        let Some(slot_index) = state.free.pop() else {
            return Err(SubmitError::new(SubmitErrorKind::Full, operation));
        };
        let id = OperationId {
            slot: u32::try_from(slot_index).expect("validated allocation index fits u32"),
            generation: state.slots[slot_index].generation,
        };
        let slot = &mut state.slots[slot_index];
        slot.active = true;
        slot.detached = false;
        slot.state = OperationState::Submitted;
        slot.outcome = None;
        slot.waker = None;
        state.active += 1;
        drop(state);

        let sender = lock(&self.sender).as_ref().cloned();
        let Some(sender) = sender else {
            rollback_submission(&self.inner, id);
            return Err(SubmitError::new(SubmitErrorKind::Closed, operation));
        };
        match sender.try_send(Job { id, operation }) {
            Ok(()) => Ok(OperationHandle {
                id,
                inner: Arc::downgrade(&self.inner),
                consumed: false,
            }),
            Err(TrySendError::Full(job)) => {
                rollback_submission(&self.inner, id);
                Err(SubmitError::new(SubmitErrorKind::Full, job.operation))
            }
            Err(TrySendError::Disconnected(job)) => {
                rollback_submission(&self.inner, id);
                Err(SubmitError::new(SubmitErrorKind::Closed, job.operation))
            }
        }
    }

    fn cancel(&self, id: OperationId) -> CancelDisposition {
        cancel_inner(&self.inner, id)
    }

    fn shutdown(&self, deadline: Instant) -> ShutdownReport {
        let mut state = lock(&self.inner.state);
        state.accepting = false;
        for slot in &mut state.slots {
            if slot.active && !slot.state.is_terminal() {
                slot.state = OperationState::Cancelling;
            }
        }
        while state.active != 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let waited = self
                .inner
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state = waited.0;
            if waited.1.timed_out() {
                break;
            }
        }
        let unfinished = state
            .slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.active && !slot.state.is_terminal())
            .map(|(index, slot)| OperationId {
                slot: u32::try_from(index).expect("slot index is bounded by configuration"),
                generation: slot.generation,
            })
            .collect::<Vec<_>>();
        let completed = state.active.saturating_sub(unfinished.len());
        drop(state);
        self.close_sender();
        let workers_joined = unfinished.is_empty() && self.join_workers();
        ShutdownReport {
            unfinished,
            terminal_operations: completed,
            deadline_expired: !workers_joined,
            workers_joined,
        }
    }
}

impl Drop for BlockingIoDriver {
    fn drop(&mut self) {
        self.close_sender();
        let _ = self.join_workers();
    }
}

struct Job {
    id: OperationId,
    operation: Operation,
}

struct Inner {
    state: Mutex<DriverState>,
    changed: Condvar,
}

struct DriverState {
    accepting: bool,
    active: usize,
    slots: Vec<Slot>,
    free: Vec<usize>,
}

struct Slot {
    generation: u32,
    active: bool,
    detached: bool,
    state: OperationState,
    outcome: Option<Result<OperationOutput, OperationError>>,
    waker: Option<Waker>,
}

impl Slot {
    fn unused() -> Self {
        Self {
            generation: 1,
            active: false,
            detached: false,
            state: OperationState::Created,
            outcome: None,
            waker: None,
        }
    }
}

fn worker_loop(receiver: &Receiver<Job>, inner: &Arc<Inner>, executor: &dyn OperationExecutor) {
    while let Ok(job) = receiver.recv() {
        let should_execute = {
            let mut state = lock(&inner.state);
            let Some(slot) = state_for_mut(&mut state, job.id) else {
                continue;
            };
            if slot.state == OperationState::Cancelling {
                false
            } else {
                slot.state = OperationState::Completing;
                true
            }
        };
        let outcome = should_execute.then(|| {
            catch_unwind(AssertUnwindSafe(|| executor.execute(job.operation)))
                .unwrap_or(Err(OperationError::WorkerPanicked))
        });
        finish_job(inner, job.id, outcome);
    }
}

fn finish_job(
    inner: &Arc<Inner>,
    id: OperationId,
    outcome: Option<Result<OperationOutput, OperationError>>,
) {
    let mut state = lock(&inner.state);
    let Some(slot) = state_for_mut(&mut state, id) else {
        return;
    };
    if slot.state == OperationState::Cancelling || outcome.is_none() {
        slot.state = OperationState::Cancelled;
        slot.outcome = Some(Err(OperationError::Cancelled));
    } else {
        slot.state = OperationState::Completed;
        slot.outcome = outcome;
    }
    let detached = slot.detached;
    let waker = slot.waker.take();
    if detached {
        release_slot(&mut state, id);
    }
    inner.changed.notify_all();
    drop(state);
    if let Some(waker) = waker {
        waker.wake();
    }
}

fn cancel_inner(inner: &Arc<Inner>, id: OperationId) -> CancelDisposition {
    let mut state = lock(&inner.state);
    let Some(slot) = state_for_mut(&mut state, id) else {
        return CancelDisposition::Unknown;
    };
    if slot.state.is_terminal() {
        CancelDisposition::CompletionWon
    } else {
        slot.state = OperationState::Cancelling;
        CancelDisposition::CancellationWon
    }
}

fn rollback_submission(inner: &Arc<Inner>, id: OperationId) {
    let mut state = lock(&inner.state);
    release_slot(&mut state, id);
    inner.changed.notify_all();
}

fn state_for(state: &DriverState, id: OperationId) -> Option<&Slot> {
    state
        .slots
        .get(usize::try_from(id.slot).ok()?)
        .filter(|slot| slot.active && slot.generation == id.generation)
}

fn state_for_mut(state: &mut DriverState, id: OperationId) -> Option<&mut Slot> {
    state
        .slots
        .get_mut(usize::try_from(id.slot).ok()?)
        .filter(|slot| slot.active && slot.generation == id.generation)
}

fn release_slot(state: &mut DriverState, id: OperationId) {
    let Some(index) = usize::try_from(id.slot).ok() else {
        return;
    };
    let Some(slot) = state.slots.get_mut(index) else {
        return;
    };
    if !slot.active || slot.generation != id.generation {
        return;
    }
    slot.active = false;
    slot.detached = false;
    slot.state = OperationState::Created;
    slot.outcome = None;
    slot.waker = None;
    slot.generation = slot.generation.wrapping_add(1).max(1);
    state.active = state.active.saturating_sub(1);
    state.free.push(index);
}

/// Future and blocking join handle for one accepted operation.
pub struct OperationHandle {
    id: OperationId,
    inner: Weak<Inner>,
    consumed: bool,
}

impl fmt::Debug for OperationHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OperationHandle")
            .field("id", &self.id)
            .field("consumed", &self.consumed)
            .finish_non_exhaustive()
    }
}

impl OperationHandle {
    /// Returns the generation-fenced operation identity.
    pub const fn id(&self) -> OperationId {
        self.id
    }

    /// Waits for exactly one terminal outcome.
    pub fn join(mut self) -> Result<OperationOutput, OperationError> {
        let inner = self.inner.upgrade().ok_or(OperationError::DriverClosed)?;
        let mut state = lock(&inner.state);
        loop {
            let slot = state_for_mut(&mut state, self.id).ok_or(OperationError::StaleHandle)?;
            if slot.state.is_terminal() {
                let outcome = slot.outcome.take().ok_or(OperationError::MissingOutcome)?;
                release_slot(&mut state, self.id);
                inner.changed.notify_all();
                self.consumed = true;
                return outcome;
            }
            state = inner
                .changed
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

impl Future for OperationHandle {
    type Output = Result<OperationOutput, OperationError>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(inner) = self.inner.upgrade() else {
            self.consumed = true;
            return Poll::Ready(Err(OperationError::DriverClosed));
        };
        let mut state = lock(&inner.state);
        let Some(slot) = state_for_mut(&mut state, self.id) else {
            self.consumed = true;
            return Poll::Ready(Err(OperationError::StaleHandle));
        };
        if slot.state.is_terminal() {
            let outcome = slot.outcome.take().ok_or(OperationError::MissingOutcome);
            release_slot(&mut state, self.id);
            inner.changed.notify_all();
            drop(state);
            self.consumed = true;
            Poll::Ready(outcome.and_then(std::convert::identity))
        } else {
            slot.waker = Some(context.waker().clone());
            Poll::Pending
        }
    }
}

impl Drop for OperationHandle {
    fn drop(&mut self) {
        if self.consumed {
            return;
        }
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let mut state = lock(&inner.state);
        let Some(slot) = state_for_mut(&mut state, self.id) else {
            return;
        };
        if slot.state.is_terminal() {
            release_slot(&mut state, self.id);
            inner.changed.notify_all();
        } else {
            slot.state = OperationState::Cancelling;
            slot.detached = true;
        }
    }
}

/// Reason a submission was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmitErrorKind {
    /// Bounded queue or operation slots are exhausted.
    Full,
    /// Driver shutdown has begun.
    Closed,
}

/// Submission error that returns ownership of the operation.
#[derive(Debug)]
pub struct SubmitError {
    kind: SubmitErrorKind,
    operation: Operation,
}

impl SubmitError {
    fn new(kind: SubmitErrorKind, operation: Operation) -> Self {
        Self { kind, operation }
    }

    /// Returns the rejection reason.
    pub const fn kind(&self) -> SubmitErrorKind {
        self.kind
    }

    /// Returns the caller-owned operation for retry or disposal.
    pub fn into_operation(self) -> Operation {
        self.operation
    }
}

impl fmt::Display for SubmitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "operation submission rejected: {:?}", self.kind)
    }
}

impl std::error::Error for SubmitError {}

/// Operation terminal failure.
#[derive(Debug)]
pub enum OperationError {
    /// File or DNS operation failed.
    Io(io::Error),
    /// Cancellation won the race.
    Cancelled,
    /// Driver disappeared before the handle completed.
    DriverClosed,
    /// Slot was reused and the handle generation is stale.
    StaleHandle,
    /// A terminal state lacked its required result.
    MissingOutcome,
    /// Backend operation code unwound at the worker boundary.
    WorkerPanicked,
}

impl fmt::Display for OperationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for OperationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// Driver startup error.
#[derive(Debug)]
pub enum DriverBuildError {
    /// Worker, queue, or slot limits are invalid.
    InvalidConfig,
    /// A blocking worker could not be started.
    Thread(io::Error),
}

impl fmt::Display for DriverBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for DriverBuildError {}

/// Shutdown deadline result with every unfinished identity retained.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShutdownReport {
    /// Operations still owned by workers at the deadline.
    pub unfinished: Vec<OperationId>,
    /// Accepted operations terminal by the deadline.
    pub terminal_operations: usize,
    /// Whether the deadline expired before worker join.
    pub deadline_expired: bool,
    /// Whether all worker threads were joined.
    pub workers_joined: bool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
