//! Typed asynchronous actors running on the cooperative executor.

use crate::actor::ActorId;
use crate::cancellation::{CancellationToken, Cancelled};
use crate::executor::{Executor, JoinError, JoinHandle, SpawnError};
use crate::work_stealing::{StealingJoinHandle, StealingSpawnError, WorkStealingExecutor};
use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

/// Distinguishes successive processes hosted at one stable actor identity.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Incarnation(u64);

impl Incarnation {
    /// Creates a non-zero incarnation.
    pub const fn new(value: u64) -> Result<Self, AsyncActorConfigError> {
        if value == 0 {
            Err(AsyncActorConfigError::ZeroIncarnation)
        } else {
            Ok(Self(value))
        }
    }

    /// Returns the numeric value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A typed asynchronous actor.
pub trait Actor: Send + 'static {
    /// Messages accepted by this actor.
    type Message: Send + 'static;
    /// Application failure returned by the actor.
    type Error: Error + Send + Sync + 'static;
    /// Actor execution future.
    type Run: Future<Output = Result<(), Self::Error>> + Send + 'static;

    /// Runs this fresh actor state with its mailbox context.
    fn run(self, context: ActorContext<Self::Message>) -> Self::Run;
}

/// Bounded asynchronous actor mailbox configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AsyncActorConfig {
    /// Number of queued data messages. Must be non-zero.
    pub mailbox_capacity: usize,
}

impl AsyncActorConfig {
    /// Creates validated mailbox configuration.
    pub const fn new(mailbox_capacity: usize) -> Result<Self, AsyncActorConfigError> {
        if mailbox_capacity == 0 {
            Err(AsyncActorConfigError::ZeroMailboxCapacity)
        } else {
            Ok(Self { mailbox_capacity })
        }
    }
}

/// Context owned by an asynchronous actor future.
pub struct ActorContext<M> {
    id: ActorId,
    incarnation: Incarnation,
    inbox: Arc<Inbox<M>>,
    cancellation: CancellationToken,
    actor_ref: AsyncActorRef<M>,
}

impl<M> ActorContext<M> {
    /// Returns the stable actor identity.
    #[must_use]
    pub const fn id(&self) -> ActorId {
        self.id
    }

    /// Returns the identity of this particular actor process.
    #[must_use]
    pub const fn incarnation(&self) -> Incarnation {
        self.incarnation
    }

    /// Returns a sending reference to this actor.
    #[must_use]
    pub fn actor_ref(&self) -> AsyncActorRef<M> {
        self.actor_ref.clone()
    }

    /// Returns the cancellation token associated with this actor process.
    #[must_use]
    pub fn cancellation(&self) -> CancellationToken {
        self.cancellation.clone()
    }

    /// Receives one message, or `None` when stopping or all senders are gone.
    pub fn recv(&mut self) -> Receive<'_, M> {
        Receive {
            inbox: &self.inbox,
            cancellation: self.cancellation.cancelled(),
        }
    }

    /// Attempts to receive one message without waiting.
    pub fn try_recv(&mut self) -> Result<M, TryReceiveError> {
        self.inbox.try_recv()
    }
}

/// Typed sending and control handle for an asynchronous actor.
pub struct AsyncActorRef<M> {
    id: ActorId,
    incarnation: Incarnation,
    inbox: Arc<Inbox<M>>,
    control: Arc<Control>,
    cancellation: CancellationToken,
}

impl<M> Clone for AsyncActorRef<M> {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            incarnation: self.incarnation,
            inbox: Arc::clone(&self.inbox),
            control: Arc::clone(&self.control),
            cancellation: self.cancellation.clone(),
        }
    }
}

impl<M> AsyncActorRef<M> {
    /// Returns the stable actor identity.
    #[must_use]
    pub const fn id(&self) -> ActorId {
        self.id
    }

    /// Returns the process incarnation targeted by this reference.
    #[must_use]
    pub const fn incarnation(&self) -> Incarnation {
        self.incarnation
    }

    /// Attempts to enqueue one message immediately.
    pub fn try_send(&self, message: M) -> Result<AsyncSendReceipt, AsyncSendError<M>> {
        self.inbox.try_send(message)
    }

    /// Requests actor cancellation through independently reserved control state.
    pub fn stop(&self) -> Result<(), AsyncStopError> {
        {
            let mut state = lock(&self.control.state);
            if state.closed {
                return Err(AsyncStopError::Closed);
            }
            if state.stop_requested {
                return Err(AsyncStopError::AlreadyStopping);
            }
            state.stop_requested = true;
            if let Some(waker) = state.waker.take() {
                waker.wake();
            }
        }
        self.inbox.close();
        self.cancellation.cancel();
        Ok(())
    }
}

/// Terminal outcome of an asynchronous actor.
#[derive(Debug)]
pub enum AsyncActorExit<E> {
    /// The actor returned successfully.
    Completed,
    /// The actor returned an application error.
    Failed(E),
    /// Actor code unwound at a contained runtime boundary.
    ///
    /// This outcome is available only when the build uses unwinding panics.
    Panicked(PanicSummary),
    /// Control requested cancellation.
    Cancelled(CancelReason),
}

/// Actor cancellation classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancelReason {
    /// The actor control handle requested an orderly stop.
    Control,
}

/// Actor code region in which an unwind was contained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PanicStage {
    /// Fresh state construction panicked.
    Startup,
    /// Actor future construction or polling panicked.
    Run,
    /// Dropping actor state during termination panicked.
    Shutdown,
}

/// Bounded diagnostic representation of an unwind payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PanicSummary {
    /// Boundary that contained the unwind.
    pub stage: PanicStage,
    /// String payload when one was provided, otherwise a stable fallback.
    pub message: String,
}

/// Join capability for an asynchronous actor process.
pub struct AsyncActorJoinHandle<E> {
    inner: ActorTaskHandle<AsyncActorExit<E>>,
}

enum ActorTaskHandle<T> {
    SingleThread(JoinHandle<T>),
    WorkStealing(StealingJoinHandle<T>),
}

/// Reference and join capability returned for one actor process.
pub type AsyncActorHandle<M, E> = (AsyncActorRef<M>, AsyncActorJoinHandle<E>);

impl<E> AsyncActorJoinHandle<E> {
    /// Waits for the typed terminal actor outcome.
    pub fn join(self) -> Result<AsyncActorExit<E>, AsyncActorJoinError> {
        match self.inner {
            ActorTaskHandle::SingleThread(handle) => {
                handle.join().map_err(AsyncActorJoinError::Executor)
            }
            ActorTaskHandle::WorkStealing(handle) => handle
                .join()
                .map_err(|_| AsyncActorJoinError::Executor(JoinError::Cancelled)),
        }
    }

    /// Forces task cancellation without running actor cleanup code.
    pub fn cancel(&self) {
        match &self.inner {
            ActorTaskHandle::SingleThread(handle) => handle.cancel(),
            ActorTaskHandle::WorkStealing(handle) => handle.cancel(),
        }
    }
}

/// Creates actor state from scratch for each process incarnation.
pub trait ActorFactory<A>: Send + 'static {
    /// Constructs fresh actor state.
    fn create(&mut self) -> A;
}

impl<A, F> ActorFactory<A> for F
where
    F: FnMut() -> A + Send + 'static,
{
    fn create(&mut self) -> A {
        self()
    }
}

/// Spawns one fresh actor process on the custom executor.
pub fn spawn_async_actor<A, F>(
    executor: &Executor,
    id: ActorId,
    incarnation: Incarnation,
    config: AsyncActorConfig,
    factory: F,
) -> Result<AsyncActorHandle<A::Message, A::Error>, AsyncActorSpawnError>
where
    A: Actor,
    F: ActorFactory<A>,
{
    spawn_async_actor_on(
        ActorExecutorRef::SingleThread(executor),
        id,
        incarnation,
        config,
        factory,
    )
}

pub(crate) fn spawn_async_actor_work_stealing<A, F>(
    executor: &WorkStealingExecutor,
    id: ActorId,
    incarnation: Incarnation,
    config: AsyncActorConfig,
    factory: F,
) -> Result<AsyncActorHandle<A::Message, A::Error>, AsyncActorSpawnError>
where
    A: Actor,
    F: ActorFactory<A>,
{
    spawn_async_actor_on(
        ActorExecutorRef::WorkStealing(executor),
        id,
        incarnation,
        config,
        factory,
    )
}

enum ActorExecutorRef<'a> {
    SingleThread(&'a Executor),
    WorkStealing(&'a WorkStealingExecutor),
}

fn spawn_async_actor_on<A, F>(
    executor: ActorExecutorRef<'_>,
    id: ActorId,
    incarnation: Incarnation,
    config: AsyncActorConfig,
    mut factory: F,
) -> Result<AsyncActorHandle<A::Message, A::Error>, AsyncActorSpawnError>
where
    A: Actor,
    F: ActorFactory<A>,
{
    if config.mailbox_capacity == 0 {
        return Err(AsyncActorSpawnError::InvalidConfig(
            AsyncActorConfigError::ZeroMailboxCapacity,
        ));
    }
    let inbox = Arc::new(Inbox::new(config.mailbox_capacity));
    let control = Arc::new(Control::new());
    let public_ref = AsyncActorRef {
        id,
        incarnation,
        inbox: Arc::clone(&inbox),
        control: Arc::clone(&control),
        cancellation: CancellationToken::new(1).map_err(|_| {
            AsyncActorSpawnError::InvalidConfig(AsyncActorConfigError::ZeroMailboxCapacity)
        })?,
    };
    let actor_ref = public_ref.clone();
    let cancellation = public_ref.cancellation.clone();
    let future = async move {
        let _close = CloseOnDrop {
            inbox: Arc::clone(&inbox),
            control: Arc::clone(&control),
        };
        let actor = match catch_unwind(AssertUnwindSafe(|| factory.create())) {
            Ok(actor) => actor,
            Err(payload) => {
                return AsyncActorExit::Panicked(panic_summary(PanicStage::Startup, payload));
            }
        };
        let context = ActorContext {
            id,
            incarnation,
            inbox,
            cancellation: cancellation.clone(),
            actor_ref,
        };
        let future = match catch_unwind(AssertUnwindSafe(|| actor.run(context))) {
            Ok(future) => future,
            Err(payload) => {
                return AsyncActorExit::Panicked(panic_summary(PanicStage::Run, payload));
            }
        };
        ActorRunner {
            future: Some(Box::pin(future)),
            cancellation: cancellation.cancelled(),
            control,
        }
        .await
    };
    let task = match executor {
        ActorExecutorRef::SingleThread(executor) => executor
            .spawn(future)
            .map(ActorTaskHandle::SingleThread)
            .map_err(AsyncActorSpawnError::Executor)?,
        ActorExecutorRef::WorkStealing(executor) => executor
            .spawn(future)
            .map(ActorTaskHandle::WorkStealing)
            .map_err(|error| {
                AsyncActorSpawnError::Executor(match error {
                    StealingSpawnError::Full => SpawnError::Full,
                    StealingSpawnError::Closed => SpawnError::Closed,
                    StealingSpawnError::InvalidConfig
                    | StealingSpawnError::Thread(_)
                    | StealingSpawnError::Placement(_) => SpawnError::Closed,
                })
            })?,
    };
    Ok((public_ref, AsyncActorJoinHandle { inner: task }))
}

struct ActorRunner<F> {
    future: Option<Pin<Box<F>>>,
    cancellation: Cancelled,
    control: Arc<Control>,
}

impl<F, E> Future for ActorRunner<F>
where
    F: Future<Output = Result<(), E>>,
{
    type Output = AsyncActorExit<E>;
    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let stop_requested = {
            let mut control = lock(&self.control.state);
            let stop_requested = control.stop_requested;
            if !stop_requested {
                control.waker = Some(context.waker().clone());
            }
            stop_requested
        };
        if stop_requested {
            return Poll::Ready(match self.drop_future() {
                Some(summary) => AsyncActorExit::Panicked(summary),
                None => AsyncActorExit::Cancelled(CancelReason::Control),
            });
        }
        if Pin::new(&mut self.cancellation).poll(context).is_ready() {
            return Poll::Ready(match self.drop_future() {
                Some(summary) => AsyncActorExit::Panicked(summary),
                None => AsyncActorExit::Cancelled(CancelReason::Control),
            });
        }
        let Some(future) = self.future.as_mut() else {
            return Poll::Ready(AsyncActorExit::Cancelled(CancelReason::Control));
        };
        let result = catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(context)));
        match result {
            Ok(Poll::Ready(Ok(()))) => match self.drop_future() {
                Some(summary) => Poll::Ready(AsyncActorExit::Panicked(summary)),
                None => Poll::Ready(AsyncActorExit::Completed),
            },
            Ok(Poll::Ready(Err(error))) => match self.drop_future() {
                Some(summary) => Poll::Ready(AsyncActorExit::Panicked(summary)),
                None => Poll::Ready(AsyncActorExit::Failed(error)),
            },
            Err(payload) => {
                let summary = panic_summary(PanicStage::Run, payload);
                let _ = self.drop_future();
                Poll::Ready(AsyncActorExit::Panicked(summary))
            }
            Ok(Poll::Pending) => Poll::Pending,
        }
    }
}

impl<F> ActorRunner<F> {
    fn drop_future(&mut self) -> Option<PanicSummary> {
        let future = self.future.take()?;
        catch_unwind(AssertUnwindSafe(|| drop(future)))
            .err()
            .map(|payload| panic_summary(PanicStage::Shutdown, payload))
    }
}

fn panic_summary(stage: PanicStage, payload: Box<dyn std::any::Any + Send>) -> PanicSummary {
    let message = if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_owned()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "non-string panic payload".to_owned()
    };
    PanicSummary { stage, message }
}

struct Control {
    state: Mutex<ControlState>,
}
struct ControlState {
    stop_requested: bool,
    closed: bool,
    waker: Option<Waker>,
}
impl Control {
    fn new() -> Self {
        Self {
            state: Mutex::new(ControlState {
                stop_requested: false,
                closed: false,
                waker: None,
            }),
        }
    }
}

struct CloseOnDrop<M> {
    inbox: Arc<Inbox<M>>,
    control: Arc<Control>,
}
impl<M> Drop for CloseOnDrop<M> {
    fn drop(&mut self) {
        self.inbox.close();
        let mut control = lock(&self.control.state);
        control.closed = true;
        control.waker = None;
    }
}

struct Inbox<M> {
    capacity: usize,
    state: Mutex<InboxState<M>>,
}
struct InboxState<M> {
    queue: VecDeque<M>,
    closed: bool,
    receiver: Option<Waker>,
}

impl<M> Inbox<M> {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            state: Mutex::new(InboxState {
                queue: VecDeque::with_capacity(capacity),
                closed: false,
                receiver: None,
            }),
        }
    }

    fn try_send(&self, message: M) -> Result<AsyncSendReceipt, AsyncSendError<M>> {
        let mut state = lock(&self.state);
        if state.closed {
            return Err(AsyncSendError::Closed(message));
        }
        if state.queue.len() == self.capacity {
            return Err(AsyncSendError::Full(message));
        }
        state.queue.push_back(message);
        let depth = state.queue.len();
        if let Some(waker) = state.receiver.take() {
            waker.wake();
        }
        Ok(AsyncSendReceipt { queue_depth: depth })
    }

    fn try_recv(&self) -> Result<M, TryReceiveError> {
        let mut state = lock(&self.state);
        if let Some(message) = state.queue.pop_front() {
            Ok(message)
        } else if state.closed {
            Err(TryReceiveError::Closed)
        } else {
            Err(TryReceiveError::Empty)
        }
    }

    fn close(&self) {
        let mut state = lock(&self.state);
        state.closed = true;
        if let Some(waker) = state.receiver.take() {
            waker.wake();
        }
    }
}

/// Future returned by [`ActorContext::recv`].
pub struct Receive<'a, M> {
    inbox: &'a Arc<Inbox<M>>,
    cancellation: Cancelled,
}

impl<M> Future for Receive<'_, M> {
    type Output = Option<M>;
    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<M>> {
        if Pin::new(&mut self.cancellation).poll(context).is_ready() {
            return Poll::Ready(None);
        }
        let mut state = lock(&self.inbox.state);
        if let Some(message) = state.queue.pop_front() {
            Poll::Ready(Some(message))
        } else if state.closed {
            Poll::Ready(None)
        } else {
            if state
                .receiver
                .as_ref()
                .is_none_or(|waker| !waker.will_wake(context.waker()))
            {
                state.receiver = Some(context.waker().clone());
            }
            Poll::Pending
        }
    }
}

/// Successful asynchronous mailbox admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AsyncSendReceipt {
    /// Queue depth immediately after admission.
    pub queue_depth: usize,
}

/// Asynchronous mailbox admission failure.
#[derive(Debug)]
pub enum AsyncSendError<M> {
    /// The bounded mailbox has no available slot.
    Full(M),
    /// The actor is stopping or terminated.
    Closed(M),
}

impl<M> AsyncSendError<M> {
    /// Returns ownership of the rejected message.
    pub fn into_inner(self) -> M {
        match self {
            Self::Full(message) | Self::Closed(message) => message,
        }
    }
}

/// Non-blocking receive failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TryReceiveError {
    /// No message is currently queued.
    Empty,
    /// The mailbox is permanently closed.
    Closed,
}

/// Actor control failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncStopError {
    /// A stop was already accepted.
    AlreadyStopping,
    /// The actor already terminated.
    Closed,
}

/// Invalid asynchronous actor configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncActorConfigError {
    /// Mailbox capacity must be non-zero.
    ZeroMailboxCapacity,
    /// Incarnations must be non-zero.
    ZeroIncarnation,
}

/// Actor spawn failure.
#[derive(Debug)]
pub enum AsyncActorSpawnError {
    /// Configuration validation failed.
    InvalidConfig(AsyncActorConfigError),
    /// Executor admission failed.
    Executor(SpawnError),
}

/// Actor join failure.
#[derive(Debug)]
pub enum AsyncActorJoinError {
    /// The executor cancelled the actor task.
    Executor(JoinError),
}

macro_rules! debug_display_error {
    ($type:ty) => {
        impl fmt::Display for $type {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{self:?}")
            }
        }
        impl Error for $type {}
    };
}

debug_display_error!(AsyncStopError);
debug_display_error!(AsyncActorConfigError);
debug_display_error!(AsyncActorSpawnError);
debug_display_error!(AsyncActorJoinError);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
