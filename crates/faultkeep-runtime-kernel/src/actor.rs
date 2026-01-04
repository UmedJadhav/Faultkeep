//! A bounded synchronous actor with independently reserved control capacity.

use crossbeam_channel::{Receiver, SendTimeoutError, Sender, TrySendError, bounded, select_biased};
use std::{
    error::Error,
    fmt,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Stable identity for one actor instance.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ActorId(u64);

impl ActorId {
    /// Creates a non-zero actor identifier.
    ///
    /// # Errors
    ///
    /// Returns an error when `value` is zero.
    pub const fn new(value: u64) -> Result<Self, ActorConfigError> {
        if value == 0 {
            Err(ActorConfigError::ZeroActorId)
        } else {
            Ok(Self(value))
        }
    }

    /// Returns the numeric identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Configures mailbox capacities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MailboxConfig {
    /// User-message capacity. Zero creates a rendezvous mailbox.
    pub user_capacity: usize,
    /// Independently reserved control capacity; must be at least one.
    pub control_capacity: usize,
}

impl MailboxConfig {
    /// Validates mailbox capacities.
    ///
    /// # Errors
    ///
    /// Returns an error if no control capacity is reserved.
    pub const fn new(
        user_capacity: usize,
        control_capacity: usize,
    ) -> Result<Self, ActorConfigError> {
        if control_capacity == 0 {
            Err(ActorConfigError::ZeroControlCapacity)
        } else {
            Ok(Self {
                user_capacity,
                control_capacity,
            })
        }
    }
}

/// Whether an orderly stop handles or discards accepted messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopMode {
    /// Handle every accepted user message before stopping.
    Drain,
    /// Drop accepted user messages that have not started handling.
    Discard,
}

/// Commands understood by the synchronous actor boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command<M> {
    /// User data.
    User(M),
    /// Lifecycle control.
    Stop(StopMode),
}

/// Handles user messages serially on the actor thread.
pub trait Handler<M>: Send + 'static {
    /// Domain error returned by the handler.
    type Error: Error + Send + Sync + 'static;

    /// Handles one message.
    fn handle(&mut self, message: M) -> Result<(), Self::Error>;
}

/// Result of a terminated synchronous actor.
#[derive(Debug)]
pub enum ActorExit<E> {
    /// An explicit stop completed.
    Stopped(StopMode),
    /// Every sender was dropped.
    MailboxClosed,
    /// Message handling failed.
    Failed(E),
}

/// A successful enqueue operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SendReceipt {
    /// Time spent waiting for mailbox admission.
    pub waited: Duration,
    /// Queue depth observed immediately after admission.
    pub queue_depth: usize,
}

/// User-message admission failure with ownership preserved.
#[derive(Debug)]
pub enum ActorSendError<M> {
    /// The bounded user mailbox had no capacity.
    Full(M),
    /// The actor was stopping or its receiver was gone.
    Closed(M),
    /// The deadline elapsed before admission.
    Expired(M),
}

impl<M> ActorSendError<M> {
    /// Returns the unsent message.
    pub fn into_inner(self) -> M {
        match self {
            Self::Full(message) | Self::Closed(message) | Self::Expired(message) => message,
        }
    }
}

impl<M> fmt::Display for ActorSendError<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full(_) => formatter.write_str("actor mailbox is full"),
            Self::Closed(_) => formatter.write_str("actor mailbox is closed"),
            Self::Expired(_) => formatter.write_str("actor send deadline expired"),
        }
    }
}

impl<M: fmt::Debug> Error for ActorSendError<M> {}

/// Stop-request failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopError {
    /// A stop request was already accepted.
    AlreadyStopping,
    /// The actor control receiver was gone.
    Closed,
    /// The control mailbox deadline elapsed.
    Expired,
    /// Shared admission state was poisoned.
    Poisoned,
}

impl fmt::Display for StopError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyStopping => formatter.write_str("actor is already stopping"),
            Self::Closed => formatter.write_str("actor is closed"),
            Self::Expired => formatter.write_str("actor stop deadline expired"),
            Self::Poisoned => formatter.write_str("actor admission state is poisoned"),
        }
    }
}

impl Error for StopError {}

/// Bounded-cardinality mailbox measurements for one actor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MailboxMetrics {
    /// Actor identity associated with these measurements.
    pub actor_id: ActorId,
    /// Current queued user messages.
    pub user_depth: usize,
    /// Current queued control messages.
    pub control_depth: usize,
    /// Highest observed user queue depth.
    pub max_user_depth: u64,
    /// Successfully accepted user messages.
    pub enqueued: u64,
    /// Messages passed to the handler.
    pub handled: u64,
    /// Saturating cumulative enqueue wait time.
    pub enqueue_wait: Duration,
}

#[derive(Debug, Default)]
struct MetricCounters {
    max_user_depth: AtomicU64,
    enqueued: AtomicU64,
    handled: AtomicU64,
    enqueue_wait_nanos: AtomicU64,
}

#[derive(Debug)]
struct AdmissionState {
    accepting: bool,
    active_senders: usize,
}

#[derive(Debug)]
struct Admission {
    state: Mutex<AdmissionState>,
    senders_finished: Condvar,
}

impl Admission {
    fn new() -> Self {
        Self {
            state: Mutex::new(AdmissionState {
                accepting: true,
                active_senders: 0,
            }),
            senders_finished: Condvar::new(),
        }
    }

    fn enter(self: &Arc<Self>) -> Result<AdmissionGuard, ()> {
        let mut state = self.state.lock().map_err(|_| ())?;
        if !state.accepting {
            return Err(());
        }
        state.active_senders = state.active_senders.checked_add(1).ok_or(())?;
        Ok(AdmissionGuard {
            admission: Arc::clone(self),
        })
    }

    fn begin_stop(&self) -> Result<(), StopError> {
        let mut state = self.state.lock().map_err(|_| StopError::Poisoned)?;
        if !state.accepting {
            return Err(StopError::AlreadyStopping);
        }
        state.accepting = false;
        Ok(())
    }

    fn wait_for_senders(&self) -> Result<(), StopError> {
        let mut state = self.state.lock().map_err(|_| StopError::Poisoned)?;
        while state.active_senders != 0 {
            state = self
                .senders_finished
                .wait(state)
                .map_err(|_| StopError::Poisoned)?;
        }
        Ok(())
    }
}

#[derive(Debug)]
struct AdmissionGuard {
    admission: Arc<Admission>,
}

impl Drop for AdmissionGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = self.admission.state.lock() {
            state.active_senders = state.active_senders.saturating_sub(1);
            if state.active_senders == 0 {
                self.admission.senders_finished.notify_all();
            }
        }
    }
}

/// Typed sending handle for one actor.
#[derive(Debug)]
pub struct ActorRef<M> {
    id: ActorId,
    user_sender: Sender<M>,
    control_sender: Sender<StopMode>,
    admission: Arc<Admission>,
    metrics: Arc<MetricCounters>,
}

impl<M> Clone for ActorRef<M> {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            user_sender: self.user_sender.clone(),
            control_sender: self.control_sender.clone(),
            admission: Arc::clone(&self.admission),
            metrics: Arc::clone(&self.metrics),
        }
    }
}

impl<M> ActorRef<M> {
    /// Returns the actor identity.
    #[must_use]
    pub const fn id(&self) -> ActorId {
        self.id
    }

    /// Attempts immediate user-message admission.
    pub fn try_send(&self, message: M) -> Result<SendReceipt, ActorSendError<M>> {
        let started = Instant::now();
        let _guard = match self.admission.enter() {
            Ok(guard) => guard,
            Err(()) => return Err(ActorSendError::Closed(message)),
        };
        match self.user_sender.try_send(message) {
            Ok(()) => Ok(self.record_enqueue(started.elapsed())),
            Err(TrySendError::Full(message)) => Err(ActorSendError::Full(message)),
            Err(TrySendError::Disconnected(message)) => Err(ActorSendError::Closed(message)),
        }
    }

    /// Waits for user-message capacity until an absolute monotonic deadline.
    pub fn send_deadline(
        &self,
        message: M,
        deadline: Instant,
    ) -> Result<SendReceipt, ActorSendError<M>> {
        let started = Instant::now();
        if started >= deadline {
            return Err(ActorSendError::Expired(message));
        }
        let _guard = match self.admission.enter() {
            Ok(guard) => guard,
            Err(()) => return Err(ActorSendError::Closed(message)),
        };
        match self.user_sender.send_deadline(message, deadline) {
            Ok(()) => Ok(self.record_enqueue(started.elapsed())),
            Err(SendTimeoutError::Timeout(message)) => Err(ActorSendError::Expired(message)),
            Err(SendTimeoutError::Disconnected(message)) => Err(ActorSendError::Closed(message)),
        }
    }

    /// Requests an immediate stop without waiting for control capacity.
    pub fn try_stop(&self, mode: StopMode) -> Result<(), StopError> {
        self.admission.begin_stop()?;
        match self.control_sender.try_send(mode) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(StopError::AlreadyStopping),
            Err(TrySendError::Disconnected(_)) => Err(StopError::Closed),
        }
    }

    /// Requests a stop before an absolute monotonic deadline.
    pub fn stop_deadline(&self, mode: StopMode, deadline: Instant) -> Result<(), StopError> {
        if Instant::now() >= deadline {
            return Err(StopError::Expired);
        }
        self.admission.begin_stop()?;
        match self.control_sender.send_deadline(mode, deadline) {
            Ok(()) => Ok(()),
            Err(SendTimeoutError::Timeout(_)) => Err(StopError::Expired),
            Err(SendTimeoutError::Disconnected(_)) => Err(StopError::Closed),
        }
    }

    /// Returns a point-in-time metrics snapshot.
    #[must_use]
    pub fn metrics(&self) -> MailboxMetrics {
        MailboxMetrics {
            actor_id: self.id,
            user_depth: self.user_sender.len(),
            control_depth: self.control_sender.len(),
            max_user_depth: self.metrics.max_user_depth.load(Ordering::Relaxed),
            enqueued: self.metrics.enqueued.load(Ordering::Relaxed),
            handled: self.metrics.handled.load(Ordering::Relaxed),
            enqueue_wait: Duration::from_nanos(
                self.metrics.enqueue_wait_nanos.load(Ordering::Relaxed),
            ),
        }
    }

    fn record_enqueue(&self, waited: Duration) -> SendReceipt {
        let depth = self.user_sender.len();
        saturating_increment(&self.metrics.enqueued, 1);
        saturating_increment(
            &self.metrics.enqueue_wait_nanos,
            u64::try_from(waited.as_nanos()).unwrap_or(u64::MAX),
        );
        update_max(
            &self.metrics.max_user_depth,
            u64::try_from(depth).unwrap_or(u64::MAX),
        );
        SendReceipt {
            waited,
            queue_depth: depth,
        }
    }
}

/// Join capability for a synchronous actor thread.
#[derive(Debug)]
pub struct ActorJoinHandle<E> {
    thread: thread::JoinHandle<ActorExit<E>>,
}

impl<E> ActorJoinHandle<E> {
    /// Waits for actor termination.
    ///
    /// # Errors
    ///
    /// Returns an error only if the actor thread panicked outside the handler
    /// result boundary.
    pub fn join(self) -> Result<ActorExit<E>, ActorJoinError> {
        self.thread
            .join()
            .map_err(|_| ActorJoinError::ThreadPanicked)
    }
}

/// Actor thread join failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActorJoinError {
    /// The actor thread panicked.
    ThreadPanicked,
}

impl fmt::Display for ActorJoinError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("actor thread panicked")
    }
}

impl Error for ActorJoinError {}

/// Starts a synchronous actor and returns its typed reference and join handle.
///
/// # Errors
///
/// Returns an error for invalid configuration or if the operating system cannot
/// start the actor thread.
pub fn spawn_actor<M, H>(
    id: ActorId,
    config: MailboxConfig,
    mut handler: H,
) -> Result<(ActorRef<M>, ActorJoinHandle<H::Error>), ActorSpawnError>
where
    M: Send + 'static,
    H: Handler<M>,
{
    if config.control_capacity == 0 {
        return Err(ActorSpawnError::InvalidConfig(
            ActorConfigError::ZeroControlCapacity,
        ));
    }
    let (user_sender, user_receiver) = bounded(config.user_capacity);
    let (control_sender, control_receiver) = bounded(config.control_capacity);
    let admission = Arc::new(Admission::new());
    let metrics = Arc::new(MetricCounters::default());
    let actor_admission = Arc::clone(&admission);
    let actor_metrics = Arc::clone(&metrics);
    let name = format!("faultkeep-actor-{}", id.get());
    let thread = thread::Builder::new()
        .name(name)
        .spawn(move || {
            actor_loop(
                &mut handler,
                &user_receiver,
                &control_receiver,
                &actor_admission,
                &actor_metrics,
            )
        })
        .map_err(ActorSpawnError::Thread)?;

    Ok((
        ActorRef {
            id,
            user_sender,
            control_sender,
            admission,
            metrics,
        },
        ActorJoinHandle { thread },
    ))
}

fn actor_loop<M, H>(
    handler: &mut H,
    user_receiver: &Receiver<M>,
    control_receiver: &Receiver<StopMode>,
    admission: &Admission,
    metrics: &MetricCounters,
) -> ActorExit<H::Error>
where
    H: Handler<M>,
{
    loop {
        select_biased! {
            recv(control_receiver) -> control => {
                match control {
                    Ok(mode) => return stop_actor(mode, handler, user_receiver, admission, metrics),
                    Err(_) => return close_actor(handler, user_receiver, metrics),
                }
            }
            recv(user_receiver) -> message => {
                match message {
                    Ok(message) => {
                        saturating_increment(&metrics.handled, 1);
                        if let Err(error) = handler.handle(message) {
                            return ActorExit::Failed(error);
                        }
                    }
                    Err(_) => return ActorExit::MailboxClosed,
                }
            }
        }
    }
}

fn stop_actor<M, H>(
    mode: StopMode,
    handler: &mut H,
    user_receiver: &Receiver<M>,
    admission: &Admission,
    metrics: &MetricCounters,
) -> ActorExit<H::Error>
where
    H: Handler<M>,
{
    if admission.wait_for_senders().is_err() {
        return ActorExit::Stopped(StopMode::Discard);
    }
    if mode == StopMode::Drain {
        while let Ok(message) = user_receiver.try_recv() {
            saturating_increment(&metrics.handled, 1);
            if let Err(error) = handler.handle(message) {
                return ActorExit::Failed(error);
            }
        }
    }
    ActorExit::Stopped(mode)
}

fn close_actor<M, H>(
    handler: &mut H,
    user_receiver: &Receiver<M>,
    metrics: &MetricCounters,
) -> ActorExit<H::Error>
where
    H: Handler<M>,
{
    for message in user_receiver.try_iter() {
        saturating_increment(&metrics.handled, 1);
        if let Err(error) = handler.handle(message) {
            return ActorExit::Failed(error);
        }
    }
    ActorExit::MailboxClosed
}

fn saturating_increment(counter: &AtomicU64, amount: u64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_add(amount))
    });
}

fn update_max(counter: &AtomicU64, candidate: u64) {
    let _ = counter.fetch_max(candidate, Ordering::Relaxed);
}

/// Invalid actor or mailbox configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActorConfigError {
    /// Actor identifiers must be non-zero.
    ZeroActorId,
    /// At least one control slot must be reserved.
    ZeroControlCapacity,
}

impl fmt::Display for ActorConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroActorId => formatter.write_str("actor identifier must be non-zero"),
            Self::ZeroControlCapacity => {
                formatter.write_str("actor control capacity must be non-zero")
            }
        }
    }
}

impl Error for ActorConfigError {}

/// Actor creation failure.
#[derive(Debug)]
pub enum ActorSpawnError {
    /// Mailbox configuration was invalid.
    InvalidConfig(ActorConfigError),
    /// The actor thread could not be created.
    Thread(std::io::Error),
}

impl fmt::Display for ActorSpawnError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(error) => write!(formatter, "invalid actor configuration: {error}"),
            Self::Thread(error) => write!(formatter, "failed to spawn actor thread: {error}"),
        }
    }
}

impl Error for ActorSpawnError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidConfig(error) => Some(error),
            Self::Thread(error) => Some(error),
        }
    }
}
