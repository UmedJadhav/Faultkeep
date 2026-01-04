//! A bounded synchronous actor with independently reserved control capacity.

use std::{error::Error, fmt, time::Duration};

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
