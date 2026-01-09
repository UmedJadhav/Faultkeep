//! Bounded mailbox admission for typed asynchronous actors.

#[cfg(test)]
use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
#[cfg(test)]
use std::sync::{Mutex, MutexGuard};
#[cfg(test)]
use std::task::Waker;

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

#[cfg(test)]
struct Inbox<M> {
    capacity: usize,
    state: Mutex<InboxState<M>>,
}
#[cfg(test)]
struct InboxState<M> {
    queue: VecDeque<M>,
    closed: bool,
    receiver: Option<Waker>,
}

#[cfg(test)]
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

/// Invalid asynchronous actor configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncActorConfigError {
    /// Mailbox capacity must be non-zero.
    ZeroMailboxCapacity,
    /// Incarnations must be non-zero.
    ZeroIncarnation,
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

debug_display_error!(AsyncActorConfigError);

#[cfg(test)]
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod inbox_tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Wake, Waker};

    #[derive(Default)]
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn full_and_closed_admission_return_owned_messages() {
        let inbox = Inbox::new(1);
        assert_eq!(inbox.try_recv(), Err(TryReceiveError::Empty));
        assert_eq!(
            inbox.try_send(String::from("first")).unwrap().queue_depth,
            1
        );
        assert_eq!(
            inbox
                .try_send(String::from("full"))
                .unwrap_err()
                .into_inner(),
            "full"
        );
        inbox.close();
        assert_eq!(
            inbox
                .try_send(String::from("closed"))
                .unwrap_err()
                .into_inner(),
            "closed"
        );
        assert_eq!(inbox.try_recv().unwrap(), "first");
        assert_eq!(inbox.try_recv(), Err(TryReceiveError::Closed));
    }

    #[test]
    fn send_and_close_take_the_registered_receiver_waker() {
        let inbox = Inbox::new(1);
        let count = Arc::new(Count::default());
        lock(&inbox.state).receiver = Some(Waker::from(Arc::clone(&count)));
        inbox.try_send(7).unwrap();
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        inbox.close();
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        lock(&inbox.state).receiver = Some(Waker::from(Arc::clone(&count)));
        inbox.close();
        assert_eq!(count.0.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn zero_limits_and_zero_incarnations_are_rejected() {
        assert_eq!(
            AsyncActorConfig::new(0),
            Err(AsyncActorConfigError::ZeroMailboxCapacity)
        );
        assert_eq!(
            Incarnation::new(0),
            Err(AsyncActorConfigError::ZeroIncarnation)
        );
        assert_eq!(Incarnation::new(3).unwrap().get(), 3);
        assert_eq!(AsyncActorConfig::new(2).unwrap().mailbox_capacity, 2);
    }
}
