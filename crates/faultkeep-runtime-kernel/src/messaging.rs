//! Typed local message identities, envelopes, and admission outcomes.

use crate::actor::ActorId;
use crate::async_actor::Incarnation;
use std::any::Any;
#[cfg(test)]
use std::collections::HashMap;
use std::error::Error;
use std::fmt;
#[cfg(test)]
use std::marker::PhantomData;
#[cfg(test)]
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::Instant;

/// Unique message identity within one actor process.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MessageId(u64);

impl MessageId {
    /// Creates a non-zero message identity.
    pub const fn new(value: u64) -> Option<Self> {
        if value == 0 { None } else { Some(Self(value)) }
    }

    /// Returns the numeric value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Correlates a request with its one-shot response.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CorrelationId(u64);

impl CorrelationId {
    /// Returns the numeric value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Address of one specific actor process.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ActorAddress {
    /// Stable logical identity.
    pub id: ActorId,
    /// Process incarnation required for delivery.
    pub incarnation: Incarnation,
}

/// Fixed-size trace propagation context.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TraceContext {
    /// End-to-end trace identity.
    pub trace_id: [u8; 16],
    /// Current span identity.
    pub span_id: [u8; 8],
}

/// Delivery intent carried by an envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvelopeKind {
    /// Fire-and-observe delivery.
    Tell,
    /// Request expecting one correlated response.
    Ask(CorrelationId),
    /// One copy of a broadcast operation.
    Broadcast,
}

/// Typed local actor envelope.
#[derive(Debug)]
pub struct Envelope<M> {
    /// Unique message identity.
    pub message_id: MessageId,
    /// Optional originating actor process.
    pub sender: Option<ActorAddress>,
    /// Exact target process.
    pub target: ActorAddress,
    /// Monotonic deadline after which the message is not delivered.
    pub deadline: Option<Instant>,
    /// Typed message payload.
    pub payload: M,
    /// Trace propagation data.
    pub trace: TraceContext,
    /// Delivery operation kind.
    pub kind: EnvelopeKind,
}

/// The strongest guarantee represented by a successful send receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryStage {
    /// The target mailbox accepted the message; handling is not implied.
    Enqueued,
}

/// Successful typed message admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliveryReceipt {
    /// Identity assigned to the message.
    pub message_id: MessageId,
    /// Guarantee represented by this receipt.
    pub stage: DeliveryStage,
    /// Target queue depth immediately after admission.
    pub queue_depth: usize,
}

/// Reason a message could not be delivered to actor code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeadLetterReason {
    /// The envelope targeted an obsolete process incarnation.
    StaleIncarnation,
    /// The deadline elapsed before mailbox admission.
    ExpiredBeforeEnqueue,
    /// The deadline elapsed while waiting in the mailbox.
    ExpiredBeforeDequeue,
    /// The mailbox had no capacity.
    MailboxFull,
    /// The actor process was no longer accepting messages.
    ActorClosed,
}

/// Payload-free dead-letter record safe to retain without cloning messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeadLetter {
    /// Rejected message identity.
    pub message_id: MessageId,
    /// Address selected by the sender.
    pub target: ActorAddress,
    /// Delivery failure classification.
    pub reason: DeadLetterReason,
}

/// Local type-erased envelope, deliberately separate from wire-safe formats.
pub struct DynamicEnvelope {
    payload: Box<dyn Any + Send>,
}

impl DynamicEnvelope {
    /// Erases one local payload type.
    pub fn new<T: Send + 'static>(payload: T) -> Self {
        Self {
            payload: Box::new(payload),
        }
    }

    /// Restores the expected payload type or returns the unchanged envelope.
    pub fn downcast<T: Send + 'static>(self) -> Result<T, Self> {
        match self.payload.downcast::<T>() {
            Ok(payload) => Ok(*payload),
            Err(payload) => Err(Self { payload }),
        }
    }
}

#[cfg(test)]
struct PendingTable {
    capacity: usize,
    state: Mutex<PendingState>,
}
#[cfg(test)]
struct PendingState {
    closed: bool,
    entries: HashMap<CorrelationId, PendingEntry>,
}
#[cfg(test)]
struct PendingEntry {
    sender: mpsc::SyncSender<Box<dyn Any + Send>>,
    deadline: Instant,
}

#[cfg(test)]
impl PendingTable {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            state: Mutex::new(PendingState {
                closed: false,
                entries: HashMap::with_capacity(capacity),
            }),
        }
    }

    fn insert(
        &self,
        correlation: CorrelationId,
        deadline: Instant,
    ) -> Result<mpsc::Receiver<Box<dyn Any + Send>>, PendingInsertError> {
        let mut state = lock(&self.state);
        if state.closed {
            return Err(PendingInsertError::Closed);
        }
        if state.entries.len() == self.capacity {
            return Err(PendingInsertError::Full);
        }
        let (sender, receiver) = mpsc::sync_channel(1);
        state
            .entries
            .insert(correlation, PendingEntry { sender, deadline });
        Ok(receiver)
    }

    fn respond<R>(&self, correlation: CorrelationId, response: R) -> Result<(), RespondError>
    where
        R: Send + 'static,
    {
        let Some(entry) = lock(&self.state).entries.remove(&correlation) else {
            return Err(RespondError::NotPending);
        };
        if Instant::now() >= entry.deadline {
            return Err(RespondError::Expired);
        }
        entry
            .sender
            .try_send(Box::new(response))
            .map_err(|_| RespondError::ReceiverDropped)
    }

    fn remove(&self, correlation: CorrelationId) {
        lock(&self.state).entries.remove(&correlation);
    }

    fn close(&self) {
        let mut state = lock(&self.state);
        state.closed = true;
        state.entries.clear();
    }
}

#[cfg(test)]
enum PendingInsertError {
    Full,
    Closed,
}

/// One-shot typed response waiter.
#[cfg(test)]
pub struct AskHandle<R> {
    correlation: CorrelationId,
    deadline: Instant,
    receiver: mpsc::Receiver<Box<dyn Any + Send>>,
    pending: Arc<PendingTable>,
    completed: bool,
    marker: PhantomData<R>,
}

#[cfg(test)]
impl<R> AskHandle<R>
where
    R: Send + 'static,
{
    /// Returns the correlation identity assigned to this request.
    #[must_use]
    pub const fn correlation(&self) -> CorrelationId {
        self.correlation
    }

    /// Waits until response, timeout, actor termination, or type mismatch.
    pub fn wait(mut self) -> Result<R, AskWaitError> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        let result = self.receiver.recv_timeout(remaining);
        self.completed = true;
        self.pending.remove(self.correlation);
        match result {
            Ok(response) => response
                .downcast::<R>()
                .map(|value| *value)
                .map_err(|_| AskWaitError::TypeMismatch),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(AskWaitError::Timeout),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(AskWaitError::ResponderDropped),
        }
    }
}

#[cfg(test)]
impl<R> Drop for AskHandle<R> {
    fn drop(&mut self) {
        if !self.completed {
            self.pending.remove(self.correlation);
        }
    }
}

/// Failure to complete an ask operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AskWaitError {
    /// The request deadline elapsed.
    Timeout,
    /// Actor termination dropped the pending responder.
    ResponderDropped,
    /// Response type differed from the requested type.
    TypeMismatch,
}

/// Failure to publish a correlated response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RespondError {
    /// No pending request exists; it may be duplicate or late.
    NotPending,
    /// The request deadline elapsed.
    Expired,
    /// The response waiter was dropped.
    ReceiverDropped,
}

impl fmt::Display for AskWaitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}
impl Error for AskWaitError {}
impl fmt::Display for RespondError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("request is no longer awaiting a response")
    }
}
impl Error for RespondError {}

#[cfg(test)]
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod envelope_tests {
    use super::*;

    #[test]
    fn identity_and_address_include_the_process_incarnation() {
        assert_eq!(MessageId::new(0), None);
        assert_eq!(MessageId::new(7).unwrap().get(), 7);
        assert_eq!(CorrelationId(11).get(), 11);
        let address = ActorAddress {
            id: ActorId::new(1).unwrap(),
            incarnation: Incarnation::new(1).unwrap(),
        };
        let replacement = ActorAddress {
            incarnation: Incarnation::new(2).unwrap(),
            ..address
        };
        assert_ne!(address, replacement);
        let envelope = Envelope {
            message_id: MessageId::new(7).unwrap(),
            sender: Some(address),
            target: replacement,
            deadline: Some(Instant::now()),
            payload: String::from("owned message"),
            trace: TraceContext::default(),
            kind: EnvelopeKind::Ask(CorrelationId(11)),
        };
        assert_eq!(envelope.trace.trace_id, [0; 16]);
        assert_eq!(envelope.trace.span_id, [0; 8]);
        assert_eq!(envelope.sender, Some(address));
        assert_eq!(envelope.target, replacement);
        assert!(envelope.deadline.is_some());
        assert_eq!(envelope.payload, "owned message");
        assert_eq!(envelope.kind, EnvelopeKind::Ask(CorrelationId(11)));
        let receipt = DeliveryReceipt {
            message_id: envelope.message_id,
            stage: DeliveryStage::Enqueued,
            queue_depth: 1,
        };
        assert_eq!(receipt.stage, DeliveryStage::Enqueued);
        assert_eq!(receipt.queue_depth, 1);
    }

    #[test]
    fn dynamic_envelope_downcast_failure_preserves_envelope() {
        let envelope = DynamicEnvelope::new("payload".to_owned());
        let envelope = envelope.downcast::<u64>().err().unwrap();
        let Ok(payload) = envelope.downcast::<String>() else {
            panic!("string payload should survive a failed downcast");
        };
        assert_eq!(payload, "payload");
    }
}

#[cfg(test)]
mod pending_tests {
    use super::*;
    use std::time::Duration;

    fn waiter<R>(table: &Arc<PendingTable>, id: u64, deadline: Instant) -> AskHandle<R> {
        let correlation = CorrelationId(id);
        let Ok(receiver) = table.insert(correlation, deadline) else {
            panic!("pending capacity should be available");
        };
        AskHandle {
            correlation,
            deadline,
            receiver,
            pending: Arc::clone(table),
            completed: false,
            marker: PhantomData,
        }
    }

    #[test]
    fn bounded_first_response_and_type_checking() {
        let table = Arc::new(PendingTable::new(1));
        let deadline = Instant::now() + Duration::from_secs(1);
        let response = waiter::<u64>(&table, 1, deadline);
        assert_eq!(response.correlation().get(), 1);
        assert!(matches!(
            table.insert(CorrelationId(2), deadline),
            Err(PendingInsertError::Full)
        ));
        table.respond(CorrelationId(1), 7_u64).unwrap();
        assert_eq!(
            table.respond(CorrelationId(1), 8_u64),
            Err(RespondError::NotPending)
        );
        assert_eq!(response.wait(), Ok(7));
        let response = waiter::<u64>(&table, 2, deadline);
        table.respond(CorrelationId(2), "wrong type").unwrap();
        assert_eq!(response.wait(), Err(AskWaitError::TypeMismatch));
    }

    #[test]
    fn timeout_drop_expiry_and_close_release_entries() {
        let table = Arc::new(PendingTable::new(1));
        let expired = Instant::now();
        let response = waiter::<u64>(&table, 1, expired);
        assert_eq!(response.wait(), Err(AskWaitError::Timeout));
        assert_eq!(
            table.respond(CorrelationId(1), 1_u64),
            Err(RespondError::NotPending)
        );
        let response = waiter::<u64>(&table, 2, expired);
        assert_eq!(
            table.respond(CorrelationId(2), 1_u64),
            Err(RespondError::Expired)
        );
        drop(response);
        let deadline = Instant::now() + Duration::from_secs(1);
        drop(waiter::<u64>(&table, 3, deadline));
        assert!(lock(&table.state).entries.is_empty());
        let response = waiter::<u64>(&table, 4, deadline);
        table.close();
        assert_eq!(response.wait(), Err(AskWaitError::ResponderDropped));
        assert!(matches!(
            table.insert(CorrelationId(5), deadline),
            Err(PendingInsertError::Closed)
        ));
    }
}
