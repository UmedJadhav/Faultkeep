//! Typed local message identities, envelopes, and admission outcomes.

use crate::actor::ActorId;
use crate::async_actor::{
    Actor, ActorContext, ActorFactory, AsyncActorConfig, AsyncActorJoinHandle,
    AsyncActorSpawnError, AsyncSendError, AsyncSendReceipt, Incarnation, TryReceiveError,
    spawn_async_actor,
};
use crate::executor::Executor;

use std::any::Any;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard};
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

#[derive(Debug)]
struct DeadLetters {
    capacity: usize,
    records: Mutex<VecDeque<DeadLetter>>,
}

impl DeadLetters {
    fn record(&self, record: DeadLetter) {
        let mut records = lock(&self.records);
        if records.len() == self.capacity {
            records.pop_front();
        }
        records.push_back(record);
    }
}

/// Read-only access to bounded dead-letter history.
#[derive(Clone, Debug)]
pub struct DeadLetterView {
    inner: Arc<DeadLetters>,
}

impl DeadLetterView {
    /// Returns a stable oldest-to-newest snapshot.
    #[must_use]
    pub fn snapshot(&self) -> Vec<DeadLetter> {
        lock(&self.inner.records).iter().copied().collect()
    }
}

/// Actor API that receives complete protocol envelopes.
pub trait MessagingActor: Send + 'static {
    /// Typed payload accepted by the actor.
    type Message: Send + 'static;
    /// Application failure returned by the actor.
    type Error: Error + Send + Sync + 'static;
    /// Actor execution future.
    type Run: Future<Output = Result<(), Self::Error>> + Send + 'static;

    /// Runs fresh actor state with its protocol-aware context.
    fn run(self, context: MessagingContext<Self::Message>) -> Self::Run;
}

/// Protocol-aware actor context.
pub struct MessagingContext<M> {
    inner: ActorContext<Envelope<M>>,
    sequence: Arc<AtomicU64>,
    pending: Arc<PendingTable>,
    dead_letters: Arc<DeadLetters>,
}

impl<M> MessagingContext<M> {
    /// Returns this actor process address.
    #[must_use]
    pub fn address(&self) -> ActorAddress {
        ActorAddress {
            id: self.inner.id(),
            incarnation: self.inner.incarnation(),
        }
    }

    /// Returns a sending reference to this actor.
    #[must_use]
    pub fn actor_ref(&self) -> MessagingRef<M> {
        MessagingRef::from_parts(
            self.inner.actor_ref(),
            Arc::clone(&self.sequence),
            Arc::clone(&self.pending),
            Arc::clone(&self.dead_letters),
        )
    }

    /// Receives the next non-expired envelope.
    pub async fn recv(&mut self) -> Option<Envelope<M>> {
        loop {
            let envelope = self.inner.recv().await?;
            if envelope
                .deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
            {
                self.dead_letters.record(DeadLetter {
                    message_id: envelope.message_id,
                    target: envelope.target,
                    reason: DeadLetterReason::ExpiredBeforeDequeue,
                });
            } else {
                return Some(envelope);
            }
        }
    }

    /// Attempts to receive the next non-expired envelope.
    pub fn try_recv(&mut self) -> Result<Envelope<M>, TryReceiveError> {
        loop {
            let envelope = self.inner.try_recv()?;
            if envelope
                .deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
            {
                self.dead_letters.record(DeadLetter {
                    message_id: envelope.message_id,
                    target: envelope.target,
                    reason: DeadLetterReason::ExpiredBeforeDequeue,
                });
            } else {
                return Ok(envelope);
            }
        }
    }

    /// Completes one pending request. The first response wins.
    pub fn respond<R>(&self, correlation: CorrelationId, response: R) -> Result<(), RespondError>
    where
        R: Send + 'static,
    {
        self.pending.respond(correlation, response)
    }
}

/// Typed protocol sending handle.
pub struct MessagingRef<M> {
    inner: crate::async_actor::AsyncActorRef<Envelope<M>>,
    sequence: Arc<AtomicU64>,
    pending: Arc<PendingTable>,
    dead_letters: Arc<DeadLetters>,
}

/// Reference and join capability returned for one protocol-aware actor.
pub type MessagingActorHandle<M, E> = (MessagingRef<M>, AsyncActorJoinHandle<E>);

impl<M> Clone for MessagingRef<M> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            sequence: Arc::clone(&self.sequence),
            pending: Arc::clone(&self.pending),
            dead_letters: Arc::clone(&self.dead_letters),
        }
    }
}

impl<M> MessagingRef<M> {
    fn from_parts(
        inner: crate::async_actor::AsyncActorRef<Envelope<M>>,
        sequence: Arc<AtomicU64>,
        pending: Arc<PendingTable>,
        dead_letters: Arc<DeadLetters>,
    ) -> Self {
        Self {
            inner,
            sequence,
            pending,
            dead_letters,
        }
    }

    /// Returns the exact target address.
    #[must_use]
    pub fn address(&self) -> ActorAddress {
        ActorAddress {
            id: self.inner.id(),
            incarnation: self.inner.incarnation(),
        }
    }

    /// Returns bounded dead-letter history for this actor process.
    #[must_use]
    pub fn dead_letters(&self) -> DeadLetterView {
        DeadLetterView {
            inner: Arc::clone(&self.dead_letters),
        }
    }

    /// Enqueues a typed fire-and-observe message.
    pub fn tell(&self, payload: M) -> Result<DeliveryReceipt, TellError<M>> {
        let Some(message_id) = self.next_message_id() else {
            return Err(TellError::IdExhausted(payload));
        };
        let envelope = Envelope {
            message_id,
            sender: None,
            target: self.address(),
            deadline: None,
            payload,
            trace: TraceContext::default(),
            kind: EnvelopeKind::Tell,
        };
        self.tell_envelope(envelope)
    }

    /// Enqueues a fully specified envelope after address and deadline validation.
    pub fn tell_envelope(&self, envelope: Envelope<M>) -> Result<DeliveryReceipt, TellError<M>> {
        if envelope.target != self.address() {
            self.reject(&envelope, DeadLetterReason::StaleIncarnation);
            return Err(TellError::StaleIncarnation(envelope.payload));
        }
        if envelope
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.reject(&envelope, DeadLetterReason::ExpiredBeforeEnqueue);
            return Err(TellError::Expired(envelope.payload));
        }
        let message_id = envelope.message_id;
        match self.inner.try_send(envelope) {
            Ok(AsyncSendReceipt { queue_depth }) => Ok(DeliveryReceipt {
                message_id,
                stage: DeliveryStage::Enqueued,
                queue_depth,
            }),
            Err(AsyncSendError::Full(envelope)) => {
                self.reject(&envelope, DeadLetterReason::MailboxFull);
                Err(TellError::Full(envelope.payload))
            }
            Err(AsyncSendError::Closed(envelope)) => {
                self.reject(&envelope, DeadLetterReason::ActorClosed);
                Err(TellError::Closed(envelope.payload))
            }
        }
    }

    /// Starts a bounded one-shot request.
    pub fn ask<R>(&self, payload: M, deadline: Instant) -> Result<AskHandle<R>, AskError<M>>
    where
        R: Send + 'static,
    {
        let Some(correlation_value) = self.next_raw_id() else {
            return Err(AskError::IdExhausted(payload));
        };
        let Some(message_value) = self.next_raw_id() else {
            return Err(AskError::IdExhausted(payload));
        };
        let correlation = CorrelationId(correlation_value);
        let message_id = MessageId(message_value);
        let receiver = match self.pending.insert(correlation, deadline) {
            Ok(receiver) => receiver,
            Err(PendingInsertError::Full) => return Err(AskError::PendingFull(payload)),
            Err(PendingInsertError::Closed) => return Err(AskError::ResponderClosed(payload)),
        };
        let envelope = Envelope {
            message_id,
            sender: None,
            target: self.address(),
            deadline: Some(deadline),
            payload,
            trace: TraceContext::default(),
            kind: EnvelopeKind::Ask(correlation),
        };
        if let Err(error) = self.tell_envelope(envelope) {
            self.pending.remove(correlation);
            return Err(AskError::Send(error));
        }
        Ok(AskHandle {
            correlation,
            deadline,
            receiver,
            pending: Arc::clone(&self.pending),
            completed: false,
            marker: PhantomData,
        })
    }

    fn next_raw_id(&self) -> Option<u64> {
        self.sequence
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .ok()
    }

    fn next_message_id(&self) -> Option<MessageId> {
        self.next_raw_id().map(MessageId)
    }

    fn reject(&self, envelope: &Envelope<M>, reason: DeadLetterReason) {
        self.dead_letters.record(DeadLetter {
            message_id: envelope.message_id,
            target: envelope.target,
            reason,
        });
    }
}

/// Spawns a protocol-aware actor using a fresh-state factory.
pub fn spawn_messaging_actor<A, F>(
    executor: &Executor,
    id: ActorId,
    incarnation: Incarnation,
    config: AsyncActorConfig,
    mut factory: F,
) -> Result<MessagingActorHandle<A::Message, A::Error>, AsyncActorSpawnError>
where
    A: MessagingActor,
    F: ActorFactory<A>,
{
    let pending = Arc::new(PendingTable::new(config.mailbox_capacity));
    let sequence = Arc::new(AtomicU64::new(1));
    let dead_letters = Arc::new(DeadLetters {
        capacity: config.mailbox_capacity,
        records: Mutex::new(VecDeque::with_capacity(config.mailbox_capacity)),
    });
    let adapter_pending = Arc::clone(&pending);
    let adapter_sequence = Arc::clone(&sequence);
    let adapter_dead_letters = Arc::clone(&dead_letters);
    let (actor_ref, join) =
        spawn_async_actor(executor, id, incarnation, config, move || Adapter {
            actor: factory.create(),
            sequence: Arc::clone(&adapter_sequence),
            pending: Arc::clone(&adapter_pending),
            dead_letters: Arc::clone(&adapter_dead_letters),
        })?;
    Ok((
        MessagingRef::from_parts(actor_ref, sequence, pending, dead_letters),
        join,
    ))
}

struct Adapter<A> {
    actor: A,
    sequence: Arc<AtomicU64>,
    pending: Arc<PendingTable>,
    dead_letters: Arc<DeadLetters>,
}

impl<A> Actor for Adapter<A>
where
    A: MessagingActor,
{
    type Message = Envelope<A::Message>;
    type Error = A::Error;
    type Run = Pin<Box<dyn Future<Output = Result<(), A::Error>> + Send>>;
    fn run(self, context: ActorContext<Self::Message>) -> Self::Run {
        Box::pin(async move {
            let _close = ClosePending(Arc::clone(&self.pending));
            self.actor
                .run(MessagingContext {
                    inner: context,
                    sequence: self.sequence,
                    pending: self.pending,
                    dead_letters: self.dead_letters,
                })
                .await
        })
    }
}

struct ClosePending(Arc<PendingTable>);
impl Drop for ClosePending {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Tell admission error preserving the payload.
#[derive(Debug)]
pub enum TellError<M> {
    /// Message identifiers were exhausted.
    IdExhausted(M),
    /// The envelope targeted another incarnation.
    StaleIncarnation(M),
    /// The deadline elapsed before admission.
    Expired(M),
    /// The target mailbox was full.
    Full(M),
    /// The target actor was closed.
    Closed(M),
}

impl<M> fmt::Display for TellError<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("message was not enqueued")
    }
}
impl<M: fmt::Debug> Error for TellError<M> {}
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

struct PendingTable {
    capacity: usize,
    state: Mutex<PendingState>,
}
struct PendingState {
    closed: bool,
    entries: HashMap<CorrelationId, PendingEntry>,
}
struct PendingEntry {
    sender: mpsc::SyncSender<Box<dyn Any + Send>>,
    deadline: Instant,
}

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

enum PendingInsertError {
    Full,
    Closed,
}

/// One-shot typed response waiter.
pub struct AskHandle<R> {
    correlation: CorrelationId,
    deadline: Instant,
    receiver: mpsc::Receiver<Box<dyn Any + Send>>,
    pending: Arc<PendingTable>,
    completed: bool,
    marker: PhantomData<R>,
}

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

impl<R> Drop for AskHandle<R> {
    fn drop(&mut self) {
        if !self.completed {
            self.pending.remove(self.correlation);
        }
    }
}

/// Ask construction or admission failure preserving the request payload.
#[derive(Debug)]
pub enum AskError<M> {
    /// Correlation or message identifiers were exhausted.
    IdExhausted(M),
    /// The bounded pending-request table was full.
    PendingFull(M),
    /// The responder was already closed.
    ResponderClosed(M),
    /// Envelope admission failed.
    Send(TellError<M>),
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

impl<M> fmt::Display for AskError<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("request was not enqueued")
    }
}
impl<M: fmt::Debug> Error for AskError<M> {}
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

#[cfg(test)]
mod admission_tests {
    use super::*;
    use crate::async_actor::{Actor, ActorContext, AsyncActorConfig, spawn_async_actor};
    use crate::executor::{Executor, ExecutorConfig};
    use std::convert::Infallible;
    use std::future::{Future, pending};
    use std::pin::Pin;

    struct Idle;
    impl Actor for Idle {
        type Message = Envelope<u8>;
        type Error = Infallible;
        type Run = Pin<Box<dyn Future<Output = Result<(), Infallible>> + Send>>;
        fn run(self, _: ActorContext<Self::Message>) -> Self::Run {
            Box::pin(async { pending().await })
        }
    }

    #[test]
    fn address_deadline_capacity_and_closure_are_distinct() {
        let executor = Executor::new(ExecutorConfig { max_tasks: 1 }).unwrap();
        let (inner, join) = spawn_async_actor(
            &executor,
            ActorId::new(1).unwrap(),
            Incarnation::new(2).unwrap(),
            AsyncActorConfig::new(1).unwrap(),
            || Idle,
        )
        .unwrap();
        let sender = MessagingRef::from_parts(
            inner,
            Arc::new(AtomicU64::new(1)),
            Arc::new(PendingTable::new(1)),
            Arc::new(DeadLetters {
                capacity: 2,
                records: Mutex::new(VecDeque::new()),
            }),
        );
        let view = sender.dead_letters();
        let envelope = |target, deadline| Envelope {
            message_id: MessageId::new(99).unwrap(),
            sender: None,
            target,
            deadline,
            payload: 7,
            trace: TraceContext::default(),
            kind: EnvelopeKind::Tell,
        };
        let stale = ActorAddress {
            id: sender.address().id,
            incarnation: Incarnation::new(1).unwrap(),
        };
        assert!(matches!(
            sender.tell_envelope(envelope(stale, Some(Instant::now()))),
            Err(TellError::StaleIncarnation(7))
        ));
        assert_eq!(
            view.snapshot()[0].reason,
            DeadLetterReason::StaleIncarnation
        );
        assert!(matches!(
            sender.tell_envelope(envelope(sender.address(), Some(Instant::now()))),
            Err(TellError::Expired(7))
        ));
        let receipt = sender.tell(1).unwrap();
        assert_eq!(receipt.stage, DeliveryStage::Enqueued);
        assert_eq!(receipt.queue_depth, 1);
        assert!(matches!(sender.clone().tell(2), Err(TellError::Full(2))));
        let records = view.snapshot();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].reason, DeadLetterReason::ExpiredBeforeEnqueue);
        assert_eq!(records[1].reason, DeadLetterReason::MailboxFull);
        sender.inner.stop().unwrap();
        join.join().unwrap();
        assert!(matches!(sender.tell(3), Err(TellError::Closed(3))));
        assert_eq!(view.snapshot()[1].reason, DeadLetterReason::ActorClosed);
        sender.sequence.store(u64::MAX, Ordering::Relaxed);
        assert!(matches!(sender.tell(4), Err(TellError::IdExhausted(4))));
    }
}
