//! Typed local message identities, envelopes, and admission outcomes.

use crate::actor::ActorId;
use crate::async_actor::Incarnation;
use std::any::Any;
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
