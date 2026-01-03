//! A bounded event journal with explicit overload outcomes.

use crate::{
    clock::Clock,
    sequence::{Sequence, SequenceAllocator, SequenceError},
};
use std::{
    collections::{BTreeMap, VecDeque},
    error::Error,
    fmt,
    num::NonZeroUsize,
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

/// A validated event kind.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct EventKind(String);

impl EventKind {
    /// Parses a non-empty event kind.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty or whitespace-only value.
    pub fn new(value: impl Into<String>) -> Result<Self, JournalError> {
        let value = value.into();
        if value.trim().is_empty() {
            Err(JournalError::EmptyKind)
        } else {
            Ok(Self(value))
        }
    }

    /// Returns the event kind text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An immutable event captured by the journal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventRecord {
    /// Globally unique sequence within this journal.
    pub sequence: Sequence,
    /// Monotonic time since journal creation.
    pub monotonic_at: Duration,
    /// Event classification.
    pub kind: EventKind,
    /// Structured, already-redacted fields.
    pub fields: BTreeMap<String, String>,
}

/// Behavior when the journal reaches capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OverflowPolicy {
    /// Reject the incoming event and increment the drop counter.
    DropNewest,
    /// Replace the newest event of the same kind, or drop when none exists.
    CoalesceSameKind,
}

/// Observable result of recording an event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JournalNotice {
    /// A new record was appended.
    Recorded(EventRecord),
    /// A same-kind record was replaced at capacity.
    Coalesced {
        /// Replacement record.
        record: EventRecord,
        /// Cumulative coalesced-event count.
        total: u64,
    },
    /// The incoming event was rejected at capacity.
    Dropped {
        /// Cumulative dropped-event count.
        total: u64,
    },
}

/// Current overload counters and retained size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JournalStats {
    /// Number of retained records.
    pub retained: usize,
    /// Number of rejected records.
    pub dropped: u64,
    /// Number of same-kind replacements.
    pub coalesced: u64,
}

#[derive(Debug)]
struct JournalState {
    records: VecDeque<EventRecord>,
    subscribers: Vec<mpsc::Sender<JournalNotice>>,
    dropped: u64,
    coalesced: u64,
}

/// Thread-safe bounded event storage and notification.
pub struct EventJournal {
    capacity: NonZeroUsize,
    policy: OverflowPolicy,
    clock: Arc<dyn Clock>,
    origin: Instant,
    sequences: SequenceAllocator,
    state: Mutex<JournalState>,
}

impl fmt::Debug for EventJournal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EventJournal")
            .field("capacity", &self.capacity)
            .field("policy", &self.policy)
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl EventJournal {
    /// Creates a journal using the supplied clock and overflow policy.
    #[must_use]
    pub fn new<C>(capacity: NonZeroUsize, policy: OverflowPolicy, clock: Arc<C>) -> Self
    where
        C: Clock + 'static,
    {
        let origin = clock.now();
        Self {
            capacity,
            policy,
            clock,
            origin,
            sequences: SequenceAllocator::new(),
            state: Mutex::new(JournalState {
                records: VecDeque::with_capacity(capacity.get()),
                subscribers: Vec::new(),
                dropped: 0,
                coalesced: 0,
            }),
        }
    }

    /// Records an event or reports the explicit overload action.
    ///
    /// # Errors
    ///
    /// Returns an error for poisoned state, a backwards clock, counter
    /// overflow, or exhausted sequence numbers.
    pub fn record(
        &self,
        kind: EventKind,
        fields: BTreeMap<String, String>,
    ) -> Result<JournalNotice, JournalError> {
        let now = self.clock.now();
        let monotonic_at = now
            .checked_duration_since(self.origin)
            .ok_or(JournalError::ClockWentBackwards)?;
        let mut state = self.state.lock().map_err(|_| JournalError::Poisoned)?;

        let notice = if state.records.len() < self.capacity.get() {
            let record = self.new_record(monotonic_at, kind, fields)?;
            state.records.push_back(record.clone());
            JournalNotice::Recorded(record)
        } else if self.policy == OverflowPolicy::CoalesceSameKind {
            if let Some(index) = state.records.iter().rposition(|record| record.kind == kind) {
                let record = self.new_record(monotonic_at, kind, fields)?;
                state.records[index] = record.clone();
                state.coalesced = state
                    .coalesced
                    .checked_add(1)
                    .ok_or(JournalError::CounterOverflow)?;
                JournalNotice::Coalesced {
                    record,
                    total: state.coalesced,
                }
            } else {
                state.dropped = state
                    .dropped
                    .checked_add(1)
                    .ok_or(JournalError::CounterOverflow)?;
                JournalNotice::Dropped {
                    total: state.dropped,
                }
            }
        } else {
            state.dropped = state
                .dropped
                .checked_add(1)
                .ok_or(JournalError::CounterOverflow)?;
            JournalNotice::Dropped {
                total: state.dropped,
            }
        };

        state
            .subscribers
            .retain(|subscriber| subscriber.send(notice.clone()).is_ok());
        Ok(notice)
    }

    /// Subscribes to subsequent record and overload notices.
    ///
    /// # Errors
    ///
    /// Returns an error if journal state is poisoned.
    pub fn subscribe(&self) -> Result<mpsc::Receiver<JournalNotice>, JournalError> {
        let (sender, receiver) = mpsc::channel();
        self.state
            .lock()
            .map_err(|_| JournalError::Poisoned)?
            .subscribers
            .push(sender);
        Ok(receiver)
    }

    /// Returns a stable snapshot of retained records.
    ///
    /// # Errors
    ///
    /// Returns an error if journal state is poisoned.
    pub fn snapshot(&self) -> Result<Vec<EventRecord>, JournalError> {
        self.state
            .lock()
            .map(|state| state.records.iter().cloned().collect())
            .map_err(|_| JournalError::Poisoned)
    }

    /// Returns retained size and cumulative overload counters.
    ///
    /// # Errors
    ///
    /// Returns an error if journal state is poisoned.
    pub fn stats(&self) -> Result<JournalStats, JournalError> {
        self.state
            .lock()
            .map(|state| JournalStats {
                retained: state.records.len(),
                dropped: state.dropped,
                coalesced: state.coalesced,
            })
            .map_err(|_| JournalError::Poisoned)
    }

    fn new_record(
        &self,
        monotonic_at: Duration,
        kind: EventKind,
        fields: BTreeMap<String, String>,
    ) -> Result<EventRecord, JournalError> {
        Ok(EventRecord {
            sequence: self.sequences.allocate()?,
            monotonic_at,
            kind,
            fields,
        })
    }
}

/// Journal validation, time, capacity, or synchronization errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JournalError {
    /// An event kind was empty.
    EmptyKind,
    /// The injected clock returned an instant before journal creation.
    ClockWentBackwards,
    /// A diagnostic counter exceeded its representable range.
    CounterOverflow,
    /// Shared state was poisoned by a panicking thread.
    Poisoned,
    /// Event sequence numbers were exhausted.
    SequenceExhausted,
}

impl From<SequenceError> for JournalError {
    fn from(_: SequenceError) -> Self {
        Self::SequenceExhausted
    }
}

impl fmt::Display for JournalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyKind => formatter.write_str("event kind cannot be empty"),
            Self::ClockWentBackwards => formatter.write_str("event clock moved backwards"),
            Self::CounterOverflow => formatter.write_str("journal counter overflowed"),
            Self::Poisoned => formatter.write_str("journal state is poisoned"),
            Self::SequenceExhausted => formatter.write_str("event sequence space is exhausted"),
        }
    }
}

impl Error for JournalError {}
