//! Lock-free monotonic sequence allocation.

use std::{
    error::Error,
    fmt,
    sync::atomic::{AtomicU64, Ordering},
};

/// A non-repeating sequence number allocated within one allocator.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sequence(u64);

impl Sequence {
    /// Returns the numeric sequence value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Allocates strictly increasing sequence numbers across threads.
#[derive(Debug)]
pub struct SequenceAllocator {
    next: AtomicU64,
}

impl SequenceAllocator {
    /// Creates an allocator whose first result is one.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next: AtomicU64::new(1),
        }
    }

    /// Allocates the next sequence number.
    ///
    /// # Errors
    ///
    /// Returns an error after the sequence space is exhausted.
    pub fn allocate(&self) -> Result<Sequence, SequenceError> {
        let mut current = self.next.load(Ordering::Acquire);
        loop {
            let next = current.checked_add(1).ok_or(SequenceError::Exhausted)?;
            match self.next.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Sequence(current)),
                Err(observed) => current = observed,
            }
        }
    }
}

impl Default for SequenceAllocator {
    fn default() -> Self {
        Self::new()
    }
}

/// Sequence allocation failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SequenceError {
    /// Every representable sequence number has been allocated.
    Exhausted,
}

impl fmt::Display for SequenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("sequence space is exhausted")
    }
}

impl Error for SequenceError {}
