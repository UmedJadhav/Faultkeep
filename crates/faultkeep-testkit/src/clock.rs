//! Deterministic monotonic and wall-clock control.

use std::{
    error::Error,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

pub use faultkeep_core::time::Clock;

/// A manually advanced monotonic clock with independently controlled wall time.
#[derive(Clone, Debug)]
pub struct ManualClock {
    origin: Instant,
    elapsed_nanos: Arc<AtomicU64>,
    wall_time: Arc<Mutex<SystemTime>>,
}

impl ManualClock {
    /// Creates a clock at the supplied monotonic and wall-clock values.
    #[must_use]
    pub fn new(monotonic: Instant, wall_time: SystemTime) -> Self {
        Self {
            origin: monotonic,
            elapsed_nanos: Arc::new(AtomicU64::new(0)),
            wall_time: Arc::new(Mutex::new(wall_time)),
        }
    }

    /// Advances monotonic time without changing wall time.
    ///
    /// # Errors
    ///
    /// Returns an error when the duration cannot be represented or the
    /// resulting instant would overflow.
    pub fn advance(&self, duration: Duration) -> Result<Instant, ClockError> {
        let delta = u64::try_from(duration.as_nanos()).map_err(|_| ClockError::OutOfRange)?;
        let mut current = self.elapsed_nanos.load(Ordering::Acquire);

        loop {
            let next = current.checked_add(delta).ok_or(ClockError::OutOfRange)?;
            let instant = self
                .origin
                .checked_add(Duration::from_nanos(next))
                .ok_or(ClockError::OutOfRange)?;
            match self.elapsed_nanos.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(instant),
                Err(observed) => current = observed,
            }
        }
    }

    /// Returns the independently controlled wall-clock value.
    ///
    /// # Errors
    ///
    /// Returns an error if another thread poisoned the wall-clock lock.
    pub fn wall_time(&self) -> Result<SystemTime, ClockError> {
        self.wall_time
            .lock()
            .map(|wall_time| *wall_time)
            .map_err(|_| ClockError::Poisoned)
    }

    /// Changes wall time without changing monotonic time.
    ///
    /// # Errors
    ///
    /// Returns an error if another thread poisoned the wall-clock lock.
    pub fn set_wall_time(&self, wall_time: SystemTime) -> Result<(), ClockError> {
        let mut current = self.wall_time.lock().map_err(|_| ClockError::Poisoned)?;
        *current = wall_time;
        Ok(())
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        self.origin + Duration::from_nanos(self.elapsed_nanos.load(Ordering::Acquire))
    }
}

/// A monotonic deadline detached from wall-clock changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Deadline(Instant);

impl Deadline {
    /// Creates a deadline relative to the supplied clock.
    ///
    /// # Errors
    ///
    /// Returns an error if the deadline would overflow `Instant`.
    pub fn after(clock: &impl Clock, duration: Duration) -> Result<Self, ClockError> {
        clock
            .now()
            .checked_add(duration)
            .map(Self)
            .ok_or(ClockError::OutOfRange)
    }

    /// Reports whether the deadline has elapsed on the supplied clock.
    #[must_use]
    pub fn is_elapsed(self, clock: &impl Clock) -> bool {
        clock.now() >= self.0
    }
}

/// Errors produced by deterministic clock operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClockError {
    /// A duration or resulting instant cannot be represented.
    OutOfRange,
    /// Shared wall-clock state was poisoned by a panicking thread.
    Poisoned,
}

impl fmt::Display for ClockError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange => formatter.write_str("clock value is out of range"),
            Self::Poisoned => formatter.write_str("clock state is poisoned"),
        }
    }
}

impl Error for ClockError {}
