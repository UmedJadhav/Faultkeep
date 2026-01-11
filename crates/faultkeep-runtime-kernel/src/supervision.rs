//! Restart supervision with bounded intensity and deterministic timing hooks.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// Backoff jitter selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Jitter {
    /// Use the computed delay unchanged.
    None,
    /// Add an injected random duration from zero through the computed delay.
    Full,
}

/// Validated restart limits and delay behavior.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestartPolicy {
    /// Maximum restarts admitted inside `within`.
    pub maximum: usize,
    /// Sliding window used for restart intensity.
    pub within: Duration,
    /// First restart delay.
    pub minimum_backoff: Duration,
    /// Maximum restart delay.
    pub maximum_backoff: Duration,
    /// Optional healthy runtime after which prior failures are forgotten.
    pub stable_reset: Option<Duration>,
    /// Backoff jitter behavior.
    pub jitter: Jitter,
}

impl RestartPolicy {
    /// Validates restart policy invariants.
    pub fn validate(self) -> Result<Self, SupervisionError> {
        if self.maximum == 0 || self.within.is_zero() {
            return Err(SupervisionError::InvalidPolicy);
        }
        if self.minimum_backoff > self.maximum_backoff {
            return Err(SupervisionError::InvalidPolicy);
        }
        Ok(self)
    }
}

/// Injectable monotonic clock, wait primitive, and jitter source.
pub trait RestartRuntime: Send + Sync + 'static {
    /// Returns monotonic elapsed time from an implementation-defined origin.
    fn elapsed(&self) -> Duration;
    /// Waits for a restart delay, returning false when shutdown wins.
    fn wait(&self, delay: Duration, stopping: &AtomicBool) -> bool;
    /// Selects a deterministic-or-random jitter not greater than `upper`.
    fn jitter(&self, upper: Duration) -> Duration;
}

/// Production restart runtime using monotonic time and a private pseudo-random stream.
pub struct SystemRestartRuntime {
    origin: Instant,
    random: AtomicU64,
}

impl Default for SystemRestartRuntime {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            random: AtomicU64::new(0x9e37_79b9_7f4a_7c15),
        }
    }
}

impl RestartRuntime for SystemRestartRuntime {
    fn elapsed(&self) -> Duration {
        self.origin.elapsed()
    }

    fn wait(&self, delay: Duration, stopping: &AtomicBool) -> bool {
        let deadline = Instant::now()
            .checked_add(delay)
            .unwrap_or_else(Instant::now);
        while !stopping.load(Ordering::Acquire) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return true;
            }
            thread::park_timeout(remaining);
        }
        false
    }

    fn jitter(&self, upper: Duration) -> Duration {
        let mut current = self.random.load(Ordering::Relaxed);
        loop {
            let mut next = current;
            next ^= next << 13;
            next ^= next >> 7;
            next ^= next << 17;
            match self.random.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    let ceiling = u64::try_from(upper.as_nanos()).unwrap_or(u64::MAX);
                    return Duration::from_nanos(next % ceiling.saturating_add(1));
                }
                Err(observed) => current = observed,
            }
        }
    }
}

/// Supervisor construction or ownership error.
#[derive(Debug)]
pub enum SupervisionError {
    /// Restart limits or delays are inconsistent.
    InvalidPolicy,
    /// The supervisor thread could not be started.
    Thread(std::io::Error),
    /// The supervisor thread unwound.
    WorkerPanicked,
    /// The handle was already joined.
    AlreadyJoined,
}

impl fmt::Display for SupervisionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for SupervisionError {}
