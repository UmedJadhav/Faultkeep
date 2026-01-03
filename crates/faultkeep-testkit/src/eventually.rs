//! Event-driven waiting and assertion helpers.

use std::{
    error::Error,
    fmt,
    sync::mpsc::{self, Receiver},
    time::{Duration, Instant},
};

/// Waits for the first received event matching a predicate.
///
/// Unlike polling helpers, this blocks on channel notifications and never
/// sleeps to manufacture a race.
///
/// # Errors
///
/// Returns an error on timeout, disconnection, or deadline overflow.
pub fn wait_for<T>(
    receiver: &Receiver<T>,
    timeout: Duration,
    predicate: impl Fn(&T) -> bool,
) -> Result<T, WaitError> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(WaitError::DeadlineOverflow)?;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(WaitError::TimedOut);
        }
        match receiver.recv_timeout(remaining) {
            Ok(event) if predicate(&event) => return Ok(event),
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => return Err(WaitError::TimedOut),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(WaitError::Disconnected),
        }
    }
}

/// Asserts that a matching event arrives before the timeout.
///
/// # Panics
///
/// Panics with a diagnostic message when waiting fails. This function is
/// intended only for tests.
#[track_caller]
pub fn assert_eventually<T>(
    receiver: &Receiver<T>,
    timeout: Duration,
    predicate: impl Fn(&T) -> bool,
) -> T {
    match wait_for(receiver, timeout, predicate) {
        Ok(event) => event,
        Err(error) => panic!("eventual assertion failed: {error}"),
    }
}

/// Event-driven wait failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitError {
    /// No matching event arrived before the deadline.
    TimedOut,
    /// Every sender disconnected before a matching event arrived.
    Disconnected,
    /// The requested timeout cannot be represented as an `Instant`.
    DeadlineOverflow,
}

impl fmt::Display for WaitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimedOut => formatter.write_str("timed out waiting for a matching event"),
            Self::Disconnected => formatter.write_str("event source disconnected"),
            Self::DeadlineOverflow => formatter.write_str("event deadline is out of range"),
        }
    }
}

impl Error for WaitError {}
