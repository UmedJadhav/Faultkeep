//! Bounded Linux epoll owner-thread lifecycle.

use std::fmt;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use rustix::buffer::spare_capacity;
use rustix::event::{Timespec, epoll};
use rustix::io::Errno;

use crate::linux_fd::EventNotifier;

const WAKE_KEY: u64 = u64::MAX;
const DRIVER_POLL_INTERVAL: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 100_000_000,
};

/// Fixed resource bounds for an [`EpollReactor`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpollConfig {
    /// Maximum registration commands awaiting the driver thread.
    pub command_capacity: usize,
    /// Maximum live or queued registrations.
    pub maximum_registrations: usize,
    /// Maximum events collected in one kernel wait.
    pub events_per_wait: usize,
}

impl EpollConfig {
    fn validate(self) -> Result<Self, ReactorBuildError> {
        if self.command_capacity == 0
            || self.maximum_registrations == 0
            || self.events_per_wait == 0
            || self.maximum_registrations > u32::MAX as usize
        {
            Err(ReactorBuildError::InvalidConfig)
        } else {
            Ok(self)
        }
    }
}

/// Readiness requested for one retry attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Interest {
    /// Wait until a read-like operation may make progress.
    Readable,
    /// Wait until a write-like operation may make progress.
    Writable,
    /// Wait for either direction.
    ReadWrite,
}

impl Interest {
    fn flags(self) -> epoll::EventFlags {
        let base = epoll::EventFlags::ERR | epoll::EventFlags::HUP | epoll::EventFlags::RDHUP;
        match self {
            Self::Readable => base | epoll::EventFlags::IN,
            Self::Writable => base | epoll::EventFlags::OUT,
            Self::ReadWrite => base | epoll::EventFlags::IN | epoll::EventFlags::OUT,
        }
    }
}

/// Generation-fenced identity stored in kernel event data.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct RegistrationKey {
    slot: u32,
    generation: u32,
}

impl RegistrationKey {
    /// Returns the bounded registration slot.
    pub const fn slot(self) -> u32 {
        self.slot
    }

    /// Returns the slot generation.
    pub const fn generation(self) -> u32 {
        self.generation
    }

    const fn encode(self) -> u64 {
        (self.generation as u64) << 32 | self.slot as u64
    }

    const fn decode(value: u64) -> Self {
        Self {
            slot: value as u32,
            generation: (value >> 32) as u32,
        }
    }
}

/// Readiness observed for a registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadyEvent {
    /// Read-like progress may be possible.
    pub readable: bool,
    /// Write-like progress may be possible.
    pub writable: bool,
    /// The peer performed a half-close.
    pub read_closed: bool,
    /// The descriptor reported a hangup.
    pub hung_up: bool,
    /// The descriptor has a pending asynchronous error.
    pub error: bool,
}

impl ReadyEvent {
    fn from_flags(flags: epoll::EventFlags) -> Self {
        Self {
            readable: flags.contains(epoll::EventFlags::IN),
            writable: flags.contains(epoll::EventFlags::OUT),
            read_closed: flags.contains(epoll::EventFlags::RDHUP),
            hung_up: flags.contains(epoll::EventFlags::HUP),
            error: flags.contains(epoll::EventFlags::ERR),
        }
    }
}

/// Owner of the epoll descriptor and its single driver thread.
pub struct EpollReactor {
    shared: Arc<Shared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

struct Shared {
    notifier: Arc<EventNotifier>,
    stopped: AtomicBool,
    completed: Mutex<bool>,
    completed_changed: Condvar,
}

/// Result of a deadline-bounded reactor shutdown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReactorShutdown {
    /// Whether the driver stopped before the deadline.
    pub driver_joined: bool,
    /// Registrations still allocated at the deadline.
    pub unfinished_registrations: usize,
}

impl EpollReactor {
    /// Starts one epoll owner thread.
    pub fn new(config: EpollConfig) -> Result<Self, ReactorBuildError> {
        let config = config.validate()?;
        let epoll_fd = epoll::create(epoll::CreateFlags::CLOEXEC).map_err(ReactorBuildError::Io)?;
        let notifier = Arc::new(EventNotifier::new().map_err(ReactorBuildError::Io)?);
        epoll::add(
            &epoll_fd,
            &*notifier,
            epoll::EventData::new_u64(WAKE_KEY),
            epoll::EventFlags::IN,
        )
        .map_err(ReactorBuildError::Io)?;
        let shared = Arc::new(Shared {
            notifier,
            stopped: AtomicBool::new(false),
            completed: Mutex::new(false),
            completed_changed: Condvar::new(),
        });
        let driver_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("faultkeep-epoll".into())
            .spawn(move || drive(epoll_fd, driver_shared, config.events_per_wait))
            .map_err(ReactorBuildError::Thread)?;
        Ok(Self {
            shared,
            worker: Mutex::new(Some(worker)),
        })
    }

    /// Stops the idle driver and waits until `deadline`.
    pub fn shutdown(&self, deadline: Instant) -> ReactorShutdown {
        begin_shutdown(&self.shared);
        let mut completed = lock(&self.shared.completed);
        while !*completed {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let waited = self
                .shared
                .completed_changed
                .wait_timeout(completed, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            completed = waited.0;
            if waited.1.timed_out() {
                break;
            }
        }
        let driver_joined = *completed;
        drop(completed);
        if driver_joined && let Some(worker) = lock(&self.worker).take() {
            let _ = worker.join();
        }
        ReactorShutdown {
            driver_joined,
            unfinished_registrations: 0,
        }
    }
}

impl Drop for EpollReactor {
    fn drop(&mut self) {
        begin_shutdown(&self.shared);
        if let Some(worker) = lock(&self.worker).take() {
            let _ = worker.join();
        }
    }
}

/// Registration rejection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RegisterError {
    /// Registration or command capacity is exhausted.
    Full,
    /// Reactor shutdown has started.
    Closed,
    /// Descriptor duplication or wakeup failed.
    Io(Errno),
}

impl fmt::Display for RegisterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "reactor registration failed: {self:?}")
    }
}

impl std::error::Error for RegisterError {}

/// Terminal readiness failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReactorError {
    /// The registration was cancelled before dispatch.
    Cancelled,
    /// Reactor shutdown won the race.
    Closed,
    /// Kernel registration failed.
    Kernel(Errno),
    /// The future was polled after yielding its terminal outcome.
    Consumed,
}

impl fmt::Display for ReactorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "reactor readiness failed: {self:?}")
    }
}

impl std::error::Error for ReactorError {}

/// Reactor construction failure.
#[derive(Debug)]
pub enum ReactorBuildError {
    /// One or more resource bounds are zero or unrepresentable.
    InvalidConfig,
    /// Kernel descriptor construction failed.
    Io(Errno),
    /// The driver thread could not be started.
    Thread(std::io::Error),
}

impl fmt::Display for ReactorBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "reactor construction failed: {self:?}")
    }
}

impl std::error::Error for ReactorBuildError {}

fn drive(epoll_fd: OwnedFd, shared: Arc<Shared>, events_per_wait: usize) {
    let mut events = Vec::with_capacity(events_per_wait);
    while !shared.stopped.load(Ordering::Acquire) {
        events.clear();
        match epoll::wait(
            &epoll_fd,
            spare_capacity(&mut events),
            Some(&DRIVER_POLL_INTERVAL),
        ) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(_) => break,
        }
        for event in events.drain(..) {
            if event.data.u64() == WAKE_KEY {
                let _ = shared.notifier.take_work();
            }
        }
    }
    shared.stopped.store(true, Ordering::Release);
    *lock(&shared.completed) = true;
    shared.completed_changed.notify_all();
}

fn begin_shutdown(shared: &Shared) {
    shared.stopped.store(true, Ordering::Release);
    let _ = shared.notifier.notify_work();
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod vocabulary_tests {
    use super::*;

    #[test]
    fn bounds_reject_zero_and_unrepresentable_slots() {
        let valid = EpollConfig {
            command_capacity: 1,
            maximum_registrations: 2,
            events_per_wait: 3,
        };
        assert_eq!(valid.validate().unwrap(), valid);
        for invalid in [
            EpollConfig {
                command_capacity: 0,
                ..valid
            },
            EpollConfig {
                maximum_registrations: 0,
                ..valid
            },
            EpollConfig {
                events_per_wait: 0,
                ..valid
            },
        ] {
            assert!(matches!(
                invalid.validate(),
                Err(ReactorBuildError::InvalidConfig)
            ));
        }
        if usize::BITS > 32 {
            assert!(
                EpollConfig {
                    maximum_registrations: (u32::MAX as usize).checked_add(1).unwrap(),
                    ..valid
                }
                .validate()
                .is_err()
            );
        }
    }

    #[test]
    fn packed_keys_preserve_slot_and_generation() {
        for key in [
            RegistrationKey {
                slot: 0,
                generation: 1,
            },
            RegistrationKey {
                slot: u32::MAX - 1,
                generation: u32::MAX,
            },
        ] {
            let decoded = RegistrationKey::decode(key.encode());
            assert_eq!(decoded, key);
            assert_eq!(decoded.slot(), key.slot);
            assert_eq!(decoded.generation(), key.generation);
            assert_ne!(key.encode(), u64::MAX);
        }
    }

    #[test]
    fn interest_keeps_terminal_flags_and_decodes_each_direction() {
        let terminal = epoll::EventFlags::ERR | epoll::EventFlags::HUP | epoll::EventFlags::RDHUP;
        for interest in [Interest::Readable, Interest::Writable, Interest::ReadWrite] {
            assert!(interest.flags().contains(terminal));
        }
        assert!(!Interest::Readable.flags().contains(epoll::EventFlags::OUT));
        assert!(!Interest::Writable.flags().contains(epoll::EventFlags::IN));
        let event = ReadyEvent::from_flags(Interest::ReadWrite.flags());
        assert!(event.readable && event.writable && event.read_closed);
        assert!(event.hung_up && event.error);
        let empty = ReadyEvent::from_flags(epoll::EventFlags::empty());
        assert!(!empty.readable && !empty.writable && !empty.read_closed);
        assert!(!empty.hung_up && !empty.error);
    }
}
