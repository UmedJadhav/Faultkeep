//! Bounded, generation-fenced Linux readiness reactor.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::os::fd::{AsFd, OwnedFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use crossbeam_channel::{Receiver, Sender, TryRecvError, TrySendError, bounded};
use rustix::buffer::spare_capacity;
use rustix::event::{Timespec, epoll};
use rustix::io::{Errno, fcntl_dupfd_cloexec};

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

/// Cloneable registration endpoint for the reactor.
#[derive(Clone)]
pub struct EpollHandle {
    shared: Arc<Shared>,
}

/// Owner of the epoll descriptor and its single driver thread.
pub struct EpollReactor {
    shared: Arc<Shared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

struct Shared {
    sender: Sender<RegisterCommand>,
    notifier: Arc<EventNotifier>,
    admission: Mutex<()>,
    allocator: Mutex<Allocator>,
    stopped: AtomicBool,
    completed: Mutex<bool>,
    completed_changed: Condvar,
    dispatched: AtomicU64,
    stale_events: AtomicU64,
    cancelled: AtomicU64,
}

struct Allocator {
    slots: Vec<AllocationSlot>,
    free: Vec<usize>,
}

struct AllocationSlot {
    generation: u32,
    active: bool,
}

struct RegisterCommand {
    key: RegistrationKey,
    descriptor: OwnedFd,
    interest: Interest,
    waiter: Arc<Waiter>,
}

struct Registration {
    descriptor: OwnedFd,
    waiter: Arc<Waiter>,
}

struct Waiter {
    state: Mutex<WaiterState>,
}

enum WaiterState {
    Pending(Option<Waker>),
    Ready(ReadyEvent),
    Cancelled,
    Failed(ReactorError),
    Consumed,
}

/// Snapshot of reactor dispatch behavior.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReactorMetrics {
    /// Registrations woken by readiness.
    pub dispatched: u64,
    /// Kernel events rejected because their generation was no longer live.
    pub stale_events: u64,
    /// Pending registrations removed by cancellation.
    pub cancelled: u64,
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
        let (sender, receiver) = bounded(config.command_capacity);
        let shared = Arc::new(Shared {
            sender,
            notifier,
            admission: Mutex::new(()),
            allocator: Mutex::new(Allocator {
                slots: (0..config.maximum_registrations)
                    .map(|_| AllocationSlot {
                        generation: 1,
                        active: false,
                    })
                    .collect(),
                free: (0..config.maximum_registrations).rev().collect(),
            }),
            stopped: AtomicBool::new(false),
            completed: Mutex::new(false),
            completed_changed: Condvar::new(),
            dispatched: AtomicU64::new(0),
            stale_events: AtomicU64::new(0),
            cancelled: AtomicU64::new(0),
        });
        let driver_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("faultkeep-epoll".into())
            .spawn(move || drive(epoll_fd, receiver, driver_shared, config.events_per_wait))
            .map_err(ReactorBuildError::Thread)?;
        Ok(Self {
            shared,
            worker: Mutex::new(Some(worker)),
        })
    }

    /// Returns a cloneable registration handle.
    pub fn handle(&self) -> EpollHandle {
        EpollHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Returns cumulative dispatch metrics.
    pub fn metrics(&self) -> ReactorMetrics {
        self.handle().metrics()
    }

    /// Stops admission, cancels registrations and waits until `deadline`.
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
            unfinished_registrations: lock(&self.shared.allocator)
                .slots
                .iter()
                .filter(|slot| slot.active)
                .count(),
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

impl EpollHandle {
    /// Registers a duplicated descriptor for one level-triggered readiness delivery.
    pub fn register(
        &self,
        descriptor: impl AsFd,
        interest: Interest,
    ) -> Result<Readiness, RegisterError> {
        let _admission = lock(&self.shared.admission);
        if self.shared.stopped.load(Ordering::Acquire) {
            return Err(RegisterError::Closed);
        }
        let key = allocate(&self.shared).ok_or(RegisterError::Full)?;
        let descriptor = match fcntl_dupfd_cloexec(descriptor, 0) {
            Ok(descriptor) => descriptor,
            Err(error) => {
                release(&self.shared, key);
                return Err(RegisterError::Io(error));
            }
        };
        let waiter = Arc::new(Waiter {
            state: Mutex::new(WaiterState::Pending(None)),
        });
        let command = RegisterCommand {
            key,
            descriptor,
            interest,
            waiter: Arc::clone(&waiter),
        };
        match self.shared.sender.try_send(command) {
            Ok(()) => {
                if let Err(error) = self.shared.notifier.notify_work() {
                    cancel_waiter(&waiter);
                    return Err(RegisterError::Io(error));
                }
                Ok(Readiness {
                    key,
                    waiter,
                    shared: Arc::clone(&self.shared),
                    consumed: false,
                })
            }
            Err(TrySendError::Full(_)) => {
                release(&self.shared, key);
                Err(RegisterError::Full)
            }
            Err(TrySendError::Disconnected(_)) => {
                release(&self.shared, key);
                Err(RegisterError::Closed)
            }
        }
    }

    /// Returns cumulative dispatch metrics.
    pub fn metrics(&self) -> ReactorMetrics {
        ReactorMetrics {
            dispatched: self.shared.dispatched.load(Ordering::Relaxed),
            stale_events: self.shared.stale_events.load(Ordering::Relaxed),
            cancelled: self.shared.cancelled.load(Ordering::Relaxed),
        }
    }
}

/// One-shot future proving that a nonblocking operation may be retried.
pub struct Readiness {
    key: RegistrationKey,
    waiter: Arc<Waiter>,
    shared: Arc<Shared>,
    consumed: bool,
}

impl Readiness {
    /// Returns the generation-fenced registration identity.
    pub const fn key(&self) -> RegistrationKey {
        self.key
    }
}

impl Future for Readiness {
    type Output = Result<ReadyEvent, ReactorError>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let outcome = {
            let mut state = lock(&self.waiter.state);
            match &mut *state {
                WaiterState::Pending(waker) => {
                    if waker
                        .as_ref()
                        .is_none_or(|registered| !registered.will_wake(context.waker()))
                    {
                        *waker = Some(context.waker().clone());
                    }
                    return Poll::Pending;
                }
                WaiterState::Ready(event) => Ok(*event),
                WaiterState::Cancelled => Err(ReactorError::Cancelled),
                WaiterState::Failed(error) => Err(error.clone()),
                WaiterState::Consumed => Err(ReactorError::Consumed),
            }
        };
        *lock(&self.waiter.state) = WaiterState::Consumed;
        self.consumed = true;
        Poll::Ready(outcome)
    }
}

impl Drop for Readiness {
    fn drop(&mut self) {
        if self.consumed {
            return;
        }
        let mut state = lock(&self.waiter.state);
        if matches!(*state, WaiterState::Pending(_)) {
            *state = WaiterState::Cancelled;
            drop(state);
            let _ = self.shared.notifier.notify_work();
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

fn drive(
    epoll_fd: OwnedFd,
    receiver: Receiver<RegisterCommand>,
    shared: Arc<Shared>,
    events_per_wait: usize,
) {
    let mut registrations = HashMap::<RegistrationKey, Registration>::new();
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
            Err(_) => {
                shared.stopped.store(true, Ordering::Release);
                break;
            }
        }
        for event in events.drain(..) {
            let encoded = event.data.u64();
            if encoded == WAKE_KEY {
                let _ = shared.notifier.take_work();
            } else {
                dispatch_ready(
                    &epoll_fd,
                    &shared,
                    &mut registrations,
                    RegistrationKey::decode(encoded),
                    event.flags,
                );
            }
        }
        drain_commands(&epoll_fd, &receiver, &shared, &mut registrations);
        sweep_cancelled(&epoll_fd, &shared, &mut registrations);
    }
    // Serialize final draining with admission so no command can be published
    // after the receiver has observed an empty queue.
    let _admission = lock(&shared.admission);
    shared.stopped.store(true, Ordering::Release);
    drain_commands(&epoll_fd, &receiver, &shared, &mut registrations);
    for (key, registration) in registrations.drain() {
        let _ = epoll::delete(&epoll_fd, &registration.descriptor);
        fail_waiter(&registration.waiter, ReactorError::Closed);
        release(&shared, key);
    }
    while let Ok(command) = receiver.try_recv() {
        fail_waiter(&command.waiter, ReactorError::Closed);
        release(&shared, command.key);
    }
    *lock(&shared.completed) = true;
    shared.completed_changed.notify_all();
}

fn drain_commands(
    epoll_fd: &OwnedFd,
    receiver: &Receiver<RegisterCommand>,
    shared: &Arc<Shared>,
    registrations: &mut HashMap<RegistrationKey, Registration>,
) {
    loop {
        let command = match receiver.try_recv() {
            Ok(command) => command,
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => return,
        };
        if shared.stopped.load(Ordering::Acquire) {
            fail_waiter(&command.waiter, ReactorError::Closed);
            release(shared, command.key);
            continue;
        }
        if matches!(*lock(&command.waiter.state), WaiterState::Cancelled) {
            release(shared, command.key);
            shared.cancelled.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let result = epoll::add(
            epoll_fd,
            &command.descriptor,
            epoll::EventData::new_u64(command.key.encode()),
            command.interest.flags(),
        );
        match result {
            Ok(()) => {
                registrations.insert(
                    command.key,
                    Registration {
                        descriptor: command.descriptor,
                        waiter: command.waiter,
                    },
                );
            }
            Err(error) => {
                fail_waiter(&command.waiter, ReactorError::Kernel(error));
                release(shared, command.key);
            }
        }
    }
}

fn dispatch_ready(
    epoll_fd: &OwnedFd,
    shared: &Arc<Shared>,
    registrations: &mut HashMap<RegistrationKey, Registration>,
    key: RegistrationKey,
    flags: epoll::EventFlags,
) {
    let Some(registration) = registrations.remove(&key) else {
        shared.stale_events.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let _ = epoll::delete(epoll_fd, &registration.descriptor);
    let (waker, dispatched) = {
        let mut state = lock(&registration.waiter.state);
        match std::mem::replace(
            &mut *state,
            WaiterState::Ready(ReadyEvent::from_flags(flags)),
        ) {
            WaiterState::Pending(waker) => (waker, true),
            previous => {
                let cancelled = matches!(previous, WaiterState::Cancelled);
                *state = previous;
                (None, !cancelled)
            }
        }
    };
    release(shared, key);
    if dispatched {
        shared.dispatched.fetch_add(1, Ordering::Relaxed);
    } else {
        shared.cancelled.fetch_add(1, Ordering::Relaxed);
    }
    if let Some(waker) = waker {
        waker.wake();
    }
}

fn sweep_cancelled(
    epoll_fd: &OwnedFd,
    shared: &Arc<Shared>,
    registrations: &mut HashMap<RegistrationKey, Registration>,
) {
    let keys = registrations
        .iter()
        .filter(|(_, registration)| {
            matches!(*lock(&registration.waiter.state), WaiterState::Cancelled)
        })
        .map(|(key, _)| *key)
        .collect::<Vec<_>>();
    for key in keys {
        if let Some(registration) = registrations.remove(&key) {
            let _ = epoll::delete(epoll_fd, &registration.descriptor);
            release(shared, key);
            shared.cancelled.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn fail_waiter(waiter: &Waiter, error: ReactorError) {
    let waker = {
        let mut state = lock(&waiter.state);
        match std::mem::replace(&mut *state, WaiterState::Failed(error)) {
            WaiterState::Pending(waker) => waker,
            previous => {
                *state = previous;
                None
            }
        }
    };
    if let Some(waker) = waker {
        waker.wake();
    }
}

fn cancel_waiter(waiter: &Waiter) {
    let mut state = lock(&waiter.state);
    if matches!(*state, WaiterState::Pending(_)) {
        *state = WaiterState::Cancelled;
    }
}

fn begin_shutdown(shared: &Shared) {
    let _admission = lock(&shared.admission);
    shared.stopped.store(true, Ordering::Release);
    let _ = shared.notifier.notify_work();
}

fn allocate(shared: &Shared) -> Option<RegistrationKey> {
    let mut allocator = lock(&shared.allocator);
    let index = allocator.free.pop()?;
    let slot = &mut allocator.slots[index];
    slot.active = true;
    Some(RegistrationKey {
        slot: u32::try_from(index).ok()?,
        generation: slot.generation,
    })
}

fn release(shared: &Shared, key: RegistrationKey) {
    let Ok(index) = usize::try_from(key.slot) else {
        return;
    };
    let mut allocator = lock(&shared.allocator);
    let Some(slot) = allocator.slots.get_mut(index) else {
        return;
    };
    if !slot.active || slot.generation != key.generation {
        return;
    }
    slot.active = false;
    if let Some(next_generation) = slot.generation.checked_add(1) {
        slot.generation = next_generation;
        allocator.free.push(index);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod waiter_tests {
    use super::*;

    fn reactor() -> EpollReactor {
        EpollReactor::new(EpollConfig {
            command_capacity: 1,
            maximum_registrations: 1,
            events_per_wait: 1,
        })
        .unwrap()
    }

    fn readiness(reactor: &EpollReactor) -> Readiness {
        Readiness {
            key: allocate(&reactor.shared).unwrap(),
            waiter: Arc::new(Waiter {
                state: Mutex::new(WaiterState::Pending(None)),
            }),
            shared: Arc::clone(&reactor.shared),
            consumed: false,
        }
    }

    #[test]
    fn capacity_reuse_rejects_stale_release_and_retires_overflow() {
        let reactor = reactor();
        let first = allocate(&reactor.shared).unwrap();
        assert!(allocate(&reactor.shared).is_none());
        release(&reactor.shared, first);
        let second = allocate(&reactor.shared).unwrap();
        assert_eq!(first.slot(), second.slot());
        assert_ne!(first.generation(), second.generation());
        release(&reactor.shared, first);
        assert!(allocate(&reactor.shared).is_none());
        lock(&reactor.shared.allocator).slots[0].generation = u32::MAX;
        release(
            &reactor.shared,
            RegistrationKey {
                slot: 0,
                generation: u32::MAX,
            },
        );
        assert!(allocate(&reactor.shared).is_none());
        assert!(!lock(&reactor.shared.allocator).slots[0].active);
    }

    #[test]
    fn pending_poll_records_waker_and_failure_is_consumed_once() {
        let reactor = reactor();
        let mut future = Box::pin(readiness(&reactor));
        let mut context = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut context).is_pending());
        assert!(matches!(
            *lock(&future.waiter.state),
            WaiterState::Pending(Some(_))
        ));
        fail_waiter(&future.waiter, ReactorError::Closed);
        assert_eq!(
            future.as_mut().poll(&mut context),
            Poll::Ready(Err(ReactorError::Closed))
        );
        assert_eq!(
            future.as_mut().poll(&mut context),
            Poll::Ready(Err(ReactorError::Consumed))
        );
        release(&reactor.shared, future.key());
    }

    #[test]
    fn dropping_pending_waiter_cancels_but_does_not_replace_ready() {
        let reactor = reactor();
        let future = readiness(&reactor);
        let key = future.key();
        let waiter = Arc::clone(&future.waiter);
        drop(future);
        assert!(matches!(*lock(&waiter.state), WaiterState::Cancelled));
        fail_waiter(&waiter, ReactorError::Closed);
        assert!(matches!(*lock(&waiter.state), WaiterState::Cancelled));
        release(&reactor.shared, key);

        let mut future = Box::pin(readiness(&reactor));
        let event = ReadyEvent::from_flags(epoll::EventFlags::IN);
        *lock(&future.waiter.state) = WaiterState::Ready(event);
        cancel_waiter(&future.waiter);
        fail_waiter(&future.waiter, ReactorError::Closed);
        let mut context = Context::from_waker(Waker::noop());
        assert_eq!(future.as_mut().poll(&mut context), Poll::Ready(Ok(event)));
        release(&reactor.shared, future.key());
    }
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
