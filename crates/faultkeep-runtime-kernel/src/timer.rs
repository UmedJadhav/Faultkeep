//! Bounded monotonic timers backed by one driver thread.

use faultkeep_core::time::{Clock, SystemClock};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Owns the timer driver thread and its shutdown lifecycle.
pub struct TimerDriver {
    inner: Arc<Inner>,
    worker: Option<JoinHandle<()>>,
}

/// Cloneable timer registration interface.
#[derive(Clone)]
pub struct TimerHandle {
    inner: Arc<Inner>,
}

struct Inner {
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
    changed: Condvar,
}
struct State {
    stopped: bool,
    capacity: usize,
    next_id: u64,
    free: Vec<u64>,
    generations: HashMap<u64, u64>,
    heap: BinaryHeap<Entry>,
    slots: HashMap<u64, Slot>,
}
struct Slot {
    generation: u64,
    waker: Waker,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Entry {
    deadline: Instant,
    id: u64,
    generation: u64,
}
impl Ord for Entry {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .deadline
            .cmp(&self.deadline)
            .then_with(|| other.id.cmp(&self.id))
    }
}
impl PartialOrd for Entry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy)]
struct Key {
    id: u64,
    generation: u64,
}

impl TimerDriver {
    /// Starts a timer driver using the system monotonic clock.
    pub fn new(capacity: usize) -> Result<Self, TimerError> {
        Self::with_clock(capacity, Arc::new(SystemClock))
    }

    /// Starts a timer driver using an injectable monotonic clock.
    pub fn with_clock(capacity: usize, clock: Arc<dyn Clock>) -> Result<Self, TimerError> {
        if capacity == 0 {
            return Err(TimerError::InvalidCapacity);
        }
        let inner = Arc::new(Inner {
            clock,
            state: Mutex::new(State {
                stopped: false,
                capacity,
                next_id: 1,
                free: Vec::new(),
                generations: HashMap::new(),
                heap: BinaryHeap::new(),
                slots: HashMap::new(),
            }),
            changed: Condvar::new(),
        });
        let worker_inner = Arc::clone(&inner);
        let worker = thread::Builder::new()
            .name("faultkeep-timer".into())
            .spawn(move || drive(worker_inner))
            .map_err(TimerError::Thread)?;
        Ok(Self {
            inner,
            worker: Some(worker),
        })
    }

    /// Returns a cloneable timer handle.
    pub fn handle(&self) -> TimerHandle {
        TimerHandle {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Wakes the driver after an injected clock is advanced.
    pub fn notify_clock_advanced(&self) {
        self.inner.changed.notify_all();
    }

    /// Stops the driver and joins its thread.
    pub fn shutdown(mut self) -> Result<(), TimerError> {
        self.shutdown_inner()
    }

    fn shutdown_inner(&mut self) -> Result<(), TimerError> {
        let waiters = {
            let mut state = lock(&self.inner.state);
            if state.stopped {
                Vec::new()
            } else {
                state.stopped = true;
                state.slots.drain().map(|(_, slot)| slot.waker).collect()
            }
        };
        for waiter in waiters {
            waiter.wake();
        }
        self.inner.changed.notify_all();
        if let Some(worker) = self.worker.take() {
            worker.join().map_err(|_| TimerError::WorkerPanicked)?;
        }
        Ok(())
    }
}

impl Drop for TimerDriver {
    fn drop(&mut self) {
        let _ = self.shutdown_inner();
    }
}

impl TimerHandle {
    /// Creates a timer relative to the current monotonic time.
    pub fn sleep(&self, duration: Duration) -> Sleep {
        let deadline = self.inner.clock.now().checked_add(duration);
        Sleep {
            inner: Arc::clone(&self.inner),
            deadline,
            key: None,
            done: false,
        }
    }

    /// Creates a timer for an absolute monotonic deadline.
    pub fn sleep_until(&self, deadline: Instant) -> Sleep {
        Sleep {
            inner: Arc::clone(&self.inner),
            deadline: Some(deadline),
            key: None,
            done: false,
        }
    }
}

/// A cancellable timer future. Dropping it releases its capacity immediately.
pub struct Sleep {
    inner: Arc<Inner>,
    deadline: Option<Instant>,
    key: Option<Key>,
    done: bool,
}

impl Future for Sleep {
    type Output = Result<(), TimerError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.done {
            return Poll::Ready(Ok(()));
        }
        let Some(deadline) = self.deadline else {
            self.done = true;
            return Poll::Ready(Err(TimerError::DeadlineOverflow));
        };
        if self.inner.clock.now() >= deadline {
            self.release();
            self.done = true;
            return Poll::Ready(Ok(()));
        }
        let mut state = lock(&self.inner.state);
        if state.stopped {
            return Poll::Ready(Err(TimerError::Closed));
        }
        if let Some(key) = self.key {
            if let Some(slot) = state
                .slots
                .get_mut(&key.id)
                .filter(|slot| slot.generation == key.generation)
            {
                if !slot.waker.will_wake(cx.waker()) {
                    slot.waker = cx.waker().clone();
                }
                return Poll::Pending;
            }
            drop(state);
            self.done = true;
            return Poll::Ready(Ok(()));
        }
        if state.slots.len() == state.capacity {
            return Poll::Ready(Err(TimerError::Full));
        }
        let id = state.free.pop().unwrap_or_else(|| {
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            id
        });
        let generation = state
            .generations
            .get(&id)
            .copied()
            .unwrap_or(0)
            .wrapping_add(1);
        state.generations.insert(id, generation);
        state.slots.insert(
            id,
            Slot {
                generation,
                waker: cx.waker().clone(),
            },
        );
        state.heap.push(Entry {
            deadline,
            id,
            generation,
        });
        drop(state);
        self.key = Some(Key { id, generation });
        self.inner.changed.notify_one();
        Poll::Pending
    }
}

impl Sleep {
    fn release(&mut self) {
        if let Some(key) = self.key.take() {
            let mut state = lock(&self.inner.state);
            if state
                .slots
                .get(&key.id)
                .is_some_and(|slot| slot.generation == key.generation)
            {
                state.slots.remove(&key.id);
                state.free.push(key.id);
            }
            self.inner.changed.notify_one();
        }
    }
}
impl Drop for Sleep {
    fn drop(&mut self) {
        self.release();
    }
}

fn drive(inner: Arc<Inner>) {
    loop {
        let mut state = lock(&inner.state);
        while let Some(entry) = state.heap.peek().copied() {
            let valid = state
                .slots
                .get(&entry.id)
                .is_some_and(|slot| slot.generation == entry.generation);
            if valid {
                break;
            }
            state.heap.pop();
        }
        if state.stopped {
            return;
        }
        let now = inner.clock.now();
        if state.heap.peek().is_some_and(|entry| entry.deadline <= now) {
            let entry = state.heap.pop().expect("heap entry was observed");
            if let Some(slot) = state
                .slots
                .remove(&entry.id)
                .filter(|slot| slot.generation == entry.generation)
            {
                state.free.push(entry.id);
                drop(state);
                slot.waker.wake();
            }
            continue;
        }
        state = if let Some(entry) = state.heap.peek() {
            let duration = entry.deadline.saturating_duration_since(now);
            inner
                .changed
                .wait_timeout(state, duration)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0
        } else {
            inner
                .changed
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        drop(state);
    }
}

/// Timer construction, registration, or shutdown errors.
#[derive(Debug)]
pub enum TimerError {
    /// Timer capacity must be non-zero.
    InvalidCapacity,
    /// The requested relative deadline overflowed.
    DeadlineOverflow,
    /// All timer slots are occupied.
    Full,
    /// The driver is shutting down.
    Closed,
    /// The driver thread could not be started.
    Thread(std::io::Error),
    /// The driver thread panicked.
    WorkerPanicked,
}
impl std::fmt::Display for TimerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}
impl std::error::Error for TimerError {}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
