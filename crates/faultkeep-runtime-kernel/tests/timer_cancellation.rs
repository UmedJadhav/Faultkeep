//! Deterministic tests for timers and structured cancellation.

use faultkeep_runtime_kernel::cancellation::{CancellationError, CancellationToken};
use faultkeep_runtime_kernel::executor::{Executor, ExecutorConfig};
use faultkeep_runtime_kernel::timer::{TimerDriver, TimerError};
use faultkeep_testkit::clock::ManualClock;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant, SystemTime};

struct Notify(mpsc::SyncSender<()>);
impl Wake for Notify {
    fn wake(self: Arc<Self>) {
        let _ = self.0.try_send(());
    }
}

fn poll_once<F: Future + Unpin>(future: &mut F, waker: &Waker) -> Poll<F::Output> {
    Pin::new(future).poll(&mut Context::from_waker(waker))
}

#[test]
fn fake_clock_fires_without_sleeping() {
    let clock = Arc::new(ManualClock::new(Instant::now(), SystemTime::UNIX_EPOCH));
    let driver = TimerDriver::with_clock(2, clock.clone()).unwrap();
    let mut timer = driver.handle().sleep(Duration::from_secs(5));
    let (tx, rx) = mpsc::sync_channel(1);
    let waker = Waker::from(Arc::new(Notify(tx)));
    assert!(poll_once(&mut timer, &waker).is_pending());
    clock.advance(Duration::from_secs(5)).unwrap();
    driver.notify_clock_advanced();
    rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(matches!(poll_once(&mut timer, &waker), Poll::Ready(Ok(()))));
}

#[test]
fn cancellation_releases_capacity_and_stale_entries_are_ignored() {
    let clock = Arc::new(ManualClock::new(Instant::now(), SystemTime::UNIX_EPOCH));
    let driver = TimerDriver::with_clock(1, clock.clone()).unwrap();
    let handle = driver.handle();
    let (tx, _rx) = mpsc::sync_channel(1);
    let waker = Waker::from(Arc::new(Notify(tx)));
    let mut first = handle.sleep(Duration::from_secs(10));
    assert!(poll_once(&mut first, &waker).is_pending());
    let mut full = handle.sleep(Duration::from_secs(1));
    assert!(matches!(
        poll_once(&mut full, &waker),
        Poll::Ready(Err(TimerError::Full))
    ));
    drop(first);
    let mut replacement = handle.sleep(Duration::from_secs(20));
    assert!(poll_once(&mut replacement, &waker).is_pending());
    clock.advance(Duration::from_secs(10)).unwrap();
    driver.notify_clock_advanced();
    assert!(poll_once(&mut replacement, &waker).is_pending());
    clock.advance(Duration::from_secs(10)).unwrap();
    driver.notify_clock_advanced();
    while poll_once(&mut replacement, &waker).is_pending() {
        std::thread::yield_now();
    }
}

#[test]
fn cancellation_propagates_and_child_count_is_bounded() {
    let root = CancellationToken::new(1).unwrap();
    let child = root.child().unwrap();
    assert!(matches!(root.child(), Err(CancellationError::Full)));
    root.cancel();
    assert!(root.is_cancelled());
    assert!(child.is_cancelled());
    drop(child);
    assert!(root.child().unwrap().is_cancelled());
}

#[test]
fn executor_shutdown_cancels_scoped_descendants() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 2 }).unwrap();
    let (tx, rx) = mpsc::sync_channel(1);
    executor
        .spawn_scoped(move |token| async move {
            token.cancelled().await;
            tx.send(()).unwrap();
        })
        .unwrap()
        .detach();
    executor.shutdown().unwrap();
    assert_eq!(rx.recv_timeout(Duration::from_secs(1)), Ok(()));
}
