//! Shared-queue executor stress and isolation tests.

use faultkeep_runtime_kernel::multi_executor::{
    BlockingPool, MultiExecutor, MultiExecutorConfig, MultiJoinError, MultiSpawnError,
};
use std::future::{Future, pending};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

fn executor() -> MultiExecutor {
    MultiExecutor::new(MultiExecutorConfig {
        workers: 4,
        max_tasks: 64,
        ready_capacity: 64,
    })
    .unwrap()
}

struct SelfWaking {
    remaining: usize,
    polling: Arc<AtomicBool>,
    polls: Arc<AtomicUsize>,
}

impl Future for SelfWaking {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        assert!(!self.polling.swap(true, Ordering::AcqRel));
        self.polls.fetch_add(1, Ordering::AcqRel);
        std::thread::yield_now();
        self.polling.store(false, Ordering::Release);
        if self.remaining == 0 {
            Poll::Ready(())
        } else {
            self.remaining -= 1;
            context.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

#[test]
fn self_wakes_are_lossless_and_never_poll_concurrently() {
    let executor = executor();
    let polls = Arc::new(AtomicUsize::new(0));
    let join = executor
        .spawn(SelfWaking {
            remaining: 2_000,
            polling: Arc::new(AtomicBool::new(false)),
            polls: polls.clone(),
        })
        .unwrap();
    join.join().unwrap();
    assert_eq!(polls.load(Ordering::Acquire), 2_001);
    assert!(executor.metrics().wakes >= 2_000);
    executor.shutdown().unwrap();
}

#[test]
fn task_panic_does_not_remove_a_worker() {
    let executor = executor();
    let panicked = executor.spawn(async { panic!("task failure") }).unwrap();
    assert_eq!(panicked.join(), Err(MultiJoinError::Panicked));
    let joins: Vec<_> = (0..32)
        .map(|value| executor.spawn(async move { value }).unwrap())
        .collect();
    assert_eq!(
        joins
            .into_iter()
            .map(|join| join.join().unwrap())
            .sum::<u32>(),
        (0..32).sum()
    );
    assert_eq!(executor.metrics().panics, 1);
    executor.shutdown().unwrap();
}

#[test]
fn shutdown_cancels_pending_traffic_and_joins_workers() {
    let executor = executor();
    let handles: Vec<_> = (0..32)
        .map(|_| executor.spawn(pending::<()>()).unwrap())
        .collect();
    executor.shutdown().unwrap();
    for handle in handles {
        assert_eq!(handle.join(), Err(MultiJoinError::Cancelled));
    }
}

#[test]
fn configuration_preserves_the_lossless_wake_capacity_invariant() {
    assert!(matches!(
        MultiExecutor::new(MultiExecutorConfig {
            workers: 2,
            max_tasks: 8,
            ready_capacity: 7,
        }),
        Err(MultiSpawnError::InvalidConfig)
    ));
}

#[test]
fn blocking_work_uses_a_separate_bounded_pool() {
    let pool = BlockingPool::new(1, 1).unwrap();
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let first = pool
        .spawn({
            let entered = entered.clone();
            let release = release.clone();
            move || {
                entered.wait();
                release.wait();
                1
            }
        })
        .unwrap();
    entered.wait();
    let second = pool.spawn(|| 2).unwrap();
    assert!(matches!(pool.spawn(|| 3), Err(MultiSpawnError::Full)));
    release.wait();
    assert_eq!(first.join().unwrap(), 1);
    assert_eq!(second.join().unwrap(), 2);
}

#[test]
fn idle_workers_are_woken_by_newly_scheduled_work() {
    let executor = executor();
    let deadline = Instant::now() + Duration::from_secs(1);
    while executor.metrics().idle_workers < 4 {
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    assert_eq!(
        executor.spawn(async { 41 + 1 }).unwrap().join().unwrap(),
        42
    );
    executor.shutdown().unwrap();
}
