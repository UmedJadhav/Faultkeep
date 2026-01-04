//! Course boundary checks before the executor worker is introduced.

use faultkeep_runtime_kernel::executor::{ExecutorConfig, TaskOutcome, yield_now};
use std::future::Future;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Context, Poll, Wake, Waker};

struct CountWakes(AtomicUsize);

impl Wake for CountWakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn cooperative_yield_requests_one_repoll() {
    let wakes = Arc::new(CountWakes(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut context = Context::from_waker(&waker);
    let mut future = Box::pin(yield_now());
    assert_eq!(future.as_mut().poll(&mut context), Poll::Pending);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert_eq!(future.as_mut().poll(&mut context), Poll::Ready(()));
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
}

#[test]
fn executor_defaults_and_completion_are_explicit() {
    assert_eq!(ExecutorConfig::default().max_tasks, 1_024);
    assert_eq!(TaskOutcome::Completed(42), TaskOutcome::Completed(42));
    assert_ne!(TaskOutcome::Completed(42), TaskOutcome::Cancelled);
}

#[test]
fn manual_queue_bounds_admission_and_reuses_finished_slots() {
    use faultkeep_runtime_kernel::executor::{SpawnError, TaskQueue};
    let queue = TaskQueue::new(1).unwrap();
    let first = queue.submit(yield_now()).unwrap();
    assert!(matches!(queue.submit(async {}), Err(SpawnError::Full)));
    assert!(queue.run_one());
    assert!(queue.run_one());
    assert!(!queue.run_one());
    let next = queue.submit(async {}).unwrap();
    assert_ne!(first.id(), next.id());
    queue.close();
    assert!(matches!(queue.submit(async {}), Err(SpawnError::Closed)));
    assert!(queue.run_one());
}

#[test]
fn manual_queue_coalesces_wakes_and_finishes_cancelled_work() {
    use faultkeep_runtime_kernel::executor::TaskQueue;
    let queue = TaskQueue::new(1).unwrap();
    let polls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&polls);
    let _task = queue
        .submit(std::future::poll_fn(move |cx| {
            observed.fetch_add(1, Ordering::SeqCst);
            for _ in 0..3 {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }))
        .unwrap();
    assert!(queue.run_one());
    assert_eq!(polls.load(Ordering::SeqCst), 1);
    queue.close();
    assert!(queue.run_one());
    assert!(!queue.run_one());
    assert_eq!(polls.load(Ordering::SeqCst), 1);
}
