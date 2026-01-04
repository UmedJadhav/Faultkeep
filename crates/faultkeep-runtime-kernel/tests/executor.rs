//! Behavioral tests for the bounded future executor.

use faultkeep_runtime_kernel::executor::{Executor, ExecutorConfig, JoinError, yield_now};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Barrier, Mutex};
use std::task::{Context, Poll, Waker};

#[test]
fn runs_many_cooperative_tasks_fairly() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 10_000 }).unwrap();
    let counter = Arc::new(Mutex::new(0usize));
    let mut handles = Vec::new();
    for _ in 0..10_000 {
        let counter = Arc::clone(&counter);
        handles.push(
            executor
                .spawn(async move {
                    yield_now().await;
                    *counter.lock().unwrap() += 1;
                })
                .unwrap(),
        );
    }
    for handle in handles {
        handle.join().unwrap();
    }
    assert_eq!(*counter.lock().unwrap(), 10_000);
}

struct WakeState {
    polls: usize,
    waker: Option<Waker>,
}
struct WakeDuringPoll {
    state: Arc<Mutex<WakeState>>,
    entered: Arc<Barrier>,
    release: Arc<Barrier>,
}
impl Future for WakeDuringPoll {
    type Output = usize;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<usize> {
        let mut state = self.state.lock().unwrap();
        state.polls += 1;
        if state.polls == 1 {
            state.waker = Some(cx.waker().clone());
            drop(state);
            self.entered.wait();
            self.release.wait();
            Poll::Pending
        } else {
            Poll::Ready(state.polls)
        }
    }
}

#[test]
fn coalesces_wakes_during_poll() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 2 }).unwrap();
    let state = Arc::new(Mutex::new(WakeState {
        polls: 0,
        waker: None,
    }));
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let handle = executor
        .spawn(WakeDuringPoll {
            state: Arc::clone(&state),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        })
        .unwrap();
    entered.wait();
    let waker = state.lock().unwrap().waker.clone().unwrap();
    waker.wake_by_ref();
    waker.wake_by_ref();
    waker.wake_by_ref();
    release.wait();
    assert_eq!(handle.join().unwrap(), 2);
}

struct NeverReady;
impl Future for NeverReady {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}

#[test]
fn cancellation_and_detachment_are_explicit() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 3 }).unwrap();
    let handle = executor.spawn(NeverReady).unwrap();
    handle.cancel();
    assert!(matches!(handle.join(), Err(JoinError::Cancelled)));
    let completed = Arc::new(Mutex::new(false));
    let marker = Arc::clone(&completed);
    executor
        .spawn(async move {
            *marker.lock().unwrap() = true;
        })
        .unwrap()
        .detach();
    executor.spawn(async {}).unwrap().join().unwrap();
    assert!(*completed.lock().unwrap());
}

#[test]
fn task_panic_does_not_kill_worker() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 2 }).unwrap();
    let panic_handle = executor
        .spawn(async { panic!("expected test panic") })
        .unwrap();
    assert!(matches!(panic_handle.join(), Err(JoinError::Cancelled)));
    assert_eq!(executor.spawn(async { 42 }).unwrap().join().unwrap(), 42);
}

#[test]
fn capacity_is_bounded() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 1 }).unwrap();
    let handle = executor.spawn(NeverReady).unwrap();
    assert!(executor.spawn(async {}).is_err());
    handle.cancel();
    assert!(handle.join().is_err());
}
