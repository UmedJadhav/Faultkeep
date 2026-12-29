//! Work-stealing conformance, fairness, and boundedness tests.

use faultkeep_runtime_kernel::multi_executor::{MultiExecutor, MultiExecutorConfig};
use faultkeep_runtime_kernel::work_stealing::{
    InjectionPriority, LocalOrder, StealingJoinError, StealingSpawnError, WorkStealingConfig,
    WorkStealingExecutor,
};
use std::future::{Future, pending};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::task::{Context, Poll};
use std::thread;
use std::time::{Duration, Instant};

fn config(workers: usize, maximum_backlog: usize) -> WorkStealingConfig {
    WorkStealingConfig {
        workers,
        maximum_backlog,
        local_order: LocalOrder::Lifo,
        steal_batch_size: 4,
        fairness_budget: 8,
        injection_priority: InjectionPriority::LocalFirst,
    }
}

#[test]
fn results_conform_to_the_shared_queue_executor() {
    let shared = MultiExecutor::new(MultiExecutorConfig {
        workers: 4,
        max_tasks: 256,
        ready_capacity: 256,
    })
    .unwrap();
    let stealing = WorkStealingExecutor::new(config(4, 256)).unwrap();
    let shared_joins: Vec<_> = (0..200_u64)
        .map(|value| shared.spawn(async move { value * value }).unwrap())
        .collect();
    let stealing_joins: Vec<_> = (0..200_u64)
        .map(|value| stealing.spawn(async move { value * value }).unwrap())
        .collect();
    let shared_values: Vec<_> = shared_joins
        .into_iter()
        .map(|join| join.join().unwrap())
        .collect();
    let stealing_values: Vec<_> = stealing_joins
        .into_iter()
        .map(|join| join.join().unwrap())
        .collect();
    assert_eq!(stealing_values, shared_values);
    shared.shutdown().unwrap();
    stealing.shutdown().unwrap();
}

struct Busy {
    remaining: usize,
    polled: AtomicUsize,
}

impl Future for Busy {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        self.polled.fetch_add(1, Ordering::Relaxed);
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
fn fairness_budget_prevents_external_injection_starvation() {
    let executor = WorkStealingExecutor::new(config(1, 8)).unwrap();
    let busy = executor
        .spawn(Busy {
            remaining: 100_000,
            polled: AtomicUsize::new(0),
        })
        .unwrap();
    let (sent, received) = mpsc::sync_channel(1);
    let external = executor
        .spawn(async move {
            sent.send(()).unwrap();
        })
        .unwrap();
    received.recv_timeout(Duration::from_secs(1)).unwrap();
    external.join().unwrap();
    busy.join().unwrap();
    executor.shutdown().unwrap();
}

#[test]
fn admission_is_bounded_and_shutdown_cancels_pending_tasks() {
    let executor = WorkStealingExecutor::new(config(1, 2)).unwrap();
    let first = executor.spawn(pending::<()>()).unwrap();
    let second = executor.spawn(pending::<()>()).unwrap();
    assert!(matches!(
        executor.spawn(async {}),
        Err(StealingSpawnError::Full)
    ));
    executor.shutdown().unwrap();
    assert_eq!(first.join(), Err(StealingJoinError::Cancelled));
    assert_eq!(second.join(), Err(StealingJoinError::Cancelled));
}

#[test]
fn panic_is_contained_and_metrics_report_scheduler_activity() {
    let executor = WorkStealingExecutor::new(config(2, 16)).unwrap();
    let failed = executor.spawn(async { panic!("failure") }).unwrap();
    assert_eq!(failed.join(), Err(StealingJoinError::Panicked));
    assert_eq!(executor.metrics().panics, 1);
    assert_eq!(executor.spawn(async { 42 }).unwrap().join().unwrap(), 42);
    let deadline = Instant::now() + Duration::from_secs(1);
    let metrics = loop {
        let metrics = executor.metrics();
        if metrics.park_nanos > 0 || Instant::now() >= deadline {
            break metrics;
        }
        thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(metrics.panics, 1);
    assert!(metrics.park_nanos > 0);
    executor.shutdown().unwrap();
}

#[test]
fn all_queue_and_fairness_parameters_are_validated() {
    assert!(matches!(
        WorkStealingExecutor::new(WorkStealingConfig {
            workers: 0,
            maximum_backlog: 0,
            local_order: LocalOrder::Fifo,
            steal_batch_size: 0,
            fairness_budget: 0,
            injection_priority: InjectionPriority::ExternalFirst,
        }),
        Err(StealingSpawnError::InvalidConfig)
    ));
}
