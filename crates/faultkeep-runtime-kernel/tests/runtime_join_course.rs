//! Temporary task-capability checks before integrated runtime startup.
use faultkeep_runtime_kernel::executor::{Executor, ExecutorConfig, JoinError};
use faultkeep_runtime_kernel::runtime::RuntimeJoinHandle;
use faultkeep_runtime_kernel::work_stealing::{
    InjectionPriority, LocalOrder, WorkStealingConfig, WorkStealingExecutor,
};
use std::future::pending;
use std::sync::mpsc;
use std::time::Duration;

fn stealing() -> WorkStealingExecutor {
    WorkStealingExecutor::new(WorkStealingConfig {
        workers: 2,
        maximum_backlog: 16,
        local_order: LocalOrder::Lifo,
        steal_batch_size: 2,
        fairness_budget: 8,
        injection_priority: InjectionPriority::LocalFirst,
    })
    .expect("scheduler")
}

#[test]
fn scheduler_variants_return_values_and_forward_cancellation() {
    let single = Executor::new(ExecutorConfig::default()).expect("single scheduler");
    let stealing = stealing();
    let single_value = RuntimeJoinHandle::SingleThread(single.spawn(async { 42 }).unwrap());
    let stealing_value = RuntimeJoinHandle::WorkStealing(stealing.spawn(async { 42 }).unwrap());
    assert_eq!(single_value.join().unwrap(), 42);
    assert_eq!(stealing_value.join().unwrap(), 42);
    let single_pending = RuntimeJoinHandle::SingleThread(single.spawn(pending::<()>()).unwrap());
    let stealing_pending =
        RuntimeJoinHandle::WorkStealing(stealing.spawn(pending::<()>()).unwrap());
    single_pending.cancel();
    stealing_pending.cancel();
    assert!(matches!(single_pending.join(), Err(JoinError::Cancelled)));
    assert!(matches!(stealing_pending.join(), Err(JoinError::Cancelled)));
    single.shutdown().unwrap();
    stealing.shutdown().unwrap();
}

#[test]
fn detach_preserves_completion_and_stealing_panic_maps_to_cancelled() {
    let single = Executor::new(ExecutorConfig::default()).expect("single scheduler");
    let stealing = stealing();
    let (sent, received) = mpsc::channel();
    let first_sent = sent.clone();
    RuntimeJoinHandle::SingleThread(
        single
            .spawn(async move {
                first_sent.send(1).unwrap();
            })
            .unwrap(),
    )
    .detach();
    RuntimeJoinHandle::WorkStealing(
        stealing
            .spawn(async move {
                sent.send(2).unwrap();
            })
            .unwrap(),
    )
    .detach();
    let mut observed = [
        received.recv_timeout(Duration::from_secs(2)).unwrap(),
        received.recv_timeout(Duration::from_secs(2)).unwrap(),
    ];
    observed.sort_unstable();
    assert_eq!(observed, [1, 2]);
    let failed: RuntimeJoinHandle<()> = RuntimeJoinHandle::WorkStealing(
        stealing
            .spawn(async { panic!("contained task failure") })
            .unwrap(),
    );
    assert!(matches!(failed.join(), Err(JoinError::Cancelled)));
    assert_eq!(stealing.metrics().panics, 1);
    single.shutdown().unwrap();
    stealing.shutdown().unwrap();
}
