//! Temporary workload composition checks before the runtime owns the scheduler.
#![cfg(target_os = "linux")]

use faultkeep_runtime_kernel::runtime::{
    RuntimeBuildError, RuntimeConfig, RuntimeExecution, RuntimeExecutionKind, course_workload,
};
use faultkeep_runtime_kernel::work_stealing::StealingSpawnError;

#[test]
fn development_has_no_extra_scheduler_and_production_owns_placed_workers() {
    let (executor, kind, placement, fallback) =
        course_workload(&RuntimeExecution::SingleThread).unwrap();
    assert!(executor.is_none());
    assert_eq!(kind, RuntimeExecutionKind::SingleThread);
    assert!(placement.is_empty());
    assert!(fallback.is_none());

    let RuntimeExecution::Production(mut config) = RuntimeConfig::default().execution else {
        panic!("default production mode");
    };
    config.scheduler.workers = 2;
    let (executor, kind, placement, _) =
        course_workload(&RuntimeExecution::Production(config)).unwrap();
    assert_eq!(kind, RuntimeExecutionKind::WorkStealing);
    assert_eq!(placement.len(), 2);
    for (index, status) in placement.iter().enumerate() {
        assert_eq!(status.worker, index);
        assert_eq!(status.binding.cpus.len(), 1);
    }
    let executor = executor.unwrap();
    assert_eq!(executor.spawn(async { 42 }).unwrap().join().unwrap(), 42);
    std::sync::Arc::try_unwrap(executor)
        .ok()
        .expect("adapter retains no other owner")
        .shutdown()
        .unwrap();
}

#[test]
fn zero_worker_configuration_is_rejected_before_readiness() {
    let RuntimeExecution::Production(mut config) = RuntimeConfig::default().execution else {
        panic!("default production mode");
    };
    config.scheduler.workers = 0;
    assert!(matches!(
        course_workload(&RuntimeExecution::Production(config)),
        Err(RuntimeBuildError::WorkStealing(
            StealingSpawnError::InvalidConfig
        ))
    ));
}
