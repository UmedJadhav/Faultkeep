//! Standalone shipped-profile panic isolation probe (not a Rust test harness).
use faultkeep_runtime_kernel::multi_executor::{
    MultiExecutor, MultiExecutorConfig, MultiJoinError,
};
fn main() {
    const {
        assert!(
            cfg!(panic = "unwind"),
            "runtime hosting requires panic unwinding"
        )
    };
    let executor = MultiExecutor::new(MultiExecutorConfig {
        workers: 2,
        max_tasks: 8,
        ready_capacity: 8,
    })
    .expect("executor starts");
    let failed = executor
        .spawn(async { panic!("intentional isolated task failure") })
        .unwrap();
    assert_eq!(failed.join(), Err(MultiJoinError::Panicked));
    assert_eq!(executor.spawn(async { 42 }).unwrap().join().unwrap(), 42);
    assert_eq!(executor.metrics().panics, 1);
    executor.shutdown().unwrap();
    println!("release panic containment: PASS");
}
