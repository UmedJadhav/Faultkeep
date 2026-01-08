//! Bounded blocking-pool admission and panic isolation.

use faultkeep_runtime_kernel::multi_executor::{BlockingPool, MultiJoinError, MultiSpawnError};
use std::sync::{Arc, Barrier};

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
fn blocking_panics_leave_the_worker_available() {
    let pool = BlockingPool::new(1, 1).unwrap();
    let join = pool.spawn(|| panic!("blocking task failure")).unwrap();
    assert_eq!(join.join(), Err(MultiJoinError::Panicked));
    assert_eq!(pool.spawn(|| 42).unwrap().join().unwrap(), 42);
    assert!(matches!(
        BlockingPool::new(0, 1),
        Err(MultiSpawnError::InvalidConfig)
    ));
    assert!(matches!(
        BlockingPool::new(1, 0),
        Err(MultiSpawnError::InvalidConfig)
    ));
}
