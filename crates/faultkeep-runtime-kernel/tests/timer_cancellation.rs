//! Deterministic tests for timers and structured cancellation.

use faultkeep_runtime_kernel::cancellation::{CancellationError, CancellationToken};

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
