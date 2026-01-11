//! Course policy boundaries; replaced by frozen loop tests next.

use faultkeep_runtime_kernel::supervision::{
    Jitter, RestartPolicy, RestartRuntime, SupervisionError, SystemRestartRuntime,
};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

fn policy() -> RestartPolicy {
    RestartPolicy {
        maximum: 2,
        within: Duration::from_secs(60),
        minimum_backoff: Duration::from_millis(2),
        maximum_backoff: Duration::from_millis(8),
        stable_reset: None,
        jitter: Jitter::None,
    }
}

#[test]
fn restart_policy_rejects_empty_windows_and_inverted_backoff() {
    for invalid in [
        RestartPolicy {
            maximum: 0,
            ..policy()
        },
        RestartPolicy {
            within: Duration::ZERO,
            ..policy()
        },
        RestartPolicy {
            minimum_backoff: Duration::from_secs(1),
            ..policy()
        },
    ] {
        assert!(matches!(
            invalid.validate(),
            Err(SupervisionError::InvalidPolicy)
        ));
    }
    assert_eq!(policy().validate().unwrap(), policy());
    assert!(
        RestartPolicy {
            minimum_backoff: Duration::ZERO,
            maximum_backoff: Duration::ZERO,
            stable_reset: Some(Duration::ZERO),
            ..policy()
        }
        .validate()
        .is_ok()
    );
}

#[test]
fn system_clock_waits_cooperatively_and_bounds_small_jitter() {
    let runtime = SystemRestartRuntime::default();
    let before = runtime.elapsed();
    assert!(runtime.wait(Duration::ZERO, &AtomicBool::new(false)));
    assert!(!runtime.wait(Duration::from_secs(60), &AtomicBool::new(true)));
    assert!(runtime.elapsed() >= before);
    assert_eq!(runtime.jitter(Duration::ZERO), Duration::ZERO);
    let upper = Duration::from_millis(8);
    for _ in 0..100 {
        assert!(runtime.jitter(upper) <= upper);
    }
}
