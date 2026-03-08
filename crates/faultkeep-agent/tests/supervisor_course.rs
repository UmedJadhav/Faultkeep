//! Temporary stage checks for supervisor policy and vocabulary.

use faultkeep_agent::{
    admission::Generation,
    plugin_supervisor::{
        JitterSource, MonotonicTime, NoJitter, PolicyError, SupervisorAction, SupervisorEvent,
        SupervisorPolicy, TerminationReason,
    },
};
use std::time::Duration;

fn policy() -> SupervisorPolicy {
    SupervisorPolicy {
        initial_backoff: Duration::from_millis(100),
        maximum_backoff: Duration::from_secs(2),
        jitter_basis_points: 2_000,
        restart_window: Duration::from_secs(60),
        maximum_restarts: 3,
        registration_timeout: Duration::from_secs(3),
        readiness_timeout: Duration::from_secs(5),
        stable_duration: Duration::from_secs(30),
    }
}

#[test]
fn policy_requires_forward_progress_and_bounded_jitter() {
    policy().validate().expect("valid policy");
    let mut zero = policy();
    zero.readiness_timeout = Duration::ZERO;
    assert_eq!(zero.validate(), Err(PolicyError::ZeroDuration));
    let mut descending = policy();
    descending.initial_backoff = Duration::from_secs(3);
    assert_eq!(descending.validate(), Err(PolicyError::DescendingBackoff));
    let mut restarts = policy();
    restarts.maximum_restarts = 0;
    assert_eq!(restarts.validate(), Err(PolicyError::ZeroRestartLimit));
    let mut jitter = policy();
    jitter.jitter_basis_points = 10_001;
    assert_eq!(jitter.validate(), Err(PolicyError::ExcessiveJitter));
}

#[test]
fn time_jitter_events_and_actions_carry_generation_fences() {
    let generation = Generation::new(7).expect("generation");
    let time = MonotonicTime::from_millis(42);
    assert_eq!(time.as_millis(), 42);
    assert!(MonotonicTime::from_millis(41) < time);
    assert_eq!(NoJitter.offset_basis_points(), 0);
    assert_eq!(
        SupervisorEvent::BackoffElapsed { generation },
        SupervisorEvent::BackoffElapsed { generation }
    );
    assert_ne!(
        SupervisorAction::Terminate {
            generation,
            reason: TerminationReason::Update
        },
        SupervisorAction::Terminate {
            generation,
            reason: TerminationReason::Shutdown
        }
    );
}
