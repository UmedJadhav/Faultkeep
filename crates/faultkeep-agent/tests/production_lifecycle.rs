//! Production lifecycle integration tests with an injected monotonic clock.

use faultkeep_agent::{
    manifest::{HealthPolicy, ProcessIntegration, ProtocolRequirement, RestartPolicy},
    plugin_supervisor::MonotonicTime,
    production_lifecycle::{ProductionLifecycle, RestartDecision},
};
use std::time::Duration;

fn restart(max_attempts: u32) -> RestartPolicy {
    RestartPolicy {
        max_attempts,
        window: Duration::from_secs(30),
        initial_backoff: if max_attempts == 0 {
            Duration::ZERO
        } else {
            Duration::from_secs(2)
        },
        maximum_backoff: if max_attempts == 0 {
            Duration::ZERO
        } else {
            Duration::from_secs(8)
        },
    }
}

#[test]
fn sdk_requires_authentication_and_health_as_distinct_signals() {
    let mut lifecycle = ProductionLifecycle::start(
        &ProcessIntegration::FaultkeepSdk {
            protocol: ProtocolRequirement {
                major: 1,
                minimum_minor: 0,
            },
        },
        &HealthPolicy::Sdk {
            timeout: Duration::from_secs(5),
        },
        restart(3),
        MonotonicTime::from_millis(0),
    )
    .expect("valid lifecycle policy");

    lifecycle.spawned(MonotonicTime::from_millis(1));
    assert!(!lifecycle.ready());
    lifecycle.authenticated(MonotonicTime::from_millis(2));
    assert!(!lifecycle.ready());
    lifecycle.health(MonotonicTime::from_millis(3), true);
    assert!(lifecycle.ready());
}

#[test]
fn exec_health_drives_readiness_without_sdk_authentication() {
    let mut lifecycle = ProductionLifecycle::start(
        &ProcessIntegration::ExecOnly,
        &HealthPolicy::Process {
            timeout: Duration::from_secs(1),
        },
        restart(3),
        MonotonicTime::from_millis(0),
    )
    .expect("valid lifecycle policy");

    lifecycle.spawned(MonotonicTime::from_millis(1));
    assert!(!lifecycle.ready());
    lifecycle.health(MonotonicTime::from_millis(2), true);
    assert!(lifecycle.ready());
}

#[test]
fn crash_intensity_backoff_and_stable_reset_are_applied() {
    let mut lifecycle = ProductionLifecycle::start(
        &ProcessIntegration::ExecOnly,
        &HealthPolicy::Process {
            timeout: Duration::from_secs(1),
        },
        restart(2),
        MonotonicTime::from_millis(0),
    )
    .expect("valid lifecycle policy");
    lifecycle.spawned(MonotonicTime::from_millis(1));
    lifecycle.health(MonotonicTime::from_millis(2), true);
    lifecycle.exited(MonotonicTime::from_millis(3));
    assert_eq!(
        lifecycle.poll(MonotonicTime::from_millis(2_002)),
        RestartDecision::Waiting
    );
    assert_eq!(
        lifecycle.poll(MonotonicTime::from_millis(2_003)),
        RestartDecision::Start
    );

    lifecycle.spawned(MonotonicTime::from_millis(2_004));
    lifecycle.health(MonotonicTime::from_millis(2_005), true);
    lifecycle.exited(MonotonicTime::from_millis(2_006));
    assert_eq!(
        lifecycle.poll(MonotonicTime::from_millis(6_006)),
        RestartDecision::Start
    );
    lifecycle.spawned(MonotonicTime::from_millis(6_007));
    lifecycle.health(MonotonicTime::from_millis(6_008), true);

    assert_eq!(
        lifecycle.poll(MonotonicTime::from_millis(36_008)),
        RestartDecision::Waiting
    );
    lifecycle.exited(MonotonicTime::from_millis(36_009));
    assert_eq!(
        lifecycle.poll(MonotonicTime::from_millis(38_009)),
        RestartDecision::Start
    );
    assert!(!lifecycle.disabled());
}

#[test]
fn restart_limit_disables_and_zero_attempt_policy_never_restarts() {
    let mut limited = ProductionLifecycle::start(
        &ProcessIntegration::ExecOnly,
        &HealthPolicy::Process {
            timeout: Duration::from_secs(1),
        },
        restart(1),
        MonotonicTime::from_millis(0),
    )
    .expect("valid lifecycle policy");
    limited.spawned(MonotonicTime::from_millis(1));
    limited.health(MonotonicTime::from_millis(2), true);
    limited.exited(MonotonicTime::from_millis(3));
    assert_eq!(
        limited.poll(MonotonicTime::from_millis(2_003)),
        RestartDecision::Start
    );
    limited.spawned(MonotonicTime::from_millis(2_004));
    limited.exited(MonotonicTime::from_millis(2_005));
    assert!(limited.disabled());

    let mut never = ProductionLifecycle::start(
        &ProcessIntegration::ExecOnly,
        &HealthPolicy::Process {
            timeout: Duration::from_secs(1),
        },
        restart(0),
        MonotonicTime::from_millis(0),
    )
    .expect("zero-attempt manifests still have a valid no-restart lifecycle");
    never.spawn_failed(MonotonicTime::from_millis(1));
    assert_eq!(
        never.poll(MonotonicTime::from_millis(u64::MAX)),
        RestartDecision::Disabled
    );
}
