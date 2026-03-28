//! Deterministic autoscaling, hysteresis, fencing, and capacity tests.

use faultkeep_control::model::ProjectId;
use faultkeep_functions::autoscale::*;
use faultkeep_functions::model::{FunctionRevisionId, FunctionSpec};
use proptest::prelude::*;

fn spec() -> FunctionSpec {
    FunctionSpec {
        project_id: ProjectId("project-1".into()),
        revision_id: FunctionRevisionId("revision-1".into()),
        min_instances: 0,
        max_instances: 10,
        max_concurrency_per_instance: 2,
        queue_limit: 100,
        in_flight_limit: 20,
        cold_start_timeout_ms: 100,
        idle_hysteresis_ms: 50,
    }
}
fn input(now: u64, queued: u64, admitted: u64, ready: u32, capacity: u32) -> ScaleInput {
    ScaleInput {
        now_ms: now,
        controller_epoch: 1,
        queued,
        admitted,
        observed_duration_ms: 10,
        ready_instances: ready,
        capacity_instances: capacity,
    }
}

#[test]
fn scale_from_zero_rate_limits_then_drains_after_hysteresis() {
    let mut scaler = Autoscaler::new(
        AutoscalePolicy {
            target_window_ms: 100,
            scale_up_step: 3,
            scale_down_step: 2,
        },
        1,
    )
    .expect("scaler");
    assert_eq!(
        scaler
            .decide(&spec(), input(0, 20, 0, 0, 10))
            .expect("up")
            .desired_instances,
        3
    );
    assert_eq!(
        scaler
            .decide(&spec(), input(1, 20, 0, 3, 10))
            .expect("up")
            .desired_instances,
        6
    );
    assert_eq!(
        scaler
            .decide(&spec(), input(10, 0, 0, 6, 10))
            .expect("hysteresis")
            .desired_instances,
        6
    );
    assert_eq!(
        scaler
            .decide(&spec(), input(61, 0, 0, 6, 10))
            .expect("down")
            .desired_instances,
        4
    );
}

#[test]
fn active_reservations_are_never_killed_and_capacity_shortage_is_explained() {
    let mut scaler = Autoscaler::new(
        AutoscalePolicy {
            target_window_ms: 100,
            scale_up_step: 10,
            scale_down_step: 10,
        },
        1,
    )
    .expect("scaler");
    let decision = scaler
        .decide(&spec(), input(0, 20, 5, 0, 2))
        .expect("decision");
    assert_eq!(decision.desired_instances, 2);
    assert_eq!(decision.reason, ScaleReason::CapacityShortage);
}

#[test]
fn stale_controller_cannot_overwrite_autoscaling_state() {
    let mut scaler = Autoscaler::new(
        AutoscalePolicy {
            target_window_ms: 100,
            scale_up_step: 1,
            scale_down_step: 1,
        },
        2,
    )
    .expect("scaler");
    let mut stale = input(0, 1, 0, 0, 10);
    stale.controller_epoch = 1;
    assert_eq!(scaler.decide(&spec(), stale), Err(AutoscaleError::Fenced));
}

proptest! {
    #[test]
    fn desired_count_stays_within_function_and_active_bounds(queued in 0_u64..10_000, admitted in 0_u64..1_000, capacity in 0_u32..20) {
        let function = spec();
        let mut scaler = Autoscaler::new(AutoscalePolicy { target_window_ms: 100, scale_up_step: 100, scale_down_step: 100 }, 1).expect("scaler");
        let result = scaler.decide(&function, input(0, queued, admitted, 0, capacity)).expect("decision");
        prop_assert!(result.desired_instances <= function.max_instances);
        prop_assert!(result.desired_instances <= capacity || admitted > u64::from(capacity) * u64::from(function.max_concurrency_per_instance));
    }
}
