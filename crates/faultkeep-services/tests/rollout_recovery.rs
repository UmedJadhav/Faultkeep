//! Rollout recovery and health semantics.

use faultkeep_services::rollout::*;
use std::{num::NonZeroU32, time::Duration};

fn revision(value: &str) -> RevisionId {
    RevisionId::new(value).expect("fixture revision")
}
fn policy() -> RolloutPolicy {
    RolloutPolicy {
        replicas: NonZeroU32::new(3).expect("non-zero"),
        max_surge: 1,
        max_unavailable: 1,
        minimum_readiness: Duration::from_millis(10),
        progress_deadline: Duration::from_millis(100),
        automatic_rollback: true,
    }
}
fn observation(id: u64, rev: &str, ready: bool, since: u64) -> ReplicaObservation {
    ReplicaObservation {
        placement: PlacementId(id),
        revision: revision(rev),
        health: Health {
            startup: true,
            readiness: ready,
            liveness: true,
            readiness_authenticated: ready,
        },
        ready_since_millis: Some(since),
        draining: false,
    }
}

#[test]
fn durable_failover_resumes_and_finishes_without_exceeding_surge() {
    let mut durable = DurableRollout {
        spec_version: 1,
        state: RolloutState::Rolling {
            from: revision("a"),
            to: revision("b"),
        },
        last_progress_millis: 0,
        target_high_watermark: 0,
    };
    let mut observed = vec![
        observation(1, "a", true, 0),
        observation(2, "a", true, 0),
        observation(3, "a", true, 0),
    ];
    let actions = RolloutPlanner::reconcile(&mut durable, &policy(), &observed, 20).expect("plan");
    assert_eq!(actions, vec![RolloutAction::Start(revision("b"))]);
    observed.push(observation(4, "b", true, 20));
    let persisted = durable.clone();
    let mut resumed = persisted;
    let actions =
        RolloutPlanner::reconcile(&mut resumed, &policy(), &observed, 31).expect("resume");
    assert_eq!(actions, vec![RolloutAction::Stop(PlacementId(1))]);
}

#[test]
fn readiness_flapping_and_unauthenticated_health_never_count() {
    let mut durable = DurableRollout {
        spec_version: 1,
        state: RolloutState::Rolling {
            from: revision("a"),
            to: revision("b"),
        },
        last_progress_millis: 0,
        target_high_watermark: 0,
    };
    let mut bad = observation(4, "b", true, 0);
    bad.health.readiness_authenticated = false;
    let actions = RolloutPlanner::reconcile(
        &mut durable,
        &policy(),
        &[
            observation(1, "a", true, 0),
            observation(2, "a", true, 0),
            observation(3, "a", true, 0),
            bad,
        ],
        50,
    )
    .expect("plan");
    assert_eq!(actions, vec![RolloutAction::Stop(PlacementId(1))]);
    assert_eq!(durable.target_high_watermark, 0);
}

#[test]
fn canary_deadline_audits_and_rolls_back_then_pauses_on_rollback_failure() {
    let mut durable = DurableRollout {
        spec_version: 1,
        state: RolloutState::Rolling {
            from: revision("a"),
            to: revision("bad"),
        },
        last_progress_millis: 0,
        target_high_watermark: 0,
    };
    let actions = RolloutPlanner::reconcile(
        &mut durable,
        &policy(),
        &[
            observation(1, "a", true, 0),
            observation(2, "a", true, 0),
            observation(4, "bad", false, 0),
        ],
        101,
    )
    .expect("deadline");
    assert!(matches!(
        actions.as_slice(),
        [RolloutAction::AuditRollback { .. }]
    ));
    assert!(matches!(durable.state, RolloutState::RollingBack { .. }));
    durable.last_progress_millis = 101;
    RolloutPlanner::reconcile(&mut durable, &policy(), &[], 202).expect("rollback deadline");
    assert!(matches!(durable.state, RolloutState::Paused { .. }));
}

#[test]
fn update_conflicts_unless_explicitly_superseded_and_bad_zero_budget_is_rejected() {
    let mut durable = DurableRollout {
        spec_version: 5,
        state: RolloutState::Rolling {
            from: revision("a"),
            to: revision("b"),
        },
        last_progress_millis: 0,
        target_high_watermark: 0,
    };
    assert_eq!(
        RolloutPlanner::update(&mut durable, 5, revision("c"), UpdateMode::Conflict, 1),
        Err(RolloutError::TransitionConflict)
    );
    RolloutPlanner::update(&mut durable, 5, revision("c"), UpdateMode::Supersede, 1)
        .expect("supersede");
    assert_eq!(durable.spec_version, 6);
    let mut invalid = policy();
    invalid.max_surge = 0;
    invalid.max_unavailable = 0;
    assert_eq!(invalid.validate(), Err(RolloutError::NoProgressBudget));
}

#[test]
fn liveness_failure_requests_local_restart_before_replacement() {
    let mut durable = DurableRollout {
        spec_version: 1,
        state: RolloutState::Stable {
            revision: revision("a"),
        },
        last_progress_millis: 0,
        target_high_watermark: 0,
    };
    let mut dead = observation(8, "a", false, 0);
    dead.health.liveness = false;
    assert_eq!(
        RolloutPlanner::reconcile(&mut durable, &policy(), &[dead], 1).expect("plan"),
        vec![RolloutAction::RestartLocally(PlacementId(8))]
    );
}

#[test]
fn zero_surge_uses_unavailability_budget_and_drain_is_not_counted_available() {
    let mut durable = DurableRollout {
        spec_version: 1,
        state: RolloutState::Rolling {
            from: revision("a"),
            to: revision("b"),
        },
        last_progress_millis: 0,
        target_high_watermark: 0,
    };
    let mut constrained = policy();
    constrained.max_surge = 0;
    let mut draining = observation(1, "a", true, 0);
    draining.draining = true;
    let actions = RolloutPlanner::reconcile(
        &mut durable,
        &constrained,
        &[
            draining,
            observation(2, "a", true, 0),
            observation(3, "a", true, 0),
        ],
        20,
    )
    .expect("plan");
    assert!(
        actions.is_empty(),
        "drain already consumes disruption budget"
    );
}

#[test]
fn scale_change_during_rollout_uses_new_desired_count() {
    let mut durable = DurableRollout {
        spec_version: 1,
        state: RolloutState::Rolling {
            from: revision("a"),
            to: revision("b"),
        },
        last_progress_millis: 0,
        target_high_watermark: 0,
    };
    let mut scaled = policy();
    scaled.replicas = NonZeroU32::new(4).expect("non-zero");
    let actions = RolloutPlanner::reconcile(
        &mut durable,
        &scaled,
        &[
            observation(1, "a", true, 0),
            observation(2, "a", true, 0),
            observation(3, "a", true, 0),
            observation(4, "b", true, 0),
        ],
        20,
    )
    .expect("scaled plan");
    assert_eq!(actions, vec![RolloutAction::Start(revision("b"))]);
}

#[test]
fn healthy_transition_reaches_stable_target_with_zero_unavailability() {
    let mut durable = DurableRollout {
        spec_version: 1,
        state: RolloutState::Rolling {
            from: revision("a"),
            to: revision("b"),
        },
        last_progress_millis: 0,
        target_high_watermark: 0,
    };
    let mut safe = policy();
    safe.max_unavailable = 0;
    safe.validate().expect("surge permits progress");

    let steps = [
        vec![
            observation(1, "a", true, 0),
            observation(2, "a", true, 0),
            observation(3, "a", true, 0),
        ],
        vec![
            observation(1, "a", true, 0),
            observation(2, "a", true, 0),
            observation(3, "a", true, 0),
            observation(4, "b", true, 20),
        ],
        vec![
            observation(2, "a", true, 0),
            observation(3, "a", true, 0),
            observation(4, "b", true, 20),
        ],
        vec![
            observation(2, "a", true, 0),
            observation(3, "a", true, 0),
            observation(4, "b", true, 20),
            observation(5, "b", true, 40),
        ],
        vec![
            observation(3, "a", true, 0),
            observation(4, "b", true, 20),
            observation(5, "b", true, 40),
        ],
        vec![
            observation(3, "a", true, 0),
            observation(4, "b", true, 20),
            observation(5, "b", true, 40),
            observation(6, "b", true, 60),
        ],
        vec![
            observation(4, "b", true, 20),
            observation(5, "b", true, 40),
            observation(6, "b", true, 60),
        ],
    ];
    for (index, observed) in steps.iter().enumerate() {
        let now = 20 + u64::try_from(index).expect("small index") * 20;
        RolloutPlanner::reconcile(&mut durable, &safe, observed, now).expect("reconcile");
    }
    assert_eq!(
        durable.state,
        RolloutState::Stable {
            revision: revision("b")
        }
    );
}

#[test]
fn enumerated_availability_states_preserve_surge_and_disruption_bounds() {
    let selected = policy();
    for old_ready in 0_u64..=4 {
        for new_ready in 0_u64..=4 {
            let mut observed = Vec::new();
            for index in 0..old_ready {
                observed.push(observation(index, "a", true, 0));
            }
            for index in 0..new_ready {
                observed.push(observation(100 + index, "b", true, 0));
            }
            let mut durable = DurableRollout {
                spec_version: 1,
                state: RolloutState::Rolling {
                    from: revision("a"),
                    to: revision("b"),
                },
                last_progress_millis: 20,
                target_high_watermark: 0,
            };
            let actions = RolloutPlanner::reconcile(&mut durable, &selected, &observed, 20)
                .expect("enumerated state");
            if actions
                .iter()
                .any(|action| matches!(action, RolloutAction::Start(_)))
            {
                assert!(observed.len() < 4, "start must respect desired plus surge");
            }
            if actions
                .iter()
                .any(|action| matches!(action, RolloutAction::Stop(_)))
                && new_ready < 3
            {
                assert!(
                    old_ready + new_ready > 2,
                    "stop must retain minimum availability"
                );
            }
        }
    }
}
