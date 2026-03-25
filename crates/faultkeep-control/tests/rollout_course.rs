//! Stage tests: rollout availability tests.
//!
//! Provisional; superseded by `rollout_control.rs` once the
//! reconcile planner and scheduler exist.

use faultkeep_control::model::{PlacementId, RevisionId};
use faultkeep_control::rollout::{
    AuthenticatedReadiness, ReplicaLifecycle, ReplicaObservation, RolloutController, RolloutError,
    RolloutPolicy,
};
use proptest::prelude::*;

fn revision(value: &str) -> RevisionId {
    RevisionId::parse(value).expect("fixture revision")
}

fn observation(
    id: &str,
    ordinal: u32,
    revision_name: &str,
    ready_since_ms: u64,
) -> ReplicaObservation {
    let placement_id = PlacementId::parse(id).expect("fixture placement");
    ReplicaObservation {
        placement_id: placement_id.clone(),
        replica_ordinal: ordinal,
        placement_generation: 1,
        revision_id: revision(revision_name),
        node_session_epoch: 7,
        lifecycle: ReplicaLifecycle::Ready,
        readiness: Some(AuthenticatedReadiness {
            placement_id,
            node_session_epoch: 7,
            ready_since_ms,
            valid_until_ms: 10_000,
        }),
        draining: false,
    }
}

fn policy() -> RolloutPolicy {
    RolloutPolicy {
        replicas: 3,
        max_surge: 1,
        max_unavailable: 1,
        minimum_readiness_ms: 10,
        progress_deadline_ms: 100,
        automatic_rollback: true,
    }
}

#[test]
fn availability_requires_session_bound_continuous_fresh_readiness() {
    let mut good = observation("good", 0, "b", 10);
    let mut wrong_session = observation("wrong-session", 1, "b", 10);
    wrong_session
        .readiness
        .as_mut()
        .expect("readiness")
        .node_session_epoch = 6;
    let mut wrong_placement = observation("wrong-placement", 2, "b", 10);
    wrong_placement
        .readiness
        .as_mut()
        .expect("readiness")
        .placement_id = PlacementId("somewhere-else".into());
    let mut stale = observation("stale", 3, "a", 0);
    stale.readiness.as_mut().expect("readiness").valid_until_ms = 19;
    let mut draining = observation("draining", 4, "a", 0);
    draining.draining = true;
    good.lifecycle = ReplicaLifecycle::Ready;

    let result = RolloutController::availability(
        policy(),
        &[good, wrong_session, wrong_placement, stale, draining],
        20,
    )
    .expect("availability");
    assert_eq!(result.total_replicas, 5);
    assert_eq!(result.total_available, 1);
    assert_eq!(result.counts(&revision("b")), (3, 1));
    assert_eq!(result.counts(&revision("a")), (2, 0));
}

#[test]
fn future_or_internally_inconsistent_readiness_is_rejected() {
    let future = observation("future", 0, "b", 21);
    assert_eq!(
        RolloutController::availability(policy(), &[future], 20),
        Err(RolloutError::InvalidObservationTime)
    );

    let mut reversed = observation("reversed", 0, "b", 10);
    reversed
        .readiness
        .as_mut()
        .expect("readiness")
        .valid_until_ms = 9;
    assert_eq!(
        RolloutController::availability(policy(), &[reversed], 20),
        Err(RolloutError::InvalidObservationTime)
    );
}

proptest! {
    #[test]
    fn unauthenticated_or_draining_replicas_never_increase_availability(
        session_matches in any::<bool>(),
        placement_matches in any::<bool>(),
        draining in any::<bool>(),
        old_enough in any::<bool>(),
    ) {
        let mut item = observation("property", 0, "b", if old_enough { 0 } else { 20 });
        item.draining = draining;
        if !session_matches {
            item.readiness.as_mut().expect("readiness").node_session_epoch = 8;
        }
        if !placement_matches {
            item.readiness.as_mut().expect("readiness").placement_id = PlacementId("other".into());
        }
        let result = RolloutController::availability(policy(), &[item], 20).expect("availability");
        let should_count = session_matches && placement_matches && !draining && old_enough;
        prop_assert_eq!(result.total_available, u32::from(should_count));
    }
}
