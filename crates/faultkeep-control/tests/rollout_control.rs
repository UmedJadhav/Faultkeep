//! Durable rollout recovery, safety-bound, and scheduler integration tests.

use faultkeep_control::model::{
    API_VERSION, Capacity, DeploymentStatus, HealthChecks, Node, NodeId, NodeState, ObjectMeta,
    Placement, PlacementId, PlacementPolicy, ProjectId, ResourceId, ResourceRequirements,
    ResourceVersion, RestartPolicy, RevisionId, RolloutStrategy, Service, ServiceId, ServiceSpec,
};
use faultkeep_control::rollout::{
    AuthenticatedReadiness, DurableRollout, ReplicaLifecycle, ReplicaObservation, RolloutAction,
    RolloutController, RolloutError, RolloutFailureCode, RolloutPolicy, RolloutState, UpdateMode,
};
use faultkeep_control::scheduler::{
    NodeSnapshot, ObservedPlacement, PlacementState, ScheduleAction, ScheduleError, Scheduler,
    SchedulerPolicy, SchedulerSnapshot,
};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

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

fn updating() -> DurableRollout {
    DurableRollout {
        spec_generation: 2,
        state: RolloutState::Updating {
            stable_revision: revision("a"),
            target_revision: revision("b"),
        },
        last_progress_ms: 0,
        target_available_high_watermark: 0,
        retiring_replicas_low_watermark: u32::MAX,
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

#[test]
fn persisted_state_recovers_with_the_same_idempotent_action() {
    let observations = vec![
        observation("a-0", 0, "a", 0),
        observation("a-1", 1, "a", 0),
        observation("a-2", 2, "a", 0),
    ];
    let mut first = updating();
    let first_action = RolloutController::reconcile(&mut first, policy(), &observations, 20)
        .expect("first reconcile");
    let encoded = serde_json::to_vec(&first).expect("serialize checkpoint");
    let mut recovered: DurableRollout =
        serde_json::from_slice(&encoded).expect("deserialize checkpoint");
    let recovered_action =
        RolloutController::reconcile(&mut recovered, policy(), &observations, 20)
            .expect("recovered reconcile");

    assert_eq!(first_action, recovered_action);
    assert_eq!(first, recovered);
    let serialized_action = serde_json::to_vec(&first_action[0]).expect("serialize action");
    let replayed_action: RolloutAction =
        serde_json::from_slice(&serialized_action).expect("deserialize action");
    assert_eq!(first_action[0], replayed_action);
    let key = match &first_action[0] {
        RolloutAction::Start { key, .. }
        | RolloutAction::Stop { key, .. }
        | RolloutAction::RecordRollback { key, .. } => key.clone(),
    };
    let mut accepted_keys = BTreeSet::new();
    assert!(accepted_keys.insert(key.clone()));
    assert!(
        !accepted_keys.insert(key),
        "failover replay must deduplicate"
    );
    assert!(matches!(
        first_action.as_slice(),
        [RolloutAction::Start {
            replica_ordinal: 3,
            ..
        }]
    ));
}

#[test]
fn replacement_after_a_terminal_start_uses_the_next_assignment_generation() {
    let mut durable = updating();
    let mut observations = vec![
        observation("a-0", 0, "a", 0),
        observation("a-1", 1, "a", 0),
        observation("a-2", 2, "a", 0),
    ];
    let mut failed = observation("failed-b", 3, "b", 0);
    failed.lifecycle = ReplicaLifecycle::Terminal;
    failed.readiness = None;
    failed.placement_generation = 5;
    observations.push(failed);

    let actions = RolloutController::reconcile(&mut durable, policy(), &observations, 20)
        .expect("replacement action");
    assert!(matches!(
        actions.as_slice(),
        [RolloutAction::Start {
            replica_ordinal: 3,
            placement_generation: 6,
            ..
        }]
    ));
}

#[test]
fn rollout_converges_with_bounded_surge_and_canonical_slots() {
    let mut durable = updating();
    let mut observations = vec![
        observation("a-0", 0, "a", 0),
        observation("a-1", 1, "a", 0),
        observation("a-2", 2, "a", 0),
    ];
    let selected = policy();

    for step in 0_u64..32 {
        let now_ms = 20 + step;
        let actions = RolloutController::reconcile(&mut durable, selected, &observations, now_ms)
            .expect("reconcile");
        assert!(observations.len() <= 4, "surge bound");
        for action in actions {
            match action {
                RolloutAction::Start {
                    revision_id,
                    replica_ordinal,
                    placement_generation,
                    ..
                } => {
                    let mut item = observation(
                        &format!("new-{step}"),
                        replica_ordinal,
                        &revision_id.0,
                        now_ms.saturating_sub(selected.minimum_readiness_ms),
                    );
                    item.placement_generation = placement_generation;
                    observations.push(item);
                }
                RolloutAction::Stop { placement_id, .. } => {
                    observations.retain(|item| item.placement_id != placement_id);
                }
                RolloutAction::RecordRollback { .. } => panic!("healthy rollout rolled back"),
            }
        }
        if matches!(durable.state, RolloutState::Stable { .. }) {
            break;
        }
    }

    assert_eq!(
        durable.state,
        RolloutState::Stable {
            revision: revision("b")
        }
    );
    assert_eq!(observations.len(), 3);
    assert!(
        observations
            .iter()
            .all(|item| item.revision_id == revision("b"))
    );
    let slots: BTreeSet<_> = observations
        .iter()
        .map(|item| item.replica_ordinal)
        .collect();
    assert_eq!(slots, BTreeSet::from([0, 1, 2]));
}

#[test]
fn zero_surge_uses_unavailability_budget_without_crossing_it() {
    let mut durable = updating();
    let mut selected = policy();
    selected.max_surge = 0;
    let observations = vec![
        observation("a-0", 0, "a", 0),
        observation("a-1", 1, "a", 0),
        observation("a-2", 2, "a", 0),
    ];
    let actions =
        RolloutController::reconcile(&mut durable, selected, &observations, 20).expect("reconcile");
    assert!(matches!(actions.as_slice(), [RolloutAction::Stop { .. }]));
    assert_eq!(
        RolloutController::availability(selected, &observations, 20)
            .expect("availability")
            .total_available,
        3
    );
}

#[test]
fn deadline_rolls_back_and_a_failed_rollback_pauses_with_structured_evidence() {
    let mut durable = updating();
    let observations = vec![
        observation("a-0", 0, "a", 0),
        observation("a-1", 1, "a", 0),
        ReplicaObservation {
            lifecycle: ReplicaLifecycle::Running,
            readiness: None,
            ..observation("bad", 3, "b", 0)
        },
    ];
    let actions =
        RolloutController::reconcile(&mut durable, policy(), &observations, 101).expect("deadline");
    let [RolloutAction::RecordRollback { evidence, .. }] = actions.as_slice() else {
        panic!("expected rollback audit action")
    };
    assert_eq!(evidence.code, RolloutFailureCode::ProgressDeadlineExceeded);
    assert_eq!(evidence.failed_revision, revision("b"));
    assert!(matches!(durable.state, RolloutState::RollingBack { .. }));

    let no_observations = Vec::new();
    RolloutController::reconcile(&mut durable, policy(), &no_observations, 202)
        .expect("rollback deadline");
    let RolloutState::Paused { evidence, .. } = &durable.state else {
        panic!("failed rollback must pause")
    };
    assert_eq!(evidence.code, RolloutFailureCode::RollbackDeadlineExceeded);
    assert_eq!(evidence.failed_revision, revision("b"));
}

#[test]
fn active_update_requires_explicit_supersede_and_compare_and_swap() {
    let mut durable = updating();
    assert_eq!(
        RolloutController::update(&mut durable, 1, revision("c"), UpdateMode::Supersede, 10),
        Err(RolloutError::VersionConflict)
    );
    assert_eq!(
        RolloutController::update(&mut durable, 2, revision("c"), UpdateMode::Conflict, 10),
        Err(RolloutError::TransitionConflict)
    );
    RolloutController::update(&mut durable, 2, revision("c"), UpdateMode::Supersede, 10)
        .expect("explicit supersede");
    assert_eq!(durable.spec_generation, 3);
    assert_eq!(
        durable.state,
        RolloutState::Updating {
            stable_revision: revision("a"),
            target_revision: revision("c")
        }
    );
}

#[test]
fn same_revision_spec_update_advances_generation_without_rollout() {
    let mut durable = DurableRollout::stable(revision("a"), 4, 10);
    RolloutController::update(&mut durable, 4, revision("a"), UpdateMode::Supersede, 20)
        .expect("same-revision specification update");
    assert_eq!(durable.spec_generation, 5);
    assert_eq!(durable.last_progress_ms, 20);
    assert_eq!(
        durable.state,
        RolloutState::Stable {
            revision: revision("a")
        }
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

fn service() -> Service {
    Service {
        api_version: API_VERSION,
        metadata: ObjectMeta {
            id: ResourceId("service".into()),
            resource_version: ResourceVersion(1),
            generation: 2,
            name: "service".into(),
        },
        spec: ServiceSpec {
            project: ProjectId("project".into()),
            revision: revision("b"),
            replicas: 1,
            resources: ResourceRequirements {
                cpu_request_millis: 100,
                cpu_limit_millis: 200,
                memory_request_bytes: 1_024,
                memory_limit_bytes: 2_048,
                tasks_request: 1,
                tasks_limit: 2,
            },
            ports: Vec::new(),
            placement: PlacementPolicy::default(),
            execution_policy_ref: "default".into(),
            health: HealthChecks::default(),
            restart: RestartPolicy::OnFailure,
            graceful_deadline_seconds: 10,
            rollout: RolloutStrategy {
                max_surge: 1,
                max_unavailable: 0,
                minimum_readiness_seconds: 0,
                progress_deadline_seconds: 10,
                automatic_rollback: true,
            },
            config_refs: Vec::new(),
            secret_refs: Vec::new(),
            local_data: Vec::new(),
            acknowledge_local_data_loss: false,
            exposure: Default::default(),
            router_metadata: BTreeMap::new(),
        },
        status: DeploymentStatus::default(),
    }
}

#[test]
fn service_json_without_new_rollout_fields_uses_safe_defaults() {
    let mut encoded = serde_json::to_value(service()).expect("encode service");
    let rollout = encoded
        .pointer_mut("/spec/rollout")
        .and_then(serde_json::Value::as_object_mut)
        .expect("rollout object");
    rollout.remove("minimum_readiness_seconds");
    rollout.remove("progress_deadline_seconds");
    rollout.remove("automatic_rollback");
    encoded
        .pointer_mut("/status")
        .and_then(serde_json::Value::as_object_mut)
        .expect("status object")
        .remove("rollout");

    let decoded: Service = serde_json::from_value(encoded).expect("decode legacy service");
    assert_eq!(decoded.spec.rollout.minimum_readiness_seconds, 5);
    assert_eq!(decoded.spec.rollout.progress_deadline_seconds, 600);
    assert!(decoded.spec.rollout.automatic_rollback);
    assert_eq!(decoded.status.rollout, None);
}

fn node() -> NodeSnapshot {
    let capacity = Capacity {
        cpu_millis: 1_000,
        memory_bytes: 1_000_000,
        tasks: 10,
    };
    NodeSnapshot {
        node: Node {
            metadata: ObjectMeta {
                id: ResourceId("node-resource".into()),
                resource_version: ResourceVersion(1),
                generation: 1,
                name: "node".into(),
            },
            node_id: NodeId("node".into()),
            labels: BTreeMap::new(),
            taints: BTreeSet::new(),
            capacity,
            allocatable: capacity,
            state: NodeState::Ready,
            session_epoch: 7,
            protocol_major: 1,
            protocol_minor: 0,
        },
        allocated: Capacity::default(),
        reserved_ports: BTreeSet::new(),
    }
}

#[test]
fn scheduler_materializes_generation_bound_surge_action() {
    let service = service();
    let nodes = [node()];
    let services = [service.clone()];
    let placements = Vec::new();
    let protocols = BTreeMap::from([(revision("b"), (1, 0))]);
    let snapshot = SchedulerSnapshot {
        now_ms: 20,
        controller_epoch: 9,
        services: &services,
        nodes: &nodes,
        placements: &placements,
        revision_protocols: &protocols,
    };
    let mut durable = DurableRollout {
        spec_generation: 2,
        state: RolloutState::Updating {
            stable_revision: revision("a"),
            target_revision: revision("b"),
        },
        last_progress_ms: 0,
        target_available_high_watermark: 0,
        retiring_replicas_low_watermark: 0,
    };
    let action = RolloutController::reconcile(
        &mut durable,
        RolloutPolicy {
            replicas: 1,
            max_surge: 1,
            max_unavailable: 0,
            minimum_readiness_ms: 0,
            progress_deadline_ms: 10_000,
            automatic_rollback: true,
        },
        &[],
        20,
    )
    .expect("rollout action");
    let scheduler = Scheduler::new(SchedulerPolicy::new(100, 20_000, 21_000).expect("policy"));
    let plan = scheduler
        .materialize_rollout(&snapshot, &service, &action)
        .expect("materialize");
    let [ScheduleAction::Create(placement)] = plan.actions.as_slice() else {
        panic!("expected create")
    };
    assert_eq!(placement.revision_id, revision("b"));
    assert_eq!(placement.replica_ordinal, 0);

    let mut stale = action;
    let RolloutAction::Start { key, .. } = &mut stale[0] else {
        panic!("start")
    };
    key.spec_generation = 1;
    assert_eq!(
        scheduler.materialize_rollout(&snapshot, &service, &stale),
        Err(ScheduleError::InvalidRolloutAction)
    );
}

#[test]
fn scheduler_materializes_stop_with_controller_fence() {
    let service = service();
    let nodes = [node()];
    let services = [service.clone()];
    let placement = Placement {
        id: PlacementId("old".into()),
        service_id: ServiceId("service".into()),
        replica_ordinal: 0,
        node_id: NodeId("node".into()),
        revision_id: revision("a"),
        ports: BTreeMap::new(),
        controller_epoch: 9,
        node_session_epoch: 7,
        placement_generation: 1,
    };
    let placements = [ObservedPlacement {
        placement,
        state: PlacementState::Ready,
        node_lost_since_ms: None,
        requested: Capacity {
            cpu_millis: 100,
            memory_bytes: 1_024,
            tasks: 1,
        },
    }];
    let mut nodes_with_allocation = nodes;
    nodes_with_allocation[0].allocated = placements[0].requested;
    let protocols = BTreeMap::from([(revision("b"), (1, 0))]);
    let snapshot = SchedulerSnapshot {
        now_ms: 20,
        controller_epoch: 9,
        services: &services,
        nodes: &nodes_with_allocation,
        placements: &placements,
        revision_protocols: &protocols,
    };
    let observations = [observation("old", 0, "a", 0)];
    let mut durable = updating();
    let mut zero_surge = policy();
    zero_surge.replicas = 1;
    zero_surge.max_surge = 0;
    zero_surge.max_unavailable = 1;
    let actions = RolloutController::reconcile(&mut durable, zero_surge, &observations, 20)
        .expect("stop action");
    let scheduler = Scheduler::new(SchedulerPolicy::new(100, 20_000, 21_000).expect("policy"));
    let plan = scheduler
        .materialize_rollout(&snapshot, &service, &actions)
        .expect("materialize stop");
    assert_eq!(
        plan.actions,
        vec![ScheduleAction::Fence {
            placement_id: PlacementId("old".into()),
            controller_epoch: 9,
        }]
    );
}
