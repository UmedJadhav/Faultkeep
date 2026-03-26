//! Deterministic scheduler examples and checked-accounting properties.

use faultkeep_control::model::*;
use faultkeep_control::scheduler::*;
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

fn service(replicas: u32, cpu: u64, port: bool) -> Service {
    Service {
        api_version: API_VERSION,
        metadata: ObjectMeta {
            id: ResourceId("svc-1".into()),
            resource_version: ResourceVersion(1),
            generation: 1,
            name: "api".into(),
        },
        spec: ServiceSpec {
            project: ProjectId("project-1".into()),
            revision: RevisionId("revision-1".into()),
            replicas,
            resources: ResourceRequirements {
                cpu_request_millis: cpu,
                cpu_limit_millis: cpu.max(1),
                memory_request_bytes: 10,
                memory_limit_bytes: 10,
                tasks_request: 1,
                tasks_limit: 1,
            },
            ports: if port {
                vec![PortSpec {
                    name: "http".into(),
                    target_port: 8080,
                    host_port: None,
                    host_policy: HostPortPolicy::Dynamic,
                    protocol: PortProtocol::Http,
                }]
            } else {
                Vec::new()
            },
            placement: PlacementPolicy::default(),
            execution_policy_ref: "policy/default".into(),
            health: HealthChecks::default(),
            restart: RestartPolicy::OnFailure,
            graceful_deadline_seconds: 10,
            rollout: RolloutStrategy {
                max_surge: 1,
                max_unavailable: replicas.min(1),
                ..RolloutStrategy::default()
            },
            config_refs: Vec::new(),
            secret_refs: Vec::new(),
            local_data: Vec::new(),
            acknowledge_local_data_loss: false,
            exposure: Exposure::Node,
            router_metadata: BTreeMap::new(),
        },
        status: DeploymentStatus::default(),
    }
}

fn node(id: &str, cpu: u64, zone: &str) -> NodeSnapshot {
    NodeSnapshot {
        node: Node {
            metadata: ObjectMeta {
                id: ResourceId(format!("resource-{id}")),
                resource_version: ResourceVersion(1),
                generation: 1,
                name: id.into(),
            },
            node_id: NodeId(id.into()),
            labels: BTreeMap::from([("zone".into(), zone.into())]),
            taints: BTreeSet::new(),
            capacity: Capacity {
                cpu_millis: cpu,
                memory_bytes: 1_000,
                tasks: 100,
            },
            allocatable: Capacity {
                cpu_millis: cpu,
                memory_bytes: 1_000,
                tasks: 100,
            },
            state: NodeState::Ready,
            session_epoch: 4,
            protocol_major: 1,
            protocol_minor: 2,
        },
        allocated: Capacity::default(),
        reserved_ports: BTreeSet::new(),
    }
}

fn protocols() -> BTreeMap<RevisionId, (u16, u16)> {
    BTreeMap::from([(RevisionId("revision-1".into()), (1, 1))])
}

proptest! {
    #[test]
    fn plans_never_overcommit_resources_or_ports(replicas in 0_u32..30, node_count in 1_usize..6, capacity in 1_u64..500, request in 1_u64..100) {
        let service = service(replicas, request, true);
        let nodes: Vec<_> = (0..node_count).map(|index| node(&format!("node-{index}"), capacity, &format!("zone-{index}"))).collect();
        let revisions = protocols();
        let snapshot = SchedulerSnapshot { now_ms: 0, controller_epoch: 7, services: &[service], nodes: &nodes, placements: &[], revision_protocols: &revisions };
        let plan = Scheduler::new(SchedulerPolicy::new(100, 30_000, 30_100).expect("policy")).plan(&snapshot).expect("plan");
        let mut cpu = BTreeMap::<NodeId, u64>::new();
        let mut ports = BTreeSet::new();
        for action in plan.actions {
            if let ScheduleAction::Create(placement) = action {
                *cpu.entry(placement.node_id.clone()).or_default() += request;
                for port in placement.ports.values() { prop_assert!(ports.insert((placement.node_id.clone(), *port))); }
            }
        }
        for allocated in cpu.values() { prop_assert!(*allocated <= capacity); }
    }
}

#[test]
fn replay_is_deterministic_and_ties_use_node_identity() {
    let workload = service(2, 10, true);
    let nodes = vec![node("node-b", 100, "z2"), node("node-a", 100, "z1")];
    let revisions = protocols();
    let snapshot = SchedulerSnapshot {
        now_ms: 10,
        controller_epoch: 8,
        services: &[workload],
        nodes: &nodes,
        placements: &[],
        revision_protocols: &revisions,
    };
    let scheduler = Scheduler::new(SchedulerPolicy::new(100, 30_000, 30_010).expect("policy"));
    let first = scheduler.plan(&snapshot).expect("plan");
    assert_eq!(first, scheduler.plan(&snapshot).expect("replay"));
    assert!(
        matches!(&first.actions[0], ScheduleAction::Create(placement) if placement.node_id == NodeId("node-a".into()))
    );
}

#[test]
fn anti_affinity_spreads_across_label_domains() {
    let mut workload = service(2, 10, false);
    workload.spec.placement.anti_affinity_key = Some("zone".into());
    let nodes = vec![node("node-a", 100, "z1"), node("node-b", 100, "z2")];
    let revisions = protocols();
    let snapshot = SchedulerSnapshot {
        now_ms: 0,
        controller_epoch: 1,
        services: &[workload],
        nodes: &nodes,
        placements: &[],
        revision_protocols: &revisions,
    };
    let plan = Scheduler::new(SchedulerPolicy::new(100, 30_000, 30_010).expect("policy"))
        .plan(&snapshot)
        .expect("plan");
    let assigned: BTreeSet<_> = plan
        .actions
        .iter()
        .filter_map(|action| match action {
            ScheduleAction::Create(item) => Some(item.node_id.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(assigned.len(), 2);
}

#[test]
fn node_loss_waits_then_fences_before_replacement() {
    let workload = service(1, 10, false);
    let lost = ObservedPlacement {
        placement: Placement {
            id: PlacementId("p-old".into()),
            service_id: ServiceId("svc-1".into()),
            replica_ordinal: 0,
            node_id: NodeId("node-old".into()),
            revision_id: RevisionId("revision-1".into()),
            ports: BTreeMap::new(),
            controller_epoch: 1,
            node_session_epoch: 1,
            placement_generation: 1,
        },
        state: PlacementState::Running,
        node_lost_since_ms: Some(10),
        requested: Capacity {
            cpu_millis: 10,
            memory_bytes: 10,
            tasks: 1,
        },
    };
    let nodes = vec![node("node-new", 100, "z")];
    let revisions = protocols();
    let scheduler = Scheduler::new(SchedulerPolicy::new(100, 30_000, 30_010).expect("policy"));
    let early = SchedulerSnapshot {
        now_ms: 50,
        controller_epoch: 2,
        services: std::slice::from_ref(&workload),
        nodes: &nodes,
        placements: std::slice::from_ref(&lost),
        revision_protocols: &revisions,
    };
    assert!(matches!(
        scheduler.plan(&early).expect("early").pending.as_slice(),
        [PendingReplica {
            reason: PendingReason::NodeLossGrace,
            ..
        }]
    ));
    let late = SchedulerSnapshot {
        now_ms: 111,
        controller_epoch: 2,
        services: &[workload],
        nodes: &nodes,
        placements: &[lost],
        revision_protocols: &revisions,
    };
    let plan = scheduler.plan(&late).expect("late");
    assert!(
        matches!(&plan.actions[0], ScheduleAction::Fence { placement_id, .. } if placement_id == &PlacementId("p-old".into()))
    );
    assert!(
        matches!(&plan.actions[1], ScheduleAction::Create(placement) if placement.node_id == NodeId("node-new".into()) && placement.placement_generation == 2)
    );
}

#[test]
fn local_data_blocks_cross_node_replacement_without_acknowledgement() {
    let mut workload = service(1, 10, false);
    workload.spec.local_data.push(LocalData {
        name: "cache".into(),
        path_ref: "data/cache".into(),
    });
    let lost = ObservedPlacement {
        placement: Placement {
            id: PlacementId("p-old".into()),
            service_id: ServiceId("svc-1".into()),
            replica_ordinal: 0,
            node_id: NodeId("node-old".into()),
            revision_id: RevisionId("revision-1".into()),
            ports: BTreeMap::new(),
            controller_epoch: 1,
            node_session_epoch: 1,
            placement_generation: 1,
        },
        state: PlacementState::Running,
        node_lost_since_ms: Some(0),
        requested: Capacity::default(),
    };
    let nodes = vec![node("node-new", 100, "z")];
    let revisions = protocols();
    let snapshot = SchedulerSnapshot {
        now_ms: 200,
        controller_epoch: 2,
        services: &[workload],
        nodes: &nodes,
        placements: &[lost],
        revision_protocols: &revisions,
    };
    let plan = Scheduler::new(SchedulerPolicy::new(100, 30_000, 30_010).expect("policy"))
        .plan(&snapshot)
        .expect("plan");
    assert!(plan.actions.is_empty());
    assert_eq!(plan.pending[0].reason, PendingReason::LocalDataProtection);
}

#[test]
fn node_rejects_every_stale_assignment_fence() {
    let assignment = Placement {
        id: PlacementId("p".into()),
        service_id: ServiceId("s".into()),
        replica_ordinal: 0,
        node_id: NodeId("node-a".into()),
        revision_id: RevisionId("r".into()),
        ports: BTreeMap::new(),
        controller_epoch: 5,
        node_session_epoch: 6,
        placement_generation: 7,
    };
    assert_eq!(
        validate_assignment(&assignment, &NodeId("node-b".into()), 5, 6, 7),
        Err(AssignmentRejection::WrongNode)
    );
    assert_eq!(
        validate_assignment(&assignment, &assignment.node_id, 6, 6, 7),
        Err(AssignmentRejection::ControllerFenced)
    );
    assert_eq!(
        validate_assignment(&assignment, &assignment.node_id, 5, 7, 7),
        Err(AssignmentRejection::SessionFenced)
    );
    assert_eq!(
        validate_assignment(&assignment, &assignment.node_id, 5, 6, 8),
        Err(AssignmentRejection::StaleGeneration)
    );
}

#[test]
fn drain_respects_zero_unavailable_budget() {
    let mut workload = service(1, 10, false);
    workload.spec.rollout.max_unavailable = 0;
    let mut draining = node("node-a", 100, "z1");
    draining.node.state = NodeState::Draining;
    let existing = ObservedPlacement {
        placement: Placement {
            id: PlacementId("p-1".into()),
            service_id: ServiceId("svc-1".into()),
            replica_ordinal: 0,
            node_id: draining.node.node_id.clone(),
            revision_id: RevisionId("revision-1".into()),
            ports: BTreeMap::new(),
            controller_epoch: 1,
            node_session_epoch: 4,
            placement_generation: 1,
        },
        state: PlacementState::Ready,
        node_lost_since_ms: None,
        requested: Capacity {
            cpu_millis: 10,
            memory_bytes: 10,
            tasks: 1,
        },
    };
    let nodes = vec![draining, node("node-b", 100, "z2")];
    let revisions = protocols();
    let snapshot = SchedulerSnapshot {
        now_ms: 10,
        controller_epoch: 2,
        services: &[workload],
        nodes: &nodes,
        placements: &[existing],
        revision_protocols: &revisions,
    };
    let plan = Scheduler::new(SchedulerPolicy::new(100, 30_000, 30_010).expect("policy"))
        .plan(&snapshot)
        .expect("plan");
    assert!(plan.actions.is_empty());
    assert_eq!(plan.pending[0].reason, PendingReason::DisruptionBudget);
}

#[test]
fn desired_revision_fences_and_replaces_the_old_assignment() {
    let mut workload = service(1, 10, false);
    workload.spec.revision = RevisionId("revision-2".into());
    let existing = ObservedPlacement {
        placement: Placement {
            id: PlacementId("p-old-revision".into()),
            service_id: ServiceId("svc-1".into()),
            replica_ordinal: 0,
            node_id: NodeId("node-a".into()),
            revision_id: RevisionId("revision-1".into()),
            ports: BTreeMap::new(),
            controller_epoch: 1,
            node_session_epoch: 4,
            placement_generation: 2,
        },
        state: PlacementState::Ready,
        node_lost_since_ms: None,
        requested: Capacity {
            cpu_millis: 10,
            memory_bytes: 10,
            tasks: 1,
        },
    };
    let mut current_node = node("node-a", 100, "z1");
    current_node.allocated = existing.requested;
    let nodes = vec![current_node];
    let revisions = BTreeMap::from([
        (RevisionId("revision-1".into()), (1, 1)),
        (RevisionId("revision-2".into()), (1, 1)),
    ]);
    let snapshot = SchedulerSnapshot {
        now_ms: 10,
        controller_epoch: 2,
        services: &[workload],
        nodes: &nodes,
        placements: &[existing],
        revision_protocols: &revisions,
    };
    let plan = Scheduler::new(SchedulerPolicy::new(100, 30_000, 30_010).expect("policy"))
        .plan(&snapshot)
        .expect("plan");
    assert!(matches!(
        &plan.actions[0],
        ScheduleAction::Fence { placement_id, .. }
            if placement_id == &PlacementId("p-old-revision".into())
    ));
    assert!(matches!(
        &plan.actions[1],
        ScheduleAction::Create(placement)
            if placement.revision_id == RevisionId("revision-2".into())
                && placement.placement_generation == 3
    ));
}

#[test]
fn drain_emits_one_removal_then_replaces_the_replica() {
    let mut workload = service(1, 10, false);
    workload.spec.rollout.max_unavailable = 1;
    let mut draining = node("node-a", 100, "z1");
    draining.node.state = NodeState::Draining;
    draining.allocated = Capacity {
        cpu_millis: 10,
        memory_bytes: 10,
        tasks: 1,
    };
    let existing = ObservedPlacement {
        placement: Placement {
            id: PlacementId("p-draining".into()),
            service_id: ServiceId("svc-1".into()),
            replica_ordinal: 0,
            node_id: draining.node.node_id.clone(),
            revision_id: RevisionId("revision-1".into()),
            ports: BTreeMap::new(),
            controller_epoch: 7,
            node_session_epoch: 4,
            placement_generation: 1,
        },
        state: PlacementState::Ready,
        node_lost_since_ms: None,
        requested: draining.allocated,
    };
    let nodes = vec![draining, node("node-b", 100, "z2")];
    let revisions = protocols();
    let snapshot = SchedulerSnapshot {
        now_ms: 10,
        controller_epoch: 7,
        services: &[workload],
        nodes: &nodes,
        placements: &[existing],
        revision_protocols: &revisions,
    };

    let plan = Scheduler::new(SchedulerPolicy::new(100, 30_000, 30_010).expect("policy"))
        .plan(&snapshot)
        .expect("plan");

    assert_eq!(plan.actions.len(), 2);
    assert!(matches!(
        &plan.actions[0],
        ScheduleAction::Evict { placement_id, .. }
            if placement_id == &PlacementId("p-draining".into())
    ));
    assert!(matches!(
        &plan.actions[1],
        ScheduleAction::Create(placement)
            if placement.node_id == NodeId("node-b".into())
                && placement.placement_generation == 2
    ));
}

#[test]
fn stale_node_session_is_fenced_and_replaced() {
    let workload = service(1, 10, false);
    let existing = ObservedPlacement {
        placement: Placement {
            id: PlacementId("p-stale-session".into()),
            service_id: ServiceId("svc-1".into()),
            replica_ordinal: 0,
            node_id: NodeId("node-a".into()),
            revision_id: RevisionId("revision-1".into()),
            ports: BTreeMap::new(),
            controller_epoch: 7,
            node_session_epoch: 3,
            placement_generation: 1,
        },
        state: PlacementState::Ready,
        node_lost_since_ms: None,
        requested: Capacity {
            cpu_millis: 10,
            memory_bytes: 10,
            tasks: 1,
        },
    };
    let mut current_node = node("node-a", 100, "z1");
    current_node.allocated = existing.requested;
    let nodes = vec![current_node];
    let revisions = protocols();
    let snapshot = SchedulerSnapshot {
        now_ms: 10,
        controller_epoch: 7,
        services: &[workload],
        nodes: &nodes,
        placements: &[existing],
        revision_protocols: &revisions,
    };

    let plan = Scheduler::new(SchedulerPolicy::new(100, 30_000, 30_010).expect("policy"))
        .plan(&snapshot)
        .expect("plan");

    assert!(matches!(
        &plan.actions[0],
        ScheduleAction::Fence { placement_id, .. }
            if placement_id == &PlacementId("p-stale-session".into())
    ));
    assert!(matches!(
        &plan.actions[1],
        ScheduleAction::Create(placement)
            if placement.node_session_epoch == 4 && placement.placement_generation == 2
    ));
}
