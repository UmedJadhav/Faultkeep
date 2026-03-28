//! Durable rollout integration across readiness edges, restart, and leader failover.

use faultkeep_control::{
    model::*,
    node_api::{
        AssignmentReport, AssignmentReportRequest, AssignmentReportState, AuthenticatedNodePeer,
        NodeEnrollRequest, NodeRepository,
    },
    rollout::RolloutState,
    store::{ControlRepository, MemoryRepository, StoreBounds},
};
use std::collections::BTreeMap;

fn peer() -> AuthenticatedNodePeer {
    AuthenticatedNodePeer {
        certificate_sha256: "a".repeat(64),
    }
}

fn capacity() -> Capacity {
    Capacity {
        cpu_millis: 4_000,
        memory_bytes: 8 * 1024 * 1024,
        tasks: 64,
    }
}

fn service() -> Service {
    Service {
        api_version: API_VERSION,
        metadata: ObjectMeta {
            id: ResourceId(String::new()),
            resource_version: ResourceVersion(0),
            generation: 0,
            name: "api".into(),
        },
        spec: ServiceSpec {
            project: ProjectId("project-a".into()),
            revision: RevisionId("revision-a".into()),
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
            execution_policy_ref: "policy-default".into(),
            health: HealthChecks::default(),
            restart: RestartPolicy::OnFailure,
            graceful_deadline_seconds: 10,
            rollout: RolloutStrategy {
                max_surge: 1,
                max_unavailable: 0,
                minimum_readiness_seconds: 5,
                progress_deadline_seconds: 60,
                automatic_rollback: true,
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

fn revision(service: &Service, id: &str) -> Revision {
    Revision {
        metadata: ObjectMeta {
            id: ResourceId(id.into()),
            resource_version: ResourceVersion(0),
            generation: 0,
            name: id.into(),
        },
        service_id: ServiceId(service.metadata.id.0.clone()),
        artifact_digest: "ab".repeat(32),
        artifact_size_bytes: 1_024,
        config_schema: "schema-v1".into(),
        protocol_major: 1,
        minimum_protocol_minor: 0,
    }
}

fn enroll() -> NodeEnrollRequest {
    NodeEnrollRequest {
        schema_version: 1,
        request_id: "enroll-1".into(),
        node_id: NodeId("node-a".into()),
        boot_id: "boot-a".into(),
        agent_incarnation: "agent-a".into(),
        advertise_address: "192.0.2.10".parse().expect("address"),
        agent_version: Some("0.0.0".into()),
        platform_version: Some("platform-v1".into()),
        protocol_major: 1,
        protocol_minor: 2,
        capacity: capacity(),
        allocatable: capacity(),
        labels: BTreeMap::new(),
    }
}

fn report(
    request_id: &str,
    placement: &Placement,
    session_epoch: u64,
    controller_epoch: u64,
    state: AssignmentReportState,
) -> AssignmentReportRequest {
    AssignmentReportRequest {
        schema_version: 1,
        request_id: request_id.into(),
        node_id: placement.node_id.clone(),
        session_epoch,
        controller_epoch,
        cluster_incarnation: "memory-cluster-incarnation-1".into(),
        reports: vec![AssignmentReport {
            placement_id: placement.id.0.clone(),
            placement_generation: placement.placement_generation,
            state,
            detail_code: None,
        }],
    }
}

fn repository() -> MemoryRepository {
    MemoryRepository::new(StoreBounds::new(2, 1_000, 2).expect("bounds"))
}

#[test]
fn rollout_checkpoint_and_action_key_survive_restart() {
    let mut repository = repository();
    let lease = repository
        .acquire_leader("controller-a", 0, 100_000)
        .expect("leader");
    let created = repository
        .create_service(service(), "service-create", "operator")
        .expect("service");
    repository
        .create_revision(revision(&created, "revision-a"), "operator")
        .expect("first revision");
    repository
        .create_revision(revision(&created, "revision-b"), "operator")
        .expect("second revision");
    let session = repository
        .enroll_node("controller-a", &peer(), &enroll(), 1)
        .expect("node enrollment");
    repository
        .reconcile_once("controller-a", 2)
        .expect("initial placement");
    let first = repository
        .placements()
        .next()
        .expect("initial placement")
        .clone();
    repository
        .report_node_assignments(
            "controller-a",
            &peer(),
            &report(
                "ready-a",
                &first,
                session.session_epoch,
                lease.fencing_epoch,
                AssignmentReportState::Ready,
            ),
            10,
        )
        .expect("ready report");

    let mut desired = repository
        .service(&created.metadata.id)
        .expect("service read")
        .expect("service exists");
    let expected = desired.metadata.resource_version;
    desired.spec.revision = RevisionId("revision-b".into());
    let updated = repository
        .update_service(desired, expected, "service-update", "operator")
        .expect("revision update");
    repository
        .reconcile_once("controller-a", 20)
        .expect("rollout start");
    assert_eq!(repository.placements().count(), 2);
    let checkpoint = repository
        .service(&updated.metadata.id)
        .expect("service read")
        .expect("service exists")
        .status
        .rollout
        .expect("durable rollout");
    assert!(matches!(checkpoint.state, RolloutState::Updating { .. }));

    let snapshot = repository.snapshot();
    let mut restarted =
        MemoryRepository::restore(StoreBounds::new(2, 1_000, 2).expect("bounds"), snapshot)
            .expect("restore");
    let placement_creates_before = restarted
        .audit()
        .iter()
        .filter(|record| record.action == "placement.created")
        .count();
    restarted
        .reconcile_once("controller-a", 21)
        .expect("restart reconcile");
    assert_eq!(restarted.placements().count(), 2);
    assert_eq!(
        restarted
            .audit()
            .iter()
            .filter(|record| record.action == "placement.created")
            .count(),
        placement_creates_before
    );
}

#[test]
fn readiness_interval_resets_and_old_revision_is_not_stopped_early() {
    let mut repository = repository();
    let lease = repository
        .acquire_leader("controller-a", 0, 100_000)
        .expect("leader");
    let created = repository
        .create_service(service(), "service-create", "operator")
        .expect("service");
    repository
        .create_revision(revision(&created, "revision-a"), "operator")
        .expect("first revision");
    repository
        .create_revision(revision(&created, "revision-b"), "operator")
        .expect("second revision");
    let session = repository
        .enroll_node("controller-a", &peer(), &enroll(), 1)
        .expect("node enrollment");
    repository
        .reconcile_once("controller-a", 2)
        .expect("initial placement");
    let mut desired = repository
        .service(&created.metadata.id)
        .expect("service read")
        .expect("service exists");
    let expected = desired.metadata.resource_version;
    desired.spec.revision = RevisionId("revision-b".into());
    repository
        .update_service(desired, expected, "service-update", "operator")
        .expect("revision update");
    repository
        .reconcile_once("controller-a", 10)
        .expect("rollout start");
    let target = repository
        .placements()
        .find(|placement| placement.revision_id == RevisionId("revision-b".into()))
        .expect("target placement")
        .clone();
    repository
        .report_node_assignments(
            "controller-a",
            &peer(),
            &report(
                "target-ready-1",
                &target,
                session.session_epoch,
                lease.fencing_epoch,
                AssignmentReportState::Ready,
            ),
            100,
        )
        .expect("first ready edge");
    repository
        .report_node_assignments(
            "controller-a",
            &peer(),
            &report(
                "target-not-ready",
                &target,
                session.session_epoch,
                lease.fencing_epoch,
                AssignmentReportState::Starting,
            ),
            4_000,
        )
        .expect("readiness loss");
    repository
        .report_node_assignments(
            "controller-a",
            &peer(),
            &report(
                "target-ready-2",
                &target,
                session.session_epoch,
                lease.fencing_epoch,
                AssignmentReportState::Ready,
            ),
            4_100,
        )
        .expect("second ready edge");
    repository
        .reconcile_once("controller-a", 5_200)
        .expect("bounded reconcile");
    assert_eq!(repository.placements().count(), 2);
    repository
        .report_node_assignments(
            "controller-a",
            &peer(),
            &report(
                "target-ready-3",
                &target,
                session.session_epoch,
                lease.fencing_epoch,
                AssignmentReportState::Ready,
            ),
            9_200,
        )
        .expect("continuous ready report");
    repository
        .reconcile_once("controller-a", 9_200)
        .expect("retire old revision");
    assert_eq!(repository.placements().count(), 1);
    assert_eq!(
        repository.placements().next().expect("target").revision_id,
        RevisionId("revision-b".into())
    );
}

#[test]
fn expired_leader_cannot_replay_rollout_action_after_failover() {
    let mut repository = repository();
    let first = repository
        .acquire_leader("controller-a", 0, 100)
        .expect("first leader");
    assert_eq!(first.fencing_epoch, 1);
    let created = repository
        .create_service(service(), "service-create", "operator")
        .expect("service");
    repository
        .create_revision(revision(&created, "revision-a"), "operator")
        .expect("first revision");
    repository
        .enroll_node("controller-a", &peer(), &enroll(), 1)
        .expect("node enrollment");
    repository
        .reconcile_once("controller-a", 2)
        .expect("initial placement");
    let next = repository
        .acquire_leader("controller-b", 100, 100)
        .expect("failover");
    assert!(next.fencing_epoch > first.fencing_epoch);
    assert!(repository.reconcile_once("controller-a", 101).is_err());
    repository
        .reconcile_once("controller-b", 101)
        .expect("new leader reconcile");
    assert_eq!(repository.placements().count(), 1);
}

#[test]
fn automatic_rollback_persists_structured_state_and_one_audit_record() {
    let mut repository = repository();
    repository
        .acquire_leader("controller-a", 0, 100_000)
        .expect("leader");
    let mut desired = service();
    desired.spec.rollout.progress_deadline_seconds = 1;
    let created = repository
        .create_service(desired, "service-create", "operator")
        .expect("service");
    repository
        .create_revision(revision(&created, "revision-a"), "operator")
        .expect("first revision");
    repository
        .create_revision(revision(&created, "revision-b"), "operator")
        .expect("second revision");
    repository
        .enroll_node("controller-a", &peer(), &enroll(), 1)
        .expect("node enrollment");
    repository
        .reconcile_once("controller-a", 2)
        .expect("initial placement");
    let mut update = repository
        .service(&created.metadata.id)
        .expect("service read")
        .expect("service exists");
    let expected = update.metadata.resource_version;
    update.spec.revision = RevisionId("revision-b".into());
    repository
        .update_service(update, expected, "service-update", "operator")
        .expect("revision update");
    repository
        .reconcile_once("controller-a", 10)
        .expect("rollout start");
    repository
        .reconcile_once("controller-a", 1_011)
        .expect("automatic rollback");
    let stored = repository
        .service(&created.metadata.id)
        .expect("service read")
        .expect("service exists");
    let rollout = stored.status.rollout.expect("rollout checkpoint");
    assert!(matches!(rollout.state, RolloutState::RollingBack { .. }));
    assert_eq!(
        repository
            .audit()
            .iter()
            .filter(|record| record.action == "service.rollout.rollback")
            .count(),
        1
    );

    let snapshot = repository.snapshot();
    let mut restarted =
        MemoryRepository::restore(StoreBounds::new(2, 1_000, 2).expect("bounds"), snapshot)
            .expect("restore");
    restarted
        .reconcile_once("controller-a", 1_012)
        .expect("restart reconcile");
    assert_eq!(
        restarted
            .audit()
            .iter()
            .filter(|record| record.action == "service.rollout.rollback")
            .count(),
        1
    );
}
