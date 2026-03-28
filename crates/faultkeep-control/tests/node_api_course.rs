//! Stage tests: node enrollment, heartbeats, assignments, reports, and ready endpoints.

use faultkeep_control::{
    function_model::{
        Function, FunctionId, FunctionResources, FunctionRevision, FunctionRevisionId,
        FunctionSpec, FunctionStatus, RetryPolicy,
    },
    model::*,
    node_api::{
        AssignmentReport, AssignmentReportRequest, AssignmentReportState, AssignmentWatchMode,
        AssignmentWatchRequest, AuthenticatedNodePeer, EndpointWatchRequest, MAX_ASSIGNMENTS,
        MAX_REPORTS, NODE_MINIMUM_PROTOCOL_MINOR, NODE_PROTOCOL_MAJOR, NODE_PROTOCOL_MINOR,
        NodeEnrollRequest, NodeHeartbeatRequest, NodeProviderEndpoints, NodeRepository,
    },
    store::{ControlRepository, MemoryRepository, StoreBounds, StoreError},
};
use std::collections::{BTreeMap, BTreeSet};

fn repository() -> MemoryRepository {
    let mut repository = MemoryRepository::new(StoreBounds::new(2, 100, 2).expect("valid bounds"));
    repository
        .acquire_leader("controller-a", 0, 10_000)
        .expect("leader");
    repository
}

fn peer(byte: char) -> AuthenticatedNodePeer {
    AuthenticatedNodePeer {
        certificate_sha256: std::iter::repeat_n(byte, 64).collect(),
    }
}

fn capacity() -> Capacity {
    Capacity {
        cpu_millis: 4_000,
        memory_bytes: 8 * 1024 * 1024,
        tasks: 128,
    }
}

fn providers() -> NodeProviderEndpoints {
    NodeProviderEndpoints {
        object_provider: "https://objects.internal".into(),
        secret_provider: "https://secrets.internal".into(),
        artifact_signing_key_id: "test-artifacts-v1".into(),
    }
}

fn service() -> Service {
    Service {
        api_version: API_VERSION,
        metadata: ObjectMeta {
            id: ResourceId("ignored".into()),
            resource_version: ResourceVersion(0),
            generation: 0,
            name: "service-a".into(),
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
            rollout: RolloutStrategy::default(),
            config_refs: vec!["config-a".into()],
            secret_refs: vec!["secret-a".into()],
            local_data: Vec::new(),
            acknowledge_local_data_loss: false,
            exposure: Exposure::Node,
            router_metadata: BTreeMap::new(),
        },
        status: DeploymentStatus::default(),
    }
}

fn quota_project(name: &str, invocations_per_window: u64) -> Project {
    Project {
        api_version: API_VERSION,
        metadata: ObjectMeta {
            id: ResourceId(String::new()),
            resource_version: ResourceVersion(0),
            generation: 1,
            name: name.into(),
        },
        spec: ProjectSpec {
            invocation_quota: Some(ProjectInvocationQuota {
                invocations_per_window,
                window_ms: 1_000,
                queued_limit: 20,
                in_flight_limit: 4,
            }),
            artifact_quota: None,
            ..ProjectSpec::default()
        },
        status: ProjectStatus::default(),
    }
}

fn function(project_id: ProjectId, name: &str) -> (Function, FunctionRevision) {
    (
        Function {
            metadata: ObjectMeta {
                id: ResourceId(String::new()),
                resource_version: ResourceVersion(0),
                generation: 1,
                name: name.into(),
            },
            spec: FunctionSpec {
                project_id,
                revision_id: FunctionRevisionId(String::new()),
                min_instances: 0,
                max_instances: 2,
                max_concurrency_per_instance: 1,
                queue_limit: 4,
                in_flight_limit: 2,
                cold_start_timeout_ms: 1_000,
                idle_hysteresis_ms: 30_000,
            },
            status: FunctionStatus::default(),
        },
        FunctionRevision {
            metadata: ObjectMeta {
                id: ResourceId(String::new()),
                resource_version: ResourceVersion(0),
                generation: 1,
                name: format!("{name}-revision"),
            },
            function_id: FunctionId(String::new()),
            release_digest: "ab".repeat(32),
            artifact_size_bytes: 1_024,
            handler: "handle".into(),
            resources: FunctionResources {
                cpu_millis: 100,
                memory_bytes: 64 * 1024 * 1024,
            },
            timeout_ms: 1_000,
            max_concurrency: 1,
            retry: RetryPolicy {
                max_attempts: 2,
                initial_backoff_ms: 10,
                maximum_backoff_ms: 100,
                jitter_ms: 0,
            },
            configuration_refs: Vec::new(),
            secret_refs: Vec::new(),
            protocol_major: 1,
            protocol_minor: 1,
            minimum_protocol_minor: 0,
            max_request_bytes: 1_024,
            max_response_bytes: 2_048,
            maximum_age_ms: 60_000,
            result_retention_ms: 3_600_000,
        },
    )
}

fn enroll(request_id: &str) -> NodeEnrollRequest {
    NodeEnrollRequest {
        schema_version: 1,
        request_id: request_id.into(),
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
        labels: BTreeMap::from([("zone".into(), "test".into())]),
    }
}

fn heartbeat(request_id: &str, session_epoch: u64, controller_epoch: u64) -> NodeHeartbeatRequest {
    NodeHeartbeatRequest {
        schema_version: 1,
        request_id: request_id.into(),
        node_id: NodeId("node-a".into()),
        session_epoch,
        controller_epoch,
        cluster_incarnation: "memory-cluster-incarnation-1".into(),
        boot_id: "boot-a".into(),
        agent_incarnation: "agent-a".into(),
        advertise_address: "192.0.2.10".parse().expect("address"),
        agent_version: Some("0.0.0".into()),
        platform_version: Some("platform-v1".into()),
        observed_revision: 0,
        observed_assignments: BTreeMap::new(),
        capacity: capacity(),
        allocatable: capacity(),
        labels: BTreeMap::new(),
        conditions: BTreeSet::new(),
    }
}

#[test]
fn enrollment_is_certificate_bound_idempotent_and_reconnect_fenced() {
    let mut repository = repository();
    let first = repository
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-1"), 1)
        .expect("first enrollment");
    let replay = repository
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-1"), 2)
        .expect("idempotent replay");
    assert_eq!(first, replay);

    let mut changed = enroll("enroll-1");
    changed.boot_id = "boot-b".into();
    assert_eq!(
        repository.enroll_node("controller-a", &peer('a'), &changed, 2),
        Err(StoreError::IdempotencyMismatch)
    );
    assert_eq!(
        repository.enroll_node("controller-a", &peer('b'), &enroll("enroll-2"), 2),
        Err(StoreError::Unauthenticated)
    );

    let second = repository
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-2"), 2)
        .expect("new session");
    assert!(second.session_epoch > first.session_epoch);
    assert_eq!(
        repository.heartbeat_node(
            "controller-a",
            &peer('a'),
            &heartbeat("heartbeat-old", first.session_epoch, first.controller_epoch),
            3,
        ),
        Err(StoreError::Fenced)
    );
}

#[test]
fn heartbeat_requires_exact_identity_session_incarnation_and_leader_epoch() {
    let mut repository = repository();
    let session = repository
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-1"), 1)
        .expect("enrollment");
    let request = heartbeat(
        "heartbeat-1",
        session.session_epoch,
        session.controller_epoch,
    );
    let response = repository
        .heartbeat_node("controller-a", &peer('a'), &request, 10)
        .expect("heartbeat");
    assert_eq!(response.state, NodeState::Ready);
    assert_eq!(
        repository.heartbeat_node("controller-a", &peer('b'), &request, 11),
        Err(StoreError::Unauthenticated)
    );

    let mut stale = heartbeat(
        "heartbeat-2",
        session.session_epoch,
        session.controller_epoch,
    );
    stale.agent_incarnation = "agent-stale".into();
    assert_eq!(
        repository.heartbeat_node("controller-a", &peer('a'), &stale, 11),
        Err(StoreError::Fenced)
    );
    let next = repository
        .acquire_leader("controller-b", 10_000, 10_000)
        .expect("new leader");
    assert!(next.fencing_epoch > session.controller_epoch);
    assert_eq!(
        repository.heartbeat_node("controller-a", &peer('a'), &request, 10_001),
        Err(StoreError::Fenced)
    );
}

#[test]
fn health_loss_is_suspicion_before_not_ready_and_heartbeat_recovers() {
    let mut repository = repository();
    let session = repository
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-1"), 10)
        .expect("enrollment");
    repository
        .detect_node_health("controller-a", 59, 50, 100)
        .expect("still ready");
    let suspect = repository
        .heartbeat_node(
            "controller-a",
            &peer('a'),
            &heartbeat(
                "heartbeat-1",
                session.session_epoch,
                session.controller_epoch,
            ),
            60,
        )
        .expect("heartbeat recovers");
    assert_eq!(suspect.state, NodeState::Ready);
    repository
        .detect_node_health("controller-a", 110, 50, 100)
        .expect("suspect");
    assert_eq!(
        repository.node_state(&NodeId("node-a".into())),
        Some(NodeState::Suspect)
    );
    repository
        .detect_node_health("controller-a", 160, 50, 100)
        .expect("not ready");
    assert_eq!(
        repository.node_state(&NodeId("node-a".into())),
        Some(NodeState::NotReady)
    );
    let recovered = repository
        .heartbeat_node(
            "controller-a",
            &peer('a'),
            &heartbeat(
                "heartbeat-2",
                session.session_epoch,
                session.controller_epoch,
            ),
            161,
        )
        .expect("recovered");
    assert_eq!(recovered.state, NodeState::Ready);
}

#[test]
fn wire_decoding_rejects_unknown_fields_and_semantically_oversized_input() {
    let malformed = serde_json::json!({
        "schema_version": 1,
        "request_id": "enroll-1",
        "node_id": "node-a",
        "boot_id": "boot-a",
        "agent_incarnation": "agent-a",
        "advertise_address": "192.0.2.10",
        "protocol_major": 1,
        "protocol_minor": 2,
        "capacity": {"cpu_millis":1,"memory_bytes":1,"tasks":1},
        "allocatable": {"cpu_millis":1,"memory_bytes":1,"tasks":1},
        "labels": {},
        "unexpected": true
    });
    assert!(serde_json::from_value::<NodeEnrollRequest>(malformed).is_err());

    let mut oversized = enroll("enroll-1");
    oversized.labels.insert("key".into(), "x".repeat(70 * 1024));
    let mut repository = repository();
    assert_eq!(
        repository.enroll_node("controller-a", &peer('a'), &oversized, 1),
        Err(StoreError::InvalidInput)
    );

    let mut unsafe_address = enroll("enroll-2");
    unsafe_address.advertise_address = "127.0.0.1".parse().expect("address");
    assert_eq!(
        repository.enroll_node("controller-a", &peer('a'), &unsafe_address, 1),
        Err(StoreError::InvalidInput)
    );
}

#[test]
fn protocol_constants_describe_one_compatible_window() {
    assert_eq!(NODE_PROTOCOL_MAJOR, 1);
    const { assert!(NODE_MINIMUM_PROTOCOL_MINOR <= NODE_PROTOCOL_MINOR) };
    assert_eq!(MAX_ASSIGNMENTS, 1_024);
    assert_eq!(MAX_REPORTS, 1_024);
    assert_eq!(
        serde_json::to_value(AssignmentWatchMode::Snapshot).expect("mode"),
        serde_json::json!("snapshot")
    );
    assert_eq!(
        serde_json::to_value(AssignmentReportState::Failed).expect("state"),
        serde_json::json!("failed")
    );
}

#[test]
fn restored_cluster_fences_pre_restore_node_session_when_epochs_repeat() {
    let mut repository = repository();
    let old_leader = repository
        .acquire_leader("controller-a", 0, 100)
        .expect("old leader");
    let old_session = repository
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-old"), 1)
        .expect("old session");
    let old_heartbeat = heartbeat(
        "heartbeat-old-cluster",
        old_session.session_epoch,
        old_session.controller_epoch,
    );
    let snapshot = repository.snapshot();

    let mut restored = MemoryRepository::restore_with_incarnation(
        repository.bounds(),
        snapshot,
        "restored-cluster-incarnation-2",
    )
    .expect("restore with fresh cluster incarnation");
    let new_leader = restored
        .acquire_leader("controller-a", 0, 100)
        .expect("new leader");
    assert_eq!(new_leader.fencing_epoch, old_leader.fencing_epoch);
    assert_eq!(
        restored.heartbeat_node("controller-a", &peer('a'), &old_heartbeat, 2),
        Err(StoreError::Fenced)
    );

    let new_session = restored
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-new"), 3)
        .expect("explicit re-enrollment");
    assert_eq!(
        new_session.cluster_incarnation,
        "restored-cluster-incarnation-2"
    );
}

#[test]
fn assignment_watch_reports_and_ready_endpoints_enforce_fences() {
    let mut repository = repository();
    let service = repository
        .create_service(service(), "create-service", "operator")
        .expect("service");
    let revision = repository
        .create_revision(
            Revision {
                metadata: ObjectMeta {
                    id: ResourceId("revision-a".into()),
                    resource_version: ResourceVersion(0),
                    generation: 0,
                    name: "revision-a".into(),
                },
                service_id: ServiceId(service.metadata.id.0.clone()),
                artifact_digest: "a".repeat(64),
                artifact_size_bytes: 1_024,
                config_schema: "config-v1".into(),
                protocol_major: 1,
                minimum_protocol_minor: 0,
            },
            "operator",
        )
        .expect("revision");
    let session = repository
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-1"), 1)
        .expect("enrollment");
    let placement = Placement {
        id: PlacementId("placement-1".into()),
        service_id: ServiceId(service.metadata.id.0.clone()),
        revision_id: RevisionId(revision.metadata.id.0.clone()),
        node_id: NodeId("node-a".into()),
        replica_ordinal: 0,
        placement_generation: 1,
        controller_epoch: session.controller_epoch,
        node_session_epoch: session.session_epoch,
        ports: BTreeMap::new(),
    };
    repository
        .create_placement(placement.clone(), "controller-a", 2)
        .expect("placement");

    let watched = repository
        .watch_node_assignments(
            "controller-a",
            &peer('a'),
            &AssignmentWatchRequest {
                schema_version: 1,
                request_id: "watch-1".into(),
                node_id: NodeId("node-a".into()),
                session_epoch: session.session_epoch,
                controller_epoch: session.controller_epoch,
                cluster_incarnation: session.cluster_incarnation.clone(),
                after_revision: 0,
                limit: 10,
            },
            &providers(),
            3,
        )
        .expect("watch");
    assert_eq!(watched.mode, AssignmentWatchMode::Snapshot);
    assert_eq!(watched.assignments.len(), 1);
    assert_eq!(watched.assignments[0].placement, placement);
    assert_eq!(watched.assignments[0].revision, revision);
    assert_eq!(
        watched.assignments[0].artifact_url,
        format!("https://objects.internal/v1/artifacts/{}", "a".repeat(64))
    );

    let mut report = AssignmentReportRequest {
        schema_version: 1,
        request_id: "report-1".into(),
        node_id: NodeId("node-a".into()),
        session_epoch: session.session_epoch,
        controller_epoch: session.controller_epoch,
        cluster_incarnation: session.cluster_incarnation.clone(),
        reports: vec![AssignmentReport {
            placement_id: placement.id.0.clone(),
            placement_generation: placement.placement_generation.saturating_add(1),
            state: AssignmentReportState::Ready,
            detail_code: None,
        }],
    };
    assert_eq!(
        repository.report_node_assignments("controller-a", &peer('a'), &report, 4),
        Err(StoreError::Fenced)
    );
    report.reports[0].placement_generation = placement.placement_generation;
    let accepted = repository
        .report_node_assignments("controller-a", &peer('a'), &report, 4)
        .expect("report");
    let replay = repository
        .report_node_assignments("controller-a", &peer('a'), &report, 5)
        .expect("replay");
    assert_eq!(accepted, replay);
    assert_eq!(accepted.accepted, 1);

    let endpoints = repository
        .watch_ready_endpoints(
            "controller-a",
            &BTreeSet::from([ProjectId("project-a".into())]),
            &EndpointWatchRequest {
                schema_version: 1,
                request_id: "endpoints-1".into(),
                after_revision: 0,
                snapshot_revision: None,
                quota_page_after: None,
                function_page_after: None,
                page_after: None,
                limit: 10,
            },
            5,
        )
        .expect("ready endpoints");
    assert_eq!(endpoints.mode, AssignmentWatchMode::Snapshot);
    assert_eq!(endpoints.endpoints.len(), 1);
    assert_eq!(endpoints.endpoints[0].placement_id, placement.id.0);
    assert_eq!(endpoints.endpoints[0].address.to_string(), "192.0.2.10");

    repository
        .detect_node_health("controller-a", 100, 50, 200)
        .expect("suspect node");
    let health_withdrawal = repository
        .watch_ready_endpoints(
            "controller-a",
            &BTreeSet::from([ProjectId("project-a".into())]),
            &EndpointWatchRequest {
                schema_version: 1,
                request_id: "endpoints-health-loss".into(),
                after_revision: endpoints.revision,
                snapshot_revision: None,
                quota_page_after: None,
                function_page_after: None,
                page_after: None,
                limit: 10,
            },
            100,
        )
        .expect("health withdrawal");
    assert!(health_withdrawal.endpoints.is_empty());
    assert!(health_withdrawal.revision > endpoints.revision);
}

#[test]
fn endpoint_feed_scopes_pages_and_restores_quotas_and_functions() {
    let mut repository = repository();
    let first = repository
        .create_project(quota_project("first", 10), "project-first", "operator")
        .expect("first project");
    let second = repository
        .create_project(quota_project("second", 99), "project-second", "operator")
        .expect("second project");
    let first_id = ProjectId(first.metadata.id.0.clone());
    let second_id = ProjectId(second.metadata.id.0.clone());
    let (first_function, first_revision) = function(first_id.clone(), "first-function");
    repository
        .create_function_with_revision(first_function, first_revision, "first-function", "operator")
        .expect("first function");
    let (second_function, second_revision) = function(second_id.clone(), "second-function");
    repository
        .create_function_with_revision(
            second_function,
            second_revision,
            "second-function",
            "operator",
        )
        .expect("second function");

    let page = repository
        .watch_ready_endpoints(
            "controller-a",
            &BTreeSet::from([first_id.clone()]),
            &EndpointWatchRequest {
                schema_version: 1,
                request_id: "quota-page".into(),
                after_revision: 0,
                snapshot_revision: None,
                quota_page_after: None,
                function_page_after: None,
                page_after: None,
                limit: 10,
            },
            1,
        )
        .expect("scoped snapshot");
    assert_eq!(page.quotas.len(), 1);
    assert_eq!(page.quotas[0].invocations_per_window, 10);
    assert_eq!(page.functions.len(), 1);
    assert_eq!(page.functions[0].function.metadata.name, "first-function");

    let mut updated = first;
    updated
        .spec
        .invocation_quota
        .as_mut()
        .expect("quota")
        .invocations_per_window = 11;
    repository
        .update_project(
            updated,
            ResourceVersion(page.quotas[0].project_resource_version),
            "project-first-update",
            "operator",
        )
        .expect("quota update");
    assert_eq!(
        repository.watch_ready_endpoints(
            "controller-a",
            &BTreeSet::from([first_id.clone()]),
            &EndpointWatchRequest {
                schema_version: 1,
                request_id: "quota-stale-page".into(),
                after_revision: 0,
                snapshot_revision: Some(page.revision),
                quota_page_after: None,
                function_page_after: None,
                page_after: Some("placement-previous".into()),
                limit: 10,
            },
            2,
        ),
        Err(StoreError::Conflict)
    );

    let bounds = repository.bounds();
    let snapshot = repository.snapshot();
    let mut restored = MemoryRepository::restore(bounds, snapshot).expect("restore");
    let restored_page = restored
        .watch_ready_endpoints(
            "controller-a",
            &BTreeSet::from([first_id]),
            &EndpointWatchRequest {
                schema_version: 1,
                request_id: "quota-restored".into(),
                after_revision: 0,
                snapshot_revision: None,
                quota_page_after: None,
                function_page_after: None,
                page_after: None,
                limit: 10,
            },
            3,
        )
        .expect("restored snapshot");
    assert_eq!(restored_page.quotas[0].invocations_per_window, 11);
    assert!(restored_page.revision > page.revision);
}
