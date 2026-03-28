//! Authenticated node session, assignment, and durable fencing tests.

use faultkeep_control::{
    function_model::{
        Function, FunctionId, FunctionResources, FunctionRevision, FunctionRevisionId,
        FunctionSpec, FunctionStatus, RetryPolicy,
    },
    model::*,
    node_api::{
        AssignmentReport, AssignmentReportRequest, AssignmentReportState, AssignmentWatchMode,
        AssignmentWatchRequest, AuthenticatedNodePeer, EndpointWatchRequest, NodeEnrollRequest,
        NodeHeartbeatRequest, NodeProviderEndpoints, NodeRepository,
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

#[test]
fn endpoint_feed_scopes_versions_and_restores_controller_owned_quotas() {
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
    let response = repository
        .watch_ready_endpoints(
            "controller-a",
            &BTreeSet::from([first_id.clone()]),
            &EndpointWatchRequest {
                schema_version: 1,
                request_id: "quota-first".into(),
                after_revision: 0,
                snapshot_revision: None,
                quota_page_after: None,
                function_page_after: None,
                page_after: None,
                limit: 10,
            },
            1,
        )
        .expect("quota snapshot");
    assert_eq!(response.controller_epoch, 1);
    assert_eq!(response.quotas.len(), 1);
    assert_eq!(response.quotas[0].project_id, first_id);
    assert_eq!(response.quotas[0].invocations_per_window, 10);
    assert_eq!(response.functions.len(), 1);
    assert_eq!(response.functions[0].function.spec.project_id, first_id);
    assert_ne!(response.quotas[0].project_id.0, second.metadata.id.0);

    let first_page = repository
        .watch_ready_endpoints(
            "controller-a",
            &BTreeSet::from([response.quotas[0].project_id.clone(), second_id.clone()]),
            &EndpointWatchRequest {
                schema_version: 1,
                request_id: "quota-page-1".into(),
                after_revision: 0,
                snapshot_revision: None,
                quota_page_after: None,
                function_page_after: None,
                page_after: None,
                limit: 1,
            },
            1,
        )
        .expect("first quota page");
    assert_eq!(first_page.quotas.len(), 1);
    assert!(first_page.endpoints.is_empty());
    let quota_cursor = first_page
        .next_quota_page_after
        .clone()
        .expect("bounded quota cursor");
    let second_page = repository
        .watch_ready_endpoints(
            "controller-a",
            &BTreeSet::from([response.quotas[0].project_id.clone(), second_id.clone()]),
            &EndpointWatchRequest {
                schema_version: 1,
                request_id: "quota-page-2".into(),
                after_revision: 0,
                snapshot_revision: Some(first_page.revision),
                quota_page_after: Some(quota_cursor),
                function_page_after: None,
                page_after: None,
                limit: 1,
            },
            1,
        )
        .expect("second quota page");
    assert_eq!(second_page.quotas.len(), 1);
    assert!(second_page.next_quota_page_after.is_none());
    assert_eq!(second_page.functions.len(), 1);
    let function_cursor = second_page
        .next_function_page_after
        .clone()
        .expect("bounded function cursor");
    let function_page = repository
        .watch_ready_endpoints(
            "controller-a",
            &BTreeSet::from([response.quotas[0].project_id.clone(), second_id]),
            &EndpointWatchRequest {
                schema_version: 1,
                request_id: "function-page-2".into(),
                after_revision: 0,
                snapshot_revision: Some(first_page.revision),
                quota_page_after: None,
                function_page_after: Some(function_cursor),
                page_after: None,
                limit: 1,
            },
            1,
        )
        .expect("second function page");
    assert!(function_page.quotas.is_empty());
    assert_eq!(function_page.functions.len(), 1);
    assert!(function_page.next_function_page_after.is_none());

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
            ResourceVersion(response.quotas[0].project_resource_version),
            "project-first-update",
            "operator",
        )
        .expect("quota update");
    assert_eq!(
        repository.watch_ready_endpoints(
            "controller-a",
            &BTreeSet::from([response.quotas[0].project_id.clone()]),
            &EndpointWatchRequest {
                schema_version: 1,
                request_id: "quota-stale-page".into(),
                after_revision: 0,
                snapshot_revision: Some(response.revision),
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
    let restored_response = restored
        .watch_ready_endpoints(
            "controller-a",
            &BTreeSet::from([response.quotas[0].project_id.clone()]),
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
        .expect("restored quota snapshot");
    assert_eq!(restored_response.quotas[0].invocations_per_window, 11);
    assert!(restored_response.revision > response.revision);

    let next_leader = restored
        .acquire_leader("controller-b", 10_001, 10_000)
        .expect("next leader");
    let refenced = restored
        .watch_ready_endpoints(
            "controller-b",
            &BTreeSet::from([response.quotas[0].project_id.clone()]),
            &EndpointWatchRequest {
                schema_version: 1,
                request_id: "quota-refenced".into(),
                after_revision: restored_response.revision,
                snapshot_revision: None,
                quota_page_after: None,
                function_page_after: None,
                page_after: None,
                limit: 10,
            },
            10_002,
        )
        .expect("refenced quota snapshot");
    assert_eq!(refenced.mode, AssignmentWatchMode::Snapshot);
    assert_eq!(refenced.controller_epoch, next_leader.fencing_epoch);
    assert!(refenced.revision > restored_response.revision);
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
fn node_session_restart_fences_and_replaces_old_placement() {
    let mut repository = repository();
    let service = repository
        .create_service(service(), "create-service", "operator")
        .expect("service");
    repository
        .create_revision(
            Revision {
                metadata: ObjectMeta {
                    id: ResourceId("revision-a".into()),
                    resource_version: ResourceVersion(0),
                    generation: 0,
                    name: "revision-a".into(),
                },
                service_id: ServiceId(service.metadata.id.0),
                artifact_digest: "a".repeat(64),
                artifact_size_bytes: 1_024,
                config_schema: "config-v1".into(),
                protocol_major: 1,
                minimum_protocol_minor: 0,
            },
            "operator",
        )
        .expect("revision");
    let first = repository
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-1"), 1)
        .expect("first session");
    repository
        .reconcile_once("controller-a", 2)
        .expect("initial placement");
    let old = repository
        .placements()
        .next()
        .expect("old placement")
        .clone();
    assert_eq!(old.node_session_epoch, first.session_epoch);

    let second = repository
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-2"), 3)
        .expect("replacement session");
    assert!(second.session_epoch > first.session_epoch);
    repository
        .reconcile_once("controller-a", 4)
        .expect("replace fenced placement");

    let placements = repository.placements().collect::<Vec<_>>();
    assert_eq!(placements.len(), 1);
    assert_eq!(placements[0].node_session_epoch, second.session_epoch);
    assert!(placements[0].placement_generation > old.placement_generation);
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
fn assignment_watch_and_reports_enforce_all_generations() {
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
    let reconciled = repository
        .reconcile_once("controller-a", 2)
        .expect("reconcile");
    assert_eq!(reconciled.applied_actions, 1);
    assert_eq!(reconciled.pending_replicas, 0);
    let placement = repository
        .placements()
        .next()
        .expect("scheduled placement")
        .clone();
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
    let executable = &watched.assignments[0];
    assert_eq!(executable.placement, placement);
    assert_eq!(executable.revision, revision);
    assert_eq!(
        executable.artifact_url,
        format!("https://objects.internal/v1/artifacts/{}", "a".repeat(64))
    );
    assert_eq!(executable.secret_provider, "https://secrets.internal");
    assert_eq!(executable.artifact_signature.algorithm, "ed25519");
    assert_eq!(executable.artifact_signature.signature_encoding, "raw-64");
    assert_eq!(executable.artifact_signature.signed_payload, "sha256-bytes");
    assert_eq!(executable.artifact_signature.key_id, "test-artifacts-v1");
    assert_eq!(executable.artifact_signature.signed_sha256, "a".repeat(64));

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
    assert_eq!(
        endpoints.endpoints[0].placement_generation,
        placement.placement_generation
    );
    assert_eq!(
        endpoints.endpoints[0].node_session_epoch,
        session.session_epoch
    );
    let hidden = repository
        .watch_ready_endpoints(
            "controller-a",
            &BTreeSet::from([ProjectId("project-b".into())]),
            &EndpointWatchRequest {
                schema_version: 1,
                request_id: "endpoints-other-project".into(),
                after_revision: 0,
                snapshot_revision: None,
                quota_page_after: None,
                function_page_after: None,
                page_after: None,
                limit: 10,
            },
            5,
        )
        .expect("project-filtered endpoints");
    assert!(hidden.endpoints.is_empty());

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
    assert_eq!(
        repository.watch_ready_endpoints(
            "controller-a",
            &BTreeSet::from([ProjectId("project-a".into())]),
            &EndpointWatchRequest {
                schema_version: 1,
                request_id: "endpoints-stale-page".into(),
                after_revision: 0,
                snapshot_revision: Some(endpoints.revision),
                quota_page_after: None,
                function_page_after: None,
                page_after: Some(endpoints.endpoints[0].placement_id.clone()),
                limit: 10,
            },
            100,
        ),
        Err(StoreError::Conflict)
    );
    repository
        .heartbeat_node(
            "controller-a",
            &peer('a'),
            &heartbeat(
                "heartbeat-route-recovery",
                session.session_epoch,
                session.controller_epoch,
            ),
            101,
        )
        .expect("route recovery heartbeat");
    let restored = repository
        .watch_ready_endpoints(
            "controller-a",
            &BTreeSet::from([ProjectId("project-a".into())]),
            &EndpointWatchRequest {
                schema_version: 1,
                request_id: "endpoints-health-restored".into(),
                after_revision: health_withdrawal.revision,
                snapshot_revision: None,
                quota_page_after: None,
                function_page_after: None,
                page_after: None,
                limit: 10,
            },
            101,
        )
        .expect("restored endpoint");
    assert_eq!(restored.endpoints.len(), 1);

    report.request_id = "report-2".into();
    report.reports[0].state = AssignmentReportState::Stopped;
    repository
        .report_node_assignments("controller-a", &peer('a'), &report, 6)
        .expect("terminal report");
    let withdrawn = repository
        .watch_ready_endpoints(
            "controller-a",
            &BTreeSet::from([ProjectId("project-a".into())]),
            &EndpointWatchRequest {
                schema_version: 1,
                request_id: "endpoints-2".into(),
                after_revision: restored.revision,
                snapshot_revision: None,
                quota_page_after: None,
                function_page_after: None,
                page_after: None,
                limit: 10,
            },
            6,
        )
        .expect("withdrawn endpoints");
    assert!(withdrawn.revision > restored.revision);
    assert!(withdrawn.endpoints.is_empty());
    repository
        .reconcile_once("controller-a", 7)
        .expect("terminal replacement");
    let replacement = repository
        .placements()
        .next()
        .expect("replacement placement");
    assert!(replacement.placement_generation > placement.placement_generation);
}

#[test]
fn assignment_watch_keeps_retiring_revision_executable_during_rollout() {
    let mut repository = repository();
    let service = repository
        .create_service(service(), "create-service", "operator")
        .expect("service");
    let old_revision = repository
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
        .expect("old revision");
    let session = repository
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-1"), 1)
        .expect("enrollment");
    repository
        .reconcile_once("controller-a", 2)
        .expect("initial placement");
    let initial_assignment_revision = repository
        .watch_node_assignments(
            "controller-a",
            &peer('a'),
            &AssignmentWatchRequest {
                schema_version: 1,
                request_id: "watch-before-rollout".into(),
                node_id: NodeId("node-a".into()),
                session_epoch: session.session_epoch,
                controller_epoch: session.controller_epoch,
                cluster_incarnation: session.cluster_incarnation.clone(),
                after_revision: 0,
                limit: 10,
            },
            &providers(),
            2,
        )
        .expect("initial assignment")
        .revision;
    let retiring_placement = repository
        .placements()
        .next()
        .expect("retiring placement")
        .clone();
    repository
        .report_node_assignments(
            "controller-a",
            &peer('a'),
            &AssignmentReportRequest {
                schema_version: 1,
                request_id: "ready-before-rollout".into(),
                node_id: NodeId("node-a".into()),
                session_epoch: session.session_epoch,
                controller_epoch: session.controller_epoch,
                cluster_incarnation: session.cluster_incarnation.clone(),
                reports: vec![AssignmentReport {
                    placement_id: retiring_placement.id.0,
                    placement_generation: retiring_placement.placement_generation,
                    state: AssignmentReportState::Ready,
                    detail_code: None,
                }],
            },
            2,
        )
        .expect("ready retiring placement");

    let new_revision = repository
        .create_revision(
            Revision {
                metadata: ObjectMeta {
                    id: ResourceId("revision-new".into()),
                    resource_version: ResourceVersion(0),
                    generation: 0,
                    name: "revision-new".into(),
                },
                service_id: ServiceId(service.metadata.id.0.clone()),
                artifact_digest: "b".repeat(64),
                artifact_size_bytes: 1_024,
                config_schema: "config-v1".into(),
                protocol_major: 1,
                minimum_protocol_minor: 0,
            },
            "operator",
        )
        .expect("new revision");
    let mut desired = repository
        .service(&service.metadata.id)
        .expect("service read")
        .expect("service exists");
    let expected = desired.metadata.resource_version;
    desired.spec.revision = RevisionId(new_revision.metadata.id.0);
    repository
        .update_service(desired, expected, "rollout-service", "operator")
        .expect("service update");
    repository
        .reconcile_once("controller-a", 3)
        .expect("rollout reconcile");

    let watched = repository
        .watch_node_assignments(
            "controller-a",
            &peer('a'),
            &AssignmentWatchRequest {
                schema_version: 1,
                request_id: "watch-during-rollout".into(),
                node_id: NodeId("node-a".into()),
                session_epoch: session.session_epoch,
                controller_epoch: session.controller_epoch,
                cluster_incarnation: session.cluster_incarnation,
                after_revision: initial_assignment_revision,
                limit: 10,
            },
            &providers(),
            4,
        )
        .expect("retiring placement remains executable");
    assert_eq!(watched.assignments.len(), 2);
    assert!(
        watched
            .assignments
            .iter()
            .any(|assignment| assignment.revision == old_revision)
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
