//! Desired-state authorization, idempotency, CAS, and filtering tests.

use faultkeep_control::{
    desired_api::{
        DesiredStateOperation, DesiredStateRequestEnvelope, OperatorAuthorizations,
        OperatorPrincipal, OperatorRole, dispatch_desired_state, handle_desired_state_json,
    },
    function_model::{
        Function, FunctionId, FunctionResources, FunctionRevision, FunctionRevisionId,
        FunctionSpec, FunctionStatus, RetryPolicy,
    },
    model::*,
    store::{MemoryRepository, StoreBounds},
};
use std::collections::{BTreeMap, BTreeSet};

const CERTIFICATE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn service(project: &str, name: &str) -> Service {
    Service {
        api_version: API_VERSION,
        metadata: ObjectMeta {
            id: ResourceId(String::new()),
            resource_version: ResourceVersion(0),
            generation: 1,
            name: name.into(),
        },
        spec: ServiceSpec {
            project: ProjectId(project.into()),
            revision: RevisionId("revision-1".into()),
            replicas: 1,
            resources: ResourceRequirements {
                cpu_request_millis: 10,
                cpu_limit_millis: 20,
                memory_request_bytes: 100,
                memory_limit_bytes: 200,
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

fn project(name: &str) -> Project {
    Project {
        api_version: API_VERSION,
        metadata: ObjectMeta {
            id: ResourceId(String::new()),
            resource_version: ResourceVersion(0),
            generation: 1,
            name: name.into(),
        },
        spec: ProjectSpec::default(),
        status: ProjectStatus::default(),
    }
}

fn revision(service_id: &ResourceId, name: &str) -> Revision {
    Revision {
        metadata: ObjectMeta {
            id: ResourceId(String::new()),
            resource_version: ResourceVersion(0),
            generation: 1,
            name: name.into(),
        },
        service_id: ServiceId(service_id.0.clone()),
        artifact_digest: "ab".repeat(32),
        artifact_size_bytes: 1_024,
        config_schema: "config-v1".into(),
        protocol_major: 1,
        minimum_protocol_minor: 0,
    }
}

fn bootstrap_service(project: &str, name: &str, idempotency_key: &str) -> DesiredStateOperation {
    let mut service = service(project, name);
    service.spec.revision = RevisionId(String::new());
    DesiredStateOperation::BootstrapService {
        idempotency_key: idempotency_key.into(),
        service: Box::new(service),
        revision: Box::new(revision(&ResourceId(String::new()), "initial")),
    }
}

fn authorizations(role: OperatorRole, projects: &[&str]) -> OperatorAuthorizations {
    OperatorAuthorizations {
        schema_version: 1,
        principals: vec![OperatorPrincipal {
            certificate_sha256: CERTIFICATE.into(),
            actor: "operator-1".into(),
            role,
            projects: projects
                .iter()
                .map(|project| ProjectId((*project).into()))
                .collect::<BTreeSet<_>>(),
        }],
    }
}

fn repository() -> MemoryRepository {
    MemoryRepository::new(StoreBounds::new(8, 2_000, 3).expect("bounds"))
}

fn stored_project(repository: &mut MemoryRepository, name: &str, key: &str) -> ProjectId {
    let platform = authorizations(OperatorRole::PlatformAdmin, &[]);
    let (status, response) = dispatch_desired_state(
        request(DesiredStateOperation::ApplyProject {
            idempotency_key: key.into(),
            expected_resource_version: None,
            project: Box::new(project(name)),
        }),
        CERTIFICATE,
        &platform,
        repository,
    );
    assert_eq!(status, 200);
    let created: Project = serde_json::from_value(response.result).expect("stored project");
    ProjectId(created.metadata.id.0)
}

fn request(operation: DesiredStateOperation) -> DesiredStateRequestEnvelope {
    DesiredStateRequestEnvelope {
        schema_version: 1,
        request_id: "request-1".into(),
        operation,
    }
}

fn function(project: &ProjectId, name: &str) -> Function {
    Function {
        metadata: ObjectMeta {
            id: ResourceId(String::new()),
            resource_version: ResourceVersion(0),
            generation: 1,
            name: name.into(),
        },
        spec: FunctionSpec {
            project_id: project.clone(),
            revision_id: FunctionRevisionId(String::new()),
            min_instances: 0,
            max_instances: 8,
            max_concurrency_per_instance: 4,
            queue_limit: 100,
            in_flight_limit: 32,
            cold_start_timeout_ms: 5_000,
            idle_hysteresis_ms: 30_000,
        },
        status: FunctionStatus::default(),
    }
}

fn function_revision(function_id: &str, name: &str) -> FunctionRevision {
    FunctionRevision {
        metadata: ObjectMeta {
            id: ResourceId(String::new()),
            resource_version: ResourceVersion(0),
            generation: 1,
            name: name.into(),
        },
        function_id: FunctionId(function_id.into()),
        release_digest: "ab".repeat(32),
        artifact_size_bytes: 1_024,
        handler: "handle".into(),
        resources: FunctionResources {
            cpu_millis: 100,
            memory_bytes: 64 * 1024 * 1024,
        },
        timeout_ms: 1_000,
        max_concurrency: 4,
        retry: RetryPolicy {
            max_attempts: 3,
            initial_backoff_ms: 100,
            maximum_backoff_ms: 1_000,
            jitter_ms: 25,
        },
        configuration_refs: vec!["config-1".into()],
        secret_refs: vec!["secret-1".into()],
        protocol_major: 1,
        protocol_minor: 1,
        minimum_protocol_minor: 0,
        max_request_bytes: 1_024,
        max_response_bytes: 2_048,
        maximum_age_ms: 60_000,
        result_retention_ms: 3_600_000,
    }
}

#[test]
fn function_catalog_operations_are_authorized_idempotent_and_watchable() {
    let mut repository = repository();
    let project = stored_project(&mut repository, "functions", "functions-project");
    let other_project = stored_project(&mut repository, "other", "other-project");
    let auth = authorizations(OperatorRole::Deployer, &[&project.0]);
    let bootstrap = request(DesiredStateOperation::BootstrapFunction {
        idempotency_key: "function-bootstrap".into(),
        function: Box::new(function(&project, "thumbnail")),
        revision: Box::new(function_revision("", "initial")),
    });

    let (status, first) =
        dispatch_desired_state(bootstrap.clone(), CERTIFICATE, &auth, &mut repository);
    assert_eq!(status, 200);
    let created: Function =
        serde_json::from_value(first.result["function"].clone()).expect("created function");
    let initial: FunctionRevision =
        serde_json::from_value(first.result["revision"].clone()).expect("created revision");
    assert_eq!(created.spec.revision_id.0, initial.metadata.id.0);
    assert_eq!(initial.function_id.0, created.metadata.id.0);

    let (status, replay) = dispatch_desired_state(bootstrap, CERTIFICATE, &auth, &mut repository);
    assert_eq!(status, 200);
    assert_eq!(replay.result, first.result);

    let next_revision = request(DesiredStateOperation::CreateFunctionRevision {
        project_id: project.clone(),
        idempotency_key: "function-revision-next".into(),
        revision: Box::new(function_revision(&created.metadata.id.0, "next")),
    });
    let (status, response) =
        dispatch_desired_state(next_revision, CERTIFICATE, &auth, &mut repository);
    assert_eq!(status, 200);
    let next: FunctionRevision =
        serde_json::from_value(response.result).expect("next function revision");

    let mut update = created.clone();
    update.spec.revision_id = FunctionRevisionId(next.metadata.id.0.clone());
    let (status, response) = dispatch_desired_state(
        request(DesiredStateOperation::ApplyFunction {
            idempotency_key: "function-update".into(),
            expected_resource_version: created.metadata.resource_version,
            function: Box::new(update),
        }),
        CERTIFICATE,
        &auth,
        &mut repository,
    );
    assert_eq!(status, 200);
    let updated: Function = serde_json::from_value(response.result).expect("updated function");
    assert_eq!(updated.spec.revision_id.0, next.metadata.id.0);

    let (status, response) = dispatch_desired_state(
        request(DesiredStateOperation::ListFunctions {
            project_id: project.clone(),
            page_after: None,
            limit: 10,
        }),
        CERTIFICATE,
        &auth,
        &mut repository,
    );
    assert_eq!(status, 200);
    assert_eq!(
        response.result["functions"].as_array().map(Vec::len),
        Some(1)
    );

    let (status, response) = dispatch_desired_state(
        request(DesiredStateOperation::ListFunctionRevisions {
            project_id: project.clone(),
            function_id: Some(FunctionId(created.metadata.id.0.clone())),
            page_after: None,
            limit: 10,
        }),
        CERTIFICATE,
        &auth,
        &mut repository,
    );
    assert_eq!(status, 200);
    assert_eq!(
        response.result["function_revisions"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );

    let (status, response) = dispatch_desired_state(
        request(DesiredStateOperation::WatchProject {
            project_id: project.clone(),
            after_sequence: 0,
            limit: 100,
        }),
        CERTIFICATE,
        &auth,
        &mut repository,
    );
    assert_eq!(status, 200);
    let kinds = response.result["events"]
        .as_array()
        .expect("events")
        .iter()
        .filter_map(|event| event["kind"].as_str())
        .collect::<BTreeSet<_>>();
    assert!(kinds.contains("function.created"));
    assert!(kinds.contains("function_revision.created"));
    assert!(kinds.contains("function.updated"));

    let (status, _) = dispatch_desired_state(
        request(DesiredStateOperation::GetFunction {
            project_id: other_project,
            function_id: created.metadata.id,
        }),
        CERTIFICATE,
        &auth,
        &mut repository,
    );
    assert_eq!(status, 403);
}

#[test]
fn apply_is_idempotent_and_update_requires_current_version() {
    let mut repository = repository();
    let project = stored_project(&mut repository, "project-a", "project-a-create");
    let auth = authorizations(OperatorRole::Deployer, &[&project.0]);
    let create = request(bootstrap_service(&project.0, "api", "create-1"));
    let (status, response) =
        dispatch_desired_state(create.clone(), CERTIFICATE, &auth, &mut repository);
    assert_eq!(status, 200);
    let created: Service =
        serde_json::from_value(response.result["service"].clone()).expect("created service");
    let initial_revision: Revision = serde_json::from_value(response.result["revision"].clone())
        .expect("created initial revision");
    assert_eq!(created.spec.revision.0, initial_revision.metadata.id.0);
    assert_eq!(initial_revision.service_id.0, created.metadata.id.0);

    let (_, replay) = dispatch_desired_state(create, CERTIFICATE, &auth, &mut repository);
    assert_eq!(
        replay.result["service"]["metadata"]["id"],
        created.metadata.id.0
    );
    assert_eq!(
        replay.result["revision"]["metadata"]["id"],
        initial_revision.metadata.id.0
    );

    let mut changed = created.clone();
    changed.spec.replicas = 2;
    let update = request(DesiredStateOperation::ApplyService {
        idempotency_key: "update-1".into(),
        expected_resource_version: Some(created.metadata.resource_version),
        service: Box::new(changed.clone()),
    });
    assert_eq!(
        dispatch_desired_state(update, CERTIFICATE, &auth, &mut repository).0,
        200
    );
    changed.spec.replicas = 3;
    let stale = request(DesiredStateOperation::ApplyService {
        idempotency_key: "update-2".into(),
        expected_resource_version: Some(created.metadata.resource_version),
        service: Box::new(changed),
    });
    assert_eq!(
        dispatch_desired_state(stale, CERTIFICATE, &auth, &mut repository).0,
        409
    );
}

#[test]
fn roles_and_project_filters_fail_closed() {
    let mut repository = repository();
    let admin = authorizations(OperatorRole::PlatformAdmin, &[]);
    let project_a = stored_project(&mut repository, "project-a", "project-a-create");
    let project_b = stored_project(&mut repository, "project-b", "project-b-create");
    for (key, project, name) in [
        ("create-a", &project_a.0, "api-a"),
        ("create-b", &project_b.0, "api-b"),
    ] {
        assert_eq!(
            dispatch_desired_state(
                request(bootstrap_service(project, name, key)),
                CERTIFICATE,
                &admin,
                &mut repository,
            )
            .0,
            200
        );
    }

    let viewer = authorizations(OperatorRole::Viewer, &[&project_a.0]);
    let list = request(DesiredStateOperation::ListServices {
        project_id: project_a.clone(),
        page_after: None,
        limit: 10,
    });
    let (_, response) = dispatch_desired_state(list, CERTIFICATE, &viewer, &mut repository);
    assert_eq!(
        response.result["services"].as_array().map(Vec::len),
        Some(1)
    );

    let cross_project = request(DesiredStateOperation::WatchProject {
        project_id: project_b,
        after_sequence: 0,
        limit: 10,
    });
    assert_eq!(
        dispatch_desired_state(cross_project, CERTIFICATE, &viewer, &mut repository).0,
        403
    );
    let write = request(bootstrap_service(&project_a.0, "forbidden", "viewer-write"));
    assert_eq!(
        dispatch_desired_state(write, CERTIFICATE, &viewer, &mut repository).0,
        403
    );
}

#[test]
fn raw_handler_rejects_unknown_fields_and_unmapped_certificates() {
    let mut repository = repository();
    let auth = authorizations(OperatorRole::Viewer, &["project-a"]);
    let unknown = br#"{"schema_version":1,"request_id":"request-1","operation":"list_services","project_id":"project-a","page_after":null,"limit":10,"secret":"no"}"#;
    assert_eq!(
        handle_desired_state_json(unknown, CERTIFICATE, &auth, &mut repository).0,
        400
    );
    let valid = serde_json::to_vec(&request(DesiredStateOperation::ListServices {
        project_id: ProjectId("project-a".into()),
        page_after: None,
        limit: 10,
    }))
    .expect("request JSON");
    assert_eq!(
        handle_desired_state_json(
            &valid,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            &auth,
            &mut repository,
        )
        .0,
        403
    );
}

#[test]
fn apply_rejects_client_owned_status_metadata_and_invalid_keys() {
    let mut repository = repository();
    let project = stored_project(&mut repository, "project-a", "project-a-create");
    let auth = authorizations(OperatorRole::Deployer, &[&project.0]);

    let mut with_status = service(&project.0, "status-forgery");
    with_status.spec.revision = RevisionId(String::new());
    with_status.status.ready_replicas = 1;
    assert_eq!(
        dispatch_desired_state(
            request(DesiredStateOperation::BootstrapService {
                idempotency_key: "create-status".into(),
                service: Box::new(with_status),
                revision: Box::new(revision(&ResourceId(String::new()), "initial-status")),
            }),
            CERTIFICATE,
            &auth,
            &mut repository,
        )
        .0,
        400
    );

    let mut with_identity = service(&project.0, "identity-forgery");
    with_identity.spec.revision = RevisionId(String::new());
    with_identity.metadata.id = ResourceId("service-client-assigned".into());
    assert_eq!(
        dispatch_desired_state(
            request(DesiredStateOperation::BootstrapService {
                idempotency_key: "create-identity".into(),
                service: Box::new(with_identity),
                revision: Box::new(revision(&ResourceId(String::new()), "initial-identity")),
            }),
            CERTIFICATE,
            &auth,
            &mut repository,
        )
        .0,
        400
    );

    assert_eq!(
        dispatch_desired_state(
            request(bootstrap_service(
                &project.0,
                "invalid-key",
                "contains whitespace",
            )),
            CERTIFICATE,
            &auth,
            &mut repository,
        )
        .0,
        400
    );
}

#[test]
fn projects_are_idempotent_cas_updated_and_server_filtered() {
    let platform = authorizations(OperatorRole::PlatformAdmin, &[]);
    let mut repository = repository();
    let apply = request(DesiredStateOperation::ApplyProject {
        idempotency_key: "project-a-create".into(),
        expected_resource_version: None,
        project: Box::new(project("project-a")),
    });
    let (status, created_response) =
        dispatch_desired_state(apply.clone(), CERTIFICATE, &platform, &mut repository);
    assert_eq!(status, 200);
    let created: Project = serde_json::from_value(created_response.result).expect("project");
    assert!(created.metadata.id.0.starts_with("project-"));
    let (_, replay) = dispatch_desired_state(apply, CERTIFICATE, &platform, &mut repository);
    assert_eq!(replay.result["metadata"]["id"], created.metadata.id.0);

    let project_id = ProjectId(created.metadata.id.0.clone());
    let project_admin = authorizations(OperatorRole::ProjectAdmin, &[&project_id.0]);
    let mut changed = created.clone();
    changed.spec.fleets.insert("fleet-a".into());
    let (status, updated_response) = dispatch_desired_state(
        request(DesiredStateOperation::ApplyProject {
            idempotency_key: "project-a-update".into(),
            expected_resource_version: Some(created.metadata.resource_version),
            project: Box::new(changed),
        }),
        CERTIFICATE,
        &project_admin,
        &mut repository,
    );
    assert_eq!(status, 200);
    let updated: Project = serde_json::from_value(updated_response.result).expect("updated");
    assert!(updated.metadata.resource_version > created.metadata.resource_version);

    let viewer = authorizations(OperatorRole::Viewer, &[&project_id.0]);
    let (_, listed) = dispatch_desired_state(
        request(DesiredStateOperation::ListProjects {
            page_after: None,
            limit: 10,
        }),
        CERTIFICATE,
        &viewer,
        &mut repository,
    );
    assert_eq!(listed.result["projects"].as_array().map(Vec::len), Some(1));
}

#[test]
fn immutable_revisions_verify_owning_project_and_support_idempotent_listing() {
    let platform = authorizations(OperatorRole::PlatformAdmin, &[]);
    let mut repository = repository();
    let project = stored_project(&mut repository, "project-a", "project-a-create");
    let (_, service_response) = dispatch_desired_state(
        request(bootstrap_service(
            &project.0,
            "revision-owner",
            "revision-service",
        )),
        CERTIFICATE,
        &platform,
        &mut repository,
    );
    let owner: Service =
        serde_json::from_value(service_response.result["service"].clone()).expect("service");
    let create = request(DesiredStateOperation::CreateRevision {
        project_id: project.clone(),
        idempotency_key: "revision-create".into(),
        revision: Box::new(revision(&owner.metadata.id, "revision-a")),
    });
    let (status, created_response) =
        dispatch_desired_state(create.clone(), CERTIFICATE, &platform, &mut repository);
    assert_eq!(status, 200);
    let created: Revision = serde_json::from_value(created_response.result).expect("revision");
    assert!(created.metadata.id.0.starts_with("revision-"));
    let (_, replay) = dispatch_desired_state(create, CERTIFICATE, &platform, &mut repository);
    assert_eq!(replay.result["metadata"]["id"], created.metadata.id.0);

    let viewer = authorizations(OperatorRole::Viewer, &[&project.0]);
    let (_, listed) = dispatch_desired_state(
        request(DesiredStateOperation::ListRevisions {
            project_id: project.clone(),
            service_id: Some(ServiceId(owner.metadata.id.0.clone())),
            page_after: None,
            limit: 10,
        }),
        CERTIFICATE,
        &viewer,
        &mut repository,
    );
    assert_eq!(listed.result["revisions"].as_array().map(Vec::len), Some(2));
    let (_, watched) = dispatch_desired_state(
        request(DesiredStateOperation::WatchProject {
            project_id: project,
            after_sequence: 0,
            limit: 10,
        }),
        CERTIFICATE,
        &viewer,
        &mut repository,
    );
    assert!(watched.result["events"].as_array().is_some_and(|events| {
        events
            .iter()
            .any(|event| event["kind"] == "revision.created")
    }));
    assert_eq!(
        dispatch_desired_state(
            request(DesiredStateOperation::GetRevision {
                project_id: ProjectId("project-b".into()),
                revision_id: created.metadata.id,
            }),
            CERTIFICATE,
            &viewer,
            &mut repository,
        )
        .0,
        403
    );
}
