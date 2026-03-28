//! Stage tests: revisions, functions, artifact quotas and project watches.

use faultkeep_control::function_model::*;
use faultkeep_control::model::*;
use faultkeep_control::store::*;
use std::collections::{BTreeMap, BTreeSet};

fn service(id: &str, name: &str) -> Service {
    Service {
        api_version: API_VERSION,
        metadata: ObjectMeta {
            id: ResourceId(id.into()),
            resource_version: ResourceVersion(0),
            generation: 1,
            name: name.into(),
        },
        spec: ServiceSpec {
            project: ProjectId("project-1".into()),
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
            execution_policy_ref: "policy/default".into(),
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

fn repository() -> MemoryRepository {
    MemoryRepository::new(StoreBounds::new(8, 2_000, 3).expect("bounds"))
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
        config_schema: "schema-v1".into(),
        protocol_major: 1,
        minimum_protocol_minor: 0,
    }
}

#[test]
fn resource_version_audit_and_outbox_commit_together() {
    let mut repo = repository();
    let created = repo
        .create_service(service("svc-1", "api"), "create-1", "operator-1")
        .expect("create");
    assert_eq!(created.metadata.resource_version, ResourceVersion(1));
    assert_eq!(repo.audit().len(), 1);
    assert!(
        matches!(repo.watch(0, 10), Ok(WatchBatch::Events(events)) if events.len() == 1 && events[0].resource_version == ResourceVersion(1))
    );

    let replay = repo
        .create_service(service("svc-1", "api"), "create-1", "operator-1")
        .expect("idempotent replay");
    assert_eq!(replay, created);
    assert_eq!(repo.audit().len(), 1);
}

#[test]
fn compare_and_swap_and_unique_names_prevent_lost_updates() {
    let mut repo = repository();
    let created = repo
        .create_service(service("svc-1", "api"), "create-1", "operator")
        .expect("create");
    assert_eq!(
        repo.create_service(service("svc-2", "api"), "create-2", "operator"),
        Err(StoreError::AlreadyExists)
    );
    let mut first = created.clone();
    first.spec.replicas = 2;
    let updated = repo
        .update_service(
            first,
            created.metadata.resource_version,
            "update-1",
            "operator-a",
        )
        .expect("update");
    let mut stale = created;
    stale.spec.replicas = 3;
    assert_eq!(
        repo.update_service(stale, ResourceVersion(1), "update-2", "operator-b"),
        Err(StoreError::Conflict)
    );
    assert_eq!(updated.metadata.resource_version, ResourceVersion(2));
    assert_eq!(updated.metadata.generation, 2);
}

#[test]
fn spec_and_status_have_separate_owners_and_status_is_epoch_fenced() {
    let mut repo = repository();
    let created = repo
        .create_service(service("svc-1", "api"), "create-1", "operator")
        .expect("create");
    let lease = repo.acquire_leader("controller", 10, 100).expect("lease");
    let mut forged = created.clone();
    forged.status.ready_replicas = 1;
    assert_eq!(
        repo.update_service(
            forged,
            created.metadata.resource_version,
            "update-1",
            "operator"
        ),
        Err(StoreError::ImmutableField)
    );
    let status = DeploymentStatus {
        observed_generation: created.metadata.generation,
        desired_replicas: 1,
        assigned_replicas: 1,
        ready_replicas: 1,
        conditions: Vec::new(),
        rollout: None,
    };
    assert_eq!(
        repo.update_service_status(
            &created.metadata.id,
            status.clone(),
            created.metadata.resource_version,
            lease.fencing_epoch + 1,
            11,
            "controller"
        ),
        Err(StoreError::Fenced)
    );
    let updated = repo
        .update_service_status(
            &created.metadata.id,
            status,
            created.metadata.resource_version,
            lease.fencing_epoch,
            11,
            "controller",
        )
        .expect("status update");
    assert_eq!(updated.metadata.generation, created.metadata.generation);
    assert_eq!(updated.status.ready_replicas, 1);
}

#[test]
fn expired_leader_is_fenced_and_ports_and_ordinals_are_atomic() {
    let mut repo = repository();
    let first = repo.acquire_leader("controller-a", 0, 100).expect("lease");
    let second = repo
        .acquire_leader("controller-b", 100, 100)
        .expect("takeover");
    assert!(second.fencing_epoch > first.fencing_epoch);
    let placement = |id: &str, ordinal, port, epoch| Placement {
        id: PlacementId(id.into()),
        service_id: ServiceId("svc-1".into()),
        replica_ordinal: ordinal,
        node_id: NodeId("node-1".into()),
        revision_id: RevisionId("revision-1".into()),
        ports: BTreeMap::from([("http".into(), port)]),
        controller_epoch: epoch,
        node_session_epoch: 1,
        placement_generation: 1,
    };
    assert_eq!(
        repo.create_placement(
            placement("p-old", 0, 30000, first.fencing_epoch),
            "old",
            100
        ),
        Err(StoreError::Fenced)
    );
    repo.create_placement(placement("p-1", 0, 30000, second.fencing_epoch), "new", 101)
        .expect("placement");
    assert_eq!(
        repo.create_placement(placement("p-2", 1, 30000, second.fencing_epoch), "new", 102),
        Err(StoreError::PortConflict)
    );
    assert_eq!(repo.placements().count(), 1);
}

#[test]
fn expired_lease_and_database_disconnect_fail_closed() {
    let mut repo = repository();
    let lease = repo.acquire_leader("controller-a", 10, 20).expect("lease");
    let placement = Placement {
        id: PlacementId("p-1".into()),
        service_id: ServiceId("svc-1".into()),
        replica_ordinal: 0,
        node_id: NodeId("node-1".into()),
        revision_id: RevisionId("revision-1".into()),
        ports: BTreeMap::new(),
        controller_epoch: lease.fencing_epoch,
        node_session_epoch: 1,
        placement_generation: 1,
    };
    assert_eq!(
        repo.create_placement(placement, "controller-a", 30),
        Err(StoreError::Fenced)
    );
    repo.set_available(false);
    assert_eq!(repo.watch(0, 1), Err(StoreError::Unavailable));
    assert_eq!(
        repo.acquire_leader("controller-b", 31, 20),
        Err(StoreError::Unavailable)
    );
    repo.set_available(true);
    assert!(repo.acquire_leader("controller-b", 31, 20).is_ok());
}

#[test]
fn outbox_gap_requires_snapshot_and_backup_restores_cleanly() {
    let mut repo = repository();
    let created = repo
        .create_service(service("svc-1", "api"), "create-1", "operator")
        .expect("create");
    repo.compact_outbox_through(1);
    assert!(matches!(
        repo.watch(0, 10),
        Ok(WatchBatch::SnapshotRequired { .. })
    ));
    let restored = MemoryRepository::restore(repo.bounds(), repo.snapshot()).expect("restore");
    assert!(
        restored
            .service(&created.metadata.id)
            .expect("service lookup")
            .is_some()
    );
    assert_eq!(restored.audit(), repo.audit());
}

#[test]
fn project_reads_are_filtered_cursor_stable_and_bounded() {
    let mut repo = repository();
    let first = repo
        .create_service(service("ignored-1", "alpha"), "create-alpha", "operator")
        .expect("create alpha");
    let second = repo
        .create_service(service("ignored-2", "beta"), "create-beta", "operator")
        .expect("create beta");
    let mut foreign = service("ignored-3", "foreign");
    foreign.spec.project = ProjectId("project-2".into());
    repo.create_service(foreign, "create-foreign", "operator")
        .expect("create foreign");

    assert_eq!(repo.service(&first.metadata.id), Ok(Some(first.clone())));
    assert_eq!(
        repo.list_services(&ProjectId("project-1".into()), None, 1),
        Ok(vec![first.clone()])
    );
    assert_eq!(
        repo.list_services(&ProjectId("project-1".into()), Some(&first.metadata.id), 10),
        Ok(vec![second])
    );
    assert_eq!(
        repo.list_services(&ProjectId("project-1".into()), None, 0),
        Err(StoreError::InvalidInput)
    );
    assert!(matches!(
        repo.watch_project(&ProjectId("project-1".into()), 0, 10),
        Ok(WatchBatch::Events(events)) if events.len() == 2
    ));
    assert_eq!(
        repo.watch_project(&ProjectId("project-1".into()), 0, 1_001),
        Err(StoreError::InvalidInput)
    );
}

#[test]
fn projects_and_revisions_are_idempotent_scoped_and_immutable() {
    let mut repo = repository();
    let project_one = repo
        .create_project(project("one"), "project-one", "operator")
        .expect("create project one");
    let project_two = repo
        .create_project(project("two"), "project-two", "operator")
        .expect("create project two");
    assert_eq!(
        repo.create_project(project("one"), "project-one", "operator"),
        Ok(project_one.clone())
    );
    let visible = BTreeSet::from([ProjectId(project_two.metadata.id.0.clone())]);
    assert_eq!(
        repo.list_projects(Some(&visible), None, 10),
        Ok(vec![project_two])
    );

    let mut desired_service = service("ignored", "api");
    desired_service.spec.project = ProjectId(project_one.metadata.id.0.clone());
    let service = repo
        .create_service(desired_service, "create-service", "operator")
        .expect("create service");
    let desired_revision = revision(&service.metadata.id, "v1");
    let created = repo
        .create_revision_idempotent(desired_revision.clone(), "create-revision", "operator")
        .expect("create revision");
    assert_eq!(
        repo.create_revision_idempotent(desired_revision, "create-revision", "operator"),
        Ok(created.clone())
    );
    assert_eq!(
        repo.revision(&created.metadata.id),
        Ok(Some(created.clone()))
    );
    assert_eq!(
        repo.list_revisions(
            &ProjectId(project_one.metadata.id.0),
            Some(&ServiceId(service.metadata.id.0)),
            None,
            10
        ),
        Ok(vec![created])
    );
}

#[test]
fn initial_service_and_revision_are_cross_linked_atomically_and_replayed() {
    let mut repo = repository();
    let project = repo
        .create_project(project("bootstrap"), "project-bootstrap", "operator")
        .expect("create project");
    let mut desired_service = service("", "api");
    desired_service.metadata.id = ResourceId(String::new());
    desired_service.spec.project = ProjectId(project.metadata.id.0);
    desired_service.spec.revision = RevisionId(String::new());
    let mut desired_revision = revision(&ResourceId(String::new()), "v1");
    desired_revision.service_id = ServiceId(String::new());
    let created = repo
        .create_service_with_revision(
            desired_service.clone(),
            desired_revision.clone(),
            "bootstrap-service",
            "operator",
        )
        .expect("atomic bootstrap");
    assert_eq!(created.0.spec.revision.0, created.1.metadata.id.0);
    assert_eq!(created.1.service_id.0, created.0.metadata.id.0);
    assert_eq!(
        repo.create_service_with_revision(
            desired_service,
            desired_revision,
            "bootstrap-service",
            "operator"
        ),
        Ok(created)
    );
}

#[test]
fn durable_project_quota_is_consumed_by_service_mutations() {
    let mut repo = repository();
    let mut desired_project = project("quota");
    desired_project.spec.service_quota = Some(ProjectServiceQuota {
        services: 1,
        replicas: 2,
        cpu_request_millis: 20,
        memory_request_bytes: 200,
        ports: 0,
        concurrent_rollouts: 1,
    });
    let created_project = repo
        .create_project(desired_project, "quota-project", "operator")
        .expect("create quota project");
    let project_id = ProjectId(created_project.metadata.id.0.clone());

    let mut first = service("", "first");
    first.spec.project = project_id.clone();
    first.spec.revision = RevisionId(String::new());
    let first_revision = revision(&ResourceId(String::new()), "first-v1");
    let (first, _) = repo
        .create_service_with_revision(first, first_revision, "quota-first", "operator")
        .expect("first service fits");

    let mut second = service("", "second");
    second.spec.project = project_id;
    second.spec.revision = RevisionId(String::new());
    let second_revision = revision(&ResourceId(String::new()), "second-v1");
    assert_eq!(
        repo.create_service_with_revision(second, second_revision, "quota-second", "operator"),
        Err(StoreError::QuotaExceeded)
    );

    let mut scaled = first.clone();
    scaled.spec.replicas = 2;
    let scaled = repo
        .update_service(
            scaled,
            first.metadata.resource_version,
            "quota-scale",
            "operator",
        )
        .expect("scale to quota ceiling");
    let mut over = scaled.clone();
    over.spec.replicas = 3;
    assert_eq!(
        repo.update_service(
            over,
            scaled.metadata.resource_version,
            "quota-over",
            "operator"
        ),
        Err(StoreError::QuotaExceeded)
    );

    let mut lowered = created_project.clone();
    lowered.spec.service_quota = Some(ProjectServiceQuota {
        replicas: 1,
        ..lowered.spec.service_quota.expect("quota")
    });
    assert_eq!(
        repo.update_project(
            lowered,
            created_project.metadata.resource_version,
            "quota-lower",
            "operator"
        ),
        Err(StoreError::QuotaExceeded)
    );
    assert_eq!(
        repo.service(&scaled.metadata.id)
            .expect("lookup")
            .expect("service")
            .spec
            .replicas,
        2
    );
}

#[test]
fn artifact_quota_deduplicates_digests_and_survives_restore() {
    let mut repo = repository();
    let mut desired_project = project("artifact-quota");
    desired_project.spec.artifact_quota = Some(ProjectArtifactQuota {
        artifacts: 1,
        cache_bytes: 1_024,
    });
    let created_project = repo
        .create_project(desired_project, "artifact-project", "operator")
        .expect("create artifact project");
    let mut desired_service = service("", "artifact-service");
    desired_service.spec.project = ProjectId(created_project.metadata.id.0.clone());
    desired_service.spec.revision = RevisionId(String::new());
    let mut initial = revision(&ResourceId(String::new()), "artifact-v1");
    initial.service_id = ServiceId(String::new());
    initial.artifact_size_bytes = 700;
    let (created_service, _) = repo
        .create_service_with_revision(desired_service, initial, "artifact-bootstrap", "operator")
        .expect("first digest fits");

    let mut restored = MemoryRepository::restore(repo.bounds(), repo.snapshot()).expect("restore");
    let mut duplicate = revision(&created_service.metadata.id, "artifact-v2");
    duplicate.artifact_size_bytes = 700;
    restored
        .create_revision_idempotent(duplicate, "artifact-duplicate", "operator")
        .expect("same digest is counted once");

    let mut conflicting_size = revision(&created_service.metadata.id, "artifact-conflict");
    conflicting_size.artifact_size_bytes = 701;
    assert_eq!(
        restored.create_revision_idempotent(conflicting_size, "artifact-conflict", "operator"),
        Err(StoreError::InvalidInput)
    );

    let mut second_digest = revision(&created_service.metadata.id, "artifact-v3");
    second_digest.artifact_digest = "cd".repeat(32);
    second_digest.artifact_size_bytes = 400;
    assert_eq!(
        restored.create_revision_idempotent(second_digest, "artifact-second", "operator"),
        Err(StoreError::QuotaExceeded)
    );

    let mut lowered = created_project.clone();
    lowered.spec.artifact_quota = Some(ProjectArtifactQuota {
        artifacts: 1,
        cache_bytes: 699,
    });
    assert_eq!(
        restored.update_project(
            lowered,
            created_project.metadata.resource_version,
            "artifact-lower",
            "operator"
        ),
        Err(StoreError::QuotaExceeded)
    );
}

#[test]
fn artifact_quota_accounting_rejects_byte_overflow() {
    let mut repo = repository();
    let mut desired_project = project("artifact-overflow");
    desired_project.spec.artifact_quota = Some(ProjectArtifactQuota {
        artifacts: 2,
        cache_bytes: u64::MAX,
    });
    let created_project = repo
        .create_project(desired_project, "artifact-overflow-project", "operator")
        .expect("create artifact project");
    let mut desired_service = service("", "artifact-overflow-service");
    desired_service.spec.project = ProjectId(created_project.metadata.id.0);
    desired_service.spec.revision = RevisionId(String::new());
    let mut initial = revision(&ResourceId(String::new()), "artifact-overflow-v1");
    initial.service_id = ServiceId(String::new());
    initial.artifact_size_bytes = u64::MAX;
    let (created_service, _) = repo
        .create_service_with_revision(
            desired_service,
            initial,
            "artifact-overflow-bootstrap",
            "operator",
        )
        .expect("first artifact fits");
    let mut second = revision(&created_service.metadata.id, "artifact-overflow-v2");
    second.artifact_digest = "cd".repeat(32);
    second.artifact_size_bytes = 1;
    assert_eq!(
        repo.create_revision_idempotent(second, "artifact-overflow-second", "operator"),
        Err(StoreError::Exhausted)
    );
}

#[test]
fn stored_service_quota_without_rollout_ceiling_remains_compatible() {
    let quota: ProjectServiceQuota = serde_json::from_value(serde_json::json!({
        "services": 2,
        "replicas": 4,
        "cpu_request_millis": 100,
        "memory_request_bytes": 1024,
        "ports": 2
    }))
    .expect("legacy quota");
    assert_eq!(quota.concurrent_rollouts, u64::MAX);
}

#[test]
fn idempotency_replay_survives_backup_serialization_boundary() {
    let mut repo = repository();
    let request = service("client-id-is-ignored", "api");
    let created = repo
        .create_service(request.clone(), "create-stable", "operator")
        .expect("create");
    let encoded = serde_json::to_vec(&created).expect("serialize stored resource");
    let _: Service = serde_json::from_slice(&encoded).expect("deserialize stored resource");
    let mut restored = MemoryRepository::restore(repo.bounds(), repo.snapshot()).expect("restore");
    let replayed = restored
        .create_service(request, "create-stable", "operator")
        .expect("idempotent replay");
    assert_eq!(replayed, created);
    assert_ne!(
        created.metadata.id,
        ResourceId("client-id-is-ignored".into())
    );
}

#[test]
fn migrations_are_forward_ordered_and_restore_invertible() {
    assert_ne!(MIGRATION_ADVISORY_LOCK_KEY, 0);
    assert!(
        POSTGRES_MIGRATIONS
            .iter()
            .enumerate()
            .all(|(index, migration)| migration.version
                == u32::try_from(index + 1).expect("version"))
    );
    let node_schema = POSTGRES_MIGRATIONS[4].up;
    assert!(node_schema.contains("node_sessions"));
    assert!(node_schema.contains("node_api_requests"));
    assert!(node_schema.contains("placement_reports"));
    let acceptance_schema = POSTGRES_MIGRATIONS[5].up;
    assert!(acceptance_schema.contains("acceptance_intents"));
    let rollout_schema = POSTGRES_MIGRATIONS[9].up;
    assert!(rollout_schema.contains("ready_since_at"));
    assert!(rollout_schema.contains("rollout_action_keys"));
    assert!(acceptance_schema.contains("state text NOT NULL"));
    let endpoint_schema = POSTGRES_MIGRATIONS[6].up;
    assert!(endpoint_schema.contains("advertise_address inet"));
    assert!(
        POSTGRES_MIGRATIONS[6]
            .down
            .contains("DROP COLUMN advertise_address")
    );
    let acceptance_reconciler_schema = POSTGRES_MIGRATIONS[7].up;
    assert!(acceptance_reconciler_schema.contains("acceptance_intents ADD COLUMN step"));
    assert!(acceptance_reconciler_schema.contains("controller_members"));
    assert!(acceptance_reconciler_schema.contains("platform_version"));
    assert!(acceptance_reconciler_schema.contains("'failed'"));
    let function_intent_schema = POSTGRES_MIGRATIONS[8].up;
    assert!(function_intent_schema.contains("function_invocation_intents"));
    assert!(function_intent_schema.contains("function_dead_letter_intents"));
    assert!(function_intent_schema.contains("function_capacity_demands"));
    assert!(!function_intent_schema.contains("'purge'"));
    assert!(
        POSTGRES_MIGRATIONS[8]
            .down
            .contains("DROP TABLE function_capacity_demands")
    );
    let operation_schema = POSTGRES_MIGRATIONS[11].up;
    assert!(operation_schema.contains("'accepted','reconciling','succeeded','failed','cancelled'"));
    assert!(operation_schema.contains("ADD COLUMN actor"));
    assert!(operation_schema.contains("ADD COLUMN project_id"));
    assert!(operation_schema.contains("control_commands_scope_idx"));
    assert!(operation_schema.contains("WHEN 'pending' THEN 'accepted'"));
    assert!(
        POSTGRES_MIGRATIONS[11]
            .down
            .contains("WHEN 'accepted' THEN 'pending'")
    );
    assert!(
        POSTGRES_MIGRATIONS[..6]
            .iter()
            .all(|migration| migration.up.contains("CREATE") && migration.down.contains("DROP"))
    );
    for current in 0..=POSTGRES_MIGRATIONS.len() {
        let path = migration_path(u32::try_from(current).expect("small schema")).expect("path");
        assert_eq!(path.len(), POSTGRES_MIGRATIONS.len() - current);
    }
    assert_eq!(migration_path(999), Err(StoreError::UnsupportedSchema));
}

fn function_pair(project_id: &ProjectId, name: &str) -> (Function, FunctionRevision) {
    let function = Function {
        metadata: ObjectMeta {
            id: ResourceId(String::new()),
            resource_version: ResourceVersion(0),
            generation: 1,
            name: name.into(),
        },
        spec: FunctionSpec {
            project_id: project_id.clone(),
            revision_id: FunctionRevisionId(String::new()),
            min_instances: 0,
            max_instances: 4,
            max_concurrency_per_instance: 2,
            queue_limit: 16,
            in_flight_limit: 8,
            cold_start_timeout_ms: 5_000,
            idle_hysteresis_ms: 30_000,
        },
        status: FunctionStatus::default(),
    };
    let revision = FunctionRevision {
        metadata: ObjectMeta {
            id: ResourceId(String::new()),
            resource_version: ResourceVersion(0),
            generation: 1,
            name: format!("{name}-v1"),
        },
        function_id: FunctionId(String::new()),
        release_digest: "cd".repeat(32),
        artifact_size_bytes: 1_024,
        handler: "handle".into(),
        resources: FunctionResources {
            cpu_millis: 100,
            memory_bytes: 1_024,
        },
        timeout_ms: 1_000,
        max_concurrency: 2,
        retry: RetryPolicy {
            max_attempts: 3,
            initial_backoff_ms: 100,
            maximum_backoff_ms: 1_000,
            jitter_ms: 25,
        },
        configuration_refs: Vec::new(),
        secret_refs: Vec::new(),
        protocol_major: 1,
        protocol_minor: 1,
        minimum_protocol_minor: 0,
        max_request_bytes: 1_024,
        max_response_bytes: 1_024,
        maximum_age_ms: 60_000,
        result_retention_ms: 60_000,
    };
    (function, revision)
}

#[test]
fn functions_bootstrap_atomically_and_stay_project_scoped() {
    let mut repo = repository();
    let project = repo
        .create_project(project("functions"), "functions-project", "operator")
        .expect("project");
    let project_id = ProjectId(project.metadata.id.0.clone());
    let (function, revision) = function_pair(&project_id, "resize");
    let (created, first) = repo
        .create_function_with_revision(function.clone(), revision.clone(), "fn-1", "operator")
        .expect("bootstrap");
    assert_eq!(created.spec.revision_id.0, first.metadata.id.0);
    assert_eq!(first.function_id.0, created.metadata.id.0);
    assert_eq!(
        repo.create_function_with_revision(function, revision.clone(), "fn-1", "operator"),
        Ok((created.clone(), first.clone()))
    );

    let mut next = revision;
    next.metadata.name = "resize-v2".into();
    next.function_id = FunctionId(created.metadata.id.0.clone());
    let second = repo
        .create_function_revision_idempotent(next, "fn-rev-2", "operator")
        .expect("second revision");
    let mut update = created.clone();
    update.spec.revision_id = FunctionRevisionId(second.metadata.id.0.clone());
    let updated = repo
        .update_function(
            update.clone(),
            created.metadata.resource_version,
            "fn-update",
            "operator",
        )
        .expect("switch revision");
    assert_eq!(updated.metadata.generation, 2);
    assert_eq!(
        repo.update_function(
            update,
            created.metadata.resource_version,
            "fn-stale",
            "operator"
        ),
        Err(StoreError::Conflict)
    );
    assert_eq!(
        repo.list_function_revisions(&project_id, None, None, 10)
            .expect("revisions")
            .len(),
        2
    );
    assert_eq!(
        repo.list_functions(&ProjectId("project-other".into()), None, 10),
        Ok(Vec::new())
    );
    assert!(matches!(
        repo.watch_project(&project_id, 0, 100),
        Ok(WatchBatch::Events(events)) if events.len() == 5
    ));
}
