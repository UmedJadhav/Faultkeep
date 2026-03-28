//! Transaction, uniqueness, recovery, and leader-fencing tests.

use faultkeep_control::model::*;
use faultkeep_control::rollout::DurableRollout;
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
fn concurrent_rollout_quota_survives_restore_and_releases_on_stable_status() {
    let mut repo = repository();
    let mut desired_project = project("rollout-quota");
    desired_project.spec.service_quota = Some(ProjectServiceQuota {
        services: 2,
        replicas: 2,
        cpu_request_millis: 20,
        memory_request_bytes: 200,
        ports: 0,
        concurrent_rollouts: 1,
    });
    let created_project = repo
        .create_project(desired_project, "rollout-project", "operator")
        .expect("create quota project");
    let project_id = ProjectId(created_project.metadata.id.0);

    let mut first = service("", "first-rollout");
    first.spec.project = project_id.clone();
    let first = repo
        .create_service(first, "rollout-first", "operator")
        .expect("reserve first rollout");

    let mut restored = MemoryRepository::restore(repo.bounds(), repo.snapshot()).expect("restore");
    let mut second = service("", "second-rollout");
    second.spec.project = project_id;
    assert_eq!(
        restored.create_service(second.clone(), "rollout-second", "operator"),
        Err(StoreError::QuotaExceeded)
    );

    let lease = restored
        .acquire_leader("controller", 1_000, 1_000)
        .expect("leader");
    let stable = DeploymentStatus {
        observed_generation: first.metadata.generation,
        desired_replicas: first.spec.replicas,
        assigned_replicas: first.spec.replicas,
        ready_replicas: first.spec.replicas,
        conditions: Vec::new(),
        rollout: Some(DurableRollout::stable(
            first.spec.revision.clone(),
            first.metadata.generation,
            1_000,
        )),
    };
    restored
        .update_service_status(
            &first.metadata.id,
            stable,
            first.metadata.resource_version,
            lease.fencing_epoch,
            1_000,
            "controller",
        )
        .expect("release first rollout");
    restored
        .create_service(second, "rollout-second", "operator")
        .expect("admit second rollout");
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
fn tls_configuration_is_explicit_and_plaintext_is_loopback_only() {
    assert_eq!(
        PostgresTlsConfig::new(Vec::new(), 3, 250),
        Err(StoreError::InvalidInput)
    );
    let bounds = StoreBounds::new(1, 100, 0).expect("bounds");
    assert!(matches!(
        PostgresRepository::connect("postgres://db.internal/faultkeep", bounds),
        Err(StoreError::InvalidInput)
    ));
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

#[test]
fn production_adapter_has_bounded_offline_validation() {
    let bounds = StoreBounds::new(1, 100, 0).expect("bounds");
    assert!(matches!(
        PostgresRepository::connect("", bounds),
        Err(StoreError::InvalidInput)
    ));
    let oversized = StoreBounds::new(65, 100, 0).expect("bounds");
    assert!(matches!(
        PostgresRepository::connect("postgres://unused", oversized),
        Err(StoreError::InvalidInput)
    ));
}

#[test]
#[ignore = "requires isolated PostgreSQL; run the database CI gate"]
fn live_postgres_contract_when_configured() {
    let database = isolated_database();
    let url = database.url.clone();
    let mut repository = test_repository(&url, StoreBounds::new(2, 2_000, 3).expect("bounds"))
        .expect("connect and migrate");
    let unique = format!("live-{}", std::process::id());
    let created = repository
        .create_service(
            service("ignored", &unique),
            &format!("create-{unique}"),
            "test-runner",
        )
        .expect("create service");
    assert!(created.metadata.id.0.starts_with("service-"));
    assert!(created.metadata.resource_version.0 > 0);

    let second_repository = test_repository(&url, StoreBounds::new(2, 2_000, 3).expect("bounds"))
        .expect("second controller");
    let mut first_update = created.clone();
    first_update.spec.replicas = 2;
    let mut second_update = created.clone();
    second_update.spec.replicas = 3;
    let expected = created.metadata.resource_version;
    let first_key = format!("writer-a-{unique}");
    let second_key = format!("writer-b-{unique}");
    let first = std::thread::spawn(move || {
        repository.update_service(first_update, expected, &first_key, "test-runner")
    });
    let second = std::thread::spawn(move || {
        let mut repository = second_repository;
        repository.update_service(second_update, expected, &second_key, "test-runner")
    });
    let outcomes = [
        first.join().expect("writer a"),
        second.join().expect("writer b"),
    ];
    assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|result| matches!(result, Err(StoreError::Conflict)))
            .count(),
        1
    );
}

#[test]
#[ignore = "requires isolated PostgreSQL; run the database CI gate"]
fn live_postgres_rollout_quota_serializes_competing_creates() {
    let database = isolated_database();
    let bounds = StoreBounds::new(2, 2_000, 3).expect("bounds");
    let mut first_repository = test_repository(&database.url, bounds).expect("first repository");
    let second_repository = test_repository(&database.url, bounds).expect("second repository");
    let mut desired_project = project("quota-live");
    desired_project.spec.service_quota = Some(ProjectServiceQuota {
        services: 2,
        replicas: 2,
        cpu_request_millis: 20,
        memory_request_bytes: 200,
        ports: 0,
        concurrent_rollouts: 1,
    });
    let created_project = first_repository
        .create_project(desired_project, "quota-live-project", "test-runner")
        .expect("project");
    let project_id = ProjectId(created_project.metadata.id.0);
    let mut first_service = service("", "quota-live-first");
    first_service.spec.project = project_id.clone();
    let mut second_service = service("", "quota-live-second");
    second_service.spec.project = project_id;

    let first = std::thread::spawn(move || {
        first_repository.create_service(first_service, "quota-live-first", "test-runner")
    });
    let second = std::thread::spawn(move || {
        let mut repository = second_repository;
        repository.create_service(second_service, "quota-live-second", "test-runner")
    });
    let outcomes = [first.join().expect("first"), second.join().expect("second")];
    assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| matches!(outcome, Err(StoreError::QuotaExceeded)))
            .count(),
        1
    );
}

#[test]
#[ignore = "requires isolated PostgreSQL; run the database CI gate"]
fn live_postgres_artifact_quota_serializes_distinct_digests() {
    let database = isolated_database();
    let bounds = StoreBounds::new(2, 2_000, 3).expect("bounds");
    let mut first_repository = test_repository(&database.url, bounds).expect("first repository");
    let second_repository = test_repository(&database.url, bounds).expect("second repository");
    let mut desired_project = project("artifact-quota-live");
    desired_project.spec.artifact_quota = Some(ProjectArtifactQuota {
        artifacts: 1,
        cache_bytes: 1_024,
    });
    let created_project = first_repository
        .create_project(desired_project, "artifact-live-project", "test-runner")
        .expect("project");
    let project_id = ProjectId(created_project.metadata.id.0.clone());
    let mut desired_service = service("", "artifact-live-service");
    desired_service.spec.project = project_id.clone();
    let created_service = first_repository
        .create_service(desired_service, "artifact-live-service", "test-runner")
        .expect("service");
    let mut first_revision = revision(&created_service.metadata.id, "artifact-live-first");
    first_revision.artifact_digest = "aa".repeat(32);
    first_revision.artifact_size_bytes = 600;
    let mut second_revision = revision(&created_service.metadata.id, "artifact-live-second");
    second_revision.artifact_digest = "bb".repeat(32);
    second_revision.artifact_size_bytes = 600;

    let first = std::thread::spawn(move || {
        first_repository.create_revision_idempotent(
            first_revision,
            "artifact-live-first",
            "test-runner",
        )
    });
    let second = std::thread::spawn(move || {
        let mut repository = second_repository;
        repository.create_revision_idempotent(
            second_revision,
            "artifact-live-second",
            "test-runner",
        )
    });
    let outcomes = [first.join().expect("first"), second.join().expect("second")];
    assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| matches!(outcome, Err(StoreError::QuotaExceeded)))
            .count(),
        1
    );

    let restarted = test_repository(&database.url, bounds).expect("restarted repository");
    assert_eq!(
        restarted
            .list_revisions(&project_id, None, None, 10)
            .expect("durable revisions")
            .len(),
        1
    );
}

#[test]
#[ignore = "requires isolated PostgreSQL; run the database CI gate"]
fn live_postgres_leadership_uses_database_clock_and_monotonic_epochs() {
    let database = isolated_database();
    let url = database.url.clone();
    let bounds = StoreBounds::new(1, 2_000, 3).unwrap();
    let mut first = test_repository(&url, bounds).unwrap();
    let mut second = test_repository(&url, bounds).unwrap();
    let lease = first.acquire_leader("clock-test-a", 0, 100).unwrap();
    assert!(lease.expires_at_ms > 1_000_000_000_000);
    assert_eq!(
        first
            .acquire_leader("clock-test-a", 0, 100)
            .unwrap()
            .fencing_epoch,
        lease.fencing_epoch
    );
    assert_eq!(
        second.acquire_leader("clock-test-b", u64::MAX, 100),
        Err(StoreError::LeaseHeld)
    );
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert!(
        second
            .acquire_leader("clock-test-b", 0, 100)
            .unwrap()
            .fencing_epoch
            > lease.fencing_epoch
    );
}

#[test]
#[ignore = "requires isolated PostgreSQL; run the database CI gate"]
fn live_postgres_operation_retry_lookup_and_cancel_are_scoped() {
    let database = isolated_database();
    let mut repository = test_repository(
        &database.url,
        StoreBounds::new(1, 2_000, 3).expect("bounds"),
    )
    .expect("repository");
    repository
        .acquire_leader("operation-controller", 0, 30_000)
        .expect("leader");
    let command = DurableControlCommand::Acceptance {
        name: "bootstrap".into(),
        parameters: BTreeMap::from([
            ("controller-members".into(), "controller-1".into()),
            ("node-members".into(), "node-1".into()),
            ("service-ids".into(), "service-1".into()),
            ("store-target".into(), "control-primary".into()),
        ]),
    };
    let accepted = repository
        .submit_control_command(
            "operation-controller",
            "operator-1",
            "operation-1",
            &command,
        )
        .expect("accepted");
    assert_eq!(accepted.state, DurableCommandState::Accepted);
    assert_eq!(accepted.operation_id, "operation-1");
    assert!(accepted.project_id.is_none());
    assert_eq!(accepted.payload_fingerprint.len(), 64);
    assert_eq!(
        repository
            .submit_control_command(
                "operation-controller",
                "operator-1",
                "operation-1",
                &command,
            )
            .expect("lost response retry"),
        accepted
    );
    assert_eq!(
        repository
            .control_operation("operator-1", None, "operation-1")
            .expect("lookup"),
        accepted
    );
    assert_eq!(
        repository.control_operation("operator-2", None, "operation-1"),
        Err(StoreError::NotFound)
    );
    let cancelled = repository
        .cancel_control_operation("operation-controller", "operator-1", None, "operation-1")
        .expect("cancel");
    assert_eq!(cancelled.state, DurableCommandState::Cancelled);
    assert_eq!(
        repository
            .cancel_control_operation("operation-controller", "operator-1", None, "operation-1",)
            .expect("idempotent cancel"),
        cancelled
    );
}

struct TestDatabase {
    url: String,
    base: String,
    schema: String,
}
fn isolated_database() -> TestDatabase {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let base = std::env::var("FAULTKEEP_TEST_POSTGRES_URL").expect("database URL required");
    assert!(
        base.starts_with("postgres://") || base.starts_with("postgresql://"),
        "test requires URL form"
    );
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let schema = format!(
        "test_{}_{}_{}",
        std::process::id(),
        nonce,
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let mut client = test_database_client(&base);
    client
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .expect("isolated schema");
    let separator = if base.contains('?') { '&' } else { '?' };
    let url = format!("{base}{separator}options=-csearch_path%3D{schema}");
    TestDatabase { url, base, schema }
}
impl Drop for TestDatabase {
    fn drop(&mut self) {
        let result = test_database_client(&self.base)
            .batch_execute(&format!("DROP SCHEMA {} CASCADE", self.schema));
        if !std::thread::panicking() {
            result.expect("test database cleanup");
        }
    }
}

fn test_database_client(url: &str) -> postgres::Client {
    let Ok(ca_path) = std::env::var("FAULTKEEP_TEST_POSTGRES_CA") else {
        return postgres::Client::connect(url, postgres::NoTls).expect("test database connect");
    };
    let ca = std::fs::read(ca_path).expect("test database CA");
    let certificate = native_tls::Certificate::from_pem(&ca).expect("test database CA PEM");
    let mut builder = native_tls::TlsConnector::builder();
    builder.add_root_certificate(certificate);
    let connector = builder.build().expect("test database TLS connector");
    let mut config: postgres::Config = url.parse().expect("test database URL");
    config.ssl_mode(postgres::config::SslMode::Require);
    config
        .connect(postgres_native_tls::MakeTlsConnector::new(connector))
        .expect("TLS test database connect")
}

fn test_repository(url: &str, bounds: StoreBounds) -> Result<PostgresRepository, StoreError> {
    let Ok(ca_path) = std::env::var("FAULTKEEP_TEST_POSTGRES_CA") else {
        return PostgresRepository::connect(url, bounds);
    };
    let ca = std::fs::read(ca_path).expect("test database CA");
    let tls = PostgresTlsConfig::new(ca, 3, 50).expect("test database TLS configuration");
    PostgresRepository::connect_tls(url, bounds, tls)
}
