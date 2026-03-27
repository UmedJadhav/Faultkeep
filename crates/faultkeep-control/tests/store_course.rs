//! Stage tests: service transactions, leases and fenced placements.

use faultkeep_control::model::*;
use faultkeep_control::store::*;
use std::collections::BTreeMap;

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
