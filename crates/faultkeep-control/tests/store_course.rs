//! Stage tests: store bounds, migrations, leases and fenced placements.

use faultkeep_control::model::*;
use faultkeep_control::store::*;
use std::collections::BTreeMap;

fn repository() -> MemoryRepository {
    MemoryRepository::new(StoreBounds::new(8, 2_000, 3).expect("bounds"))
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
