//! Stage tests: store bounds and schema migration ordering.

use faultkeep_control::store::*;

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
