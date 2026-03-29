//! Compatibility, upgrade, and durable recovery gates.

use faultkeep_acceptance::compatibility::*;

fn current() -> SoftwareVersion {
    SoftwareVersion {
        major: 1,
        minor: 2,
        patch: 0,
    }
}
fn previous() -> SoftwareVersion {
    SoftwareVersion {
        major: 1,
        minor: 1,
        patch: 9,
    }
}

#[test]
fn typed_matrix_covers_every_required_n_minus_one_surface() {
    let matrix = compatibility_matrix();
    let surfaces = [
        Surface::AgentPlugin,
        Surface::Manifest,
        Surface::ProcessProtocol,
        Surface::ControllerApi,
        Surface::ControllerNode,
        Surface::RouterWatch,
        Surface::ArtifactReference,
        Surface::ConfigurationReference,
        Surface::SecretReference,
        Surface::FunctionProtocol,
        Surface::InvocationSchema,
    ];
    for surface in surfaces {
        assert!(
            matrix
                .iter()
                .any(|row| row.surface == surface && row.current_accepts_previous),
            "missing {surface:?}"
        );
    }
    let agent = matrix
        .iter()
        .find(|row| row.surface == Surface::AgentPlugin)
        .expect("agent row");
    assert!(
        agent.previous_accepts_current,
        "previous agent/new SDK and new agent/previous SDK"
    );
    let nodes = matrix
        .iter()
        .find(|row| row.surface == Surface::ControllerNode)
        .expect("node row");
    assert!(
        nodes.previous_accepts_current,
        "controller/node works in both N-1 directions"
    );
}

#[test]
fn protocol_minor_negotiation_is_explicit_and_major_mismatch_fails_closed() {
    let n = ProtocolOffer {
        major: 1,
        minor: 2,
        minimum_minor: 1,
    };
    let n_minus_one = ProtocolOffer {
        major: 1,
        minor: 1,
        minimum_minor: 0,
    };
    assert_eq!(
        n.negotiate(n_minus_one),
        Ok(NegotiatedProtocol { major: 1, minor: 1 })
    );
    assert_eq!(
        n.negotiate(ProtocolOffer {
            major: 2,
            minor: 0,
            minimum_minor: 0
        }),
        Err(CompatibilityError::MajorMismatch { local: 1, peer: 2 })
    );
    assert_eq!(
        n.negotiate(ProtocolOffer {
            major: 1,
            minor: 0,
            minimum_minor: 0
        }),
        Err(CompatibilityError::MinorIncompatible {
            selected: 0,
            required: 1
        })
    );
}

#[test]
fn manifest_and_process_n_minus_one_fixtures_use_the_live_compatibility_rule() {
    let reader = ProtocolOffer {
        major: 1,
        minor: 2,
        minimum_minor: 1,
    };
    for surface in [Surface::Manifest, Surface::ProcessProtocol] {
        let fixture = VersionedFixture {
            surface,
            offer: ProtocolOffer {
                major: 1,
                minor: 1,
                minimum_minor: 0,
            },
        };
        assert_eq!(
            validate_fixture(reader, fixture),
            Ok(NegotiatedProtocol { major: 1, minor: 1 })
        );
    }
}

#[test]
fn agent_upgrade_reconciles_running_plugin_and_forward_update_rolls_back() {
    let mut image = RecoveryImage::default();
    image.upgrade_agent(current()).expect("upgrade");
    assert!(image.plugin_running);
    let prior = image.update_plugin(2);
    assert_eq!(image.plugin_revision, 2);
    image.rollback_plugin(prior);
    assert_eq!(image.plugin_revision, 1);
    assert!(image.plugin_running);
}

#[test]
fn typed_operator_runbook_upgrades_one_at_a_time_and_rolls_back_without_internal_edits() {
    let mut image = RecoveryImage::default();
    assert_eq!(
        UpgradeRunbook::plan(),
        [
            UpgradeStep::Backup,
            UpgradeStep::UpgradeController(0),
            UpgradeStep::UpgradeController(1),
            UpgradeStep::UpgradeController(2),
            UpgradeStep::UpgradeAgents,
            UpgradeStep::Verify,
        ]
    );
    let backup = UpgradeRunbook::execute(&mut image, current()).expect("upgrade");
    assert_eq!(image.controller, current());
    assert_eq!(image.agent, current());
    assert!(image.plugin_running);
    UpgradeRunbook::rollback(&mut image, backup.clone());
    assert_eq!(image, backup);
}

#[test]
fn incompatible_downgrade_is_rejected_without_mutating_agent() {
    let mut image = RecoveryImage {
        agent: current(),
        database_schema: 3,
        ..RecoveryImage::default()
    };
    let before = image.agent;
    assert_eq!(
        image.downgrade_agent(previous(), 2),
        Err(CompatibilityError::BreakingDowngrade)
    );
    assert_eq!(image.agent, before);
}

#[test]
fn reboot_and_abrupt_kill_reconstruct_desired_plugin_state() {
    let mut enabled = RecoveryImage {
        plugin_running: false,
        ..RecoveryImage::default()
    };
    enabled.restart_host();
    assert!(enabled.plugin_running);
    let mut disabled = RecoveryImage::default();
    disabled.reconcile_disposition(PluginDisposition::Disabled, None);
    disabled.restart_host();
    assert!(!disabled.plugin_running);
    assert_eq!(disabled.boot_epoch, 2);
}

#[test]
fn corrupt_partial_metadata_recovers_last_known_good_or_fails_closed() {
    let mut image = RecoveryImage {
        metadata_valid: false,
        plugin_revision: 9,
        last_known_good_revision: 1,
        ..RecoveryImage::default()
    };
    image.recover_metadata().expect("recover");
    assert_eq!(image.plugin_revision, 1);
    let mut absent = image.clone();
    absent.metadata_valid = false;
    absent.last_known_good_revision = 0;
    assert_eq!(
        absent.recover_metadata(),
        Err(CompatibilityError::NoLastKnownGood)
    );
}

#[test]
fn remove_disable_and_update_interactions_never_resurrect_wrong_state() {
    let mut image = RecoveryImage::default();
    image.reconcile_disposition(PluginDisposition::Removed, None);
    image.restart_host();
    assert!(!image.plugin_running);
    image.reconcile_disposition(PluginDisposition::Updating, Some(3));
    assert_eq!(image.plugin_revision, 3);
    assert!(image.plugin_running);
    image.reconcile_disposition(PluginDisposition::Disabled, None);
    assert!(!image.plugin_running);
}

#[test]
fn every_schema_migrates_backup_restores_and_controller_rolls_back() {
    let mut image = RecoveryImage::default();
    MigrationCatalog::migrate(&mut image, 2).expect("schema two");
    MigrationCatalog::migrate(&mut image, 3).expect("schema three");
    assert_eq!(image.database_schema, 3);
    MigrationCatalog::restore(&mut image, 1, previous()).expect("restore");
    assert_eq!(image.database_schema, 1);
    assert_eq!(image.controller, previous());
}

#[test]
fn router_relists_across_upgrade_and_reference_rows_are_bidirectional() {
    let mut image = RecoveryImage {
        endpoint_watch_revision: 44,
        router_revision: 20,
        ..RecoveryImage::default()
    };
    image.router_relist();
    assert_eq!(image.router_revision, 44);
    let matrix = compatibility_matrix();
    for surface in [
        Surface::ArtifactReference,
        Surface::ConfigurationReference,
        Surface::SecretReference,
        Surface::RouterWatch,
    ] {
        let row = matrix
            .iter()
            .find(|row| row.surface == surface)
            .expect("row");
        assert!(row.current_accepts_previous && row.previous_accepts_current);
    }
    for kind in [
        ReferenceKind::Artifact,
        ReferenceKind::Configuration,
        ReferenceKind::Secret,
    ] {
        let reference = ReferenceEnvelope {
            kind,
            schema_minor: 1,
            digest: [9; 32],
            version_selector: "v1".into(),
        };
        validate_reference(&reference, 2, 1).expect("N-1 reference");
    }
}

#[test]
fn function_n_minus_one_queue_migration_and_dead_letter_state_survive() {
    let matrix = compatibility_matrix();
    let function = matrix
        .iter()
        .find(|row| row.surface == Surface::FunctionProtocol)
        .expect("function");
    assert!(function.current_accepts_previous && function.previous_accepts_current);
    let fixture = VersionedFixture {
        surface: Surface::FunctionProtocol,
        offer: ProtocolOffer {
            major: 1,
            minor: 1,
            minimum_minor: 0,
        },
    };
    validate_fixture(
        ProtocolOffer {
            major: 1,
            minor: 2,
            minimum_minor: 1,
        },
        fixture,
    )
    .expect("function N-1 fixture");
    let mut image = RecoveryImage::default();
    MigrationCatalog::migrate_invocations(&mut image, 2).expect("queue migration");
    assert_eq!(image.invocation_schema, 2);
    let mut queue = InvocationQueueState {
        schema: 1,
        queued: vec![1],
        terminal: vec![2],
        dead_letters: vec![7],
    };
    queue.migrate(2).expect("durable queue migration");
    assert_eq!(queue.dead_letters, vec![7]);
    queue.replay(7).expect("authorized replay");
    assert_eq!(queue.queued, vec![1, 7]);
    assert!(queue.dead_letters.is_empty());
}
