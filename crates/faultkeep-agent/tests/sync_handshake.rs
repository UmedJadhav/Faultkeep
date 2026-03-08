//! Durable sync and process-control ownership handshake coverage.

use faultkeep_agent::{
    admission::Generation,
    artifact_store::{ReleaseId, Sha256Digest},
    sync_handshake::{
        AgentActivationStep, HandshakeAction, HandshakeError, HandshakeStore, MutableDataPolicy,
        ReadyWrite, SyncPreparationStep,
    },
};
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::{
    fs, io,
    path::PathBuf,
    process,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_ROOT: AtomicU64 = AtomicU64::new(1);

struct TestRoot(PathBuf);

impl TestRoot {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "faultkeep-handshake-{}-{}",
            process::id(),
            NEXT_ROOT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).expect("test root");
        Self(path)
    }

    fn store(&self) -> HandshakeStore {
        HandshakeStore::open(
            self.0.join("plugins"),
            self.0.join("agent-progress"),
            self.0.join("releases"),
        )
        .expect("separate roots")
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0)
            && error.kind() != io::ErrorKind::NotFound
        {
            panic!("cleanup failed: {error}");
        }
    }
}

fn release(value: &str) -> ReleaseId {
    ReleaseId::new(value).expect("release")
}

fn generation(value: u64) -> Generation {
    Generation::new(value).expect("generation")
}

fn digest() -> Sha256Digest {
    Sha256Digest::new(&"a".repeat(64)).expect("digest")
}

fn prepare_and_request(
    store: &HandshakeStore,
    plugin: &str,
    target: ReleaseId,
    target_generation: Generation,
) -> Result<bool, HandshakeError> {
    for step in [
        SyncPreparationStep::Requested,
        SyncPreparationStep::Downloaded,
        SyncPreparationStep::Verified,
        SyncPreparationStep::Staged,
    ] {
        store.sync_record_preparation_step(plugin, &target, &digest(), target_generation, step)?;
    }
    store.sync_request_activation(plugin, target, target_generation)
}

#[test]
fn durable_intent_makes_lost_and_duplicate_notifications_harmless() {
    let root = TestRoot::new();
    let store = root.store();
    assert!(
        prepare_and_request(&store, "worker-a", release("release-a"), generation(4),)
            .expect("new intent")
    );
    assert!(
        !prepare_and_request(&store, "worker-a", release("release-a"), generation(4),)
            .expect("duplicate intent")
    );

    drop(store); // Both participants may restart after a lost notification.
    let restarted = root.store();
    let HandshakeAction::Activate(intent) = restarted.agent_scan("worker-a").expect("startup scan")
    else {
        panic!("durable intent should request activation");
    };
    assert_eq!(intent.release.as_str(), "release-a");
    assert_eq!(intent.generation.generation(), generation(4));
    for step in [AgentActivationStep::Launched, AgentActivationStep::Ready] {
        restarted
            .agent_record_activation_step("worker-a", &release("release-a"), generation(4), step)
            .expect("agent progress");
    }
    assert_eq!(
        restarted
            .agent_mark_ready("worker-a", &release("release-a"), generation(4))
            .expect("ready marker"),
        ReadyWrite::Written
    );
    assert_eq!(
        restarted
            .agent_mark_ready("worker-a", &release("release-a"), generation(4))
            .expect("duplicate readiness"),
        ReadyWrite::Unchanged
    );
    restarted
        .agent_record_activation_step(
            "worker-a",
            &release("release-a"),
            generation(4),
            AgentActivationStep::Published,
        )
        .expect("published step");
    assert!(matches!(
        restarted.agent_scan("worker-a"),
        Ok(HandshakeAction::Ready(_))
    ));
}

#[test]
fn activation_progress_survives_restart_and_never_moves_backwards() {
    let root = TestRoot::new();
    let store = root.store();
    let target = release("release-a");
    let target_generation = generation(4);
    prepare_and_request(&store, "worker-a", target.clone(), target_generation)
        .expect("activation intent");
    assert!(
        store
            .agent_record_activation_step(
                "worker-a",
                &target,
                target_generation,
                AgentActivationStep::Launched,
            )
            .expect("launched step")
    );

    drop(store); // Simulate a process crash after the durable launch boundary.
    let restarted = root.store();
    let recovered = restarted
        .agent_activation_progress("worker-a")
        .expect("recover progress")
        .expect("durable progress");
    assert_eq!(recovered.release, target);
    assert_eq!(recovered.generation.generation(), target_generation);
    assert_eq!(recovered.step, AgentActivationStep::Launched);

    assert!(
        restarted
            .agent_record_activation_step(
                "worker-a",
                &target,
                target_generation,
                AgentActivationStep::Ready,
            )
            .expect("ready progress")
    );
    restarted
        .agent_mark_ready("worker-a", &target, target_generation)
        .expect("ready marker");
    for step in [AgentActivationStep::Published, AgentActivationStep::Retired] {
        assert!(
            restarted
                .agent_record_activation_step("worker-a", &target, target_generation, step)
                .expect("advance progress")
        );
    }
    assert!(
        !restarted
            .agent_record_activation_step(
                "worker-a",
                &target,
                target_generation,
                AgentActivationStep::Launched,
            )
            .expect("repeated recovery launch")
    );
    assert_eq!(
        restarted
            .agent_activation_progress("worker-a")
            .expect("read final progress")
            .expect("final progress")
            .step,
        AgentActivationStep::Retired
    );
}

#[test]
fn crash_after_each_owned_milestone_recovers_one_consistent_transaction() {
    let preparation_steps = [
        SyncPreparationStep::Requested,
        SyncPreparationStep::Downloaded,
        SyncPreparationStep::Verified,
        SyncPreparationStep::Staged,
    ];
    for (last_index, expected) in preparation_steps.into_iter().enumerate() {
        let root = TestRoot::new();
        let store = root.store();
        let target = release("release-a");
        let target_generation = generation(9);
        for step in preparation_steps.into_iter().take(last_index + 1) {
            store
                .sync_record_preparation_step(
                    "worker-a",
                    &target,
                    &digest(),
                    target_generation,
                    step,
                )
                .expect("preparation milestone");
        }

        drop(store); // Crash after the durable synchronizer-owned boundary.
        let restarted = root.store();
        let transaction = restarted
            .activation_transaction("worker-a")
            .expect("consistent preparation transaction");
        assert_eq!(
            transaction.preparation.expect("preparation state").step,
            expected
        );
        assert!(transaction.intent.is_none());
        assert!(transaction.agent.is_none());
        assert_eq!(
            restarted.agent_scan("worker-a").expect("agent scan"),
            HandshakeAction::Noop
        );
    }

    let agent_steps = [
        AgentActivationStep::Launched,
        AgentActivationStep::Ready,
        AgentActivationStep::Published,
        AgentActivationStep::Retired,
    ];
    for (last_index, expected) in agent_steps.into_iter().enumerate() {
        let root = TestRoot::new();
        let store = root.store();
        let target = release("release-a");
        let target_generation = generation(9);
        prepare_and_request(&store, "worker-a", target.clone(), target_generation)
            .expect("prepared intent");
        for step in agent_steps.into_iter().take(last_index + 1) {
            store
                .agent_record_activation_step("worker-a", &target, target_generation, step)
                .expect("agent milestone");
            if step == AgentActivationStep::Ready {
                store
                    .agent_mark_ready("worker-a", &target, target_generation)
                    .expect("readiness publication");
            }
        }

        drop(store); // Crash after the durable agent-owned boundary.
        let restarted = root.store();
        let transaction = restarted
            .activation_transaction("worker-a")
            .expect("consistent activation transaction");
        assert_eq!(transaction.agent.expect("agent state").step, expected);
        let action = restarted.agent_scan("worker-a").expect("restart scan");
        if expected >= AgentActivationStep::Published {
            assert!(matches!(action, HandshakeAction::Ready(_)));
        } else {
            assert!(matches!(action, HandshakeAction::Activate(_)));
        }
    }
}

#[test]
fn participants_cannot_skip_or_overwrite_each_others_milestones() {
    let root = TestRoot::new();
    let store = root.store();
    let target = release("release-a");
    let target_generation = generation(3);
    assert!(matches!(
        store.sync_record_preparation_step(
            "worker-a",
            &target,
            &digest(),
            target_generation,
            SyncPreparationStep::Verified,
        ),
        Err(HandshakeError::InvalidTransition)
    ));
    store
        .sync_record_preparation_step(
            "worker-a",
            &target,
            &digest(),
            target_generation,
            SyncPreparationStep::Requested,
        )
        .expect("requested milestone");
    assert!(matches!(
        store.sync_request_activation("worker-a", target.clone(), target_generation),
        Err(HandshakeError::IncompletePreparation)
    ));
    for step in [
        SyncPreparationStep::Downloaded,
        SyncPreparationStep::Verified,
        SyncPreparationStep::Staged,
    ] {
        store
            .sync_record_preparation_step("worker-a", &target, &digest(), target_generation, step)
            .expect("ordered preparation");
    }
    store
        .sync_request_activation("worker-a", target.clone(), target_generation)
        .expect("publish intent");
    assert!(matches!(
        store.agent_record_activation_step(
            "worker-a",
            &target,
            target_generation,
            AgentActivationStep::Ready,
        ),
        Err(HandshakeError::InvalidTransition)
    ));
    assert_eq!(
        store
            .activation_transaction("worker-a")
            .expect("unchanged transaction")
            .preparation
            .expect("preparation")
            .step,
        SyncPreparationStep::Staged
    );
}

#[test]
fn newer_intent_replaces_completed_activation_progress() {
    let root = TestRoot::new();
    let store = root.store();
    let first = release("release-a");
    prepare_and_request(&store, "worker-a", first.clone(), generation(4)).expect("first intent");
    for step in [AgentActivationStep::Launched, AgentActivationStep::Ready] {
        store
            .agent_record_activation_step("worker-a", &first, generation(4), step)
            .expect("first activation progress");
    }
    store
        .agent_mark_ready("worker-a", &first, generation(4))
        .expect("first readiness");
    for step in [AgentActivationStep::Published, AgentActivationStep::Retired] {
        store
            .agent_record_activation_step("worker-a", &first, generation(4), step)
            .expect("first completion");
    }

    let second = release("release-b");
    prepare_and_request(&store, "worker-a", second.clone(), generation(5)).expect("new intent");
    store
        .agent_record_activation_step(
            "worker-a",
            &second,
            generation(5),
            AgentActivationStep::Launched,
        )
        .expect("new launch");
    let progress = store
        .agent_activation_progress("worker-a")
        .expect("read progress")
        .expect("progress");
    assert_eq!(progress.release, second);
    assert_eq!(progress.generation.generation(), generation(5));
    assert_eq!(progress.step, AgentActivationStep::Launched);
}

#[test]
fn disabled_intent_cannot_be_cleared_by_an_update() {
    let root = TestRoot::new();
    let store = root.store();
    assert!(store.sync_set_disabled("worker-a", true).expect("disable"));
    assert!(matches!(
        prepare_and_request(&store, "worker-a", release("release-a"), generation(1),),
        Err(HandshakeError::Disabled)
    ));
    assert_eq!(
        store.agent_scan("worker-a").expect("scan"),
        HandshakeAction::EnsureDisabled
    );
    assert!(
        !store
            .sync_set_disabled("worker-a", true)
            .expect("duplicate disable")
    );
    assert!(
        store
            .sync_set_disabled("worker-a", false)
            .expect("explicit enable")
    );
    assert!(
        prepare_and_request(&store, "worker-a", release("release-a"), generation(1),)
            .expect("enabled activation")
    );
}

#[test]
fn release_and_generation_fences_prevent_mixed_execution() {
    let root = TestRoot::new();
    let store = root.store();
    prepare_and_request(&store, "worker-a", release("release-a"), generation(8)).expect("intent");
    assert!(matches!(
        store.agent_mark_ready("worker-a", &release("release-b"), generation(8)),
        Err(HandshakeError::IntentMismatch)
    ));
    assert!(matches!(
        store.agent_mark_ready("worker-a", &release("release-a"), generation(7)),
        Err(HandshakeError::IntentMismatch)
    ));
    assert!(matches!(
        prepare_and_request(&store, "worker-a", release("release-b"), generation(7),),
        Err(HandshakeError::StaleGeneration)
    ));
}

#[test]
fn removal_preserves_mutable_state_by_default_and_never_mutates_releases() {
    let root = TestRoot::new();
    let release_file = root.0.join("releases/release-a/executable");
    fs::create_dir_all(release_file.parent().expect("parent")).expect("release directory");
    fs::write(&release_file, b"immutable").expect("release file");
    let mutable_file = root.0.join("agent-progress/worker-a/state/operator.db");
    fs::create_dir_all(mutable_file.parent().expect("parent")).expect("state directory");
    fs::write(&mutable_file, b"operator-data").expect("mutable data");

    let store = root.store();
    store
        .sync_request_removal("worker-a", MutableDataPolicy::Preserve)
        .expect("removal intent");
    assert_eq!(
        store.agent_scan("worker-a").expect("scan"),
        HandshakeAction::Remove(MutableDataPolicy::Preserve)
    );
    store
        .agent_complete_removal("worker-a")
        .expect("complete removal");
    assert_eq!(
        fs::read(mutable_file).expect("preserved state"),
        b"operator-data"
    );
    assert_eq!(
        fs::read(release_file).expect("immutable release"),
        b"immutable"
    );
    assert_eq!(
        store.agent_scan("worker-a").expect("converged scan"),
        HandshakeAction::Noop
    );
    assert!(
        store
            .sync_finalize_completed_removal("worker-a")
            .expect("sync finalization")
    );
    assert!(!root.0.join("plugins/worker-a").exists());
    prepare_and_request(&store, "worker-a", release("release-a"), generation(2))
        .expect("reactivation after completed removal");
    assert!(matches!(
        store.agent_scan("worker-a").expect("reactivation scan"),
        HandshakeAction::Activate(_)
    ));
}

#[cfg(unix)]
#[test]
fn handshake_rejects_symlinked_plugin_state() {
    let root = TestRoot::new();
    let store = root.store();
    let outside = root.0.join("outside");
    fs::create_dir(&outside).expect("outside directory");
    symlink(&outside, root.0.join("plugins/worker-a")).expect("plugin symlink");

    assert!(matches!(
        prepare_and_request(&store, "worker-a", release("release-a"), generation(1),),
        Err(HandshakeError::UnsafePath)
    ));
}
