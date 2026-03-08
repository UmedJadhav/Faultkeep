//! Incremental test coverage for synchronizer-owned handshake state.
//!
//! The complete `sync_handshake.rs` suite replaces this file once
//! the agent-owned half of the handshake lands.

use faultkeep_agent::{
    admission::Generation,
    artifact_store::{ReleaseId, Sha256Digest},
    sync_handshake::{HandshakeError, HandshakeStore, SyncPreparationStep},
};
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
            "faultkeep-sync-stage-{}-{}",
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

const STEPS: [SyncPreparationStep; 4] = [
    SyncPreparationStep::Requested,
    SyncPreparationStep::Downloaded,
    SyncPreparationStep::Verified,
    SyncPreparationStep::Staged,
];

#[test]
fn overlapping_roots_are_rejected() {
    let root = TestRoot::new();
    let error = HandshakeStore::open(
        root.0.join("plugins"),
        root.0.join("plugins").join("agent"),
        root.0.join("releases"),
    )
    .expect_err("nested roots overlap");
    assert!(matches!(error, HandshakeError::OverlappingRoots));
}

#[test]
fn preparation_steps_are_monotonic_and_idempotent() {
    let root = TestRoot::new();
    let store = root.store();
    let target = release("release-a");
    let error = store
        .sync_record_preparation_step("worker-a", &target, &digest(), generation(2), STEPS[2])
        .expect_err("first step must be Requested");
    assert!(matches!(error, HandshakeError::InvalidTransition));
    for step in STEPS {
        assert!(
            store
                .sync_record_preparation_step("worker-a", &target, &digest(), generation(2), step)
                .expect("next step")
        );
        assert!(
            !store
                .sync_record_preparation_step("worker-a", &target, &digest(), generation(2), step)
                .expect("repeat is harmless")
        );
    }
    let stale = store
        .sync_record_preparation_step("worker-a", &target, &digest(), generation(1), STEPS[0])
        .expect_err("older generation");
    assert!(matches!(stale, HandshakeError::StaleGeneration));
}

#[test]
fn intent_requires_staged_preparation_and_respects_disabled() {
    let root = TestRoot::new();
    let store = root.store();
    let target = release("release-a");
    let error = store
        .sync_request_activation("worker-a", target.clone(), generation(3))
        .expect_err("nothing prepared");
    assert!(matches!(error, HandshakeError::IncompletePreparation));
    for step in STEPS {
        store
            .sync_record_preparation_step("worker-a", &target, &digest(), generation(3), step)
            .expect("prepare");
    }
    assert!(
        store
            .sync_request_activation("worker-a", target.clone(), generation(3))
            .expect("publish intent")
    );
    assert!(
        !store
            .sync_request_activation("worker-a", target.clone(), generation(3))
            .expect("duplicate intent")
    );
    let transaction = store.activation_transaction("worker-a").expect("valid");
    assert_eq!(
        transaction
            .intent
            .map(|intent| intent.generation.generation()),
        Some(generation(3))
    );
    assert!(store.sync_set_disabled("worker-a", true).expect("disable"));
    let disabled = store
        .sync_request_activation("worker-a", target, generation(3))
        .expect_err("disabled wins");
    assert!(matches!(disabled, HandshakeError::Disabled));
}

#[test]
fn unsafe_plugin_names_never_become_paths() {
    let root = TestRoot::new();
    let store = root.store();
    for plugin in ["", "../escape", "Upper", "-edge"] {
        assert!(matches!(
            store.activation_transaction(plugin),
            Err(HandshakeError::InvalidPlugin)
        ));
    }
}
