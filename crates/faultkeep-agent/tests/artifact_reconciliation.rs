//! Desired-state, content-addressed store, quota, and lock recovery coverage.

use faultkeep_agent::artifact_store::{
    ActualPlugin, ArtifactStore, DesiredStateCursor, DesiredStateDocument, DesiredStateError,
    ReconcileAction, ReleaseId, Sha256Digest, StoreError, StorePolicy, SyncLock,
    plan_reconciliation,
};
use std::{
    collections::BTreeMap,
    fs, io,
    path::PathBuf,
    process,
    sync::{
        Arc, Barrier,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

static NEXT_ROOT: AtomicU64 = AtomicU64::new(1);

struct TestRoot(PathBuf);

impl TestRoot {
    fn new(name: &str) -> Self {
        let sequence = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "faultkeep-artifacts-{name}-{}-{sequence}",
            process::id()
        ));
        fs::create_dir(&path).expect("unique test root");
        Self(path)
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0)
            && error.kind() != io::ErrorKind::NotFound
        {
            panic!("failed to remove test root: {error}");
        }
    }
}

fn desired(plugin_entries: &str) -> Vec<u8> {
    format!(
        r#"{{"schema_version":1,"revision":4,"issued_at_unix_seconds":100,"maximum_age_seconds":20,"plugins":[{plugin_entries}]}}"#
    )
    .into_bytes()
}

fn entry(id: &str, release: &str, digest: &str) -> String {
    format!(
        r#"{{"id":"{id}","release":"{release}","artifact":{{"locator":"https://artifacts.example/{release}"}},"sha256":"{digest}","signature":null,"disabled":false}}"#
    )
}

#[test]
fn desired_state_enforces_schema_freshness_and_uniqueness() {
    let digest = "a".repeat(64);
    let one = entry("worker-a", "release-a", &digest);
    let parsed = DesiredStateDocument::parse(&desired(&one), 110).expect("fresh desired state");
    assert_eq!(parsed.revision, 4);
    let mut cursor = DesiredStateCursor::default();
    cursor.accept(&parsed).expect("first revision");
    assert!(matches!(
        cursor.accept(&parsed),
        Err(DesiredStateError::RevisionNotNewer)
    ));
    assert!(matches!(
        DesiredStateDocument::parse(&desired(&one), 121),
        Err(DesiredStateError::Stale)
    ));

    let duplicate_id = format!(
        "{},{}",
        one,
        entry("worker-a", "release-b", &"b".repeat(64))
    );
    assert!(matches!(
        DesiredStateDocument::parse(&desired(&duplicate_id), 110),
        Err(DesiredStateError::DuplicatePlugin)
    ));
    let duplicate_release = format!(
        "{},{}",
        entry("worker-a", "release-a", &digest),
        entry("worker-b", "release-a", &"b".repeat(64))
    );
    assert!(matches!(
        DesiredStateDocument::parse(&desired(&duplicate_release), 110),
        Err(DesiredStateError::DuplicateRelease)
    ));
}

#[test]
fn planning_is_deterministic_and_second_run_is_noop() {
    let digest = "a".repeat(64);
    let desired =
        DesiredStateDocument::parse(&desired(&entry("worker-a", "release-a", &digest)), 110)
            .expect("desired state");
    let mut actual = BTreeMap::new();
    assert_eq!(
        plan_reconciliation(&desired, &actual)[0].action,
        ReconcileAction::Install
    );
    actual.insert(
        "worker-a".to_owned(),
        ActualPlugin {
            current: Some(ReleaseId::new("release-a").expect("release")),
            previous: None,
            disabled: false,
        },
    );
    assert_eq!(
        plan_reconciliation(&desired, &actual)[0].action,
        ReconcileAction::Noop
    );
}

#[test]
fn immutable_store_is_idempotent_quota_bounded_and_reconstructable() {
    let root = TestRoot::new("store");
    let store = ArtifactStore::open(
        &root.0,
        StorePolicy {
            maximum_bytes: 5,
            releases_per_plugin: 2,
        },
    )
    .expect("store");
    let digest =
        Sha256Digest::new("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
            .expect("digest");
    assert!(
        store
            .publish_verified(&digest, b"hello")
            .expect("first publication")
    );
    assert!(
        !store
            .publish_verified(&digest, b"hello")
            .expect("idempotent publication")
    );
    let second =
        Sha256Digest::new("2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881")
            .expect("digest");
    assert!(matches!(
        store.publish_verified(&second, b"x"),
        Err(StoreError::QuotaExceeded)
    ));

    let plugin = root.0.join("plugins/worker-a");
    fs::create_dir(&plugin).expect("plugin directory");
    fs::write(plugin.join("current"), "release-a").expect("current pointer");
    fs::write(plugin.join(".disabled"), []).expect("disabled marker");
    let actual = store.reconstruct().expect("reconstruct from disk");
    assert_eq!(
        actual["worker-a"].current.as_ref().map(ReleaseId::as_str),
        Some("release-a")
    );
    assert!(actual["worker-a"].disabled);
}

#[test]
fn concurrent_publishers_cannot_overcommit_cache_quota() {
    let root = TestRoot::new("concurrent-quota");
    let barrier = Arc::new(Barrier::new(2));
    let publications = [
        (
            "61be55a8e2f6b4e172338bddf184d6dbee29c98853e0a0485ecee7f27b9af0b4",
            b"aaaa".as_slice(),
        ),
        (
            "81cc5b17018674b401b42f35ba07bb79e211239c23bffe658da1577e3e646877",
            b"bbbb".as_slice(),
        ),
    ];
    let results = thread::scope(|scope| {
        publications
            .iter()
            .map(|(digest, bytes)| {
                let barrier = Arc::clone(&barrier);
                let root = &root.0;
                scope.spawn(move || {
                    let store = ArtifactStore::open(
                        root,
                        StorePolicy {
                            maximum_bytes: 4,
                            releases_per_plugin: 2,
                        },
                    )
                    .expect("store");
                    let digest = Sha256Digest::new(digest).expect("digest");
                    barrier.wait();
                    store.publish_verified(&digest, bytes)
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|handle| handle.join().expect("publisher thread"))
            .collect::<Vec<_>>()
    });

    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Ok(true)))
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(StoreError::QuotaExceeded)))
            .count(),
        1
    );
    let stored_bytes = fs::read_dir(root.0.join("objects"))
        .expect("objects")
        .map(|entry| entry.expect("entry").metadata().expect("metadata").len())
        .sum::<u64>();
    assert_eq!(stored_bytes, 4);
}

#[test]
fn interrupted_publication_is_reclaimed_before_quota_admission() {
    let root = TestRoot::new("interrupted-publication");
    let store = ArtifactStore::open(
        &root.0,
        StorePolicy {
            maximum_bytes: 5,
            releases_per_plugin: 2,
        },
    )
    .expect("store");
    let digest =
        Sha256Digest::new("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
            .expect("digest");
    let interrupted = root
        .0
        .join("objects")
        .join(format!(".{}.pending", digest.as_str()));
    fs::write(&interrupted, b"partial").expect("interrupted publication");

    assert!(
        store
            .publish_verified(&digest, b"hello")
            .expect("publication after recovery")
    );
    assert!(!interrupted.exists());
    assert_eq!(
        fs::read(store.object_path(&digest)).expect("object"),
        b"hello"
    );
}

#[test]
fn stale_lock_requires_both_expiry_and_dead_owner() {
    let root = TestRoot::new("lock");
    let path = root.0.join("sync.lock");
    let lock =
        SyncLock::acquire(&path, 100, Duration::from_secs(10), |_| false).expect("first owner");
    assert!(matches!(
        SyncLock::acquire(&path, 105, Duration::from_secs(10), |_| false),
        Err(StoreError::LockHeld)
    ));
    std::mem::forget(lock);
    assert!(matches!(
        SyncLock::acquire(&path, 200, Duration::from_secs(10), |_| true),
        Err(StoreError::LockHeld)
    ));
    let replacement = SyncLock::acquire(&path, 200, Duration::from_secs(10), |_| false)
        .expect("stale dead owner replaced");
    drop(replacement);
}

#[test]
fn retention_removes_only_unreferenced_objects_beyond_the_per_plugin_limit() {
    let root = TestRoot::new("retention");
    let store = ArtifactStore::open(
        &root.0,
        StorePolicy {
            maximum_bytes: 32,
            releases_per_plugin: 2,
        },
    )
    .expect("store");
    let objects = [
        (
            Sha256Digest::new("ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb")
                .expect("digest a"),
            b"a".as_slice(),
        ),
        (
            Sha256Digest::new("3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d")
                .expect("digest b"),
            b"b".as_slice(),
        ),
        (
            Sha256Digest::new("2e7d2c03a9507ae265ecf5b5356885a53393a2029d241394997265a1a25aefc6")
                .expect("digest c"),
            b"c".as_slice(),
        ),
    ];
    for (digest, bytes) in &objects {
        store
            .publish_verified(digest, bytes)
            .expect("publish fixture");
    }
    let history = BTreeMap::from([(
        "worker-a".to_owned(),
        objects.iter().map(|(digest, _)| digest.clone()).collect(),
    )]);
    let removed = store.enforce_retention(&history).expect("retention");
    assert_eq!(removed, vec![objects[2].0.clone()]);
    assert!(store.object_path(&objects[0].0).exists());
    assert!(store.object_path(&objects[1].0).exists());
    assert!(!store.object_path(&objects[2].0).exists());
}
