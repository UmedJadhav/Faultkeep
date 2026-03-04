//! Temporary stage checks for artifact identifiers.

use faultkeep_agent::artifact_store::{
    ActualPlugin, ArtifactStore, DesiredStateCursor, DesiredStateDocument, DesiredStateError,
    ReconcileAction, ReleaseId, Sha256Digest, StoreError, StorePolicy, plan_reconciliation,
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
};

#[test]
fn release_ids_enforce_bounded_lowercase_grammar() {
    for value in ["a", "0", "release-1", &"a".repeat(63)] {
        let release = ReleaseId::new(value).expect("valid release");
        assert_eq!(release.as_str(), value);
        assert_eq!(String::from(release), value);
    }
    for value in ["", "A", "-a", "a-", "a/b", "a_b", "é", &"a".repeat(64)] {
        assert!(matches!(
            ReleaseId::new(value),
            Err(DesiredStateError::InvalidReleaseId)
        ));
        let json = serde_json::to_string(value).expect("string JSON");
        assert!(serde_json::from_str::<ReleaseId>(&json).is_err());
    }
    let release = ReleaseId::try_from(String::from("release-1")).expect("conversion");
    let json = serde_json::to_string(&release).expect("serialize");
    assert_eq!(json, "\"release-1\"");
    assert_eq!(
        serde_json::from_str::<ReleaseId>(&json).expect("decode"),
        release
    );
}

#[test]
fn digests_validate_text_without_claiming_to_verify_bytes() {
    let value = "0123456789abcdef".repeat(4);
    let digest = Sha256Digest::try_from(value.clone()).expect("valid digest");
    assert_eq!(digest.as_str(), value);
    let json = serde_json::to_string(&digest).expect("serialize");
    assert_eq!(
        serde_json::from_str::<Sha256Digest>(&json).expect("decode"),
        digest
    );
    assert_eq!(String::from(digest), value);
    for invalid in [
        "".to_owned(),
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
    ] {
        assert!(matches!(
            Sha256Digest::new(&invalid),
            Err(DesiredStateError::InvalidDigest)
        ));
        let json = serde_json::to_string(&invalid).expect("string JSON");
        assert!(serde_json::from_str::<Sha256Digest>(&json).is_err());
    }
}

fn document(plugins: &str, issued: u64, maximum_age: u64) -> Vec<u8> {
    format!(
        r#"{{"schema_version":1,"revision":4,"issued_at_unix_seconds":{issued},"maximum_age_seconds":{maximum_age},"plugins":[{plugins}]}}"#
    )
    .into_bytes()
}

fn plugin(id: &str, release: &str) -> String {
    format!(
        r#"{{"id":"{id}","release":"{release}","artifact":{{"locator":"https://artifacts.example/{release}"}},"sha256":"{}","signature":null}}"#,
        "a".repeat(64)
    )
}

#[test]
fn desired_state_validates_freshness_and_nested_references() {
    let one = plugin("worker-a", "release-a");
    let parsed = DesiredStateDocument::parse(&document(&one, 100, 20), 120).expect("age boundary");
    assert!(!parsed.plugins[0].disabled);
    assert!(matches!(
        DesiredStateDocument::parse(&document(&one, 121, 20), 120),
        Err(DesiredStateError::FutureDated)
    ));
    assert!(matches!(
        DesiredStateDocument::parse(&document(&one, 100, 0), 100),
        Err(DesiredStateError::InvalidFreshnessPolicy)
    ));
    let unknown = String::from_utf8(document(&one, 100, 20))
        .expect("utf8")
        .replacen('{', r#"{"extra":true,"#, 1);
    assert!(matches!(
        DesiredStateDocument::parse(unknown.as_bytes(), 100),
        Err(DesiredStateError::Json(_))
    ));
    let mut invalid = parsed.clone();
    invalid.plugins[0].artifact.locator.clear();
    assert!(matches!(
        invalid.validate(100),
        Err(DesiredStateError::InvalidArtifactSource)
    ));
}

#[test]
fn cursor_only_advances_for_newer_revisions() {
    let mut document =
        DesiredStateDocument::parse(&document("", 100, 20), 100).expect("empty state");
    let mut cursor = DesiredStateCursor::default();
    cursor.accept(&document).expect("first revision");
    assert!(matches!(
        cursor.accept(&document),
        Err(DesiredStateError::RevisionNotNewer)
    ));
    document.revision = 5;
    cursor.accept(&document).expect("newer revision");
    assert_eq!(cursor.last_revision(), Some(5));
}

fn plugin_with_disabled(id: &str, release: &str, disabled: bool) -> String {
    plugin(id, release).replacen(
        r#""signature":null"#,
        &format!(r#""signature":null,"disabled":{disabled}"#),
        1,
    )
}

fn actual(release: &str, disabled: bool) -> ActualPlugin {
    ActualPlugin {
        current: Some(ReleaseId::new(release).expect("release")),
        previous: None,
        disabled,
    }
}

#[test]
fn reconciliation_plans_are_sorted_and_idempotent() {
    let plugins = [
        plugin("zeta", "release-z"),
        plugin("alpha", "release-a"),
        plugin_with_disabled("beta", "release-b", true),
        plugin("gamma", "release-g"),
    ]
    .join(",");
    let desired = DesiredStateDocument::parse(&document(&plugins, 100, 20), 100).expect("desired");
    let actual = BTreeMap::from([
        ("alpha".to_owned(), actual("release-a", false)),
        ("beta".to_owned(), actual("release-b", true)),
        ("gamma".to_owned(), actual("release-g", true)),
        ("old".to_owned(), actual("release-o", false)),
    ]);
    let planned = plan_reconciliation(&desired, &actual)
        .into_iter()
        .map(|action| (action.plugin, action.action))
        .collect::<Vec<_>>();
    assert_eq!(
        planned,
        [
            ("alpha".to_owned(), ReconcileAction::Noop),
            ("beta".to_owned(), ReconcileAction::Disable),
            ("gamma".to_owned(), ReconcileAction::Update),
            ("old".to_owned(), ReconcileAction::Remove),
            ("zeta".to_owned(), ReconcileAction::Install),
        ]
    );
    assert_eq!(
        plan_reconciliation(&desired, &actual),
        plan_reconciliation(&desired, &actual)
    );
}

static NEXT_ROOT: AtomicU64 = AtomicU64::new(1);

struct TestRoot(PathBuf);

impl TestRoot {
    fn new(name: &str) -> Self {
        let sequence = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "faultkeep-artifact-stage-{name}-{}-{sequence}",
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

const HELLO: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

fn store(root: &TestRoot, maximum_bytes: u64) -> ArtifactStore {
    ArtifactStore::open(
        &root.0,
        StorePolicy {
            maximum_bytes,
            releases_per_plugin: 2,
        },
    )
    .expect("store")
}

#[test]
fn store_publishes_verified_bytes_once_within_quota() {
    let root = TestRoot::new("publish");
    assert!(matches!(
        ArtifactStore::open(
            &root.0,
            StorePolicy {
                maximum_bytes: 0,
                releases_per_plugin: 1
            }
        ),
        Err(StoreError::InvalidPolicy)
    ));
    let store = store(&root, 5);
    let digest = Sha256Digest::new(HELLO).expect("digest");
    assert!(matches!(
        store.publish_verified(&digest, b"world"),
        Err(StoreError::DigestMismatch)
    ));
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
    assert_eq!(
        fs::read(store.object_path(&digest)).expect("object"),
        b"hello"
    );
    let second =
        Sha256Digest::new("2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881")
            .expect("digest");
    assert!(matches!(
        store.publish_verified(&second, b"x"),
        Err(StoreError::QuotaExceeded)
    ));
}

#[test]
fn concurrent_publishers_share_one_quota_admission_lock() {
    let root = TestRoot::new("concurrent");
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
                let root = &root;
                scope.spawn(move || {
                    let store = store(root, 4);
                    let digest = Sha256Digest::new(digest).expect("digest");
                    barrier.wait();
                    store.publish_verified(&digest, bytes)
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|handle| handle.join().expect("publisher"))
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
}

#[test]
fn interrupted_pending_object_is_reclaimed() {
    let root = TestRoot::new("pending");
    let store = store(&root, 5);
    let digest = Sha256Digest::new(HELLO).expect("digest");
    let pending = root.0.join("objects").join(format!(".{HELLO}.pending"));
    fs::write(&pending, b"partial").expect("pending");
    assert!(store.publish_verified(&digest, b"hello").expect("publish"));
    assert!(!pending.exists());
}
