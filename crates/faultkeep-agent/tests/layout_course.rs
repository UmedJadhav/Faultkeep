//! stage-stage coverage for explicit layout roots and path grammar.
use faultkeep_agent::layout::{LayoutError, LayoutRoots};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicU64, Ordering},
};
const NEW_RELEASE: &str = "2222222222222222222222222222222222222222222222222222222222222222";
static NEXT_ROOT: AtomicU64 = AtomicU64::new(1);

struct TestRoot {
    path: PathBuf,
}

impl TestRoot {
    fn new(name: &str) -> Self {
        let sequence = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "faultkeep-agent-{name}-{}-{sequence}",
            process::id()
        ));
        fs::create_dir(&path).expect("unique test root should be created");
        Self { path }
    }

    fn roots(&self, file_logs: bool) -> LayoutRoots {
        LayoutRoots::new(
            self.path.join("config"),
            self.path.join("plugins"),
            self.path.join("releases"),
            self.path.join("runtime"),
            file_logs.then(|| self.path.join("logs")),
        )
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.path)
            && error.kind() != io::ErrorKind::NotFound
        {
            panic!("failed to remove test root: {error}");
        }
    }
}

#[test]
fn roots_separate_durable_ephemeral_and_optional_log_data() {
    let root = TestRoot::new("roots");
    let roots = root.roots(true);
    roots.initialize().expect("layout should initialize");

    assert!(roots.config().is_dir());
    assert!(roots.plugins().is_dir());
    assert!(roots.releases().is_dir());
    assert!(roots.runtime().is_dir());
    assert!(roots.logs().is_some_and(Path::is_dir));
    assert!(
        roots
            .plugin("api")
            .expect("plugin path")
            .state()
            .starts_with(roots.plugins())
    );
    assert!(
        roots
            .release(NEW_RELEASE)
            .expect("release path")
            .starts_with(roots.releases())
    );
}

#[test]
fn durable_paths_use_the_manifest_identifier_grammar() {
    let root = TestRoot::new("id-grammar");
    let roots = root.roots(false);
    assert!(roots.plugin("7agent").is_ok());
    for invalid in ["agent_name", "agent.name", "Agent", "agent--name"] {
        assert!(roots.plugin(invalid).is_err(), "accepted {invalid}");
    }
}

#[test]
fn initialization_is_idempotent_and_file_logs_are_optional() {
    let root = TestRoot::new("initialize");
    let roots = root.roots(false);
    roots.initialize().expect("initialize");
    let sentinel = roots.config().join("sentinel");
    fs::write(&sentinel, "retained").expect("sentinel");
    roots.initialize().expect("initialize again");
    assert_eq!(fs::read_to_string(sentinel).expect("read"), "retained");
    assert!(roots.logs().is_none());
    assert!(!root.path.join("logs").exists());
}
#[test]
fn release_paths_reject_noncanonical_digests_without_creating_content() {
    let root = TestRoot::new("digest");
    let roots = root.roots(false);
    for value in [
        "",
        "../release",
        &"a".repeat(63),
        &"A".repeat(64),
        &"g".repeat(64),
    ] {
        assert!(matches!(
            roots.release(value),
            Err(LayoutError::InvalidReleaseId { .. })
        ));
    }
    assert!(!roots.release(NEW_RELEASE).expect("digest").exists());
    let plugin = roots.plugin("worker-a").expect("plugin");
    assert_eq!(plugin.current(), plugin.root().join("current"));
    assert_eq!(plugin.previous(), plugin.root().join("previous"));
}
#[cfg(unix)]
#[test]
fn initialization_rejects_a_symlink_as_a_root() {
    let root = TestRoot::new("root-symlink");
    let target = root.path.join("target");
    fs::create_dir(&target).expect("target");
    std::os::unix::fs::symlink(target, root.path.join("plugins")).expect("symlink");
    assert!(matches!(
        root.roots(false).initialize(),
        Err(LayoutError::ExpectedDirectory { .. })
    ));
}
