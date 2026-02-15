//! Crash-restart coverage for durable layout reconciliation.

use faultkeep_agent::layout::{
    DISABLED_MARKER, DiscoveryPolicy, FilesystemStep, LayoutError, LayoutRoots, NoopStepObserver,
    OwnershipPolicy, REMOVE_PENDING_MARKER, ReconcileOutcome, Reconciler, RuntimeState,
    StepObserver, UPDATE_PENDING_MARKER, discover,
};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

const OLD_RELEASE: &str = "1111111111111111111111111111111111111111111111111111111111111111";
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

#[derive(Clone, Default)]
struct Runtime {
    inner: Arc<Mutex<RuntimeData>>,
}

#[derive(Default)]
struct RuntimeData {
    ready: Vec<(String, String)>,
    alive: Vec<String>,
    stop_requests: usize,
    stops_before_exit: usize,
}

impl Runtime {
    fn ready(plugin: &str, release: &str) -> Self {
        let runtime = Self::default();
        runtime
            .inner
            .lock()
            .expect("runtime lock")
            .ready
            .push((plugin.to_owned(), release.to_owned()));
        runtime
    }

    fn alive_for(plugin: &str, stops_before_exit: usize) -> Self {
        let runtime = Self::default();
        let mut data = runtime.inner.lock().expect("runtime lock");
        data.alive.push(plugin.to_owned());
        data.stops_before_exit = stops_before_exit;
        drop(data);
        runtime
    }

    fn stop_requests(&self) -> usize {
        self.inner.lock().expect("runtime lock").stop_requests
    }
}

impl RuntimeState for Runtime {
    fn is_ready(&mut self, plugin: &str, release: &str) -> io::Result<bool> {
        Ok(self
            .inner
            .lock()
            .expect("runtime lock")
            .ready
            .iter()
            .any(|entry| entry == &(plugin.to_owned(), release.to_owned())))
    }

    fn is_alive(&mut self, plugin: &str) -> io::Result<bool> {
        Ok(self
            .inner
            .lock()
            .expect("runtime lock")
            .alive
            .iter()
            .any(|entry| entry == plugin))
    }

    fn request_stop(&mut self, plugin: &str) -> io::Result<()> {
        let mut data = self.inner.lock().expect("runtime lock");
        data.stop_requests += 1;
        if data.stop_requests >= data.stops_before_exit {
            data.alive.retain(|entry| entry != plugin);
        }
        Ok(())
    }
}

#[derive(Clone)]
struct CountSteps(Arc<AtomicUsize>);

impl StepObserver for CountSteps {
    fn completed(&mut self, _step: FilesystemStep, _path: &Path) -> io::Result<()> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

struct FailAfter {
    completed: usize,
    fail_at: usize,
}

impl StepObserver for FailAfter {
    fn completed(&mut self, _step: FilesystemStep, _path: &Path) -> io::Result<()> {
        self.completed += 1;
        if self.completed == self.fail_at {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "simulated process loss",
            ))
        } else {
            Ok(())
        }
    }
}

fn setup_update(root: &TestRoot) -> LayoutRoots {
    let roots = root.roots(false);
    roots.initialize().expect("layout should initialize");
    fs::create_dir(roots.release(OLD_RELEASE).expect("old release path"))
        .expect("old release directory");
    fs::create_dir(roots.release(NEW_RELEASE).expect("new release path"))
        .expect("new release directory");
    let plugin = roots.plugin("worker-a").expect("plugin path");
    fs::create_dir(plugin.root()).expect("plugin directory");
    fs::create_dir(plugin.state()).expect("state directory");
    fs::write(plugin.current(), OLD_RELEASE).expect("current pointer");
    fs::write(plugin.root().join(UPDATE_PENDING_MARKER), NEW_RELEASE).expect("update marker");
    roots
}

fn setup_removal(root: &TestRoot) -> LayoutRoots {
    let roots = setup_update(root);
    let plugin = roots.plugin("worker-a").expect("plugin path");
    fs::write(plugin.previous(), NEW_RELEASE).expect("previous pointer");
    fs::write(plugin.root().join(REMOVE_PENDING_MARKER), []).expect("remove marker");
    roots
}

fn read_pointer(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_owned())
}

fn assert_update_converged(roots: &LayoutRoots) {
    let plugin = roots.plugin("worker-a").expect("plugin path");
    assert_eq!(
        read_pointer(&plugin.current()),
        Some(NEW_RELEASE.to_owned())
    );
    assert_eq!(
        read_pointer(&plugin.previous()),
        Some(OLD_RELEASE.to_owned())
    );
    assert!(!plugin.root().join(UPDATE_PENDING_MARKER).exists());
    assert!(!plugin.root().join(".switching").exists());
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
fn discovery_is_sorted_and_reports_each_request_without_claiming_completion() {
    let root = TestRoot::new("discovery");
    let roots = root.roots(false);
    roots.initialize().expect("layout should initialize");
    for id in ["zeta", "alpha", "middle"] {
        fs::create_dir(roots.plugin(id).expect("plugin path").root()).expect("plugin directory");
    }
    fs::write(
        roots
            .plugin("alpha")
            .expect("plugin path")
            .root()
            .join(DISABLED_MARKER),
        [],
    )
    .expect("disabled marker");
    fs::write(
        roots
            .plugin("middle")
            .expect("plugin path")
            .root()
            .join(UPDATE_PENDING_MARKER),
        NEW_RELEASE,
    )
    .expect("update marker");
    fs::write(
        roots
            .plugin("zeta")
            .expect("plugin path")
            .root()
            .join(REMOVE_PENDING_MARKER),
        [],
    )
    .expect("remove marker");

    let discovered = discover(&roots, DiscoveryPolicy::default()).expect("discovery succeeds");
    assert_eq!(
        discovered
            .iter()
            .map(|plugin| plugin.id.as_str())
            .collect::<Vec<_>>(),
        ["alpha", "middle", "zeta"]
    );
    assert!(discovered[0].requests.disabled);
    assert!(discovered[1].requests.update_pending);
    assert!(discovered[2].requests.remove_pending);
    assert!(discovered[0].layout.root().join(DISABLED_MARKER).exists());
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
fn discovery_rejects_non_directory_entries() {
    let root = TestRoot::new("non-directory");
    let roots = root.roots(false);
    roots.initialize().expect("layout should initialize");
    fs::write(roots.plugins().join("not-a-plugin"), []).expect("stray file");

    assert!(matches!(
        discover(&roots, DiscoveryPolicy::default()),
        Err(LayoutError::NotDirectory { .. })
    ));
}

#[test]
fn discovery_rejects_non_file_markers() {
    let root = TestRoot::new("marker-type");
    let roots = root.roots(false);
    roots.initialize().expect("layout should initialize");
    let plugin = roots.plugin("worker-a").expect("plugin path");
    fs::create_dir(plugin.root()).expect("plugin directory");
    fs::create_dir(plugin.root().join(DISABLED_MARKER)).expect("invalid marker directory");

    assert!(matches!(
        discover(&roots, DiscoveryPolicy::default()),
        Err(LayoutError::ExpectedRegularFile { .. })
    ));
}

#[cfg(unix)]
#[test]
fn discovery_rejects_an_untrusted_configured_owner() {
    use std::os::unix::fs::MetadataExt;

    let root = TestRoot::new("owner");
    let roots = root.roots(false);
    roots.initialize().expect("layout should initialize");
    let plugin = roots.plugin("worker-a").expect("plugin path");
    fs::create_dir(plugin.root()).expect("plugin directory");
    let actual = fs::metadata(plugin.root()).expect("metadata").uid();

    assert!(matches!(
        discover(
            &roots,
            DiscoveryPolicy {
                ownership: OwnershipPolicy::UnixUser(actual.wrapping_add(1)),
            },
        ),
        Err(LayoutError::UntrustedOwner { .. })
    ));
}

#[test]
fn restart_after_every_update_step_converges_and_is_idempotent() {
    let count_root = TestRoot::new("count-update");
    let count_roots = setup_update(&count_root);
    let counter = Arc::new(AtomicUsize::new(0));
    let runtime = Runtime::ready("worker-a", NEW_RELEASE);
    Reconciler::with_step_observer(&count_roots, runtime, CountSteps(counter.clone()))
        .reconcile("worker-a")
        .expect("baseline reconciliation");
    let step_count = counter.load(Ordering::Relaxed);
    assert!(step_count > 0);

    for fail_at in 1..=step_count {
        let root = TestRoot::new("crash-update");
        let roots = setup_update(&root);
        let runtime = Runtime::ready("worker-a", NEW_RELEASE);
        let result = Reconciler::with_step_observer(
            &roots,
            runtime.clone(),
            FailAfter {
                completed: 0,
                fail_at,
            },
        )
        .reconcile("worker-a");
        assert!(matches!(result, Err(LayoutError::InjectedFailure { .. })));

        let outcome = Reconciler::new(&roots, runtime.clone())
            .reconcile("worker-a")
            .expect("restart should converge");
        assert!(matches!(
            outcome,
            ReconcileOutcome::Updated { .. } | ReconcileOutcome::Unchanged
        ));
        assert_update_converged(&roots);
        assert_eq!(
            Reconciler::new(&roots, runtime)
                .reconcile("worker-a")
                .expect("repeat is idempotent"),
            ReconcileOutcome::Unchanged
        );
    }
}

#[test]
fn staged_release_with_unchanged_pointer_resumes_on_restart() {
    let root = TestRoot::new("staged");
    let roots = setup_update(&root);
    let runtime = Runtime::ready("worker-a", NEW_RELEASE);
    let result = Reconciler::with_step_observer(
        &roots,
        runtime.clone(),
        FailAfter {
            completed: 0,
            fail_at: 6,
        },
    )
    .reconcile("worker-a");
    assert!(matches!(result, Err(LayoutError::InjectedFailure { .. })));
    assert_eq!(
        read_pointer(&roots.plugin("worker-a").expect("plugin").current()),
        Some(OLD_RELEASE.to_owned())
    );

    Reconciler::new(&roots, runtime)
        .reconcile("worker-a")
        .expect("restart should publish staged release");
    assert_update_converged(&roots);
}

#[test]
fn unhealthy_published_release_rolls_back_after_every_filesystem_step() {
    let count_root = TestRoot::new("count-rollback");
    let count_roots = setup_update(&count_root);
    let counter = Arc::new(AtomicUsize::new(0));
    Reconciler::with_step_observer(
        &count_roots,
        Runtime::default(),
        CountSteps(counter.clone()),
    )
    .reconcile("worker-a")
    .expect("baseline rollback");
    let step_count = counter.load(Ordering::Relaxed);

    for fail_at in 1..=step_count {
        let root = TestRoot::new("crash-rollback");
        let roots = setup_update(&root);
        let result = Reconciler::with_step_observer(
            &roots,
            Runtime::default(),
            FailAfter {
                completed: 0,
                fail_at,
            },
        )
        .reconcile("worker-a");
        assert!(matches!(result, Err(LayoutError::InjectedFailure { .. })));

        let outcome = Reconciler::new(&roots, Runtime::default())
            .reconcile("worker-a")
            .expect("restart should roll back");
        assert!(matches!(
            outcome,
            ReconcileOutcome::RolledBack { .. } | ReconcileOutcome::Unchanged
        ));
        let plugin = roots.plugin("worker-a").expect("plugin path");
        assert_eq!(
            read_pointer(&plugin.current()),
            Some(OLD_RELEASE.to_owned())
        );
        assert!(!plugin.root().join(UPDATE_PENDING_MARKER).exists());
        assert!(!plugin.root().join(".switching").exists());
    }
}

#[test]
fn healthy_generation_with_leftover_marker_is_recognized_and_cleared() {
    let root = TestRoot::new("healthy-marker");
    let roots = setup_update(&root);
    let plugin = roots.plugin("worker-a").expect("plugin path");
    fs::write(plugin.previous(), OLD_RELEASE).expect("previous pointer");
    fs::write(plugin.current(), NEW_RELEASE).expect("current pointer");
    fs::write(plugin.root().join(".switching"), NEW_RELEASE).expect("switch journal");

    let outcome = Reconciler::new(&roots, Runtime::ready("worker-a", NEW_RELEASE))
        .reconcile("worker-a")
        .expect("healthy generation should reconcile");
    assert_eq!(
        outcome,
        ReconcileOutcome::Updated {
            release: NEW_RELEASE.to_owned()
        }
    );
    assert_update_converged(&roots);
}

#[test]
fn disabled_request_stops_the_process_and_remains_durable() {
    let root = TestRoot::new("disabled");
    let roots = setup_update(&root);
    let plugin = roots.plugin("worker-a").expect("plugin path");
    fs::write(plugin.root().join(DISABLED_MARKER), []).expect("disabled marker");
    let runtime = Runtime::alive_for("worker-a", 1);

    assert_eq!(
        Reconciler::new(&roots, runtime.clone())
            .reconcile("worker-a")
            .expect("disable should request stop"),
        ReconcileOutcome::StopPending
    );
    assert_eq!(
        Reconciler::new(&roots, runtime)
            .reconcile("worker-a")
            .expect("restart should observe stopped plugin"),
        ReconcileOutcome::Disabled
    );
    assert!(plugin.root().join(DISABLED_MARKER).exists());
    assert!(plugin.root().join(UPDATE_PENDING_MARKER).exists());
}

#[test]
fn removal_waits_for_exit_then_resumes_and_clears_pointer_last() {
    let root = TestRoot::new("live-removal");
    let roots = setup_removal(&root);
    let runtime = Runtime::alive_for("worker-a", 2);

    assert_eq!(
        Reconciler::new(&roots, runtime.clone())
            .reconcile("worker-a")
            .expect("first removal pass"),
        ReconcileOutcome::StopPending
    );
    let plugin = roots.plugin("worker-a").expect("plugin path");
    assert!(plugin.current().exists());
    assert!(plugin.root().join(REMOVE_PENDING_MARKER).exists());

    assert_eq!(
        Reconciler::new(&roots, runtime.clone())
            .reconcile("worker-a")
            .expect("restart should finish removal"),
        ReconcileOutcome::Removed
    );
    assert_eq!(runtime.stop_requests(), 2);
    assert!(!plugin.current().exists());
    assert!(!plugin.previous().exists());
    assert!(!plugin.root().join(REMOVE_PENDING_MARKER).exists());
}

#[test]
fn restart_after_every_removal_step_converges() {
    let count_root = TestRoot::new("count-removal");
    let count_roots = setup_removal(&count_root);
    let counter = Arc::new(AtomicUsize::new(0));
    Reconciler::with_step_observer(
        &count_roots,
        Runtime::default(),
        CountSteps(counter.clone()),
    )
    .reconcile("worker-a")
    .expect("baseline removal");
    let step_count = counter.load(Ordering::Relaxed);

    for fail_at in 1..=step_count {
        let root = TestRoot::new("crash-removal");
        let roots = setup_removal(&root);
        let result = Reconciler::with_step_observer(
            &roots,
            Runtime::default(),
            FailAfter {
                completed: 0,
                fail_at,
            },
        )
        .reconcile("worker-a");
        assert!(matches!(result, Err(LayoutError::InjectedFailure { .. })));
        let outcome = Reconciler::with_step_observer(&roots, Runtime::default(), NoopStepObserver)
            .reconcile("worker-a")
            .expect("restart should finish removal");
        assert!(matches!(
            outcome,
            ReconcileOutcome::Removed | ReconcileOutcome::Unchanged
        ));
        let plugin = roots.plugin("worker-a").expect("plugin path");
        assert!(!plugin.current().exists());
        assert!(!plugin.previous().exists());
        assert!(!plugin.root().join(REMOVE_PENDING_MARKER).exists());
    }
}
