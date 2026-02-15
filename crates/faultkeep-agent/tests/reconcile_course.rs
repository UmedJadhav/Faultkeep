//! stage-stage runtime decisions for disabled and removed records.
use faultkeep_agent::layout::{
    DISABLED_MARKER, LayoutRoots, REMOVE_PENDING_MARKER, ReconcileOutcome, Reconciler,
    RuntimeState, UPDATE_PENDING_MARKER,
};
use std::{
    fs, io,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(1);
struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "faultkeep-reconcile-stage-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).expect("owned root");
        Self(path)
    }
    fn roots(&self) -> LayoutRoots {
        LayoutRoots::new(
            self.0.join("config"),
            self.0.join("plugins"),
            self.0.join("releases"),
            self.0.join("runtime"),
            None,
        )
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("owned cleanup");
    }
}
#[derive(Default)]
struct Runtime {
    alive: bool,
    stops: usize,
    exit_after: usize,
    ready: bool,
}
impl RuntimeState for Runtime {
    fn is_ready(&mut self, _: &str, _: &str) -> io::Result<bool> {
        Ok(self.ready)
    }
    fn is_alive(&mut self, _: &str) -> io::Result<bool> {
        Ok(self.alive)
    }
    fn request_stop(&mut self, _: &str) -> io::Result<()> {
        self.stops += 1;
        if self.stops >= self.exit_after {
            self.alive = false;
        }
        Ok(())
    }
}
#[test]
fn disabled_marker_waits_for_a_later_exit_observation_and_preserves_requests() {
    let root = Root::new();
    let roots = root.roots();
    roots.initialize().expect("roots");
    let plugin = roots.plugin("worker-a").expect("plugin");
    fs::create_dir(plugin.root()).expect("record");
    fs::write(plugin.root().join(DISABLED_MARKER), []).expect("disabled");
    fs::write(plugin.root().join(UPDATE_PENDING_MARKER), "pending").expect("update");
    let mut reconciler = Reconciler::new(
        &roots,
        Runtime {
            alive: true,
            stops: 0,
            exit_after: 1,
            ready: false,
        },
    );
    assert_eq!(
        reconciler.reconcile("worker-a").expect("stop"),
        ReconcileOutcome::StopPending
    );
    assert_eq!(
        reconciler.reconcile("worker-a").expect("observe"),
        ReconcileOutcome::Disabled
    );
    assert!(plugin.root().join(DISABLED_MARKER).exists());
    assert!(plugin.root().join(UPDATE_PENDING_MARKER).exists());
}
#[test]
fn removal_has_precedence_and_keeps_state_until_exit_then_is_idempotent() {
    let root = Root::new();
    let roots = root.roots();
    roots.initialize().expect("roots");
    let plugin = roots.plugin("worker-a").expect("plugin");
    fs::create_dir(plugin.root()).expect("record");
    for name in [
        "current",
        "previous",
        ".switching",
        UPDATE_PENDING_MARKER,
        REMOVE_PENDING_MARKER,
        DISABLED_MARKER,
    ] {
        fs::write(plugin.root().join(name), "pending").expect("file");
    }
    let mut reconciler = Reconciler::new(
        &roots,
        Runtime {
            alive: true,
            stops: 0,
            exit_after: 2,
            ready: false,
        },
    );
    assert_eq!(
        reconciler.reconcile("worker-a").expect("wait"),
        ReconcileOutcome::StopPending
    );
    assert!(plugin.current().exists());
    assert!(plugin.root().join(REMOVE_PENDING_MARKER).exists());
    assert_eq!(
        reconciler.reconcile("worker-a").expect("remove"),
        ReconcileOutcome::Removed
    );
    assert!(!plugin.current().exists());
    assert!(!plugin.previous().exists());
    assert!(!plugin.root().join(REMOVE_PENDING_MARKER).exists());
    assert_eq!(
        reconciler.reconcile("worker-a").expect("repeat"),
        ReconcileOutcome::Disabled
    );
    assert_eq!(reconciler.into_runtime().stops, 2);
}
#[test]
fn updates_publish_or_rollback_based_on_exact_release_readiness() {
    for ready in [true, false] {
        let root = Root::new();
        let roots = root.roots();
        roots.initialize().expect("roots");
        let old = "1".repeat(64);
        let new = "2".repeat(64);
        fs::create_dir(roots.release(&new).expect("release")).expect("release directory");
        let plugin = roots.plugin("worker-a").expect("plugin");
        fs::create_dir(plugin.root()).expect("record");
        fs::write(plugin.current(), &old).expect("current");
        fs::write(plugin.root().join(UPDATE_PENDING_MARKER), &new).expect("intent");
        let mut reconciler = Reconciler::new(
            &roots,
            Runtime {
                ready,
                ..Runtime::default()
            },
        );
        let expected = if ready {
            ReconcileOutcome::Updated {
                release: new.clone(),
            }
        } else {
            ReconcileOutcome::RolledBack {
                release: Some(old.clone()),
            }
        };
        assert_eq!(reconciler.reconcile("worker-a").expect("update"), expected);
        assert_eq!(
            fs::read_to_string(plugin.current())
                .expect("current")
                .trim(),
            if ready { &new } else { &old }
        );
        assert_eq!(
            fs::read_to_string(plugin.previous())
                .expect("previous")
                .trim(),
            old
        );
        assert!(!plugin.root().join(UPDATE_PENDING_MARKER).exists());
        assert!(!plugin.root().join(".switching").exists());
        assert_eq!(
            reconciler.reconcile("worker-a").expect("repeat"),
            ReconcileOutcome::Unchanged
        );
    }
}
#[test]
fn unhealthy_initial_install_removes_current_without_inventing_previous() {
    let root = Root::new();
    let roots = root.roots();
    roots.initialize().expect("roots");
    let new = "2".repeat(64);
    fs::create_dir(roots.release(&new).expect("release")).expect("directory");
    let plugin = roots.plugin("worker-a").expect("plugin");
    fs::create_dir(plugin.root()).expect("record");
    fs::write(plugin.root().join(UPDATE_PENDING_MARKER), new).expect("intent");
    assert_eq!(
        Reconciler::new(&roots, Runtime::default())
            .reconcile("worker-a")
            .expect("rollback"),
        ReconcileOutcome::RolledBack { release: None }
    );
    assert!(!plugin.current().exists());
    assert!(!plugin.previous().exists());
}
