//! Stage tests: daemon configuration and service-loop tests.
//!
//! Provisional; superseded by `daemon_services.rs` once the
//! synchronizer service exists.

use faultkeep_agent::daemon::{
    AgentConfig, DaemonError, ReconcileWork, ShutdownToken, SyncerConfig, run_service,
};
use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const AGENT_CONFIG: &str = include_str!("../../../packaging/config/agent.toml");
const SYNCER_CONFIG: &str = include_str!("../../../packaging/config/syncer.toml");

fn temporary_directory(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("test clock must be valid")
        .as_nanos();
    let path =
        std::env::temp_dir().join(format!("faultkeep-{name}-{}-{nonce}", std::process::id()));
    fs::create_dir(&path).expect("temporary directory must be created");
    path
}

fn write_config(root: &std::path::Path, name: &str, body: &str) -> PathBuf {
    let path = root.join(name);
    fs::write(&path, body).expect("configuration fixture must be written");
    path
}

#[test]
fn packaged_configurations_parse_strictly() {
    let root = temporary_directory("config");
    let agent_path = write_config(&root, "agent.toml", AGENT_CONFIG);
    let syncer_path = write_config(&root, "syncer.toml", SYNCER_CONFIG);

    let agent = AgentConfig::load(&agent_path).expect("packaged agent config must parse");
    let syncer = SyncerConfig::load(&syncer_path).expect("packaged syncer config must parse");
    assert_eq!(agent.maximum_plugins, 4_096);
    assert_eq!(agent.metrics_path, "/metrics");
    assert_eq!(
        agent.worker_listen,
        Some("0.0.0.0:7444".parse().expect("worker address"))
    );
    assert_eq!(agent.gateway_spki_sha256.len(), 1);
    assert!(
        agent
            .gateway_spki_sha256
            .iter()
            .all(|digest| digest.len() == 64)
    );
    assert_eq!(syncer.maximum_concurrency, 4);

    let unknown = write_config(
        &root,
        "unknown.toml",
        &format!("{AGENT_CONFIG}\nunknown = true\n"),
    );
    assert!(AgentConfig::load(&unknown).is_err());

    let unsafe_metrics = write_config(
        &root,
        "unsafe-metrics.toml",
        &AGENT_CONFIG.replace("metrics_path = \"/metrics\"", "metrics_path = \"/ready\""),
    );
    assert!(matches!(
        AgentConfig::load(&unsafe_metrics),
        Err(DaemonError::InvalidConfig)
    ));
    fs::remove_dir_all(root).expect("temporary directory must be removed");
}

#[test]
fn worker_listener_and_gateway_trust_are_an_atomic_policy() {
    let root = temporary_directory("worker-policy");
    let missing_trust = write_config(
        &root,
        "missing-trust.toml",
        &AGENT_CONFIG
            .lines()
            .filter(|line| !line.starts_with("gateway_spki_sha256"))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    assert!(matches!(
        AgentConfig::load(&missing_trust),
        Err(DaemonError::InvalidConfig)
    ));

    let unused_trust = write_config(
        &root,
        "unused-trust.toml",
        &AGENT_CONFIG
            .lines()
            .filter(|line| !line.starts_with("worker_listen"))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    assert!(matches!(
        AgentConfig::load(&unused_trust),
        Err(DaemonError::InvalidConfig)
    ));
    fs::remove_dir_all(root).expect("temporary directory must be removed");
}

struct StopsItself {
    shutdown: ShutdownToken,
    reconciles: Arc<AtomicUsize>,
    stopped: Arc<AtomicBool>,
}

impl ReconcileWork for StopsItself {
    fn reconcile(&mut self) -> Result<(), DaemonError> {
        self.reconciles.fetch_add(1, Ordering::AcqRel);
        self.shutdown.request();
        Ok(())
    }

    fn shutdown(&mut self, _deadline: Instant) {
        self.stopped.store(true, Ordering::Release);
    }
}

#[test]
fn cooperative_shutdown_runs_cleanup_once_work_stops() {
    let shutdown = ShutdownToken::default();
    let reconciles = Arc::new(AtomicUsize::new(0));
    let stopped = Arc::new(AtomicBool::new(false));
    let mut work = StopsItself {
        shutdown: shutdown.clone(),
        reconciles: Arc::clone(&reconciles),
        stopped: Arc::clone(&stopped),
    };
    run_service(&mut work, &shutdown, Duration::from_millis(1)).expect("service must stop cleanly");
    assert_eq!(reconciles.load(Ordering::Acquire), 1);
    assert!(stopped.load(Ordering::Acquire));
}

struct FatalWork {
    stopped: bool,
}

impl ReconcileWork for FatalWork {
    fn reconcile(&mut self) -> Result<(), DaemonError> {
        Err(DaemonError::InvalidConfig)
    }

    fn shutdown(&mut self, _deadline: Instant) {
        self.stopped = true;
    }
}

#[test]
fn fatal_failure_is_fail_closed_and_still_cleans_up() {
    let mut work = FatalWork { stopped: false };
    let result = run_service(
        &mut work,
        &ShutdownToken::default(),
        Duration::from_millis(1),
    );
    assert!(matches!(result, Err(DaemonError::InvalidConfig)));
    assert!(work.stopped);
}
