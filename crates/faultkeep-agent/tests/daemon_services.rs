//! Production daemon configuration and lifecycle acceptance tests.

use faultkeep_agent::daemon::{
    AgentConfig, DaemonError, ReconcileWork, ShutdownToken, SyncerConfig, reconcile_syncer_once,
    run_service,
};
use faultkeep_agent::sync_handshake::{HandshakeStore, SyncPreparationStep};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::{
    fs,
    path::{Path, PathBuf},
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
    #[cfg(unix)]
    {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("temporary directory must be created");
    }
    #[cfg(not(unix))]
    fs::create_dir(&path).expect("temporary directory must be created");
    path
}

fn create_private_dir_all(path: &Path) {
    #[cfg(unix)]
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(path)
            .expect("private directory must be created");
    }
    #[cfg(not(unix))]
    fs::create_dir_all(path).expect("private directory must be created");
}

fn write_private_file(path: &Path, contents: &[u8]) {
    fs::write(path, contents).expect("fixture file must be written");
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o640))
        .expect("fixture file permissions must be set");
}

fn write_config(root: &Path, name: &str, body: &str) -> PathBuf {
    let path = root.join(name);
    write_private_file(&path, body.as_bytes());
    path
}

fn tar_archive(name: &str, data: &[u8]) -> Vec<u8> {
    let mut header = [0_u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    write_octal(&mut header[100..108], 0o644);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(
        &mut header[124..136],
        u64::try_from(data.len()).expect("fixture size"),
    );
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[148..156].fill(b' ');
    let checksum = header.iter().map(|byte| u64::from(*byte)).sum::<u64>();
    let encoded = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(encoded.as_bytes());
    let mut archive = header.to_vec();
    archive.extend_from_slice(data);
    let padding = (512 - data.len() % 512) % 512;
    archive.resize(archive.len() + padding + 1024, 0);
    archive
}

fn write_octal(field: &mut [u8], value: u64) {
    field.fill(0);
    let encoded = format!("{:0width$o}", value, width = field.len() - 1);
    field[..encoded.len()].copy_from_slice(encoded.as_bytes());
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

#[test]
fn synchronizer_publishes_verified_intent_and_rejects_tampering() {
    let root = temporary_directory("syncer");
    let artifacts = root.join("artifacts");
    let plugins = root.join("plugins");
    let handoff = root.join("handoff");
    let agent_progress = root.join("agent-progress");
    let release = artifacts.join("releases/release-a");
    let objects = artifacts.join("objects");
    create_private_dir_all(&artifacts.join("releases"));
    create_private_dir_all(&objects);
    create_private_dir_all(&handoff.join("objects"));
    create_private_dir_all(&plugins);
    create_private_dir_all(&agent_progress);
    let content = tar_archive("manifest.toml", b"placeholder");
    let digest = format!("{:x}", Sha256::digest(&content));
    write_private_file(&handoff.join("objects").join(&digest), &content);
    let issued = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("test clock must be valid")
        .as_secs();
    let desired = serde_json::json!({
        "schema_version": 1,
        "revision": 1,
        "issued_at_unix_seconds": issued,
        "maximum_age_seconds": 60,
        "plugins": [{
            "id": "worker-a",
            "release": "release-a",
            "artifact": { "locator": "https://objects.invalid/release-a" },
            "sha256": digest,
            "signature": null,
            "disabled": false
        }]
    });
    write_private_file(
        &handoff.join("desired-state.json"),
        &serde_json::to_vec(&desired).expect("desired state must encode"),
    );
    let config = SyncerConfig {
        schema_version: 1,
        artifact_root: artifacts.clone(),
        plugin_root: plugins.clone(),
        handoff_root: handoff.clone(),
        agent_progress_root: agent_progress.clone(),
        maximum_cache_bytes: 1024 * 1024,
        maximum_concurrency: 2,
        connect_timeout_seconds: 1,
        overall_timeout_seconds: 5,
    };
    reconcile_syncer_once(config.clone()).expect("verified content must reconcile");
    assert_eq!(
        fs::read(release.join("manifest.toml")).expect("staged manifest"),
        b"placeholder"
    );
    #[cfg(unix)]
    {
        fs::set_permissions(&release, fs::Permissions::from_mode(0o700))
            .expect("private legacy release root");
        fs::set_permissions(
            release.join("manifest.toml"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("private legacy release file");
        reconcile_syncer_once(config.clone()).expect("legacy release permissions must migrate");
        assert_eq!(
            fs::metadata(&release)
                .expect("release metadata")
                .permissions()
                .mode()
                & 0o050,
            0o050
        );
        assert_eq!(
            fs::metadata(release.join("manifest.toml"))
                .expect("manifest metadata")
                .permissions()
                .mode()
                & 0o040,
            0o040
        );
    }
    assert!(plugins.join("worker-a/activation.intent").is_file());
    let transaction = HandshakeStore::open(&plugins, &agent_progress, artifacts.join("releases"))
        .expect("handshake store")
        .activation_transaction("worker-a")
        .expect("valid transaction");
    assert_eq!(
        transaction.preparation.expect("preparation").step,
        SyncPreparationStep::Staged
    );
    assert!(transaction.intent.is_some());

    let bad_digest = "0".repeat(64);
    write_private_file(&handoff.join("objects").join(&bad_digest), b"tampered");
    let mut tampered = desired;
    tampered["revision"] = serde_json::json!(2);
    tampered["plugins"][0]["sha256"] = serde_json::json!(bad_digest);
    write_private_file(
        &handoff.join("desired-state.json"),
        &serde_json::to_vec(&tampered).expect("desired state must encode"),
    );
    assert!(matches!(
        reconcile_syncer_once(config),
        Err(DaemonError::DigestMismatch)
    ));
    fs::remove_dir_all(root).expect("temporary directory must be removed");
}
