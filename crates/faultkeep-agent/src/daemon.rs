//! Bounded production service loops for artifact synchronization and node execution.

#[cfg(any(test, target_os = "linux"))]
use crate::resources::ResourceIsolator;
use crate::resources::ScopeName;
use crate::{
    admission::{AdmissionRegistry, Generation, LaunchExpectation, ProcessIdentity},
    artifact_download::{
        ArchiveError, ArchivePolicy, TarArchiveBackend, publish_staging, stage_archive,
    },
    artifact_store::{DesiredStateDocument, ReleaseId, Sha256Digest, SyncLock},
    controller_client::{
        AssignmentState, AssignmentStatus, ControllerError, ControllerIdentity, ControllerSession,
        MtlsControllerTransport, NodeCapacity,
    },
    manifest::{
        EnvironmentValue, HealthPolicy, IpcPolicy, ProcessIntegration, ValidatedManifest,
        parse_toml,
    },
    plugin_supervisor::MonotonicTime,
    process::{ChildIdentity, ExitMonitor, SpawnSpec, TerminationHandle},
    production_lifecycle::{ProductionLifecycle, RestartDecision},
    sync_handshake::{
        AgentActivationStep, HandshakeAction, HandshakeStore, MutableDataPolicy,
        SyncPreparationStep,
    },
    telemetry::{
        HealthStatus, PluginObservation, PluginState, ProductionObservation, ProductionTelemetry,
    },
    worker_runtime::{
        AuthenticatedSdkStream, GatewayAllowList, GenerationSecretFile, SdkRegistrationListener,
        WorkerInvocationRegistry, WorkerListener, WorkerListenerConfig,
    },
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    flag,
};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(target_os = "linux")]
use std::{
    future::Future,
    task::{Context, Poll, Wake, Waker},
};

const CONFIG_LIMIT: u64 = 64 * 1024;
const DESIRED_STATE_LIMIT: u64 = 4 * 1024 * 1024;
const MANIFEST_LIMIT: u64 = 1024 * 1024;
const RECONCILE_INTERVAL: Duration = Duration::from_secs(2);
const MAXIMUM_BACKOFF: Duration = Duration::from_secs(30);
const PROGRESS_TIMEOUT: Duration = Duration::from_secs(15);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const MAXIMUM_SHUTDOWN_PARALLELISM: NonZeroUsize =
    NonZeroUsize::new(16).expect("shutdown parallelism is non-zero");
const MAXIMUM_RELEASE_ENTRIES: usize = 16_384;
const MAXIMUM_PLUGIN_RECORDS: usize = 4_096;
const MAXIMUM_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
static NEXT_TEMPORARY_FILE: AtomicU64 = AtomicU64::new(1);

/// Strict configuration accepted by the node service.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Configuration schema.
    pub schema_version: u32,
    /// Authenticated controller endpoint.
    pub controller: String,
    /// Durable state root shared with the synchronizer.
    pub state_root: PathBuf,
    /// Ephemeral runtime root.
    pub runtime_root: PathBuf,
    /// Loopback HTTP health address.
    pub health_listen: SocketAddr,
    /// Prometheus text export path on the loopback health listener.
    #[serde(default = "default_metrics_path")]
    pub metrics_path: String,
    /// Maximum discovered plugin records.
    pub maximum_plugins: usize,
    /// Exact gateway leaf-SPKI SHA-256 identities allowed to invoke workloads.
    #[serde(default)]
    pub gateway_spki_sha256: BTreeSet<String>,
    /// Explicit server-side worker invocation bind address.
    #[serde(default)]
    pub worker_listen: Option<SocketAddr>,
    /// Authenticated node identity supplied by direct invocation.
    #[serde(skip)]
    pub node_identity: Option<NodeIdentity>,
}

/// Direct-invocation node identity and mutually authenticated transport material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeIdentity {
    /// Stable node identifier presented to the controller.
    pub node_id: String,
    /// Routable worker address published to authenticated routers.
    pub advertise_address: IpAddr,
    /// Trusted certificate authority bundle.
    pub tls_ca: PathBuf,
    /// Node certificate.
    pub tls_certificate: PathBuf,
    /// Node private key.
    pub tls_private_key: PathBuf,
}

impl AgentConfig {
    /// Loads a bounded, regular, non-writable-by-peers TOML file.
    pub fn load(path: &Path) -> Result<Self, DaemonError> {
        if !path.is_absolute() {
            return Err(DaemonError::InvalidConfig);
        }
        let bytes = read_bounded_secure(path, CONFIG_LIMIT, "configuration")?;
        let config: Self = toml::from_slice(&bytes).map_err(|_| DaemonError::InvalidConfig)?;
        config.validate()?;
        Ok(config)
    }

    /// Validates security and cardinality invariants without touching disk.
    pub fn validate(&self) -> Result<(), DaemonError> {
        let worker_enabled = self.worker_listen.is_some();
        if self.schema_version != 1
            || self.maximum_plugins == 0
            || self.maximum_plugins > 4_096
            || !self.state_root.is_absolute()
            || !self.runtime_root.is_absolute()
            || self.state_root == self.runtime_root
            || !self.health_listen.ip().is_loopback()
            || !valid_metrics_path(&self.metrics_path)
            || !valid_https_endpoint(&self.controller)
            || self.gateway_spki_sha256.len() > 64
            || self.gateway_spki_sha256.iter().any(|digest| {
                digest.len() != 64
                    || !digest
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
            })
            || self
                .worker_listen
                .is_some_and(|address| address.port() == 0)
            || worker_enabled != !self.gateway_spki_sha256.is_empty()
        {
            return Err(DaemonError::InvalidConfig);
        }
        if let Some(identity) = &self.node_identity {
            identity.validate()?;
        }
        Ok(())
    }

    fn validate_runtime(&self) -> Result<(), DaemonError> {
        self.validate()?;
        if self.node_identity.is_none() {
            return Err(DaemonError::InvalidIdentity);
        }
        Ok(())
    }

    /// Constructs the strict direct-invocation configuration used by a VM lab.
    pub fn direct(controller: String, identity: NodeIdentity) -> Result<Self, DaemonError> {
        let config = Self {
            schema_version: 1,
            controller,
            state_root: PathBuf::from("/var/lib/faultkeep"),
            runtime_root: PathBuf::from("/var/lib/faultkeep/runtime"),
            health_listen: SocketAddr::from(([127, 0, 0, 1], 7081)),
            metrics_path: default_metrics_path(),
            maximum_plugins: 4_096,
            gateway_spki_sha256: BTreeSet::new(),
            worker_listen: None,
            node_identity: Some(identity),
        };
        config.validate()?;
        Ok(config)
    }
}

fn default_metrics_path() -> String {
    "/metrics".to_owned()
}

fn valid_metrics_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 63
        && !matches!(path, "/live" | "/ready")
        && path.bytes().skip(1).all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'/' | b'_')
        })
}

impl NodeIdentity {
    fn validate(&self) -> Result<(), DaemonError> {
        if self.node_id.is_empty()
            || self.node_id.len() > 128
            || !self
                .node_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(DaemonError::InvalidIdentity);
        }
        if self.advertise_address.is_unspecified()
            || self.advertise_address.is_loopback()
            || self.advertise_address.is_multicast()
            || matches!(self.advertise_address, IpAddr::V4(value) if value.is_broadcast())
        {
            return Err(DaemonError::InvalidIdentity);
        }
        validate_credential(&self.tls_ca, false)?;
        validate_credential(&self.tls_certificate, false)?;
        validate_credential(&self.tls_private_key, true)
    }
}

/// Strict configuration accepted by the artifact synchronization service.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SyncerConfig {
    /// Configuration schema.
    pub schema_version: u32,
    /// Content-addressed artifact root.
    pub artifact_root: PathBuf,
    /// Durable per-plugin intent root.
    pub plugin_root: PathBuf,
    /// Agent-owned, read-only handoff for verified artifacts and desired state.
    pub handoff_root: PathBuf,
    /// Agent-owned, read-only activation progress observed by the synchronizer.
    pub agent_progress_root: PathBuf,
    /// Maximum total regular-file bytes below the artifact root.
    pub maximum_cache_bytes: u64,
    /// Maximum bounded work batch.
    pub maximum_concurrency: usize,
    /// Connection establishment budget reserved for download adapters.
    pub connect_timeout_seconds: u64,
    /// Whole reconciliation deadline.
    pub overall_timeout_seconds: u64,
}

impl SyncerConfig {
    /// Loads a bounded, regular, non-writable-by-peers TOML file.
    pub fn load(path: &Path) -> Result<Self, DaemonError> {
        if !path.is_absolute() {
            return Err(DaemonError::InvalidConfig);
        }
        let bytes = read_bounded_secure(path, CONFIG_LIMIT, "configuration")?;
        let config: Self = toml::from_slice(&bytes).map_err(|_| DaemonError::InvalidConfig)?;
        config.validate()?;
        Ok(config)
    }

    /// Validates security, timeout, and cardinality invariants.
    pub fn validate(&self) -> Result<(), DaemonError> {
        if self.schema_version != 1
            || !self.artifact_root.is_absolute()
            || !self.plugin_root.is_absolute()
            || !self.handoff_root.is_absolute()
            || !self.agent_progress_root.is_absolute()
            || paths_overlap(&self.artifact_root, &self.plugin_root)
            || paths_overlap(&self.artifact_root, &self.handoff_root)
            || paths_overlap(&self.plugin_root, &self.handoff_root)
            || paths_overlap(&self.artifact_root, &self.agent_progress_root)
            || paths_overlap(&self.plugin_root, &self.agent_progress_root)
            || paths_overlap(&self.handoff_root, &self.agent_progress_root)
            || self.maximum_cache_bytes == 0
            || self.maximum_concurrency == 0
            || self.maximum_concurrency > 64
            || self.connect_timeout_seconds == 0
            || self.overall_timeout_seconds == 0
            || self.connect_timeout_seconds > self.overall_timeout_seconds
            || self.overall_timeout_seconds > 3_600
        {
            return Err(DaemonError::InvalidConfig);
        }
        Ok(())
    }
}

/// Cloneable, signal-compatible cooperative shutdown token.
#[derive(Clone, Debug, Default)]
pub struct ShutdownToken(Arc<AtomicBool>);

impl ShutdownToken {
    /// Requests shutdown. Repeated calls are harmless.
    pub fn request(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Returns whether shutdown has been requested.
    #[must_use]
    pub fn requested(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    /// Registers termination and interrupt signals against this token.
    pub fn install_signals(&self) -> Result<(), DaemonError> {
        flag::register(SIGTERM, Arc::clone(&self.0)).map_err(DaemonError::Io)?;
        flag::register(SIGINT, Arc::clone(&self.0)).map_err(DaemonError::Io)?;
        Ok(())
    }

    fn wait(&self, duration: Duration) {
        let deadline = Instant::now() + duration;
        while !self.requested() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25).min(duration));
        }
    }
}

/// A bounded unit of daemon reconciliation, injectable for lifecycle tests.
pub trait ReconcileWork {
    /// Performs one idempotent reconciliation pass.
    fn reconcile(&mut self) -> Result<(), DaemonError>;

    /// Records a failed reconciliation before retry policy is applied.
    fn reconciliation_failed(&mut self) {}

    /// Performs bounded shutdown after admission closes.
    fn shutdown(&mut self, _deadline: Instant) {}
}

/// Runs an idempotent work loop with capped exponential retry delay.
pub fn run_service<W: ReconcileWork>(
    work: &mut W,
    shutdown: &ShutdownToken,
    interval: Duration,
) -> Result<(), DaemonError> {
    if interval.is_zero() {
        return Err(DaemonError::InvalidConfig);
    }
    let mut backoff = interval;
    while !shutdown.requested() {
        match work.reconcile() {
            Ok(()) => backoff = interval,
            Err(error) if error.retryable() => {
                work.reconciliation_failed();
                eprintln!("faultkeep service retry: {error}");
                backoff = backoff.saturating_mul(2).min(MAXIMUM_BACKOFF);
            }
            Err(error) => {
                work.reconciliation_failed();
                work.shutdown(Instant::now() + SHUTDOWN_TIMEOUT);
                return Err(error);
            }
        }
        shutdown.wait(backoff);
    }
    work.shutdown(Instant::now() + SHUTDOWN_TIMEOUT);
    Ok(())
}

/// Runs the production node service until cooperative shutdown.
pub fn run_agent(config: AgentConfig, shutdown: ShutdownToken) -> Result<(), DaemonError> {
    config.validate_runtime()?;
    prepare_owned_directory(&config.state_root)?;
    prepare_owned_directory(&config.runtime_root)?;
    let telemetry = ProductionTelemetry::new(config.maximum_plugins, PROGRESS_TIMEOUT)
        .map_err(|_| DaemonError::InvalidConfig)?;
    let health_thread = HealthServer::start(
        config.health_listen,
        config.metrics_path.clone(),
        telemetry.clone(),
        shutdown.clone(),
    )?;
    telemetry.set_listener_usable(true);
    let mut service = AgentService::open(config, telemetry)?;
    let result = run_service(&mut service, &shutdown, RECONCILE_INTERVAL);
    shutdown.request();
    health_thread
        .join()
        .map_err(|_| DaemonError::WorkerPanicked)??;
    result
}

/// Runs the production artifact synchronization service until cooperative shutdown.
pub fn run_syncer(config: SyncerConfig, shutdown: ShutdownToken) -> Result<(), DaemonError> {
    config.validate()?;
    prepare_owned_directory(&config.artifact_root)?;
    prepare_owned_directory(&config.plugin_root)?;
    let mut service = SyncerService::open(config)?;
    run_service(&mut service, &shutdown, RECONCILE_INTERVAL)
}

/// Executes exactly one production synchronization pass.
///
/// This entry point is intended for service probes and deterministic acceptance
/// tests; it acquires the same exclusive lock and applies the same bounds as the daemon.
pub fn reconcile_syncer_once(config: SyncerConfig) -> Result<(), DaemonError> {
    config.validate()?;
    prepare_owned_directory(&config.artifact_root)?;
    prepare_owned_directory(&config.plugin_root)?;
    let mut service = SyncerService::open(config)?;
    service.reconcile()
}

struct HealthServer;

impl HealthServer {
    fn start(
        address: SocketAddr,
        metrics_path: String,
        telemetry: ProductionTelemetry,
        shutdown: ShutdownToken,
    ) -> Result<thread::JoinHandle<Result<(), DaemonError>>, DaemonError> {
        let listener = TcpListener::bind(address).map_err(DaemonError::Io)?;
        listener.set_nonblocking(true).map_err(DaemonError::Io)?;
        Ok(thread::spawn(move || {
            while !shutdown.requested() {
                for _ in 0..32 {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            serve_health(stream, &metrics_path, &telemetry)?;
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                        Err(error) => return Err(DaemonError::Io(error)),
                    }
                }
                shutdown.wait(Duration::from_millis(50));
            }
            Ok(())
        }))
    }
}

fn serve_health(
    mut stream: TcpStream,
    metrics_path: &str,
    telemetry: &ProductionTelemetry,
) -> Result<(), DaemonError> {
    stream
        .set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(DaemonError::Io)?;
    stream
        .set_write_timeout(Some(Duration::from_millis(250)))
        .map_err(DaemonError::Io)?;
    let mut request = [0_u8; 1024];
    let size = stream.read(&mut request).map_err(DaemonError::Io)?;
    let line = request[..size]
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let status = telemetry.health(Instant::now());
    let metrics_request = line
        .strip_prefix(b"GET ")
        .and_then(|line| line.strip_suffix(b" HTTP/1.1\r"))
        .is_some_and(|path| path == metrics_path.as_bytes());
    let (ok, content_type, body) = if line.starts_with(b"GET /live ") {
        let live = status != HealthStatus::NotLive;
        (
            live,
            "text/plain",
            if live {
                "live\n".to_owned()
            } else {
                "stalled\n".to_owned()
            },
        )
    } else if line.starts_with(b"GET /ready ") {
        let ready = matches!(status, HealthStatus::Ready | HealthStatus::Degraded);
        let body = match status {
            HealthStatus::Ready => "ready\n",
            HealthStatus::Degraded => "degraded\n",
            HealthStatus::NotLive | HealthStatus::NotReady => "not-ready\n",
        };
        (ready, "text/plain", body.to_owned())
    } else if metrics_request {
        match telemetry.render_prometheus() {
            Ok(metrics) => (true, "text/plain; version=0.0.4", metrics),
            Err(_) => (false, "text/plain", "telemetry-unavailable\n".to_owned()),
        }
    } else {
        (false, "text/plain", "not-found\n".to_owned())
    };
    let status = if ok {
        "200 OK"
    } else {
        "503 Service Unavailable"
    };
    write!(stream, "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).map_err(DaemonError::Io)
}

struct ActiveProcess {
    release: ReleaseId,
    generation: Generation,
    exit: ExitMonitor,
    termination: TerminationHandle,
    sdk_stream: Option<Arc<AuthenticatedSdkStream>>,
    secret_file: Option<GenerationSecretFile>,
    runtime_directory: Option<PathBuf>,
    health_policy: HealthPolicy,
    lifecycle: ProductionLifecycle,
}

struct PendingRestart {
    release: ReleaseId,
    generation: Generation,
    lifecycle: ProductionLifecycle,
}

struct AgentService {
    config: AgentConfig,
    handshake: HandshakeStore,
    telemetry: ProductionTelemetry,
    active: HashMap<String, ActiveProcess>,
    pending_restarts: HashMap<String, PendingRestart>,
    controller: Option<ControllerSession<MtlsControllerTransport>>,
    invocation_registry: Arc<WorkerInvocationRegistry>,
    worker_listener: Option<WorkerListener>,
}

impl AgentService {
    fn open(config: AgentConfig, telemetry: ProductionTelemetry) -> Result<Self, DaemonError> {
        let plugins = config.state_root.join("plugins");
        let agent_progress = config.state_root.join("agent-progress");
        let releases = config.state_root.join("artifacts/releases");
        validate_shared_directory(&plugins)?;
        validate_shared_directory(&releases)?;
        prepare_owned_directory(&agent_progress)?;
        let handshake = HandshakeStore::open(&plugins, &agent_progress, releases)
            .map_err(|_| DaemonError::DurableState)?;
        validate_startup_handshakes(&handshake, &plugins, config.maximum_plugins)?;
        reconcile_startup_scopes(&BTreeSet::new())?;
        let controller = config
            .node_identity
            .as_ref()
            .map(|identity| {
                let controller_identity = ControllerIdentity {
                    node_id: identity.node_id.clone(),
                    boot_id: host_boot_id()?,
                    agent_incarnation: agent_incarnation()?,
                    advertise_address: identity.advertise_address,
                    tls_ca: identity.tls_ca.clone(),
                    tls_certificate: identity.tls_certificate.clone(),
                    tls_private_key: identity.tls_private_key.clone(),
                    artifact_trust_root: PathBuf::from("/etc/faultkeep/artifact-trust"),
                };
                let transport =
                    MtlsControllerTransport::new(&config.controller, &controller_identity)
                        .map_err(DaemonError::Controller)?;
                ControllerSession::new(
                    transport,
                    controller_identity,
                    host_capacity()?,
                    config.state_root.join("agent/assignments.json"),
                )
                .map_err(DaemonError::Controller)
            })
            .transpose()?;
        let invocation_registry = Arc::new(WorkerInvocationRegistry::new());
        let worker_listener = if let Some(bind) = config.worker_listen {
            let identity = config
                .node_identity
                .as_ref()
                .ok_or(DaemonError::InvalidConfig)?;
            let allowed_gateways = GatewayAllowList::new(config.gateway_spki_sha256.clone())
                .map_err(|_| DaemonError::InvalidConfig)?;
            let handler: Arc<dyn crate::worker_runtime::GatewayFrameHandler> =
                invocation_registry.clone();
            Some(
                WorkerListener::start(
                    WorkerListenerConfig {
                        bind,
                        tls_ca: identity.tls_ca.clone(),
                        tls_certificate: identity.tls_certificate.clone(),
                        tls_private_key: identity.tls_private_key.clone(),
                        allowed_gateways,
                        maximum_connections: 1,
                        io_timeout: Duration::from_secs(5),
                    },
                    handler,
                )
                .map_err(|_| DaemonError::ProcessStart)?,
            )
        } else {
            None
        };
        Ok(Self {
            config,
            handshake,
            telemetry,
            active: HashMap::new(),
            pending_restarts: HashMap::new(),
            controller,
            invocation_registry,
            worker_listener,
        })
    }

    fn plugin_ids(&self) -> Result<Vec<String>, DaemonError> {
        plugin_ids_at(
            &self.config.state_root.join("plugins"),
            self.config.maximum_plugins,
        )
    }
}

fn plugin_ids_at(root: &Path, maximum_plugins: usize) -> Result<Vec<String>, DaemonError> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(root).map_err(DaemonError::Io)? {
        let entry = entry.map_err(DaemonError::Io)?;
        if !entry.file_type().map_err(DaemonError::Io)?.is_dir() {
            return Err(DaemonError::UnsafeFilesystem);
        }
        let id = entry
            .file_name()
            .into_string()
            .map_err(|_| DaemonError::UnsafeFilesystem)?;
        ids.push(id);
        if ids.len() > maximum_plugins {
            return Err(DaemonError::CapacityExceeded);
        }
    }
    ids.sort();
    Ok(ids)
}

impl AgentService {
    fn activate(
        &mut self,
        plugin: &str,
        release: ReleaseId,
        generation: Generation,
    ) -> Result<(), DaemonError> {
        if let Some(active) = self.active.get_mut(plugin)
            && active.release == release
            && active.generation == generation
            && active.exit.try_wait().is_none()
        {
            let healthy = declared_health(active);
            active.lifecycle.health(monotonic_now(), healthy);
            if active.lifecycle.ready() {
                self.handshake
                    .agent_record_activation_step(
                        plugin,
                        &release,
                        generation,
                        AgentActivationStep::Ready,
                    )
                    .map_err(|_| DaemonError::DurableState)?;
                self.handshake
                    .agent_mark_ready(plugin, &release, generation)
                    .map_err(|_| DaemonError::DurableState)?;
                self.handshake
                    .agent_record_activation_step(
                        plugin,
                        &release,
                        generation,
                        AgentActivationStep::Published,
                    )
                    .map_err(|_| DaemonError::DurableState)?;
                self.handshake
                    .agent_record_activation_step(
                        plugin,
                        &release,
                        generation,
                        AgentActivationStep::Retired,
                    )
                    .map_err(|_| DaemonError::DurableState)?;
                return Ok(());
            }
        }
        let retry_lifecycle =
            if self.pending_restarts.get(plugin).is_some_and(|pending| {
                pending.release != release || pending.generation != generation
            }) {
                self.pending_restarts.remove(plugin);
                None
            } else if let Some(pending) = self.pending_restarts.get_mut(plugin) {
                match pending.lifecycle.poll(monotonic_now()) {
                    RestartDecision::Start => self
                        .pending_restarts
                        .remove(plugin)
                        .map(|pending| pending.lifecycle),
                    RestartDecision::Waiting | RestartDecision::Disabled => return Ok(()),
                }
            } else {
                None
            };
        let root = self
            .handshake
            .immutable_releases_root()
            .join(release.as_str());
        validate_release_tree(&root)?;
        let manifest_bytes =
            read_bounded_secure(&root.join("manifest.toml"), MANIFEST_LIMIT, "manifest")?;
        let manifest_text =
            std::str::from_utf8(&manifest_bytes).map_err(|_| DaemonError::InvalidManifest)?;
        let raw = parse_toml(manifest_text).map_err(|_| DaemonError::InvalidManifest)?;
        let manifest =
            ValidatedManifest::validate(raw, &root).map_err(|_| DaemonError::InvalidManifest)?;
        if !manifest_is_compatible_with_placement(&manifest, plugin) {
            return Err(DaemonError::UnsupportedManifest);
        }
        let health_policy = manifest.health.clone();
        let registration_timeout = match &health_policy {
            HealthPolicy::Sdk { timeout } => *timeout,
            _ => Duration::from_secs(10),
        };
        let mut lifecycle = match retry_lifecycle {
            Some(lifecycle) => lifecycle,
            None => ProductionLifecycle::start(
                &manifest.integration,
                &health_policy,
                manifest.restart,
                monotonic_now(),
            )
            .map_err(|_| DaemonError::InvalidManifest)?,
        };
        let sdk = match (&manifest.integration, &manifest.ipc) {
            (ProcessIntegration::ExecOnly, IpcPolicy::Disabled) => None,
            (
                ProcessIntegration::FaultkeepSdk { .. },
                IpcPolicy::AuthenticatedUds {
                    socket,
                    auth_secret,
                },
            ) => {
                if self.worker_listener.is_none() {
                    return Err(DaemonError::UnsupportedManifest);
                }
                let controller = self
                    .controller
                    .as_ref()
                    .ok_or(DaemonError::SecretProviderUnavailable)?;
                let secret = controller
                    .resolve_generation_secret(plugin, auth_secret.expose_to_resolver())
                    .map_err(DaemonError::Controller)?;
                let socket_name = socket.to_str().ok_or(DaemonError::InvalidManifest)?;
                let runtime_directory = self
                    .config
                    .runtime_root
                    .join(format!("{plugin}-{}", generation.get()));
                let listener = SdkRegistrationListener::bind(
                    runtime_directory.clone(),
                    socket_name,
                    manifest.identity.uid,
                    manifest.identity.gid,
                )
                .map_err(|_| DaemonError::ProcessStart)?;
                let secret_file = GenerationSecretFile::create(
                    &runtime_directory,
                    "generation.secret",
                    &secret,
                    manifest.identity.uid,
                    manifest.identity.gid,
                )
                .map_err(|_| DaemonError::SecretProviderUnavailable)?;
                Some((secret, listener, secret_file, runtime_directory))
            }
            _ => return Err(DaemonError::UnsupportedManifest),
        };
        let identity = ChildIdentity::new(manifest.identity.uid, manifest.identity.gid)
            .map_err(|_| DaemonError::InvalidIdentity)?;
        let mut spec = SpawnSpec::new(manifest.executable.as_path());
        spec.arguments = manifest.arguments;
        spec.current_dir = Some(PathBuf::from("."));
        spec.clear_environment = true;
        spec.identity = Some(identity);
        spec.environment = manifest
            .environment
            .into_iter()
            .map(|(name, value)| match value {
                EnvironmentValue::Literal(value) => Ok((name, value)),
                EnvironmentValue::Secret(_) => Err(DaemonError::SecretProviderUnavailable),
            })
            .collect::<Result<Vec<_>, _>>()?;
        if let Some((_, listener, secret_file, _)) = &sdk {
            spec.environment.push((
                "FAULTKEEP_SDK_SOCKET".into(),
                listener.path().as_os_str().to_owned(),
            ));
            spec.environment.push((
                "FAULTKEEP_SDK_SECRET_FILE".into(),
                secret_file.path().as_os_str().to_owned(),
            ));
            spec.environment.push((
                "FAULTKEEP_SDK_GENERATION".into(),
                generation.get().to_string().into(),
            ));
        }
        let spawned = match spawn_production(
            &root,
            plugin,
            generation,
            manifest.identity.supplementary_groups,
            manifest.resources,
            spec,
        ) {
            Ok(spawned) => spawned,
            Err(error) => {
                lifecycle.spawn_failed(monotonic_now());
                if !self.active.contains_key(plugin) {
                    self.pending_restarts.insert(
                        plugin.to_owned(),
                        PendingRestart {
                            release,
                            generation,
                            lifecycle,
                        },
                    );
                }
                return Err(error);
            }
        };
        if spawned.exit.try_wait().is_some() {
            lifecycle.spawn_failed(monotonic_now());
            if !self.active.contains_key(plugin) {
                self.pending_restarts.insert(
                    plugin.to_owned(),
                    PendingRestart {
                        release,
                        generation,
                        lifecycle,
                    },
                );
            }
            return Err(DaemonError::ProcessStart);
        }
        if self
            .handshake
            .agent_record_activation_step(
                plugin,
                &release,
                generation,
                AgentActivationStep::Launched,
            )
            .is_err()
        {
            let _ = spawned
                .termination
                .terminate(Instant::now() + SHUTDOWN_TIMEOUT);
            return Err(DaemonError::DurableState);
        }
        lifecycle.spawned(monotonic_now());
        let sdk_result = if let Some((secret, listener, secret_file, runtime_directory)) = sdk {
            (|| {
                let registry = AdmissionRegistry::new();
                let process = ProcessIdentity::new(
                    spawned.pid.get(),
                    NEXT_TEMPORARY_FILE.fetch_add(1, Ordering::Relaxed),
                )
                .ok_or(DaemonError::ProcessStart)?;
                registry
                    .install(LaunchExpectation {
                        plugin: manifest.id.clone(),
                        generation,
                        process,
                        uid: manifest.identity.uid,
                        gid: manifest.identity.gid,
                        expires_at: Instant::now() + registration_timeout,
                    })
                    .map_err(|_| DaemonError::ProcessStart)?;
                let stream = listener
                    .admit_once(&registry, &secret, Instant::now() + registration_timeout)
                    .map_err(|_| DaemonError::ProcessStart)?;
                let stream = Arc::new(stream);
                Ok(Some((stream, secret, secret_file, runtime_directory)))
            })()
        } else {
            Ok(None)
        };
        let sdk = match sdk_result {
            Ok(active) => active,
            Err(error) => {
                let _ = spawned
                    .termination
                    .terminate(Instant::now() + SHUTDOWN_TIMEOUT);
                lifecycle.exited(monotonic_now());
                if !self.active.contains_key(plugin) {
                    self.pending_restarts.insert(
                        plugin.to_owned(),
                        PendingRestart {
                            release,
                            generation,
                            lifecycle,
                        },
                    );
                }
                return Err(error);
            }
        };
        if sdk.is_some() {
            lifecycle.authenticated(monotonic_now());
        }
        let healthy = match (&health_policy, &sdk) {
            (HealthPolicy::Process { .. }, None) => spawned.exit.try_wait().is_none(),
            (HealthPolicy::Sdk { timeout }, Some((stream, ..))) => {
                stream.probe_health(*timeout).is_ok() && spawned.exit.try_wait().is_none()
            }
            _ => false,
        };
        lifecycle.health(monotonic_now(), healthy);
        if !lifecycle.ready() {
            let _ = spawned
                .termination
                .terminate(Instant::now() + SHUTDOWN_TIMEOUT);
            lifecycle.exited(monotonic_now());
            if !self.active.contains_key(plugin) {
                self.pending_restarts.insert(
                    plugin.to_owned(),
                    PendingRestart {
                        release,
                        generation,
                        lifecycle,
                    },
                );
            }
            return Err(DaemonError::ProcessStart);
        }
        if self
            .handshake
            .agent_record_activation_step(plugin, &release, generation, AgentActivationStep::Ready)
            .is_err()
        {
            let _ = spawned
                .termination
                .terminate(Instant::now() + SHUTDOWN_TIMEOUT);
            return Err(DaemonError::DurableState);
        }
        let registration = if let Some((stream, secret, secret_file, runtime_directory)) = sdk {
            (|| {
                let fence = self
                    .controller
                    .as_ref()
                    .ok_or(DaemonError::SecretProviderUnavailable)?
                    .invocation_fence(plugin)
                    .map_err(DaemonError::Controller)?;
                let staged = self
                    .invocation_registry
                    .stage(fence, secret, Arc::clone(&stream))
                    .map_err(|_| DaemonError::ProcessStart)?;
                Ok((
                    Some(stream),
                    Some(secret_file),
                    Some(runtime_directory),
                    Some(staged),
                ))
            })()
        } else {
            Ok((None, None, None, None))
        };
        let (sdk_stream, secret_file, runtime_directory, staged_registration) = match registration {
            Ok(registration) => registration,
            Err(error) => {
                let _ = spawned
                    .termination
                    .terminate(Instant::now() + SHUTDOWN_TIMEOUT);
                return Err(error);
            }
        };
        if self
            .handshake
            .agent_mark_ready(plugin, &release, generation)
            .is_err()
        {
            let _ = spawned
                .termination
                .terminate(Instant::now() + SHUTDOWN_TIMEOUT);
            return Err(DaemonError::DurableState);
        }
        if self
            .handshake
            .agent_record_activation_step(
                plugin,
                &release,
                generation,
                AgentActivationStep::Published,
            )
            .is_err()
        {
            let _ = spawned
                .termination
                .terminate(Instant::now() + SHUTDOWN_TIMEOUT);
            return Err(DaemonError::DurableState);
        }
        if let Some(staged) = staged_registration {
            staged.commit();
        } else {
            self.invocation_registry.remove(plugin);
        }
        let previous = self.active.insert(
            plugin.to_owned(),
            ActiveProcess {
                release: release.clone(),
                generation,
                exit: spawned.exit,
                termination: spawned.termination,
                sdk_stream,
                secret_file,
                runtime_directory,
                health_policy,
                lifecycle,
            },
        );
        if let Some(previous) = previous {
            retire_active(previous, Instant::now() + SHUTDOWN_TIMEOUT);
        }
        self.handshake
            .agent_record_activation_step(
                plugin,
                &release,
                generation,
                AgentActivationStep::Retired,
            )
            .map_err(|_| DaemonError::DurableState)?;
        Ok(())
    }

    fn stop(&mut self, plugin: &str, deadline: Instant) {
        self.pending_restarts.remove(plugin);
        self.invocation_registry.remove(plugin);
        if let Some(active) = self.active.remove(plugin) {
            let _ = active.termination.terminate(deadline);
            let runtime_directory = active.runtime_directory.clone();
            drop(active.sdk_stream);
            drop(active.secret_file);
            if let Some(directory) = runtime_directory {
                let _ = fs::remove_dir(directory);
            }
        }
    }
}

fn retire_active(active: ActiveProcess, deadline: Instant) {
    let _ = active.termination.terminate(deadline);
    let runtime_directory = active.runtime_directory.clone();
    drop(active.sdk_stream);
    drop(active.secret_file);
    if let Some(directory) = runtime_directory {
        let _ = fs::remove_dir(directory);
    }
}

fn declared_health(active: &ActiveProcess) -> bool {
    if active.exit.try_wait().is_some() {
        return false;
    }
    match (&active.health_policy, &active.sdk_stream) {
        (HealthPolicy::Process { .. }, None) => true,
        (HealthPolicy::Sdk { timeout }, Some(stream)) => stream.probe_health(*timeout).is_ok(),
        _ => false,
    }
}

fn monotonic_now() -> MonotonicTime {
    static START: OnceLock<Instant> = OnceLock::new();
    let elapsed = START.get_or_init(Instant::now).elapsed().as_millis();
    MonotonicTime::from_millis(u64::try_from(elapsed).unwrap_or(u64::MAX))
}

fn supported_health_policy(manifest: &ValidatedManifest) -> bool {
    matches!(
        (&manifest.integration, &manifest.health),
        (ProcessIntegration::ExecOnly, HealthPolicy::Process { .. })
            | (
                ProcessIntegration::FaultkeepSdk { .. },
                HealthPolicy::Sdk { .. }
            )
    )
}

fn manifest_is_compatible_with_placement(
    manifest: &ValidatedManifest,
    _placement_id: &str,
) -> bool {
    // The signed manifest identifies reusable artifact content. A placement is
    // a fenced runtime instance and receives a new identity when rescheduled.
    // Binding the two would make an immutable artifact unusable after failover.
    supported_health_policy(manifest)
}

#[cfg(target_os = "linux")]
fn spawn_production(
    root: &Path,
    plugin: &str,
    generation: Generation,
    supplementary_groups: Vec<u32>,
    manifest_limits: crate::manifest::ResourceLimits,
    spec: SpawnSpec,
) -> Result<crate::process::SpawnedPlugin, DaemonError> {
    use crate::{
        process::ProcessSpawner,
        production::{
            IsolatedProductionProcessSpawner, ManifestPrivileges, OwnedTrustedLauncherSpawner,
            ProductionProcessSpawner, ProductionSpawnPolicy,
        },
        resources::{ResourceLimits, SystemdResourceIsolator, ZbusSystemManager},
    };
    use std::{num::NonZeroU64, os::unix::fs::MetadataExt};

    let release_owner = fs::metadata(root).map_err(DaemonError::Io)?.uid();
    let mut policy = ProductionSpawnPolicy::deny_by_default(
        root,
        "/usr/libexec/faultkeep-launcher",
        release_owner,
    );
    policy.allowed_environment = spec
        .environment
        .iter()
        .map(|(name, _)| name.clone())
        .collect();
    let privileges = ManifestPrivileges {
        supplementary_groups,
        capabilities: BTreeSet::new(),
    };
    let process = ProductionProcessSpawner::new(policy, privileges, OwnedTrustedLauncherSpawner);
    let quota = manifest_limits
        .cpu_quota
        .as_micros()
        .checked_mul(1_000_000)
        .and_then(|value| value.checked_div(manifest_limits.cpu_period.as_micros()))
        .and_then(|value| u64::try_from(value).ok())
        .and_then(NonZeroU64::new);
    let limits = ResourceLimits::new(
        NonZeroU64::new(manifest_limits.memory_bytes).ok_or(DaemonError::InvalidManifest)?,
        NonZeroU64::new(u64::from(manifest_limits.tasks)).ok_or(DaemonError::InvalidManifest)?,
        100,
        quota,
    )
    .map_err(|_| DaemonError::InvalidManifest)?;
    let scope = scope_name(plugin, generation)?;
    let manager = ZbusSystemManager::connect_system().map_err(|_| DaemonError::ProcessStart)?;
    let spawner = IsolatedProductionProcessSpawner::new(
        process,
        SystemdResourceIsolator::new(manager),
        scope,
        limits,
    );
    block_on(ProcessSpawner::spawn(&spawner, spec)).map_err(|_| DaemonError::ProcessStart)
}

#[cfg(not(target_os = "linux"))]
fn spawn_production(
    _root: &Path,
    _plugin: &str,
    _generation: Generation,
    _supplementary_groups: Vec<u32>,
    _manifest_limits: crate::manifest::ResourceLimits,
    _spec: SpawnSpec,
) -> Result<crate::process::SpawnedPlugin, DaemonError> {
    Err(DaemonError::UnsupportedManifest)
}

impl ReconcileWork for AgentService {
    fn reconcile(&mut self) -> Result<(), DaemonError> {
        let reconcile_started = Instant::now();
        let controller_progress = self
            .controller
            .as_mut()
            .map(|controller| {
                controller
                    .reconcile(Instant::now())
                    .map_err(DaemonError::Controller)
            })
            .transpose()?;
        let ids = self.plugin_ids()?;
        let mut failed = Vec::new();
        for id in &ids {
            let Some(active) = self.active.get(id) else {
                continue;
            };
            let healthy = declared_health(active);
            let active = self
                .active
                .get_mut(id)
                .expect("active process remains installed during health evaluation");
            let _ = active.lifecycle.poll(monotonic_now());
            active.lifecycle.health(monotonic_now(), healthy);
            if !healthy || active.exit.try_wait().is_some() {
                failed.push(id.clone());
            }
        }
        for id in failed {
            self.telemetry.record_plugin_exit(true);
            self.invocation_registry.remove(&id);
            if let Some(mut active) = self.active.remove(&id) {
                active.lifecycle.exited(monotonic_now());
                let release = active.release.clone();
                let generation = active.generation;
                let lifecycle = active.lifecycle;
                let runtime_directory = active.runtime_directory.clone();
                let _ = active
                    .termination
                    .terminate(Instant::now() + SHUTDOWN_TIMEOUT);
                drop(active.sdk_stream);
                drop(active.secret_file);
                if let Some(directory) = runtime_directory {
                    let _ = fs::remove_dir(directory);
                }
                self.pending_restarts.insert(
                    id,
                    PendingRestart {
                        release,
                        generation,
                        lifecycle,
                    },
                );
            }
        }
        for id in &ids {
            match self
                .handshake
                .agent_scan(id)
                .map_err(|_| DaemonError::DurableState)?
            {
                HandshakeAction::Noop => {}
                HandshakeAction::Ready(ready) => {
                    if self
                        .active
                        .get(id)
                        .is_none_or(|active| active.exit.try_wait().is_some())
                    {
                        self.activate(id, ready.release, ready.generation.generation())?;
                    }
                }
                HandshakeAction::Activate(intent) => {
                    self.activate(id, intent.release, intent.generation.generation())?;
                }
                HandshakeAction::EnsureDisabled => self.stop(id, Instant::now() + SHUTDOWN_TIMEOUT),
                HandshakeAction::Remove(_) => {
                    self.stop(id, Instant::now() + SHUTDOWN_TIMEOUT);
                    self.handshake
                        .agent_complete_removal(id)
                        .map_err(|_| DaemonError::DurableState)?;
                }
            }
        }
        if let Some(progress) = controller_progress {
            let reports = progress
                .assignments
                .iter()
                .map(|assignment| {
                    let (state, detail_code) = match self.active.get(&assignment.placement_id) {
                        Some(active)
                            if active.release.as_str() == assignment.release_id
                                && active.exit.try_wait().is_none() =>
                        {
                            (AssignmentState::Ready, None)
                        }
                        Some(active) if active.exit.try_wait().is_some() => {
                            (AssignmentState::Failed, Some("process_exited".to_owned()))
                        }
                        _ => (AssignmentState::Starting, None),
                    };
                    AssignmentStatus {
                        placement_id: assignment.placement_id.clone(),
                        placement_generation: assignment.placement_generation,
                        state,
                        detail_code,
                    }
                })
                .collect::<Vec<_>>();
            self.controller
                .as_ref()
                .ok_or(DaemonError::Controller(ControllerError::Fenced))?
                .report_statuses(&reports)
                .map_err(DaemonError::Controller)?;
        }
        let ipc_listener_usable = !self
            .worker_listener
            .as_ref()
            .is_some_and(|listener| !listener.ready());
        self.telemetry.set_listener_usable(ipc_listener_usable);
        let desired_plugins = ids
            .iter()
            .map(|id| {
                if let Some(active) = self.active.get(id) {
                    let healthy = active.lifecycle.ready() && active.exit.try_wait().is_none();
                    PluginObservation {
                        plugin: id.clone(),
                        desired_generation: active.generation.get(),
                        current_generation: Some(active.generation.get()),
                        state: if healthy {
                            PluginState::Ready
                        } else {
                            PluginState::Failed
                        },
                        healthy,
                    }
                } else if let Some(pending) = self.pending_restarts.get(id) {
                    PluginObservation {
                        plugin: id.clone(),
                        desired_generation: pending.generation.get(),
                        current_generation: None,
                        state: PluginState::Starting,
                        healthy: false,
                    }
                } else {
                    PluginObservation {
                        plugin: id.clone(),
                        desired_generation: 0,
                        current_generation: None,
                        state: PluginState::Disabled,
                        healthy: true,
                    }
                }
            })
            .collect();
        self.telemetry
            .record_reconciliation(
                ProductionObservation {
                    runtime_runnable: self.active.len(),
                    runtime_mailbox_depth: self.pending_restarts.len(),
                    driver_in_flight: 0,
                    ipc_connections: self
                        .active
                        .values()
                        .filter(|active| active.sdk_stream.is_some())
                        .count(),
                    ipc_pending_requests: 0,
                    desired_plugins,
                    ..ProductionObservation::default()
                },
                reconcile_started.elapsed(),
            )
            .map_err(|_| DaemonError::CapacityExceeded)?;
        notify_service_manager("READY=1\nSTATUS=reconciled")?;
        Ok(())
    }

    fn reconciliation_failed(&mut self) {
        self.telemetry.record_reconciliation_failure();
    }

    fn shutdown(&mut self, deadline: Instant) {
        for id in self.active.keys() {
            self.invocation_registry.remove(id);
        }
        let active = self
            .active
            .drain()
            .map(|(_, process)| process)
            .collect::<Vec<_>>();
        run_bounded_shutdown(
            active,
            MAXIMUM_SHUTDOWN_PARALLELISM,
            deadline,
            |active, shared_deadline| {
                let ActiveProcess {
                    termination,
                    sdk_stream,
                    secret_file,
                    runtime_directory,
                    ..
                } = active;
                let _report = termination.terminate(shared_deadline);
                drop(sdk_stream);
                drop(secret_file);
                if let Some(directory) = runtime_directory {
                    let _remove_result = fs::remove_dir(directory);
                }
            },
        );
        if let Some(listener) = self.worker_listener.take() {
            let _ = listener.shutdown();
        }
        let _ = notify_service_manager("STOPPING=1");
    }
}

fn run_bounded_shutdown<T, F>(
    items: Vec<T>,
    maximum_parallelism: NonZeroUsize,
    deadline: Instant,
    terminate: F,
) where
    T: Send,
    F: Fn(T, Instant) + Sync,
{
    if items.is_empty() {
        return;
    }
    let worker_count = maximum_parallelism.get().min(items.len());
    let queue = std::sync::Mutex::new(items.into_iter().collect::<VecDeque<_>>());
    thread::scope(|scope| {
        for _ in 0..worker_count {
            let queue = &queue;
            let terminate = &terminate;
            scope.spawn(move || {
                loop {
                    let item = queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .pop_front();
                    let Some(item) = item else {
                        break;
                    };
                    terminate(item, deadline);
                }
            });
        }
    });
}

fn validate_startup_handshakes(
    handshake: &HandshakeStore,
    plugins_root: &Path,
    maximum_plugins: usize,
) -> Result<(), DaemonError> {
    for plugin in plugin_ids_at(plugins_root, maximum_plugins)? {
        handshake
            .agent_scan(&plugin)
            .map_err(|_| DaemonError::DurableState)?;
        handshake
            .agent_activation_progress(&plugin)
            .map_err(|_| DaemonError::DurableState)?;
    }
    Ok(())
}

#[cfg(any(test, target_os = "linux"))]
fn scope_name(plugin: &str, generation: Generation) -> Result<ScopeName, DaemonError> {
    ScopeName::parse(format!(
        "faultkeep-plugin-{plugin}-{}.scope",
        generation.get()
    ))
    .map_err(|_| DaemonError::ResourceIsolation)
}

#[cfg(any(test, target_os = "linux"))]
fn reconcile_startup_scopes_with<I>(
    isolator: &I,
    expected: &BTreeSet<ScopeName>,
) -> Result<(), DaemonError>
where
    I: ResourceIsolator,
{
    isolator
        .reconcile_stale(expected)
        .map(|_| ())
        .map_err(|_| DaemonError::ResourceIsolation)
}

#[cfg(target_os = "linux")]
fn reconcile_startup_scopes(expected: &BTreeSet<ScopeName>) -> Result<(), DaemonError> {
    use crate::resources::{SystemdResourceIsolator, ZbusSystemManager};

    let manager =
        ZbusSystemManager::connect_system().map_err(|_| DaemonError::ResourceIsolation)?;
    reconcile_startup_scopes_with(&SystemdResourceIsolator::new(manager), expected)
}

#[cfg(not(target_os = "linux"))]
fn reconcile_startup_scopes(_expected: &BTreeSet<ScopeName>) -> Result<(), DaemonError> {
    Ok(())
}

struct SyncerService {
    config: SyncerConfig,
    handshake: HandshakeStore,
    accepted_revision: u64,
    _lock: SyncLock,
}

impl SyncerService {
    fn open(config: SyncerConfig) -> Result<Self, DaemonError> {
        validate_shared_directory(&config.handoff_root)?;
        prepare_owned_directory(&config.artifact_root.join("objects"))?;
        prepare_owned_directory(&config.artifact_root.join("releases"))?;
        validate_shared_directory(&config.agent_progress_root)?;
        let handshake = HandshakeStore::open(
            &config.plugin_root,
            &config.agent_progress_root,
            config.artifact_root.join("releases"),
        )
        .map_err(|_| DaemonError::DurableState)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| DaemonError::Clock)?
            .as_secs();
        let lock = SyncLock::acquire(
            config.artifact_root.join("synchronizer.lock"),
            now,
            Duration::from_secs(600),
            process_is_alive,
        )
        .map_err(|_| DaemonError::LockUnavailable)?;
        let accepted_revision = read_revision(&config.artifact_root.join("accepted-revision"))?;
        Ok(Self {
            config,
            handshake,
            accepted_revision,
            _lock: lock,
        })
    }

    fn desired(&self) -> Result<Option<DesiredStateDocument>, DaemonError> {
        let path = self.config.handoff_root.join("desired-state.json");
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_file() && !peer_writable(&metadata) => {}
            Ok(_) => return Err(DaemonError::UnsafeFilesystem),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(DaemonError::Io(error)),
        }
        let bytes = read_bounded(&path, DESIRED_STATE_LIMIT)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| DaemonError::Clock)?
            .as_secs();
        DesiredStateDocument::parse(&bytes, now)
            .map(Some)
            .map_err(|_| DaemonError::InvalidDesiredState)
    }

    fn downloaded_object(&self, digest: &Sha256Digest) -> Result<PathBuf, DaemonError> {
        let path = self
            .config
            .artifact_root
            .join("objects")
            .join(digest.as_str());
        let metadata = fs::symlink_metadata(&path).map_err(DaemonError::Io)?;
        if !metadata.file_type().is_file() || metadata.len() > self.config.maximum_cache_bytes {
            return Err(DaemonError::UnsafeFilesystem);
        }
        Ok(path)
    }

    fn import_prepared_artifact(
        &self,
        release: &ReleaseId,
        digest: &Sha256Digest,
    ) -> Result<(), DaemonError> {
        let source_path = self
            .config
            .handoff_root
            .join("objects")
            .join(digest.as_str());
        let mut source = File::open(&source_path).map_err(DaemonError::Io)?;
        let source_metadata = source.metadata().map_err(DaemonError::Io)?;
        if !source_metadata.file_type().is_file()
            || peer_writable(&source_metadata)
            || source_metadata.len() == 0
            || source_metadata.len() > MAXIMUM_ARTIFACT_BYTES
        {
            return Err(DaemonError::UnsafeFilesystem);
        }
        self.verify_content(&source_path, digest)?;

        let objects = self.config.artifact_root.join("objects");
        let object = objects.join(digest.as_str());
        if object.exists() {
            self.verify_content(&object, digest)?;
        } else {
            let temporary = objects.join(format!(
                ".{}.import-{}-{}",
                digest.as_str(),
                std::process::id(),
                NEXT_TEMPORARY_FILE.fetch_add(1, Ordering::Relaxed)
            ));
            let mut destination = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&temporary)
                .map_err(DaemonError::Io)?;
            let copied = io::copy(
                &mut Read::by_ref(&mut source).take(MAXIMUM_ARTIFACT_BYTES.saturating_add(1)),
                &mut destination,
            );
            let copy_result = copied
                .map_err(DaemonError::Io)
                .and_then(|bytes| {
                    if bytes != source_metadata.len() || bytes > MAXIMUM_ARTIFACT_BYTES {
                        Err(DaemonError::UnsafeFilesystem)
                    } else {
                        Ok(())
                    }
                })
                .and_then(|()| destination.sync_all().map_err(DaemonError::Io))
                .and_then(|()| self.verify_content(&temporary, digest));
            if let Err(error) = copy_result {
                let _ = fs::remove_file(&temporary);
                return Err(error);
            }
            match fs::hard_link(&temporary, &object) {
                Ok(()) => fs::remove_file(&temporary).map_err(DaemonError::Io)?,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    fs::remove_file(&temporary).map_err(DaemonError::Io)?;
                    self.verify_content(&object, digest)?;
                }
                Err(error) => {
                    let _ = fs::remove_file(&temporary);
                    return Err(DaemonError::Io(error));
                }
            }
            File::open(&objects)
                .and_then(|directory| directory.sync_all())
                .map_err(DaemonError::Io)?;
        }

        let releases = self.config.artifact_root.join("releases");
        let release_path = releases.join(release.as_str());
        if release_path.exists() {
            validate_release_tree(&release_path)?;
            share_release_readonly(&release_path)?;
            return Ok(());
        }
        let staging = releases.join(format!(
            ".{}.staging-{}-{}",
            release.as_str(),
            std::process::id(),
            NEXT_TEMPORARY_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        let policy = ArchivePolicy {
            maximum_files: MAXIMUM_RELEASE_ENTRIES,
            maximum_file_bytes: MAXIMUM_ARTIFACT_BYTES,
            maximum_expanded_bytes: MAXIMUM_ARTIFACT_BYTES.saturating_mul(4),
            expected_uid: 0,
            expected_gid: 0,
            case_insensitive_paths: false,
            reserved_paths: BTreeSet::new(),
        };
        let mut backend = TarArchiveBackend::default();
        stage_archive(&mut backend, &object, &staging, &policy)
            .map_err(|_| DaemonError::UnsafeFilesystem)?;
        if let Err(error) = share_release_readonly(&staging) {
            let _ = fs::remove_dir_all(&staging);
            return Err(error);
        }
        match publish_staging(&staging, &release_path) {
            Ok(()) => Ok(()),
            Err(ArchiveError::DestinationExists) => {
                let _ = fs::remove_dir_all(&staging);
                validate_release_tree(&release_path)
            }
            Err(_) => {
                let _ = fs::remove_dir_all(&staging);
                Err(DaemonError::UnsafeFilesystem)
            }
        }
    }

    fn verify_content(&self, path: &Path, digest: &Sha256Digest) -> Result<(), DaemonError> {
        let mut file = File::open(path).map_err(DaemonError::Io)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let count = file.read(&mut buffer).map_err(DaemonError::Io)?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
        }
        if format!("{:x}", hasher.finalize()) != digest.as_str() {
            return Err(DaemonError::DigestMismatch);
        }
        Ok(())
    }
}

impl ReconcileWork for SyncerService {
    fn reconcile(&mut self) -> Result<(), DaemonError> {
        let Some(document) = self.desired()? else {
            notify_service_manager("STATUS=waiting-for-desired-state")?;
            return Ok(());
        };
        if document.revision < self.accepted_revision {
            return Err(DaemonError::DesiredStateReplay);
        }
        let deadline = Instant::now() + Duration::from_secs(self.config.overall_timeout_seconds);
        let desired_ids = document
            .plugins
            .iter()
            .map(|plugin| plugin.id.as_str())
            .collect::<BTreeSet<_>>();
        for batch in document.plugins.chunks(self.config.maximum_concurrency) {
            for plugin in batch {
                if Instant::now() >= deadline {
                    return Err(DaemonError::DeadlineExceeded);
                }
                if plugin.disabled {
                    self.handshake
                        .sync_set_disabled(&plugin.id, true)
                        .map_err(|_| DaemonError::DurableState)?;
                    continue;
                }
                self.handshake
                    .sync_set_disabled(&plugin.id, false)
                    .map_err(|_| DaemonError::DurableState)?;
                let generation =
                    Generation::new(document.revision).ok_or(DaemonError::InvalidDesiredState)?;
                self.handshake
                    .sync_record_preparation_step(
                        &plugin.id,
                        &plugin.release,
                        &plugin.sha256,
                        generation,
                        SyncPreparationStep::Requested,
                    )
                    .map_err(|_| DaemonError::DurableState)?;
                self.import_prepared_artifact(&plugin.release, &plugin.sha256)?;
                let object = self.downloaded_object(&plugin.sha256)?;
                self.handshake
                    .sync_record_preparation_step(
                        &plugin.id,
                        &plugin.release,
                        &plugin.sha256,
                        generation,
                        SyncPreparationStep::Downloaded,
                    )
                    .map_err(|_| DaemonError::DurableState)?;
                self.verify_content(&object, &plugin.sha256)?;
                self.handshake
                    .sync_record_preparation_step(
                        &plugin.id,
                        &plugin.release,
                        &plugin.sha256,
                        generation,
                        SyncPreparationStep::Verified,
                    )
                    .map_err(|_| DaemonError::DurableState)?;
                validate_release_tree(
                    &self
                        .config
                        .artifact_root
                        .join("releases")
                        .join(plugin.release.as_str()),
                )?;
                self.handshake
                    .sync_record_preparation_step(
                        &plugin.id,
                        &plugin.release,
                        &plugin.sha256,
                        generation,
                        SyncPreparationStep::Staged,
                    )
                    .map_err(|_| DaemonError::DurableState)?;
                match self.handshake.sync_request_activation(
                    &plugin.id,
                    plugin.release.clone(),
                    generation,
                ) {
                    Ok(_) => {}
                    Err(crate::sync_handshake::HandshakeError::StaleGeneration)
                        if document.revision == self.accepted_revision => {}
                    Err(_) => return Err(DaemonError::DurableState),
                }
            }
        }
        let mut actual_count = 0usize;
        for entry in fs::read_dir(&self.config.plugin_root).map_err(DaemonError::Io)? {
            let entry = entry.map_err(DaemonError::Io)?;
            actual_count = actual_count.saturating_add(1);
            if actual_count > MAXIMUM_PLUGIN_RECORDS {
                return Err(DaemonError::CapacityExceeded);
            }
            if !entry.file_type().map_err(DaemonError::Io)?.is_dir() {
                return Err(DaemonError::UnsafeFilesystem);
            }
            let id = entry
                .file_name()
                .into_string()
                .map_err(|_| DaemonError::UnsafeFilesystem)?;
            if !desired_ids.contains(id.as_str()) {
                if self
                    .handshake
                    .sync_finalize_completed_removal(&id)
                    .map_err(|_| DaemonError::DurableState)?
                {
                    continue;
                }
                self.handshake
                    .sync_request_removal(&id, MutableDataPolicy::Preserve)
                    .map_err(|_| DaemonError::DurableState)?;
            }
        }
        enforce_cache_bound(&self.config.artifact_root, self.config.maximum_cache_bytes)?;
        write_revision(
            &self.config.artifact_root.join("accepted-revision"),
            document.revision,
        )?;
        self.accepted_revision = document.revision;
        notify_service_manager("READY=1\nSTATUS=reconciled")?;
        Ok(())
    }

    fn shutdown(&mut self, _deadline: Instant) {
        let _ = notify_service_manager("STOPPING=1");
    }
}

fn valid_https_endpoint(value: &str) -> bool {
    let Some(authority) = value.strip_prefix("https://") else {
        return false;
    };
    !authority.is_empty()
        && authority.len() <= 2_048
        && !authority.contains(['@', '#', '\0', ' ', '\t', '\n'])
}

fn paths_overlap(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

#[cfg(target_os = "linux")]
fn process_is_alive(pid: u32) -> bool {
    Path::new("/proc").join(pid.to_string()).is_dir()
}

#[cfg(not(target_os = "linux"))]
fn process_is_alive(_pid: u32) -> bool {
    false
}

fn read_bounded_secure(
    path: &Path,
    maximum: u64,
    _kind: &'static str,
) -> Result<Vec<u8>, DaemonError> {
    let metadata = fs::symlink_metadata(path).map_err(DaemonError::Io)?;
    if !metadata.file_type().is_file() || metadata.len() > maximum || peer_writable(&metadata) {
        return Err(DaemonError::UnsafeFilesystem);
    }
    read_bounded(path, maximum)
}

fn validate_credential(path: &Path, private: bool) -> Result<(), DaemonError> {
    if !path.is_absolute() {
        return Err(DaemonError::InvalidIdentity);
    }
    let metadata = fs::symlink_metadata(path).map_err(DaemonError::Io)?;
    if !metadata.file_type().is_file() || metadata.len() == 0 || metadata.len() > CONFIG_LIMIT {
        return Err(DaemonError::InvalidIdentity);
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o007 != 0 {
            return Err(DaemonError::InvalidIdentity);
        }
    }
    Ok(())
}

fn read_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, DaemonError> {
    let file = File::open(path).map_err(DaemonError::Io)?;
    let mut bytes = Vec::new();
    file.take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(DaemonError::Io)?;
    if u64::try_from(bytes.len()).map_or(true, |size| size > maximum) {
        return Err(DaemonError::CapacityExceeded);
    }
    Ok(bytes)
}

fn prepare_owned_directory(path: &Path) -> Result<(), DaemonError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(path)
            .map_err(DaemonError::Io)?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(path).map_err(DaemonError::Io)?;
    let metadata = fs::symlink_metadata(path).map_err(DaemonError::Io)?;
    if !metadata.file_type().is_dir() || peer_writable(&metadata) {
        return Err(DaemonError::UnsafeFilesystem);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != rustix::process::geteuid().as_raw() {
            return Err(DaemonError::InvalidIdentity);
        }
    }
    Ok(())
}

fn validate_shared_directory(path: &Path) -> Result<(), DaemonError> {
    let metadata = fs::symlink_metadata(path).map_err(DaemonError::Io)?;
    if !metadata.file_type().is_dir() || peer_writable(&metadata) {
        return Err(DaemonError::UnsafeFilesystem);
    }
    Ok(())
}

#[cfg(unix)]
fn share_release_readonly(root: &Path) -> Result<(), DaemonError> {
    use std::os::unix::fs::PermissionsExt;

    let mut pending = vec![root.to_path_buf()];
    let mut count = 0usize;
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path).map_err(DaemonError::Io)?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        count = count.saturating_add(1);
        if count > MAXIMUM_RELEASE_ENTRIES {
            return Err(DaemonError::CapacityExceeded);
        }
        if metadata.file_type().is_dir() {
            for entry in fs::read_dir(&path).map_err(DaemonError::Io)? {
                pending.push(entry.map_err(DaemonError::Io)?.path());
            }
        } else if !metadata.file_type().is_file() {
            return Err(DaemonError::UnsafeFilesystem);
        }
        let owner_mode = metadata.permissions().mode() & 0o700;
        let group_read_execute = (owner_mode & 0o500) >> 3;
        fs::set_permissions(
            &path,
            fs::Permissions::from_mode(owner_mode | group_read_execute),
        )
        .map_err(DaemonError::Io)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn share_release_readonly(_root: &Path) -> Result<(), DaemonError> {
    Ok(())
}

#[cfg(unix)]
fn peer_writable(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.mode() & 0o022 != 0
}

#[cfg(not(unix))]
fn peer_writable(_metadata: &fs::Metadata) -> bool {
    false
}

fn validate_release_tree(root: &Path) -> Result<(), DaemonError> {
    let root_metadata = fs::symlink_metadata(root).map_err(DaemonError::Io)?;
    if !root_metadata.file_type().is_dir() || peer_writable(&root_metadata) {
        return Err(DaemonError::UnsafeFilesystem);
    }
    let mut pending = vec![root.to_path_buf()];
    let mut count = 0usize;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).map_err(DaemonError::Io)? {
            let entry = entry.map_err(DaemonError::Io)?;
            count = count.saturating_add(1);
            if count > MAXIMUM_RELEASE_ENTRIES {
                return Err(DaemonError::CapacityExceeded);
            }
            let metadata = fs::symlink_metadata(entry.path()).map_err(DaemonError::Io)?;
            if peer_writable(&metadata) || metadata.file_type().is_symlink() {
                return Err(DaemonError::UnsafeFilesystem);
            }
            if metadata.file_type().is_dir() {
                pending.push(entry.path());
            } else if !metadata.file_type().is_file() {
                return Err(DaemonError::UnsafeFilesystem);
            }
        }
    }
    Ok(())
}

fn enforce_cache_bound(root: &Path, maximum: u64) -> Result<(), DaemonError> {
    let mut pending = vec![root.to_path_buf()];
    let mut total = 0u64;
    let mut count = 0usize;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).map_err(DaemonError::Io)? {
            let entry = entry.map_err(DaemonError::Io)?;
            count = count.saturating_add(1);
            if count > MAXIMUM_RELEASE_ENTRIES * 4 {
                return Err(DaemonError::CapacityExceeded);
            }
            let metadata = fs::symlink_metadata(entry.path()).map_err(DaemonError::Io)?;
            if metadata.file_type().is_symlink() {
                return Err(DaemonError::UnsafeFilesystem);
            }
            if metadata.file_type().is_dir() {
                pending.push(entry.path());
            } else if metadata.file_type().is_file() {
                total = total
                    .checked_add(metadata.len())
                    .ok_or(DaemonError::CapacityExceeded)?;
                if total > maximum {
                    return Err(DaemonError::CapacityExceeded);
                }
            } else {
                return Err(DaemonError::UnsafeFilesystem);
            }
        }
    }
    Ok(())
}

fn read_revision(path: &Path) -> Result<u64, DaemonError> {
    match fs::read_to_string(path) {
        Ok(value) => value.trim().parse().map_err(|_| DaemonError::DurableState),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(DaemonError::Io(error)),
    }
}

fn write_revision(path: &Path, revision: u64) -> Result<(), DaemonError> {
    let temporary = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        NEXT_TEMPORARY_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)
        .map_err(DaemonError::Io)?;
    writeln!(file, "{revision}").map_err(DaemonError::Io)?;
    file.sync_all().map_err(DaemonError::Io)?;
    fs::rename(&temporary, path).map_err(DaemonError::Io)?;
    File::open(path.parent().ok_or(DaemonError::UnsafeFilesystem)?)
        .and_then(|directory| directory.sync_all())
        .map_err(DaemonError::Io)
}

#[cfg(unix)]
fn notify_service_manager(message: &str) -> Result<(), DaemonError> {
    use std::os::unix::net::UnixDatagram;
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let path = Path::new(&socket);
    if !path.is_absolute() {
        return Err(DaemonError::InvalidNotifySocket);
    }
    let sender = UnixDatagram::unbound().map_err(DaemonError::Io)?;
    sender
        .send_to(message.as_bytes(), path)
        .map_err(DaemonError::Io)?;
    Ok(())
}

#[cfg(not(unix))]
fn notify_service_manager(_message: &str) -> Result<(), DaemonError> {
    Ok(())
}

#[cfg(target_os = "linux")]
struct ThreadWaker(thread::Thread);
#[cfg(target_os = "linux")]
impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

#[cfg(target_os = "linux")]
fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}

fn host_boot_id() -> Result<String, DaemonError> {
    #[cfg(target_os = "linux")]
    {
        let value =
            fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(DaemonError::Io)?;
        let value = value.trim().to_owned();
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(DaemonError::InvalidIdentity);
        }
        Ok(value)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(format!("boot-{}", std::process::id()))
    }
}

fn agent_incarnation() -> Result<String, DaemonError> {
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| DaemonError::Clock)?
        .as_nanos();
    Ok(format!("agent-{}-{started}", std::process::id()))
}

fn host_capacity() -> Result<NodeCapacity, DaemonError> {
    let processors = std::thread::available_parallelism()
        .map_err(DaemonError::Io)?
        .get();
    let cpu_millis = u64::try_from(processors)
        .ok()
        .and_then(|value| value.checked_mul(1_000))
        .ok_or(DaemonError::CapacityExceeded)?;
    #[cfg(target_os = "linux")]
    let memory_bytes = {
        let memory = fs::read_to_string("/proc/meminfo").map_err(DaemonError::Io)?;
        let kib = memory
            .lines()
            .find_map(|line| line.strip_prefix("MemTotal:"))
            .and_then(|value| value.split_whitespace().next())
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or(DaemonError::InvalidConfig)?;
        kib.checked_mul(1_024)
            .ok_or(DaemonError::CapacityExceeded)?
    };
    #[cfg(not(target_os = "linux"))]
    let memory_bytes = 1_u64 << 30;
    Ok(NodeCapacity {
        cpu_millis,
        memory_bytes,
        tasks: 32_768,
    })
}

/// Stable, redacted daemon failure categories.
#[derive(Debug)]
pub enum DaemonError {
    /// Configuration is malformed or violates service bounds.
    InvalidConfig,
    /// A filesystem object violates the trust boundary.
    UnsafeFilesystem,
    /// Configured or manifest identity is unsafe.
    InvalidIdentity,
    /// Desired state is malformed, stale, or unsupported.
    InvalidDesiredState,
    /// Desired state moved backwards.
    DesiredStateReplay,
    /// Plugin manifest is malformed.
    InvalidManifest,
    /// A manifest requires an integration unavailable to this executable.
    UnsupportedManifest,
    /// Secret material cannot be resolved without a configured provider.
    SecretProviderUnavailable,
    /// Immutable bytes failed their content address.
    DigestMismatch,
    /// Durable coordination metadata is corrupt or unavailable.
    DurableState,
    /// Process creation failed.
    ProcessStart,
    /// Production resource isolation or startup cleanup failed.
    ResourceIsolation,
    /// Another synchronizer owns the exclusive durable lock.
    LockUnavailable,
    /// A bounded deadline expired.
    DeadlineExceeded,
    /// A configured capacity was exceeded.
    CapacityExceeded,
    /// System clock is before the Unix epoch.
    Clock,
    /// Service-manager notification socket was unsafe.
    InvalidNotifySocket,
    /// A worker thread panicked.
    WorkerPanicked,
    /// The authenticated controller session failed.
    Controller(ControllerError),
    /// An operating-system operation failed.
    Io(io::Error),
}

impl DaemonError {
    fn retryable(&self) -> bool {
        matches!(
            self,
            Self::Io(_)
                | Self::ProcessStart
                | Self::ResourceIsolation
                | Self::DeadlineExceeded
                | Self::SecretProviderUnavailable
                | Self::Controller(_)
        )
    }
}

impl fmt::Display for DaemonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Self::Controller(source) = self {
            return write!(
                formatter,
                "authenticated controller reconciliation failed: {source}"
            );
        }
        formatter.write_str(match self {
            Self::InvalidConfig => "invalid daemon configuration",
            Self::UnsafeFilesystem => "filesystem trust boundary rejected",
            Self::InvalidIdentity => "service identity boundary rejected",
            Self::InvalidDesiredState => "desired state rejected",
            Self::DesiredStateReplay => "desired state revision moved backwards",
            Self::InvalidManifest => "plugin manifest rejected",
            Self::UnsupportedManifest => "plugin integration is unsupported by this service",
            Self::SecretProviderUnavailable => "secret provider is unavailable",
            Self::DigestMismatch => "artifact digest verification failed",
            Self::DurableState => "durable coordination state rejected",
            Self::ProcessStart => "plugin process could not start",
            Self::ResourceIsolation => "resource isolation reconciliation failed",
            Self::LockUnavailable => "artifact synchronizer lock is unavailable",
            Self::DeadlineExceeded => "operation deadline exceeded",
            Self::CapacityExceeded => "configured capacity exceeded",
            Self::Clock => "system clock is invalid",
            Self::InvalidNotifySocket => "service manager notification socket rejected",
            Self::WorkerPanicked => "service worker terminated unexpectedly",
            Self::Controller(_) => unreachable!("controller failures returned above"),
            Self::Io(_) => "operating-system operation failed",
        })
    }
}

impl Error for DaemonError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Controller(source) => Some(source),
            Self::Io(source) => Some(source),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DaemonError, manifest_is_compatible_with_placement, reconcile_startup_scopes_with,
        run_bounded_shutdown, scope_name, validate_startup_handshakes,
    };
    use crate::{
        admission::Generation,
        artifact_store::{ReleaseId, Sha256Digest},
        manifest::{ValidatedManifest, parse_toml},
        resources::{
            FrozenProcess, IsolationError, IsolationLease, ResourceIsolator, ResourceLimits,
            ScopeName,
        },
        sync_handshake::{AgentActivationStep, HandshakeStore, SyncPreparationStep},
    };
    use std::{
        collections::BTreeSet,
        fs, io,
        num::NonZeroUsize,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        process,
        sync::{
            Arc, Barrier, Mutex,
            atomic::{AtomicU64, AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };

    static NEXT_TEST_ROOT: AtomicU64 = AtomicU64::new(1);

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "faultkeep-daemon-{}-{}",
                process::id(),
                NEXT_TEST_ROOT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).expect("create test root");
            Self(path)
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

    struct RecordingIsolator {
        calls: Arc<AtomicUsize>,
        existing: BTreeSet<ScopeName>,
        removed: Arc<Mutex<Vec<ScopeName>>>,
        fail: bool,
    }

    #[test]
    fn reusable_manifest_identity_does_not_bind_to_ephemeral_placement() {
        let root = TestRoot::new();
        let executable = root.0.join("worker");
        fs::write(&executable, b"#!/bin/sh\nexit 0\n").expect("write executable");
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))
            .expect("make executable");
        let raw = parse_toml(
            r#"
schema_version = 1
id = "sample-http"
executable = "worker"

[integration]
kind = "exec_only"

[identity]
uid = 65534
gid = 65534

[resources]
memory_mib = 64
tasks = 32
cpu_quota_micros = 50000
cpu_period_micros = 100000

[health]
kind = "process"
timeout_ms = 1000

[ipc]
kind = "disabled"

[restart]
max_attempts = 5
window_ms = 60000
initial_backoff_ms = 100
maximum_backoff_ms = 5000
"#,
        )
        .expect("parse manifest");
        let manifest = ValidatedManifest::validate(raw, &root.0).expect("validate manifest");

        assert!(manifest_is_compatible_with_placement(
            &manifest,
            "service-0000000000000002-0-19"
        ));
        assert_ne!(manifest.id.as_str(), "service-0000000000000002-0-19");
    }

    impl ResourceIsolator for RecordingIsolator {
        fn isolate<P: FrozenProcess>(
            &self,
            _name: ScopeName,
            _process: &P,
            _limits: ResourceLimits,
        ) -> Result<IsolationLease, IsolationError> {
            Err(IsolationError::ServiceManager)
        }

        fn reconcile_stale(
            &self,
            expected: &BTreeSet<ScopeName>,
        ) -> Result<Vec<ScopeName>, IsolationError> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            if self.fail {
                Err(IsolationError::ServiceManager)
            } else {
                let removed = self
                    .existing
                    .difference(expected)
                    .cloned()
                    .collect::<Vec<_>>();
                self.removed
                    .lock()
                    .expect("removed scopes remain available")
                    .extend(removed.iter().cloned());
                Ok(removed)
            }
        }

        fn cleanup(&self, _name: &ScopeName) -> Result<(), IsolationError> {
            Err(IsolationError::ServiceManager)
        }
    }

    #[test]
    fn restart_reaps_all_prior_scopes_before_durable_respawn() {
        let root = TestRoot::new();
        let plugins = root.0.join("plugins");
        let store = HandshakeStore::open(
            &plugins,
            root.0.join("agent-progress"),
            root.0.join("releases"),
        )
        .expect("open handshake store");
        let current_generation = Generation::new(7).expect("generation");
        let current_release = ReleaseId::new("release-current").expect("release");
        let current_digest = Sha256Digest::new(&"a".repeat(64)).expect("digest");
        for step in [
            SyncPreparationStep::Requested,
            SyncPreparationStep::Downloaded,
            SyncPreparationStep::Verified,
            SyncPreparationStep::Staged,
        ] {
            store
                .sync_record_preparation_step(
                    "worker-a",
                    &current_release,
                    &current_digest,
                    current_generation,
                    step,
                )
                .expect("record preparation progress");
        }
        store
            .sync_request_activation("worker-a", current_release.clone(), current_generation)
            .expect("record activation intent");
        for step in [AgentActivationStep::Launched, AgentActivationStep::Ready] {
            store
                .agent_record_activation_step(
                    "worker-a",
                    &current_release,
                    current_generation,
                    step,
                )
                .expect("record activation progress");
        }
        store
            .agent_mark_ready("worker-a", &current_release, current_generation)
            .expect("record exact readiness");
        store
            .agent_record_activation_step(
                "worker-a",
                &current_release,
                current_generation,
                AgentActivationStep::Published,
            )
            .expect("record publication");

        let current = scope_name("worker-a", current_generation).expect("current scope");
        let stale = scope_name("worker-a", Generation::new(6).expect("stale generation"))
            .expect("stale scope");
        validate_startup_handshakes(&store, &plugins, 16).expect("durable state is valid");
        let expected = BTreeSet::new();

        let successful_calls = Arc::new(AtomicUsize::new(0));
        let removed = Arc::new(Mutex::new(Vec::new()));
        reconcile_startup_scopes_with(
            &RecordingIsolator {
                calls: Arc::clone(&successful_calls),
                existing: BTreeSet::from([current.clone(), stale.clone()]),
                removed: Arc::clone(&removed),
                fail: false,
            },
            &expected,
        )
        .expect("startup cleanup succeeds");
        assert_eq!(successful_calls.load(Ordering::Acquire), 1);
        assert_eq!(
            removed
                .lock()
                .expect("removed scopes remain available")
                .as_slice(),
            &[stale, current]
        );
    }

    #[test]
    fn startup_scope_reconciliation_fails_closed() {
        let failed_calls = Arc::new(AtomicUsize::new(0));
        let removed = Arc::new(Mutex::new(Vec::new()));
        let expected =
            BTreeSet::from([
                scope_name("worker-a", Generation::new(7).expect("generation"))
                    .expect("current scope"),
            ]);
        assert!(matches!(
            reconcile_startup_scopes_with(
                &RecordingIsolator {
                    calls: Arc::clone(&failed_calls),
                    existing: expected.clone(),
                    removed: Arc::clone(&removed),
                    fail: true,
                },
                &expected,
            ),
            Err(DaemonError::ResourceIsolation)
        ));
        assert_eq!(failed_calls.load(Ordering::Acquire), 1);
        assert!(
            removed
                .lock()
                .expect("removed scopes remain available")
                .is_empty()
        );
    }

    #[test]
    fn shutdown_uses_bounded_workers_and_one_total_deadline() {
        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let deadlines = Arc::new(Mutex::new(Vec::new()));
        let first_pair = Arc::new(Barrier::new(2));
        let deadline = Instant::now() + Duration::from_secs(10);

        run_bounded_shutdown(
            (0..8).collect(),
            NonZeroUsize::new(2).expect("test parallelism is non-zero"),
            deadline,
            {
                let active = Arc::clone(&active);
                let maximum = Arc::clone(&maximum);
                let deadlines = Arc::clone(&deadlines);
                let first_pair = Arc::clone(&first_pair);
                move |item, observed_deadline| {
                    let current = active.fetch_add(1, Ordering::AcqRel) + 1;
                    maximum.fetch_max(current, Ordering::AcqRel);
                    if item < 2 {
                        first_pair.wait();
                    }
                    deadlines
                        .lock()
                        .expect("deadline records remain available")
                        .push(observed_deadline);
                    active.fetch_sub(1, Ordering::AcqRel);
                }
            },
        );

        assert_eq!(maximum.load(Ordering::Acquire), 2);
        let deadlines = deadlines.lock().expect("deadline records remain available");
        assert_eq!(deadlines.len(), 8);
        assert!(deadlines.iter().all(|observed| *observed == deadline));
    }
}
