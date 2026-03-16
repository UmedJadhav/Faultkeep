//! Bounded production service loops for artifact synchronization and node execution.

use crate::controller_client::ControllerError;
use serde::Deserialize;
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    flag,
};
use std::{
    collections::BTreeSet,
    error::Error,
    fmt,
    fs::{self, File},
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const CONFIG_LIMIT: u64 = 64 * 1024;
const MAXIMUM_BACKOFF: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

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

#[cfg(unix)]
fn peer_writable(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.mode() & 0o022 != 0
}

#[cfg(not(unix))]
fn peer_writable(_metadata: &fs::Metadata) -> bool {
    false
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
