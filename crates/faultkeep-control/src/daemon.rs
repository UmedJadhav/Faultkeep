//! Bounded controller process configuration, readiness, and serving lifecycle.

use crate::desired_api::{
    OperatorAuthorizations, handle_desired_state_json, handle_desired_state_json_as,
};
use crate::node_api::{
    AssignmentReportRequest, AssignmentWatchRequest, AuthenticatedNodePeer, EndpointWatchRequest,
    NodeEnrollRequest, NodeHeartbeatRequest, NodeProviderEndpoints, NodeRepository,
};
use crate::oidc::{OidcAuthorizations, OidcPrincipal};
use crate::store::{
    ControlRepository, DurableCommandState, DurableControlCommand, DurableDeadLetterAction,
    PostgresRepository, PostgresTlsConfig, StoreBounds, StoreError,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_SECRET_BYTES: u64 = 16 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 8 * 1024;
const MAX_CONTROL_BODY_BYTES: usize = 64 * 1024;
const MAX_AUTHORIZATION_BYTES: u64 = 1024 * 1024;
const REPOSITORY_LOCK_TIMEOUT: Duration = Duration::from_millis(250);

/// Strict controller daemon configuration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ControllerConfig {
    /// Configuration schema version.
    pub schema_version: u16,
    /// TLS health and API listen address.
    pub listen: SocketAddr,
    /// Root-readable file containing only the PostgreSQL connection string.
    pub database_url_file: PathBuf,
    /// PEM CA credential used exclusively to authenticate PostgreSQL.
    pub database_ca_file: PathBuf,
    /// PEM certificate chain presented by the controller.
    pub tls_certificate: PathBuf,
    /// PEM private key presented by the controller.
    pub tls_private_key: PathBuf,
    /// Optional client CA; when set, every health/API connection requires a valid client certificate.
    #[serde(default)]
    pub tls_client_ca: Option<PathBuf>,
    /// Certificate-to-actor, role, and project authorization mapping.
    #[serde(default)]
    pub operator_authorization_file: Option<PathBuf>,
    /// Offline-pinned OIDC keys and server-owned operator role mappings.
    #[serde(default)]
    pub oidc_authorization_file: Option<PathBuf>,
    /// Certificate-bound authorization for the imperative control endpoint.
    #[serde(default)]
    pub control_authorization_file: Option<PathBuf>,
    /// Certificate-bound authorization for the endpoint watch API.
    #[serde(default)]
    pub edge_authorization_file: Option<PathBuf>,
    /// Permits authorization files to be omitted only for explicit loopback development.
    #[serde(default)]
    pub development_allow_unauthorized_loopback: bool,
    /// Structured audit destination.
    pub audit_sink: AuditSink,
    /// Authenticated immutable artifact provider base URL.
    pub object_provider: String,
    /// Authenticated secret provider base URL.
    pub secret_provider: String,
    /// Trusted artifact signature key identity advertised to nodes.
    #[serde(default = "default_artifact_signing_key_id")]
    pub artifact_signing_key_id: String,
    /// Stable controller identity used for leader fencing in loopback development.
    #[serde(default)]
    pub controller_id: Option<String>,
    /// Root-readable host-unique controller identity credential.
    #[serde(default)]
    pub controller_id_file: Option<PathBuf>,
    /// Dedicated database connection bound.
    #[serde(default = "default_database_connections")]
    pub database_connections: u16,
    /// Database statement and connect timeout.
    #[serde(default = "default_database_timeout_ms")]
    pub database_timeout_ms: u64,
    /// Serializable transaction retry bound.
    #[serde(default = "default_transaction_retries")]
    pub transaction_retries: u8,
    /// Maximum pool reconnect attempts after primary promotion.
    #[serde(default = "default_database_reconnect_attempts")]
    pub database_reconnect_attempts: u8,
    /// Delay between primary reconnect attempts.
    #[serde(default = "default_database_reconnect_backoff_ms")]
    pub database_reconnect_backoff_ms: u64,
    /// Leader lease duration.
    #[serde(default = "default_leader_lease_ms")]
    pub leader_lease_ms: u64,
    /// Leader lease renewal interval.
    #[serde(default = "default_leader_renew_ms")]
    pub leader_renew_ms: u64,
    /// Fixed request worker count.
    #[serde(default = "default_workers")]
    pub request_workers: u16,
    /// Maximum accepted connections waiting for a worker.
    #[serde(default = "default_connection_queue")]
    pub connection_queue: u16,
    /// Per-connection read/write timeout.
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
}

/// Supported structured audit destination.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AuditSink {
    /// Emit audit diagnostics to the service journal.
    Journal,
}

/// Versioned authenticated control request accepted at `POST /v1/control`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct ControlRequestEnvelope {
    /// Wire schema version. Only version one is accepted.
    pub schema_version: u16,
    /// Caller-generated bounded correlation identity.
    pub request_id: String,
    /// Requested controller operation.
    #[serde(flatten)]
    pub operation: ControlOperation,
}

/// Operator operations compatible with the first-party CLI request vocabulary.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlOperation {
    /// Read current controller readiness.
    Status {
        /// Whether the caller permits a bounded readiness wait.
        wait_ready: bool,
        /// Caller-side wait bound.
        timeout_seconds: u32,
    },
    /// Read one durable operation owned by the authenticated actor.
    OperationGet {
        /// Stable operation identity returned at acceptance.
        operation_id: String,
        /// Exact project scope, absent only for platform-scoped operations.
        project_id: Option<String>,
    },
    /// Explicitly cancel one owned operation before reconciliation starts.
    OperationCancel {
        /// Stable operation identity returned at acceptance.
        operation_id: String,
        /// Exact project scope, absent only for platform-scoped operations.
        project_id: Option<String>,
    },
    /// Drain one node.
    Drain {
        /// Stable node identity.
        node: String,
        /// Whether disruption constraints may be overridden.
        force: bool,
    },
    /// Drain every eligible node.
    DrainAll {
        /// Maximum drain wait.
        timeout_seconds: u32,
    },
    /// Roll a service forward.
    Rollout {
        /// Stable service identity.
        service: String,
        /// Immutable target revision.
        revision: String,
    },
    /// Roll a service back.
    Rollback {
        /// Stable service identity.
        service: String,
        /// Known-good target revision.
        revision: String,
    },
    /// Journal invocation metadata; request bodies are never accepted here.
    Invoke {
        /// Target function identity.
        function: String,
        /// Lowercase SHA-256 binding the externally held payload.
        payload_digest: String,
        /// Whether durable asynchronous execution was requested.
        asynchronous: bool,
    },
    /// Request non-destructive dead-letter inspection or replay.
    DeadLetter {
        /// Supported operation.
        action: ControlDeadLetterAction,
        /// Stable invocation identity.
        invocation: String,
    },
    /// Coalesced metadata-only scale-from-zero demand from the gateway.
    CapacityDemand {
        /// Owning project identity.
        project_id: String,
        /// Function requiring capacity.
        function_id: String,
        /// Immutable target revision.
        revision_id: String,
        /// Coalesced gateway ticket.
        ticket: u64,
        /// Absolute admission deadline.
        wait_until_ms: u64,
    },
    /// Check or request database migration.
    Migrate {
        /// Optional configuration identity, never file contents.
        config: Option<String>,
        /// Report the migration contract without applying changes.
        check_only: bool,
    },
    /// Versioned acceptance-suite operation for forward-compatible lab orchestration.
    Acceptance {
        /// Bounded operation name.
        name: String,
        /// Bounded non-secret string parameters.
        parameters: BTreeMap<String, String>,
    },
}

/// Fixed control-plane role assigned by trusted local configuration.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlRole {
    /// May perform every control operation.
    Administrator,
    /// May inspect status and operate nodes, deployments, and invocations.
    Operator,
    /// May report metadata-only function capacity demand and nothing else.
    CapacityReporter,
    /// May inspect status and manage database migration.
    MigrationAdministrator,
    /// May inspect status and execute bounded acceptance operations.
    AcceptanceRunner,
}

/// One certificate-bound control principal.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPrincipal {
    /// Lowercase SHA-256 digest of the authenticated leaf certificate.
    pub certificate_sha256: String,
    /// Stable non-secret audit identity.
    pub actor: String,
    /// Server-assigned fixed authorization role.
    pub role: ControlRole,
}

/// Strict control endpoint authorization document.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControlAuthorizations {
    /// Authorization document schema version.
    pub schema_version: u16,
    /// Certificate-bound principals.
    pub principals: Vec<ControlPrincipal>,
}

/// Role granted to an authenticated endpoint consumer.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeRole {
    /// May watch ready endpoints belonging to explicitly granted projects.
    EndpointReader,
}

/// Certificate-bound endpoint consumer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EdgePrincipal {
    /// Lowercase SHA-256 digest of the authenticated leaf certificate.
    pub certificate_sha256: String,
    /// Stable non-secret audit identity.
    pub actor: String,
    /// Fixed endpoint-consumer role.
    pub role: EdgeRole,
    /// Projects whose endpoints may be observed.
    pub projects: BTreeSet<crate::model::ProjectId>,
}

/// Strict endpoint watch authorization document.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeAuthorizations {
    /// Authorization document schema version.
    pub schema_version: u16,
    /// Certificate-bound endpoint consumers.
    pub principals: Vec<EdgePrincipal>,
}

impl EdgeAuthorizations {
    /// Loads and validates a bounded regular JSON file.
    pub fn from_file(path: &Path) -> Result<Self, ControlAuthorizationError> {
        let metadata =
            fs::symlink_metadata(path).map_err(|_| ControlAuthorizationError::InvalidFile)?;
        if !metadata.file_type().is_file()
            || metadata.len() == 0
            || metadata.len() > MAX_AUTHORIZATION_BYTES
        {
            return Err(ControlAuthorizationError::InvalidFile);
        }
        let bytes = fs::read(path).map_err(|_| ControlAuthorizationError::InvalidFile)?;
        let document: Self = serde_json::from_slice(&bytes)
            .map_err(|_| ControlAuthorizationError::InvalidDocument)?;
        document.validate()?;
        Ok(document)
    }

    /// Resolves an exact leaf-certificate digest to its endpoint scope.
    #[must_use]
    pub fn authorize(&self, certificate_sha256: &str) -> Option<&EdgePrincipal> {
        self.principals
            .iter()
            .find(|principal| principal.certificate_sha256 == certificate_sha256)
    }

    fn validate(&self) -> Result<(), ControlAuthorizationError> {
        let mut certificates = BTreeSet::new();
        if self.schema_version != 1 || self.principals.is_empty() || self.principals.len() > 10_000
        {
            return Err(ControlAuthorizationError::InvalidDocument);
        }
        for principal in &self.principals {
            if !valid_sha256(&principal.certificate_sha256)
                || !valid_identity(&principal.actor)
                || principal.projects.is_empty()
                || principal.projects.len() > 10_000
                || principal
                    .projects
                    .iter()
                    .any(|project| !valid_identity(&project.0))
                || !certificates.insert(&principal.certificate_sha256)
            {
                return Err(ControlAuthorizationError::InvalidDocument);
            }
        }
        Ok(())
    }
}

impl ControlAuthorizations {
    /// Loads and validates a bounded regular JSON file.
    pub fn from_file(path: &Path) -> Result<Self, ControlAuthorizationError> {
        let metadata =
            fs::symlink_metadata(path).map_err(|_| ControlAuthorizationError::InvalidFile)?;
        if !metadata.file_type().is_file()
            || metadata.len() == 0
            || metadata.len() > MAX_AUTHORIZATION_BYTES
        {
            return Err(ControlAuthorizationError::InvalidFile);
        }
        let bytes = fs::read(path).map_err(|_| ControlAuthorizationError::InvalidFile)?;
        let document: Self = serde_json::from_slice(&bytes)
            .map_err(|_| ControlAuthorizationError::InvalidDocument)?;
        document.validate()?;
        Ok(document)
    }

    /// Resolves and authorizes an exact leaf-certificate digest for one operation.
    #[must_use]
    pub fn authorize(
        &self,
        certificate_sha256: &str,
        operation: &ControlOperation,
    ) -> Option<&ControlPrincipal> {
        self.principals.iter().find(|principal| {
            principal.certificate_sha256 == certificate_sha256
                && role_allows(principal.role, operation)
        })
    }

    fn validate(&self) -> Result<(), ControlAuthorizationError> {
        let mut certificates = BTreeSet::new();
        let mut actors = BTreeMap::new();
        if self.schema_version != 1 || self.principals.is_empty() || self.principals.len() > 10_000
        {
            return Err(ControlAuthorizationError::InvalidDocument);
        }
        for principal in &self.principals {
            if !valid_sha256(&principal.certificate_sha256)
                || !valid_identity(&principal.actor)
                || !certificates.insert(&principal.certificate_sha256)
            {
                return Err(ControlAuthorizationError::InvalidDocument);
            }
            if actors
                .insert(&principal.actor, principal.role)
                .is_some_and(|existing| existing != principal.role)
            {
                return Err(ControlAuthorizationError::InvalidDocument);
            }
        }
        Ok(())
    }
}

/// Control authorization configuration failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlAuthorizationError {
    /// The path is not a bounded regular file.
    InvalidFile,
    /// The JSON document or its semantic constraints are invalid.
    InvalidDocument,
}

impl fmt::Display for ControlAuthorizationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFile => formatter.write_str("invalid control authorization file"),
            Self::InvalidDocument => formatter.write_str("invalid control authorization document"),
        }
    }
}

impl Error for ControlAuthorizationError {}

/// Non-destructive controller dead-letter operations.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ControlDeadLetterAction {
    /// Inspect terminal metadata.
    Inspect,
    /// Requeue a terminal item with its stable identity.
    Replay,
}

/// Machine-readable response emitted by the authenticated control endpoint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControlResponseEnvelope {
    /// Wire schema version.
    pub schema_version: u16,
    /// Echoed request correlation identity.
    pub request_id: String,
    /// Terminal handling classification.
    pub status: ControlResponseStatus,
    /// Non-sensitive operation result.
    pub result: serde_json::Value,
}

/// Terminal control request classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlResponseStatus {
    /// Operation completed synchronously.
    Completed,
    /// Desired intent was durably journaled for reconciliation.
    Accepted,
    /// Operation was rejected without side effects.
    Rejected,
}

/// Validates and dispatches one decoded control request without logging its fields.
#[must_use]
pub fn dispatch_control(
    request: ControlRequestEnvelope,
    readiness: &ControllerReadiness,
) -> (u16, ControlResponseEnvelope) {
    let valid_request_id = valid_identity(&request.request_id);
    if request.schema_version != 1 || !valid_request_id || !valid_operation(&request.operation) {
        return control_response(
            400,
            request.request_id,
            ControlResponseStatus::Rejected,
            "invalid_request",
            readiness,
        );
    }
    match request.operation {
        ControlOperation::Status { .. } => control_response(
            200,
            request.request_id,
            ControlResponseStatus::Completed,
            "status",
            readiness,
        ),
        ControlOperation::Migrate {
            check_only: true, ..
        } => (
            200,
            ControlResponseEnvelope {
                schema_version: 1,
                request_id: request.request_id,
                status: ControlResponseStatus::Completed,
                result: serde_json::json!({"migration_count": crate::store::POSTGRES_MIGRATIONS.len(), "mode": "startup_managed"}),
            },
        ),
        _ => control_response(
            501,
            request.request_id,
            ControlResponseStatus::Rejected,
            "operation_not_implemented",
            readiness,
        ),
    }
}

impl ControllerConfig {
    /// Parses and semantically validates a bounded TOML document.
    pub fn from_toml(document: &str) -> Result<Self, DaemonError> {
        if document.is_empty()
            || document.len() > usize::try_from(MAX_CONFIG_BYTES).unwrap_or(usize::MAX)
        {
            return Err(DaemonError::InvalidConfig("configuration size"));
        }
        let config: Self = toml::from_str(document)
            .map_err(|_| DaemonError::InvalidConfig("configuration syntax"))?;
        config.validate()?;
        Ok(config)
    }

    /// Reads and validates a regular configuration file without following a final symlink.
    pub fn from_file(path: &Path) -> Result<Self, DaemonError> {
        let metadata = fs::symlink_metadata(path).map_err(DaemonError::Io)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_CONFIG_BYTES
        {
            return Err(DaemonError::InvalidConfig("configuration file"));
        }
        let document = fs::read_to_string(path).map_err(DaemonError::Io)?;
        Self::from_toml(&document)
    }

    /// Returns validated database bounds.
    pub fn store_bounds(&self) -> Result<StoreBounds, DaemonError> {
        StoreBounds::new(
            self.database_connections,
            self.database_timeout_ms,
            self.transaction_retries,
        )
        .map_err(DaemonError::Store)
    }

    fn validate(&self) -> Result<(), DaemonError> {
        if self.schema_version != 1 || self.listen.port() == 0 {
            return Err(DaemonError::InvalidConfig("schema or listen address"));
        }
        if !self.database_url_file.is_absolute()
            || !self.database_ca_file.is_absolute()
            || !self.tls_certificate.is_absolute()
            || !self.tls_private_key.is_absolute()
            || self
                .tls_client_ca
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
            || self
                .operator_authorization_file
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
            || self
                .oidc_authorization_file
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
            || self
                .control_authorization_file
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
            || self
                .edge_authorization_file
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
            || self
                .controller_id_file
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
        {
            return Err(DaemonError::InvalidConfig(
                "credential paths must be absolute",
            ));
        }
        let has_certificate_authorizations = self.operator_authorization_file.is_some()
            && self.control_authorization_file.is_some()
            && self.oidc_authorization_file.is_none();
        let has_oidc_authorizations = self.operator_authorization_file.is_none()
            && self.control_authorization_file.is_none()
            && self.oidc_authorization_file.is_some();
        let has_authorizations = self.edge_authorization_file.is_some()
            && (has_certificate_authorizations || has_oidc_authorizations);
        let development_loopback =
            self.development_allow_unauthorized_loopback && self.listen.ip().is_loopback();
        if (!has_authorizations && !development_loopback)
            || (has_authorizations && self.tls_client_ca.is_none())
            || (self.development_allow_unauthorized_loopback && !self.listen.ip().is_loopback())
        {
            return Err(DaemonError::InvalidConfig("endpoint authorization"));
        }
        let identity_is_valid = match (&self.controller_id, &self.controller_id_file) {
            (Some(identity), None) => development_loopback && valid_identity(identity),
            (None, Some(_)) => true,
            _ => false,
        };
        if !identity_is_valid
            || !valid_https_endpoint(&self.object_provider)
            || !valid_https_endpoint(&self.secret_provider)
            || !valid_identity(&self.artifact_signing_key_id)
            || self.database_connections == 0
            || self.database_connections > 64
            || self.database_timeout_ms == 0
            || self.database_timeout_ms > 120_000
            || self.transaction_retries > 16
            || self.database_reconnect_attempts == 0
            || self.database_reconnect_attempts > 16
            || self.database_reconnect_backoff_ms > 60_000
            || self.leader_lease_ms < 1_000
            || self.leader_lease_ms > 300_000
            || self.leader_renew_ms == 0
            || self.leader_renew_ms >= self.leader_lease_ms
            || self.request_workers == 0
            || self.request_workers > 256
            || self.connection_queue == 0
            || self.connection_queue > 4_096
            || self.request_timeout_ms == 0
            || self.request_timeout_ms > 60_000
        {
            return Err(DaemonError::InvalidConfig("operational bounds"));
        }
        Ok(())
    }

    fn controller_identity(&self) -> Result<String, DaemonError> {
        let identity = if let Some(path) = self.controller_id_file.as_deref() {
            read_secret(path)?
        } else {
            self.controller_id
                .clone()
                .ok_or(DaemonError::InvalidConfig("controller identity"))?
        };
        if !valid_identity(&identity) {
            return Err(DaemonError::InvalidConfig("controller identity"));
        }
        Ok(identity)
    }
}

/// Externally visible process lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ControllerState {
    /// Configuration or durable startup is incomplete.
    Starting = 0,
    /// Durable store, leadership, and listener are usable.
    Ready = 1,
    /// Leadership or durable-store renewal failed.
    Degraded = 2,
    /// Admission is closed and accepted work is draining.
    Stopping = 3,
    /// All owned service threads have exited.
    Stopped = 4,
}

/// Cloneable readiness state used by request workers and tests.
#[derive(Clone)]
pub struct ControllerReadiness {
    state: Arc<AtomicU8>,
}

impl ControllerReadiness {
    /// Creates a lifecycle in the starting state.
    #[must_use]
    pub fn starting() -> Self {
        Self {
            state: Arc::new(AtomicU8::new(ControllerState::Starting as u8)),
        }
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub fn state(&self) -> ControllerState {
        match self.state.load(Ordering::Acquire) {
            1 => ControllerState::Ready,
            2 => ControllerState::Degraded,
            3 => ControllerState::Stopping,
            4 => ControllerState::Stopped,
            _ => ControllerState::Starting,
        }
    }

    /// Returns whether traffic may be admitted.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.state() == ControllerState::Ready
    }

    /// Marks durable startup and leadership ready.
    pub fn mark_ready(&self) {
        self.state
            .store(ControllerState::Ready as u8, Ordering::Release);
    }

    /// Fails readiness after a store or leadership failure.
    pub fn mark_degraded(&self) {
        self.state
            .store(ControllerState::Degraded as u8, Ordering::Release);
    }

    /// Closes admission before service threads are joined.
    pub fn begin_shutdown(&self) {
        self.state
            .store(ControllerState::Stopping as u8, Ordering::Release);
    }

    /// Marks the lifecycle stopped after all owned work has drained.
    pub fn finish_shutdown(&self) {
        self.state
            .store(ControllerState::Stopped as u8, Ordering::Release);
    }
}

/// Running controller threads and graceful shutdown ownership.
pub struct RunningController {
    readiness: ControllerReadiness,
    running: Arc<AtomicBool>,
    local_addr: SocketAddr,
    threads: Vec<JoinHandle<()>>,
}

impl RunningController {
    /// Establishes PostgreSQL durability, acquires leadership, loads TLS, and opens bounded admission.
    pub fn start(config: ControllerConfig) -> Result<Self, DaemonError> {
        config.validate()?;
        let database_url = read_secret(&config.database_url_file)?;
        Self::start_with_database_url(config, database_url)
    }

    /// Starts with an already assembled database URL, used by strict direct-argument launch mode.
    pub fn start_with_database_url(
        config: ControllerConfig,
        database_url: String,
    ) -> Result<Self, DaemonError> {
        config.validate()?;
        let controller_id = config.controller_identity()?;
        if database_url.is_empty()
            || database_url.len() > usize::try_from(MAX_SECRET_BYTES).unwrap_or(usize::MAX)
        {
            return Err(DaemonError::InvalidSecret);
        }
        let database_ca = read_database_ca(&config.database_ca_file)?;
        let tls = PostgresTlsConfig::new(
            database_ca,
            config.database_reconnect_attempts,
            config.database_reconnect_backoff_ms,
        )?;
        let mut repository =
            PostgresRepository::connect_tls(&database_url, config.store_bounds()?, tls)?;
        let initially_leading =
            match repository.acquire_leader(&controller_id, now_ms()?, config.leader_lease_ms) {
                Ok(_) => true,
                Err(StoreError::LeaseHeld) => false,
                Err(error) => return Err(error.into()),
            };
        if initially_leading {
            repository.detect_node_health(&controller_id, 15_000, 30_000)?;
            repository.reconcile_once(&controller_id)?;
        }
        let tls = Arc::new(load_tls(
            &config.tls_certificate,
            &config.tls_private_key,
            config.tls_client_ca.as_deref(),
        )?);
        let operator_authorizations = config
            .operator_authorization_file
            .as_deref()
            .map(OperatorAuthorizations::from_file)
            .transpose()
            .map_err(|_| DaemonError::InvalidConfig("operator authorizations"))?
            .map(Arc::new);
        let oidc_authorization_file = config
            .oidc_authorization_file
            .as_ref()
            .map(|path| {
                OidcAuthorizations::from_file(path)
                    .map(|_| Arc::new(path.clone()))
                    .map_err(|_| DaemonError::InvalidConfig("OIDC authorizations"))
            })
            .transpose()?;
        let control_authorizations = config
            .control_authorization_file
            .as_deref()
            .map(ControlAuthorizations::from_file)
            .transpose()
            .map_err(|_| DaemonError::InvalidConfig("control authorizations"))?
            .map(Arc::new);
        let edge_authorizations = config
            .edge_authorization_file
            .as_deref()
            .map(EdgeAuthorizations::from_file)
            .transpose()
            .map_err(|_| DaemonError::InvalidConfig("edge authorizations"))?
            .map(Arc::new);
        let listener = TcpListener::bind(config.listen).map_err(DaemonError::Io)?;
        listener.set_nonblocking(true).map_err(DaemonError::Io)?;
        let local_addr = listener.local_addr().map_err(DaemonError::Io)?;
        let readiness = ControllerReadiness::starting();
        let running = Arc::new(AtomicBool::new(true));
        let (sender, receiver) = mpsc::sync_channel(usize::from(config.connection_queue));
        let receiver = Arc::new(Mutex::new(receiver));
        let mut threads = Vec::with_capacity(usize::from(config.request_workers).saturating_add(2));

        for worker in 0..config.request_workers {
            let worker_receiver = Arc::clone(&receiver);
            let context = RequestWorkerContext {
                readiness: readiness.clone(),
                tls: Arc::clone(&tls),
                running: Arc::clone(&running),
                timeout: Duration::from_millis(config.request_timeout_ms),
                operator_authorizations: operator_authorizations.clone(),
                oidc_authorization_file: oidc_authorization_file.clone(),
                control_authorizations: control_authorizations.clone(),
                edge_authorizations: edge_authorizations.clone(),
                // Each request worker owns an independent admission lane while
                // cloned repositories share the bounded PostgreSQL pool. This
                // prevents a long reconciliation transaction from turning
                // unrelated node heartbeats and endpoint watches into 503s.
                repository: Arc::new(Mutex::new(repository.clone())),
                holder: controller_id.clone(),
                providers: NodeProviderEndpoints {
                    object_provider: config.object_provider.clone(),
                    secret_provider: config.secret_provider.clone(),
                    artifact_signing_key_id: config.artifact_signing_key_id.clone(),
                },
            };
            threads.push(
                thread::Builder::new()
                    .name(format!("faultkeep-control-http-{worker}"))
                    .spawn(move || {
                        request_worker(worker_receiver, context);
                    })
                    .map_err(DaemonError::Thread)?,
            );
        }

        let accept_running = Arc::clone(&running);
        threads.push(
            thread::Builder::new()
                .name("faultkeep-control-accept".into())
                .spawn(move || {
                    accept_loop(listener, sender, accept_running);
                })
                .map_err(DaemonError::Thread)?,
        );

        let renew_running = Arc::clone(&running);
        let renew_readiness = readiness.clone();
        let renew_repository = Arc::new(Mutex::new(repository));
        let renew_id = controller_id.clone();
        let renew_lease_ms = config.leader_lease_ms;
        let renew_interval = Duration::from_millis(config.leader_renew_ms);
        threads.push(
            thread::Builder::new()
                .name("faultkeep-control-leader".into())
                .spawn(move || {
                    while renew_running.load(Ordering::Acquire) {
                        thread::park_timeout(renew_interval);
                        if !renew_running.load(Ordering::Acquire) {
                            break;
                        }
                        let renewed = {
                            let mut store = lock(&renew_repository);
                            now_ms()
                                .ok()
                                .and_then(|now| {
                                    store
                                        .acquire_leader(&renew_id, now, renew_lease_ms)
                                        .ok()
                                        .and_then(|lease| {
                                            store
                                                .detect_node_health(&renew_id, 15_000, 30_000)
                                                .ok()
                                                .and_then(|()| store.reconcile_once(&renew_id).ok())
                                                .map(|_| lease)
                                        })
                                })
                                .is_some()
                        };
                        if renewed {
                            renew_readiness.mark_ready();
                        } else {
                            renew_readiness.mark_degraded();
                        }
                    }
                })
                .map_err(DaemonError::Thread)?,
        );

        if initially_leading {
            readiness.mark_ready();
            tracing::info!(controller_id = %controller_id, listen = %local_addr, "controller ready");
        } else {
            readiness.mark_degraded();
            tracing::info!(controller_id = %controller_id, listen = %local_addr, "controller standing by");
        }
        Ok(Self {
            readiness,
            running,
            local_addr,
            threads,
        })
    }

    /// Returns the TLS listener address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a cloneable readiness observer.
    #[must_use]
    pub fn readiness(&self) -> ControllerReadiness {
        self.readiness.clone()
    }

    /// Stops admission, drains bounded workers, and joins all service threads.
    pub fn shutdown(mut self) -> Result<(), DaemonError> {
        self.readiness.begin_shutdown();
        self.running.store(false, Ordering::Release);
        let _ = TcpStream::connect(self.local_addr);
        for handle in &self.threads {
            handle.thread().unpark();
        }
        for handle in self.threads.drain(..) {
            handle.join().map_err(|_| DaemonError::ThreadPanicked)?;
        }
        self.readiness.finish_shutdown();
        tracing::info!("controller stopped");
        Ok(())
    }
}

fn accept_loop(listener: TcpListener, sender: SyncSender<TcpStream>, running: Arc<AtomicBool>) {
    while running.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => match sender.try_send(stream) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    tracing::warn!(reason = "connection_queue_full", "request rejected")
                }
                Err(TrySendError::Disconnected(_)) => break,
            },
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(error) => {
                tracing::error!(error_kind = ?error.kind(), "listener failed closed");
                break;
            }
        }
    }
}

struct RequestWorkerContext {
    readiness: ControllerReadiness,
    tls: Arc<ServerConfig>,
    running: Arc<AtomicBool>,
    timeout: Duration,
    operator_authorizations: Option<Arc<OperatorAuthorizations>>,
    oidc_authorization_file: Option<Arc<PathBuf>>,
    control_authorizations: Option<Arc<ControlAuthorizations>>,
    edge_authorizations: Option<Arc<EdgeAuthorizations>>,
    repository: Arc<Mutex<PostgresRepository>>,
    holder: String,
    providers: NodeProviderEndpoints,
}

fn request_worker(receiver: Arc<Mutex<Receiver<TcpStream>>>, context: RequestWorkerContext) {
    while context.running.load(Ordering::Acquire) {
        let received = lock(&receiver).recv_timeout(Duration::from_millis(50));
        match received {
            Ok(stream) => {
                if let Err(error) = serve_connection(stream, &context) {
                    tracing::warn!(error_kind = ?error.kind(), "health request failed");
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn serve_connection(stream: TcpStream, context: &RequestWorkerContext) -> io::Result<()> {
    stream.set_read_timeout(Some(context.timeout))?;
    stream.set_write_timeout(Some(context.timeout))?;
    let connection = ServerConnection::new(Arc::clone(&context.tls)).map_err(io::Error::other)?;
    let mut stream = StreamOwned::new(connection, stream);
    let mut request = Vec::with_capacity(512);
    let mut buffer = [0_u8; 512];
    let mut header_end = None;
    while request.len() < MAX_HTTP_HEADER_BYTES {
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
        if let Some(index) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            header_end = Some(index.saturating_add(4));
            break;
        }
    }
    let Some(header_end) = header_end else {
        return write_http_response(
            &mut stream,
            "431 Request Header Fields Too Large",
            "{\"error\":\"invalid_headers\"}",
        );
    };
    let headers = std::str::from_utf8(&request[..header_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP headers"))?;
    let content_length = parse_content_length(headers)?;
    if content_length > MAX_CONTROL_BODY_BYTES {
        return write_http_response(
            &mut stream,
            "413 Content Too Large",
            "{\"error\":\"request_too_large\"}",
        );
    }
    let total = header_end
        .checked_add(content_length)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "request length overflow"))?;
    while request.len() < total {
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read.min(total.saturating_sub(request.len()))]);
    }
    if request.len() < total {
        return write_http_response(
            &mut stream,
            "400 Bad Request",
            "{\"error\":\"truncated_request\"}",
        );
    }
    let (status, body) = response_for(
        &request[..total],
        header_end,
        authenticated_node_peer(&stream),
        context,
    );
    write_http_response(&mut stream, status, &body)
}

fn write_http_response(stream: &mut impl Write, status: &str, body: &str) -> io::Result<()> {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

fn response_for(
    request: &[u8],
    header_end: usize,
    peer: Option<AuthenticatedNodePeer>,
    context: &RequestWorkerContext,
) -> (&'static str, String) {
    let first_line = request[..header_end]
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    if first_line == b"GET /health HTTP/1.1\r" {
        ("200 OK", "{\"live\":true}".into())
    } else if first_line == b"GET /ready HTTP/1.1\r" && context.readiness.is_ready() {
        ("200 OK", "{\"ready\":true}".into())
    } else if first_line == b"GET /ready HTTP/1.1\r" {
        ("503 Service Unavailable", "{\"ready\":false}".into())
    } else if first_line == b"POST /v1/desired HTTP/1.1\r" {
        let Some(peer) = peer.as_ref() else {
            return (
                "403 Forbidden",
                "{\"error\":\"client_certificate_required\"}".into(),
            );
        };
        let Some(mut repository) = lock_repository(&context.repository) else {
            return (
                "503 Service Unavailable",
                "{\"error\":\"backpressure\"}".into(),
            );
        };
        let (status, body) = if context.oidc_authorization_file.is_some() {
            let Ok(principal) = authenticate_oidc(request, header_end, peer, context) else {
                return ("403 Forbidden", "{\"error\":\"forbidden\"}".into());
            };
            handle_desired_state_json_as(
                &request[header_end..],
                &principal.operator_principal(),
                &mut *repository,
            )
        } else {
            let Some(authorizations) = context.operator_authorizations.as_deref() else {
                return ("403 Forbidden", "{\"error\":\"forbidden\"}".into());
            };
            handle_desired_state_json(
                &request[header_end..],
                &peer.certificate_sha256,
                authorizations,
                &mut *repository,
            )
        };
        (http_status(status), body)
    } else if first_line == b"POST /v1/control HTTP/1.1\r" {
        let Some(peer) = peer.as_ref() else {
            return (
                "403 Forbidden",
                "{\"error\":\"client_certificate_required\"}".into(),
            );
        };
        let decoded = serde_json::from_slice::<ControlRequestEnvelope>(&request[header_end..]);
        let Ok(decoded) = decoded else {
            return ("400 Bad Request", "{\"error\":\"invalid_request\"}".into());
        };
        if decoded.schema_version != 1
            || !valid_identity(&decoded.request_id)
            || !valid_operation(&decoded.operation)
        {
            return ("400 Bad Request", "{\"error\":\"invalid_request\"}".into());
        }
        let actor = if context.oidc_authorization_file.is_some() {
            let Ok(principal) = authenticate_oidc(request, header_end, peer, context) else {
                return ("403 Forbidden", "{\"error\":\"forbidden\"}".into());
            };
            if !oidc_allows_control(&principal, &decoded.operation, &context.repository) {
                return ("403 Forbidden", "{\"error\":\"forbidden\"}".into());
            }
            principal.actor
        } else {
            let Some(authorizations) = context.control_authorizations.as_deref() else {
                return ("403 Forbidden", "{\"error\":\"forbidden\"}".into());
            };
            let Some(principal) =
                authorizations.authorize(&peer.certificate_sha256, &decoded.operation)
            else {
                return ("403 Forbidden", "{\"error\":\"forbidden\"}".into());
            };
            principal.actor.clone()
        };
        tracing::info!(
            actor = %actor,
            operation = control_operation_name(&decoded.operation),
            request_id = %decoded.request_id,
            "control authorization granted"
        );
        let (status, response) = dispatch_authenticated_control(
            decoded,
            &context.readiness,
            &context.repository,
            &context.holder,
            &actor,
        );
        let status = match status {
            200 => "200 OK",
            202 => "202 Accepted",
            400 => "400 Bad Request",
            403 => "403 Forbidden",
            404 => "404 Not Found",
            409 => "409 Conflict",
            501 => "501 Not Implemented",
            503 => "503 Service Unavailable",
            _ => "500 Internal Server Error",
        };
        let body = serde_json::to_string(&response)
            .unwrap_or_else(|_| "{\"error\":\"serialization_failure\"}".into());
        (status, body)
    } else if first_line == b"POST /v1/edge/endpoints/watch HTTP/1.1\r" {
        let Some(peer) = peer.as_ref() else {
            return (
                "403 Forbidden",
                "{\"error\":\"client_certificate_required\"}".into(),
            );
        };
        let Some(principal) = context
            .edge_authorizations
            .as_deref()
            .and_then(|authorizations| authorizations.authorize(&peer.certificate_sha256))
        else {
            return ("403 Forbidden", "{\"error\":\"forbidden\"}".into());
        };
        tracing::info!(actor = %principal.actor, "edge endpoint authorization granted");
        dispatch_edge_endpoint(
            &request[header_end..],
            &context.repository,
            &context.holder,
            &principal.projects,
        )
    } else if first_line.starts_with(b"POST /v1/node/") {
        let Some(peer) = peer else {
            return (
                "403 Forbidden",
                "{\"error\":\"client_certificate_required\"}".into(),
            );
        };
        dispatch_node_endpoint(
            first_line,
            &request[header_end..],
            &context.repository,
            &context.holder,
            &peer,
            &context.providers,
        )
    } else {
        ("404 Not Found", "{\"error\":\"not_found\"}".into())
    }
}

fn http_status(status: u16) -> &'static str {
    match status {
        200 => "200 OK",
        201 => "201 Created",
        400 => "400 Bad Request",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        409 => "409 Conflict",
        413 => "413 Content Too Large",
        503 => "503 Service Unavailable",
        _ => "500 Internal Server Error",
    }
}

fn dispatch_edge_endpoint(
    body: &[u8],
    repository: &Mutex<PostgresRepository>,
    holder: &str,
    projects: &BTreeSet<crate::model::ProjectId>,
) -> (&'static str, String) {
    let Some(mut repository) = lock_repository(repository) else {
        return (
            "503 Service Unavailable",
            "{\"error\":\"backpressure\"}".into(),
        );
    };
    let now = match now_ms() {
        Ok(now) => now,
        Err(_) => {
            return (
                "503 Service Unavailable",
                "{\"error\":\"clock_unavailable\"}".into(),
            );
        }
    };
    let result = serde_json::from_slice::<EndpointWatchRequest>(body)
        .map_err(|_| StoreError::InvalidInput)
        .and_then(|request| repository.watch_ready_endpoints(holder, projects, &request, now))
        .and_then(to_json_value);
    match result {
        Ok(value) => (
            "200 OK",
            serde_json::to_string(&value)
                .unwrap_or_else(|_| "{\"error\":\"serialization_failure\"}".into()),
        ),
        Err(StoreError::Conflict) => ("409 Conflict", "{\"error\":\"snapshot_changed\"}".into()),
        Err(error) => node_store_error(error),
    }
}

fn authenticated_node_peer(
    stream: &StreamOwned<ServerConnection, TcpStream>,
) -> Option<AuthenticatedNodePeer> {
    let certificate = stream.conn.peer_certificates()?.first()?;
    let digest = Sha256::digest(certificate.as_ref());
    let mut certificate_sha256 = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(certificate_sha256, "{byte:02x}");
    }
    Some(AuthenticatedNodePeer { certificate_sha256 })
}

fn authenticate_oidc(
    request: &[u8],
    header_end: usize,
    peer: &AuthenticatedNodePeer,
    context: &RequestWorkerContext,
) -> Result<OidcPrincipal, ()> {
    let path = context.oidc_authorization_file.as_deref().ok_or(())?;
    let headers = std::str::from_utf8(request.get(..header_end).ok_or(())?).map_err(|_| ())?;
    let token = parse_bearer_token(headers)?.ok_or(())?;
    let document = OidcAuthorizations::from_file(path).map_err(|error| {
        tracing::warn!(error = ?error, "operator authorization reload failed closed");
    })?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ())?
        .as_secs();
    document
        .authenticate(token, &peer.certificate_sha256, now)
        .cloned()
        .map_err(|error| {
            tracing::warn!(error = ?error, "operator authentication rejected");
        })
}

fn parse_bearer_token(headers: &str) -> Result<Option<&str>, ()> {
    let mut token = None;
    for line in headers.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.eq_ignore_ascii_case("authorization") {
            continue;
        }
        if token.is_some() {
            return Err(());
        }
        let value = value.trim();
        let candidate = value.strip_prefix("Bearer ").ok_or(())?;
        if candidate.is_empty()
            || candidate.len() > 16 * 1024
            || candidate
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        {
            return Err(());
        }
        token = Some(candidate);
    }
    Ok(token)
}

fn oidc_allows_control(
    principal: &OidcPrincipal,
    operation: &ControlOperation,
    repository: &Mutex<PostgresRepository>,
) -> bool {
    let project = match operation {
        ControlOperation::OperationGet { project_id, .. }
        | ControlOperation::OperationCancel { project_id, .. } => project_id.clone(),
        ControlOperation::CapacityDemand { project_id, .. } => Some(project_id.clone()),
        ControlOperation::Rollout { service, .. } | ControlOperation::Rollback { service, .. } => {
            let Some(repository) = lock_repository(repository) else {
                return false;
            };
            match repository.service(&crate::model::ResourceId(service.clone())) {
                Ok(Some(service)) => Some(service.spec.project.0),
                _ => return false,
            }
        }
        ControlOperation::Invoke { function, .. } => {
            let Some(repository) = lock_repository(repository) else {
                return false;
            };
            match repository.function(&crate::model::ResourceId(function.clone())) {
                Ok(Some(function)) => Some(function.spec.project_id.0),
                _ => return false,
            }
        }
        ControlOperation::Status { .. }
        | ControlOperation::Drain { .. }
        | ControlOperation::DrainAll { .. }
        | ControlOperation::DeadLetter { .. }
        | ControlOperation::Migrate { .. }
        | ControlOperation::Acceptance { .. } => None,
    };
    oidc_allows_resolved_control(principal, operation, project.as_deref())
}

fn oidc_allows_resolved_control(
    principal: &OidcPrincipal,
    operation: &ControlOperation,
    project: Option<&str>,
) -> bool {
    role_allows(principal.control_role, operation)
        && project.map_or_else(
            || principal.is_platform_admin(),
            |project| principal.permits_project(project),
        )
}

fn dispatch_node_endpoint(
    first_line: &[u8],
    body: &[u8],
    repository: &Mutex<PostgresRepository>,
    holder: &str,
    peer: &AuthenticatedNodePeer,
    providers: &NodeProviderEndpoints,
) -> (&'static str, String) {
    let operation = if first_line == b"POST /v1/node/enroll HTTP/1.1\r" {
        "enroll"
    } else if first_line == b"POST /v1/node/heartbeat HTTP/1.1\r" {
        "heartbeat"
    } else if first_line == b"POST /v1/node/assignments/watch HTTP/1.1\r" {
        "watch"
    } else if first_line == b"POST /v1/node/assignments/report HTTP/1.1\r" {
        "report"
    } else {
        return ("404 Not Found", "{\"error\":\"not_found\"}".into());
    };
    let Some(mut repository) = lock_repository(repository) else {
        tracing::warn!(
            operation,
            reason = "repository_busy",
            "node request rejected"
        );
        return (
            "503 Service Unavailable",
            "{\"error\":\"backpressure\"}".into(),
        );
    };
    let now = match now_ms() {
        Ok(now) => now,
        Err(_) => {
            tracing::error!(
                operation,
                reason = "clock_unavailable",
                "node request rejected"
            );
            return (
                "503 Service Unavailable",
                "{\"error\":\"clock_unavailable\"}".into(),
            );
        }
    };
    let result = if operation == "enroll" {
        serde_json::from_slice::<NodeEnrollRequest>(body)
            .map_err(|_| StoreError::InvalidInput)
            .and_then(|request| repository.enroll_node(holder, peer, &request, now))
            .and_then(to_json_value)
    } else if operation == "heartbeat" {
        serde_json::from_slice::<NodeHeartbeatRequest>(body)
            .map_err(|_| StoreError::InvalidInput)
            .and_then(|request| repository.heartbeat_node(holder, peer, &request, now))
            .and_then(to_json_value)
    } else if operation == "watch" {
        serde_json::from_slice::<AssignmentWatchRequest>(body)
            .map_err(|_| StoreError::InvalidInput)
            .and_then(|request| {
                repository.watch_node_assignments(holder, peer, &request, providers, now)
            })
            .and_then(to_json_value)
    } else {
        serde_json::from_slice::<AssignmentReportRequest>(body)
            .map_err(|_| StoreError::InvalidInput)
            .and_then(|request| repository.report_node_assignments(holder, peer, &request, now))
            .and_then(to_json_value)
    };
    match result {
        Ok(value) => (
            "200 OK",
            serde_json::to_string(&value)
                .unwrap_or_else(|_| "{\"error\":\"serialization_failure\"}".into()),
        ),
        Err(error) => {
            tracing::warn!(operation, store_error = ?error, "node request rejected");
            node_store_error(error)
        }
    }
}

fn to_json_value<T: Serialize>(value: T) -> Result<serde_json::Value, StoreError> {
    serde_json::to_value(value).map_err(|_| StoreError::CorruptSnapshot)
}

fn node_store_error(error: StoreError) -> (&'static str, String) {
    let (status, code) = match error {
        StoreError::InvalidInput => ("400 Bad Request", "invalid_request"),
        StoreError::NotFound => ("404 Not Found", "resource_not_found"),
        StoreError::IdempotencyMismatch | StoreError::Conflict => {
            ("409 Conflict", "idempotency_conflict")
        }
        StoreError::Fenced | StoreError::LeaseHeld => ("403 Forbidden", "stale_fence"),
        StoreError::Unauthenticated => ("403 Forbidden", "identity_mismatch"),
        _ => ("503 Service Unavailable", "store_unavailable"),
    };
    (status, format!("{{\"error\":\"{code}\"}}"))
}

fn dispatch_authenticated_control(
    request: ControlRequestEnvelope,
    readiness: &ControllerReadiness,
    repository: &Mutex<PostgresRepository>,
    holder: &str,
    actor: &str,
) -> (u16, ControlResponseEnvelope) {
    if request.schema_version != 1
        || !valid_identity(&request.request_id)
        || !valid_operation(&request.operation)
    {
        return control_response(
            400,
            request.request_id,
            ControlResponseStatus::Rejected,
            "invalid_request",
            readiness,
        );
    }
    if matches!(request.operation, ControlOperation::Status { .. }) {
        return control_response(
            200,
            request.request_id,
            ControlResponseStatus::Completed,
            "status",
            readiness,
        );
    }
    if let ControlOperation::OperationGet {
        operation_id,
        project_id,
    } = &request.operation
    {
        let Some(repository) = lock_repository(repository) else {
            return control_response(
                503,
                request.request_id,
                ControlResponseStatus::Rejected,
                "backpressure",
                readiness,
            );
        };
        return match repository.control_operation(actor, project_id.as_deref(), operation_id) {
            Ok(result) => durable_operation_response(request.request_id, result),
            Err(error) => control_store_error(request.request_id, error, readiness),
        };
    }
    if let ControlOperation::OperationCancel {
        operation_id,
        project_id,
    } = &request.operation
    {
        let Some(repository) = lock_repository(repository) else {
            return control_response(
                503,
                request.request_id,
                ControlResponseStatus::Rejected,
                "backpressure",
                readiness,
            );
        };
        return match repository.cancel_control_operation(
            holder,
            actor,
            project_id.as_deref(),
            operation_id,
        ) {
            Ok(result) => durable_operation_response(request.request_id, result),
            Err(error) => control_store_error(request.request_id, error, readiness),
        };
    }
    let command = match request.operation {
        ControlOperation::Status { .. } => unreachable!("status returned above"),
        ControlOperation::OperationGet { .. } | ControlOperation::OperationCancel { .. } => {
            unreachable!("operation management returned above")
        }
        ControlOperation::Drain { node, force } => DurableControlCommand::Drain { node, force },
        ControlOperation::DrainAll { timeout_seconds } => {
            DurableControlCommand::DrainAll { timeout_seconds }
        }
        ControlOperation::Rollout { service, revision } => {
            DurableControlCommand::Rollout { service, revision }
        }
        ControlOperation::Rollback { service, revision } => {
            DurableControlCommand::Rollback { service, revision }
        }
        ControlOperation::Invoke {
            function,
            payload_digest,
            asynchronous,
        } => DurableControlCommand::Invoke {
            function,
            payload_digest,
            asynchronous,
        },
        ControlOperation::DeadLetter { action, invocation } => DurableControlCommand::DeadLetter {
            action: match action {
                ControlDeadLetterAction::Inspect => DurableDeadLetterAction::Inspect,
                ControlDeadLetterAction::Replay => DurableDeadLetterAction::Replay,
            },
            invocation,
        },
        ControlOperation::CapacityDemand {
            project_id,
            function_id,
            revision_id,
            ticket,
            wait_until_ms,
        } => DurableControlCommand::CapacityDemand {
            project_id,
            function_id,
            revision_id,
            ticket,
            wait_until_ms,
        },
        ControlOperation::Migrate { config, check_only } => {
            DurableControlCommand::Migrate { config, check_only }
        }
        ControlOperation::Acceptance { name, parameters } => {
            DurableControlCommand::Acceptance { name, parameters }
        }
    };
    let Some(repository) = lock_repository(repository) else {
        return control_response(
            503,
            request.request_id,
            ControlResponseStatus::Rejected,
            "backpressure",
            readiness,
        );
    };
    match repository.submit_control_command(holder, actor, &request.request_id, &command) {
        Ok(result) => {
            let (code, status) = match result.state {
                DurableCommandState::Accepted | DurableCommandState::Reconciling => {
                    (202, ControlResponseStatus::Accepted)
                }
                DurableCommandState::Succeeded => (200, ControlResponseStatus::Completed),
                DurableCommandState::Failed => (409, ControlResponseStatus::Rejected),
                DurableCommandState::Cancelled => (409, ControlResponseStatus::Rejected),
            };
            (
                code,
                ControlResponseEnvelope {
                    schema_version: 1,
                    request_id: result.request_id,
                    status,
                    result: serde_json::json!({
                        "operation_id": result.operation_id,
                        "actor": result.actor,
                        "project_id": result.project_id,
                        "payload_fingerprint": result.payload_fingerprint,
                        "controller_epoch": result.controller_epoch,
                        "command_state": result.state,
                        "details": result.result,
                    }),
                },
            )
        }
        Err(error) => control_store_error(request.request_id, error, readiness),
    }
}

fn durable_operation_response(
    request_id: String,
    result: crate::store::DurableCommandResult,
) -> (u16, ControlResponseEnvelope) {
    (
        200,
        ControlResponseEnvelope {
            schema_version: 1,
            request_id,
            status: ControlResponseStatus::Completed,
            result: serde_json::json!({
                "operation_id": result.operation_id,
                "actor": result.actor,
                "project_id": result.project_id,
                "payload_fingerprint": result.payload_fingerprint,
                "controller_epoch": result.controller_epoch,
                "command_state": result.state,
                "details": result.result,
            }),
        },
    )
}

fn control_store_error(
    request_id: String,
    error: StoreError,
    readiness: &ControllerReadiness,
) -> (u16, ControlResponseEnvelope) {
    let (code, label) = match error {
        StoreError::InvalidInput => (400, "invalid_request"),
        StoreError::NotFound => (404, "resource_not_found"),
        StoreError::IdempotencyMismatch => (409, "idempotency_conflict"),
        StoreError::Conflict => (409, "operation_not_cancellable"),
        StoreError::Fenced | StoreError::LeaseHeld => (403, "leader_fenced"),
        _ => (503, "store_unavailable"),
    };
    control_response(
        code,
        request_id,
        ControlResponseStatus::Rejected,
        label,
        readiness,
    )
}

fn parse_content_length(headers: &str) -> io::Result<usize> {
    let mut length = None;
    for line in headers.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "transfer encoding is unsupported",
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate content length",
                ));
            }
            length = Some(value.trim().parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid content length")
            })?);
        }
    }
    Ok(length.unwrap_or(0))
}

fn valid_operation(operation: &ControlOperation) -> bool {
    match operation {
        ControlOperation::Status {
            timeout_seconds, ..
        }
        | ControlOperation::DrainAll { timeout_seconds } => *timeout_seconds <= 86_400,
        ControlOperation::OperationGet {
            operation_id,
            project_id,
        }
        | ControlOperation::OperationCancel {
            operation_id,
            project_id,
        } => {
            valid_identity(operation_id)
                && project_id
                    .as_ref()
                    .is_none_or(|project| valid_identity(project))
        }
        ControlOperation::Drain { node, .. } => valid_identity(node),
        ControlOperation::Rollout { service, revision }
        | ControlOperation::Rollback { service, revision } => {
            valid_identity(service) && valid_identity(revision)
        }
        ControlOperation::Invoke {
            function,
            payload_digest,
            ..
        } => valid_identity(function) && valid_sha256(payload_digest),
        ControlOperation::DeadLetter { invocation, .. } => valid_identity(invocation),
        ControlOperation::CapacityDemand {
            project_id,
            function_id,
            revision_id,
            ticket,
            wait_until_ms,
        } => {
            valid_identity(project_id)
                && valid_identity(function_id)
                && valid_identity(revision_id)
                && *ticket > 0
                && *wait_until_ms > 0
        }
        ControlOperation::Migrate { config, .. } => config
            .as_ref()
            .is_none_or(|value| !value.is_empty() && value.len() <= 1_024),
        ControlOperation::Acceptance { name, parameters } => {
            valid_identity(name)
                && parameters.len() <= 32
                && parameters.iter().all(|(key, value)| {
                    valid_identity(key)
                        && value.len() <= 1_024
                        && !value.contains(['\0', '\n', '\r'])
                })
        }
    }
}

fn role_allows(role: ControlRole, operation: &ControlOperation) -> bool {
    match role {
        ControlRole::Administrator => true,
        ControlRole::Operator => matches!(
            operation,
            ControlOperation::Status { .. }
                | ControlOperation::OperationGet { .. }
                | ControlOperation::OperationCancel { .. }
                | ControlOperation::Drain { .. }
                | ControlOperation::DrainAll { .. }
                | ControlOperation::Rollout { .. }
                | ControlOperation::Rollback { .. }
                | ControlOperation::Invoke { .. }
                | ControlOperation::DeadLetter { .. }
        ),
        ControlRole::CapacityReporter => {
            matches!(
                operation,
                ControlOperation::CapacityDemand { .. }
                    | ControlOperation::OperationGet { .. }
                    | ControlOperation::OperationCancel { .. }
            )
        }
        ControlRole::MigrationAdministrator => matches!(
            operation,
            ControlOperation::Status { .. }
                | ControlOperation::OperationGet { .. }
                | ControlOperation::OperationCancel { .. }
                | ControlOperation::Migrate { .. }
        ),
        ControlRole::AcceptanceRunner => matches!(
            operation,
            ControlOperation::Status { .. }
                | ControlOperation::OperationGet { .. }
                | ControlOperation::OperationCancel { .. }
                | ControlOperation::Acceptance { .. }
        ),
    }
}

const fn control_operation_name(operation: &ControlOperation) -> &'static str {
    match operation {
        ControlOperation::Status { .. } => "status",
        ControlOperation::OperationGet { .. } => "operation_get",
        ControlOperation::OperationCancel { .. } => "operation_cancel",
        ControlOperation::Drain { .. } => "drain",
        ControlOperation::DrainAll { .. } => "drain_all",
        ControlOperation::Rollout { .. } => "rollout",
        ControlOperation::Rollback { .. } => "rollback",
        ControlOperation::Invoke { .. } => "invoke",
        ControlOperation::DeadLetter { .. } => "dead_letter",
        ControlOperation::CapacityDemand { .. } => "capacity_demand",
        ControlOperation::Migrate { .. } => "migrate",
        ControlOperation::Acceptance { .. } => "acceptance",
    }
}

fn control_response(
    code: u16,
    request_id: String,
    status: ControlResponseStatus,
    result: &str,
    readiness: &ControllerReadiness,
) -> (u16, ControlResponseEnvelope) {
    let state = match readiness.state() {
        ControllerState::Starting => "starting",
        ControllerState::Ready => "ready",
        ControllerState::Degraded => "degraded",
        ControllerState::Stopping => "stopping",
        ControllerState::Stopped => "stopped",
    };
    (
        code,
        ControlResponseEnvelope {
            schema_version: 1,
            request_id,
            status,
            result: serde_json::json!({"code": result, "ready": readiness.is_ready(), "state": state}),
        },
    )
}

fn load_tls(
    certificate: &Path,
    private_key: &Path,
    client_ca: Option<&Path>,
) -> Result<ServerConfig, DaemonError> {
    let certificates = CertificateDer::pem_file_iter(certificate)
        .map_err(|_| DaemonError::InvalidTls)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DaemonError::InvalidTls)?;
    if certificates.is_empty() {
        return Err(DaemonError::InvalidTls);
    }
    validate_secret_file(private_key)?;
    let key = PrivateKeyDer::from_pem_file(private_key).map_err(|_| DaemonError::InvalidTls)?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| DaemonError::InvalidTls)?;
    if let Some(client_ca) = client_ca {
        let mut roots = rustls::RootCertStore::empty();
        let authorities = CertificateDer::pem_file_iter(client_ca)
            .map_err(|_| DaemonError::InvalidTls)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DaemonError::InvalidTls)?;
        if authorities.is_empty() {
            return Err(DaemonError::InvalidTls);
        }
        for authority in authorities {
            roots.add(authority).map_err(|_| DaemonError::InvalidTls)?;
        }
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|_| DaemonError::InvalidTls)?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certificates, key)
            .map_err(|_| DaemonError::InvalidTls)
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certificates, key)
            .map_err(|_| DaemonError::InvalidTls)
    }
}

/// Reads a strict password file and inserts its percent-encoded value into a passwordless PostgreSQL URL.
pub fn database_url_with_password(base: &str, password_file: &Path) -> Result<String, DaemonError> {
    if base.len() > usize::try_from(MAX_SECRET_BYTES).unwrap_or(usize::MAX)
        || !(base.starts_with("postgres://") || base.starts_with("postgresql://"))
    {
        return Err(DaemonError::InvalidConfig("database URL"));
    }
    let scheme_end = base
        .find("://")
        .ok_or(DaemonError::InvalidConfig("database URL"))?
        + 3;
    let authority_end = base[scheme_end..]
        .find(['/', '?', '#'])
        .map_or(base.len(), |index| scheme_end + index);
    let authority = &base[scheme_end..authority_end];
    let at = authority
        .rfind('@')
        .ok_or(DaemonError::InvalidConfig("database URL user"))?;
    let user_info = &authority[..at];
    if user_info.is_empty() || user_info.contains(':') {
        return Err(DaemonError::InvalidConfig("database URL password conflict"));
    }
    let password = read_secret(password_file)?;
    let encoded = percent_encode_secret(password.as_bytes());
    let insertion = scheme_end + at;
    let mut result =
        String::with_capacity(base.len().saturating_add(encoded.len()).saturating_add(1));
    result.push_str(&base[..insertion]);
    result.push(':');
    result.push_str(&encoded);
    result.push_str(&base[insertion..]);
    Ok(result)
}

fn percent_encode_secret(value: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(value.len().saturating_mul(3));
    for &byte in value {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    encoded
}

fn read_secret(path: &Path) -> Result<String, DaemonError> {
    validate_secret_file(path)?;
    let value = fs::read_to_string(path).map_err(DaemonError::Io)?;
    let value = value.trim();
    if value.is_empty()
        || value.len() > usize::try_from(MAX_SECRET_BYTES).unwrap_or(usize::MAX)
        || value.contains(['\0', '\n', '\r'])
    {
        return Err(DaemonError::InvalidSecret);
    }
    Ok(value.to_owned())
}

fn read_database_ca(path: &Path) -> Result<Vec<u8>, DaemonError> {
    let metadata = fs::symlink_metadata(path).map_err(DaemonError::Io)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_CONFIG_BYTES
    {
        return Err(DaemonError::InvalidSecret);
    }
    fs::read(path).map_err(DaemonError::Io)
}

fn validate_secret_file(path: &Path) -> Result<(), DaemonError> {
    let metadata = fs::symlink_metadata(path).map_err(DaemonError::Io)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > MAX_SECRET_BYTES
    {
        return Err(DaemonError::InvalidSecret);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(DaemonError::InvalidSecret);
        }
    }
    Ok(())
}

fn valid_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_https_endpoint(value: &str) -> bool {
    value.starts_with("https://")
        && value.len() > "https://".len()
        && value.len() <= 2_048
        && !value.contains(['\0', '\n', '\r'])
}

fn now_ms() -> Result<u64, DaemonError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| DaemonError::Clock)?;
    u64::try_from(duration.as_millis()).map_err(|_| DaemonError::Clock)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn lock_repository<T>(mutex: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    lock_repository_for(mutex, REPOSITORY_LOCK_TIMEOUT)
}

fn lock_repository_for<T>(mutex: &Mutex<T>, timeout: Duration) -> Option<MutexGuard<'_, T>> {
    let deadline = Instant::now() + timeout;
    loop {
        match mutex.try_lock() {
            Ok(guard) => return Some(guard),
            Err(TryLockError::Poisoned(error)) => return Some(error.into_inner()),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(TryLockError::WouldBlock) => return None,
        }
    }
}

const fn default_database_connections() -> u16 {
    8
}
const fn default_database_timeout_ms() -> u64 {
    5_000
}
const fn default_transaction_retries() -> u8 {
    3
}

const fn default_database_reconnect_attempts() -> u8 {
    3
}

const fn default_database_reconnect_backoff_ms() -> u64 {
    250
}
const fn default_leader_lease_ms() -> u64 {
    15_000
}
const fn default_leader_renew_ms() -> u64 {
    5_000
}
const fn default_workers() -> u16 {
    8
}
const fn default_connection_queue() -> u16 {
    128
}
const fn default_request_timeout_ms() -> u64 {
    3_000
}
fn default_artifact_signing_key_id() -> String {
    "platform-artifacts-v1".into()
}

/// Controller configuration, startup, or lifecycle failure.
#[derive(Debug)]
pub enum DaemonError {
    /// Strict configuration validation failed.
    InvalidConfig(&'static str),
    /// Credential file content or permissions are unsafe.
    InvalidSecret,
    /// TLS certificate or key parsing failed.
    InvalidTls,
    /// Durable repository startup or leadership failed.
    Store(StoreError),
    /// File or socket operation failed.
    Io(io::Error),
    /// Service thread creation failed.
    Thread(io::Error),
    /// A service thread panicked.
    ThreadPanicked,
    /// System clock cannot produce the bounded store timestamp.
    Clock,
}

impl fmt::Display for DaemonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(field) => write!(formatter, "invalid controller {field}"),
            Self::InvalidSecret => formatter.write_str("invalid controller secret file"),
            Self::InvalidTls => formatter.write_str("invalid controller TLS identity"),
            Self::Store(error) => write!(formatter, "controller store startup failed: {error}"),
            Self::Io(error) => write!(formatter, "controller I/O failed: {error}"),
            Self::Thread(error) => write!(formatter, "controller thread creation failed: {error}"),
            Self::ThreadPanicked => formatter.write_str("controller service thread panicked"),
            Self::Clock => formatter.write_str("controller clock is unavailable"),
        }
    }
}

impl Error for DaemonError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            Self::Io(error) | Self::Thread(error) => Some(error),
            _ => None,
        }
    }
}

impl From<StoreError> for DaemonError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desired_api::OperatorRole;
    use crate::model::ProjectId;
    use std::sync::Barrier;

    fn oidc_principal(operator_role: OperatorRole, control_role: ControlRole) -> OidcPrincipal {
        OidcPrincipal {
            subject: "operator@example.test".into(),
            identity_version: 1,
            certificate_sha256: "ab".repeat(32),
            actor: "operator-a".into(),
            operator_role,
            control_role,
            projects: BTreeSet::from([ProjectId("project-a".into())]),
        }
    }

    #[test]
    fn repository_lock_waits_for_short_contention_and_remains_bounded() {
        let repository = Arc::new(Mutex::new(()));
        let acquired = Arc::new(Barrier::new(2));
        let holder_repository = Arc::clone(&repository);
        let holder_acquired = Arc::clone(&acquired);
        let holder = thread::spawn(move || {
            let _guard = lock(&holder_repository);
            holder_acquired.wait();
            thread::sleep(Duration::from_millis(10));
        });
        acquired.wait();

        assert!(lock_repository_for(&repository, Duration::from_secs(1)).is_some());
        holder.join().expect("lock holder remains healthy");

        let _guard = lock(&repository);
        assert!(lock_repository_for(&repository, Duration::ZERO).is_none());
    }

    #[test]
    fn bearer_header_is_exact_bounded_and_unique() {
        assert_eq!(
            parse_bearer_token(
                "POST /v1/control HTTP/1.1\r\nAuthorization: Bearer header.claims.signature\r\n\r\n"
            ),
            Ok(Some("header.claims.signature"))
        );
        assert_eq!(
            parse_bearer_token("POST / HTTP/1.1\r\nAuthorization: Basic value\r\n\r\n"),
            Err(())
        );
        assert_eq!(
            parse_bearer_token(
                "POST / HTTP/1.1\r\nAuthorization: Bearer one\r\nauthorization: Bearer two\r\n\r\n"
            ),
            Err(())
        );
    }

    #[test]
    fn oidc_control_roles_and_projects_fail_closed() {
        let project_operator = oidc_principal(OperatorRole::Deployer, ControlRole::Operator);
        let rollout = ControlOperation::Rollout {
            service: "service-a".into(),
            revision: "revision-a".into(),
        };
        assert!(oidc_allows_resolved_control(
            &project_operator,
            &rollout,
            Some("project-a")
        ));
        assert!(!oidc_allows_resolved_control(
            &project_operator,
            &rollout,
            Some("project-b")
        ));
        let drain = ControlOperation::Drain {
            node: "node-a".into(),
            force: false,
        };
        assert!(!oidc_allows_resolved_control(
            &project_operator,
            &drain,
            None
        ));

        let platform = oidc_principal(OperatorRole::PlatformAdmin, ControlRole::Administrator);
        assert!(oidc_allows_resolved_control(&platform, &drain, None));
        let reporter = oidc_principal(OperatorRole::Deployer, ControlRole::CapacityReporter);
        assert!(!oidc_allows_resolved_control(
            &reporter,
            &rollout,
            Some("project-a")
        ));
        let demand = ControlOperation::CapacityDemand {
            project_id: "project-a".into(),
            function_id: "function-a".into(),
            revision_id: "revision-a".into(),
            ticket: 1,
            wait_until_ms: 1,
        };
        assert!(oidc_allows_resolved_control(
            &reporter,
            &demand,
            Some("project-a")
        ));
    }
}
