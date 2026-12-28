//! Bounded authenticated HTTP service runtime for edge executables.

use rustls::{
    ClientConfig, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    error::Error,
    fmt, fs,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    num::NonZeroUsize,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const MAX_CONFIG_BYTES: u64 = 256 * 1024;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MINIMUM_ENDPOINT_CONTINUITY_SECONDS: u64 = 10 * 60;

/// Validated router process configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouterProcessConfig {
    /// Controller endpoint used by the authenticated route feed.
    pub controller: String,
    /// Public request listener.
    pub listen: SocketAddr,
    /// Loopback-only health listener.
    pub health_listen: SocketAddr,
    /// Maximum age of the last endpoint snapshot.
    pub endpoint_stale_after: Duration,
    /// Shared listener policy.
    pub listener: ListenerPolicy,
    /// Mutual-TLS server identity and client trust roots.
    pub tls: TlsFiles,
}

/// Validated invocation gateway process configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayProcessConfig {
    /// Controller endpoint used by the authenticated function feed.
    pub controller: String,
    /// Router endpoint used for admitted invocation delivery.
    pub router: String,
    /// Public request listener.
    pub listen: SocketAddr,
    /// Loopback-only health listener.
    pub health_listen: SocketAddr,
    /// Maximum age of the last authenticated endpoint snapshot.
    pub endpoint_stale_after: Duration,
    /// Dead-letter retention policy.
    pub dead_letter_retention: Duration,
    /// Credential containing the PostgreSQL connection URL.
    pub database_url_file: std::path::PathBuf,
    /// PEM CA credential used exclusively to authenticate PostgreSQL.
    pub database_ca_file: std::path::PathBuf,
    /// Credential containing certificate-to-project authorization bindings.
    pub caller_authorization_file: std::path::PathBuf,
    /// Isolated durable invocation pool size.
    pub database_max_connections: u16,
    /// Database connect and statement deadline.
    pub database_timeout: Duration,
    /// Maximum pool reconnect attempts after primary promotion.
    pub database_reconnect_attempts: u8,
    /// Delay between primary reconnect attempts.
    pub database_reconnect_backoff: Duration,
    /// Whether authenticated worker delivery has been explicitly enabled.
    pub async_dispatch_enabled: bool,
    /// Maximum invocations an enabled dispatcher may process per tick.
    pub async_dispatch_max_batch: NonZeroUsize,
    /// Shared listener policy.
    pub listener: ListenerPolicy,
    /// Mutual-TLS server identity and client trust roots.
    pub tls: TlsFiles,
}

/// Bounds enforced before handing a request to a service handler.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenerPolicy {
    /// Maximum body length.
    pub maximum_body_bytes: usize,
    /// Maximum concurrent accepted connections.
    pub maximum_concurrency: NonZeroUsize,
    /// Read and write deadline per request.
    pub request_timeout: Duration,
}

impl ListenerPolicy {
    /// Creates and validates listener resource bounds.
    ///
    /// # Errors
    /// Rejects zero, excessive, or impractical limits.
    pub fn new(
        maximum_body_bytes: usize,
        maximum_concurrency: usize,
        request_timeout: Duration,
    ) -> Result<Self, ProductionError> {
        let timeout_ms = u64::try_from(request_timeout.as_millis())
            .map_err(|_| ProductionError::InvalidConfig("request timeout"))?;
        listener_policy(maximum_body_bytes, maximum_concurrency, timeout_ms)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRouterConfig {
    schema_version: u16,
    controller: String,
    listen: SocketAddr,
    health_listen: SocketAddr,
    endpoint_stale_after_seconds: u64,
    #[serde(default = "default_body_bytes")]
    maximum_body_bytes: usize,
    #[serde(default = "default_concurrency")]
    maximum_concurrency: usize,
    #[serde(default = "default_timeout_ms")]
    request_timeout_ms: u64,
    tls_client_ca: std::path::PathBuf,
    tls_certificate: std::path::PathBuf,
    tls_private_key: std::path::PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGatewayConfig {
    schema_version: u16,
    controller: String,
    router: String,
    listen: SocketAddr,
    #[serde(default = "default_gateway_health")]
    health_listen: SocketAddr,
    #[serde(default = "default_endpoint_stale_after_seconds")]
    endpoint_stale_after_seconds: u64,
    maximum_body_bytes: usize,
    maximum_concurrency: usize,
    dead_letter_retention_seconds: u64,
    database_url_file: std::path::PathBuf,
    database_ca_file: std::path::PathBuf,
    caller_authorization_file: std::path::PathBuf,
    #[serde(default = "default_database_connections")]
    database_max_connections: u16,
    #[serde(default = "default_database_timeout_ms")]
    database_timeout_ms: u64,
    #[serde(default = "default_database_reconnect_attempts")]
    database_reconnect_attempts: u8,
    #[serde(default = "default_database_reconnect_backoff_ms")]
    database_reconnect_backoff_ms: u64,
    #[serde(default)]
    async_dispatch_enabled: bool,
    #[serde(default = "default_async_dispatch_batch")]
    async_dispatch_max_batch: usize,
    #[serde(default = "default_timeout_ms")]
    request_timeout_ms: u64,
    tls_client_ca: std::path::PathBuf,
    tls_certificate: std::path::PathBuf,
    tls_private_key: std::path::PathBuf,
}

const fn default_body_bytes() -> usize {
    1024 * 1024
}
const fn default_concurrency() -> usize {
    4096
}
const fn default_timeout_ms() -> u64 {
    30_000
}
const fn default_endpoint_stale_after_seconds() -> u64 {
    MINIMUM_ENDPOINT_CONTINUITY_SECONDS
}
fn default_gateway_health() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 7083))
}
const fn default_database_connections() -> u16 {
    8
}
const fn default_database_timeout_ms() -> u64 {
    5_000
}
const fn default_database_reconnect_attempts() -> u8 {
    3
}
const fn default_database_reconnect_backoff_ms() -> u64 {
    250
}
const fn default_async_dispatch_batch() -> usize {
    32
}

impl RouterProcessConfig {
    /// Reads and validates a bounded strict TOML document.
    ///
    /// # Errors
    /// Returns a bounded configuration error for I/O, syntax, or invalid values.
    pub fn load(path: &Path) -> Result<Self, ProductionError> {
        let raw: RawRouterConfig = parse_config(path)?;
        validate_common(
            raw.schema_version,
            &raw.controller,
            raw.listen,
            raw.health_listen,
        )?;
        if !(MINIMUM_ENDPOINT_CONTINUITY_SECONDS..=86_400)
            .contains(&raw.endpoint_stale_after_seconds)
        {
            return Err(ProductionError::InvalidConfig("endpoint staleness"));
        }
        Ok(Self {
            controller: raw.controller,
            listen: raw.listen,
            health_listen: raw.health_listen,
            endpoint_stale_after: Duration::from_secs(raw.endpoint_stale_after_seconds),
            listener: listener_policy(
                raw.maximum_body_bytes,
                raw.maximum_concurrency,
                raw.request_timeout_ms,
            )?,
            tls: validate_tls_paths(raw.tls_client_ca, raw.tls_certificate, raw.tls_private_key)?,
        })
    }
}

impl GatewayProcessConfig {
    /// Reads and validates a bounded strict TOML document.
    ///
    /// # Errors
    /// Returns a bounded configuration error for I/O, syntax, or invalid values.
    pub fn load(path: &Path) -> Result<Self, ProductionError> {
        let raw: RawGatewayConfig = parse_config(path)?;
        validate_common(
            raw.schema_version,
            &raw.controller,
            raw.listen,
            raw.health_listen,
        )?;
        validate_https_url(&raw.router)?;
        if !(MINIMUM_ENDPOINT_CONTINUITY_SECONDS..=86_400)
            .contains(&raw.endpoint_stale_after_seconds)
        {
            return Err(ProductionError::InvalidConfig("endpoint staleness"));
        }
        if !(60..=31_536_000).contains(&raw.dead_letter_retention_seconds) {
            return Err(ProductionError::InvalidConfig("dead-letter retention"));
        }
        if !raw.database_url_file.is_absolute()
            || !raw.database_ca_file.is_absolute()
            || !raw.caller_authorization_file.is_absolute()
            || !(1..=64).contains(&raw.database_max_connections)
            || !(100..=300_000).contains(&raw.database_timeout_ms)
            || !(1..=16).contains(&raw.database_reconnect_attempts)
            || raw.database_reconnect_backoff_ms > 60_000
            || !(1..=1_024).contains(&raw.async_dispatch_max_batch)
        {
            return Err(ProductionError::InvalidConfig("gateway durable store"));
        }
        Ok(Self {
            controller: raw.controller,
            router: raw.router,
            listen: raw.listen,
            health_listen: raw.health_listen,
            endpoint_stale_after: Duration::from_secs(raw.endpoint_stale_after_seconds),
            dead_letter_retention: Duration::from_secs(raw.dead_letter_retention_seconds),
            database_url_file: raw.database_url_file,
            database_ca_file: raw.database_ca_file,
            caller_authorization_file: raw.caller_authorization_file,
            database_max_connections: raw.database_max_connections,
            database_timeout: Duration::from_millis(raw.database_timeout_ms),
            database_reconnect_attempts: raw.database_reconnect_attempts,
            database_reconnect_backoff: Duration::from_millis(raw.database_reconnect_backoff_ms),
            async_dispatch_enabled: raw.async_dispatch_enabled,
            async_dispatch_max_batch: NonZeroUsize::new(raw.async_dispatch_max_batch)
                .ok_or(ProductionError::InvalidConfig("async dispatcher batch"))?,
            listener: listener_policy(
                raw.maximum_body_bytes,
                raw.maximum_concurrency,
                raw.request_timeout_ms,
            )?,
            tls: validate_tls_paths(raw.tls_client_ca, raw.tls_certificate, raw.tls_private_key)?,
        })
    }
}

fn validate_tls_paths(
    client_ca: std::path::PathBuf,
    certificate: std::path::PathBuf,
    private_key: std::path::PathBuf,
) -> Result<TlsFiles, ProductionError> {
    if !client_ca.is_absolute() || !certificate.is_absolute() || !private_key.is_absolute() {
        return Err(ProductionError::InvalidConfig("TLS paths"));
    }
    Ok(TlsFiles {
        client_ca,
        certificate,
        private_key,
    })
}

fn parse_config<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, ProductionError> {
    let metadata = fs::metadata(path).map_err(|_| ProductionError::ConfigRead)?;
    if metadata.len() > MAX_CONFIG_BYTES {
        return Err(ProductionError::ConfigTooLarge);
    }
    let content = fs::read_to_string(path).map_err(|_| ProductionError::ConfigRead)?;
    toml::from_str(&content).map_err(|_| ProductionError::InvalidConfig("TOML document"))
}

fn validate_common(
    schema: u16,
    controller: &str,
    listen: SocketAddr,
    health: SocketAddr,
) -> Result<(), ProductionError> {
    if schema != 1 {
        return Err(ProductionError::InvalidConfig("schema version"));
    }
    validate_https_url(controller)?;
    if listen == health || !health.ip().is_loopback() || listen.port() == 0 || health.port() == 0 {
        return Err(ProductionError::InvalidConfig("listener addresses"));
    }
    Ok(())
}

fn validate_https_url(value: &str) -> Result<(), ProductionError> {
    let authority = value
        .strip_prefix("https://")
        .ok_or(ProductionError::InvalidConfig("secure endpoint"))?;
    if authority.is_empty()
        || authority.len() > 2048
        || authority.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(ProductionError::InvalidConfig("secure endpoint"));
    }
    Ok(())
}

fn listener_policy(
    body: usize,
    concurrency: usize,
    timeout_ms: u64,
) -> Result<ListenerPolicy, ProductionError> {
    if body == 0 || body > 64 * 1024 * 1024 || !(1..=65_536).contains(&concurrency) {
        return Err(ProductionError::InvalidConfig("listener bounds"));
    }
    if !(100..=300_000).contains(&timeout_ms) {
        return Err(ProductionError::InvalidConfig("request timeout"));
    }
    Ok(ListenerPolicy {
        maximum_body_bytes: body,
        maximum_concurrency: NonZeroUsize::new(concurrency)
            .ok_or(ProductionError::InvalidConfig("listener concurrency"))?,
        request_timeout: Duration::from_millis(timeout_ms),
    })
}

/// Authentication material loaded from a process credential.
#[derive(Clone)]
pub struct Authentication {
    mode: AuthenticationMode,
}

#[derive(Clone)]
enum AuthenticationMode {
    Bearer([u8; 32]),
    MutualTls,
}

impl fmt::Debug for Authentication {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Authentication([REDACTED])")
    }
}

impl Authentication {
    /// Creates an authenticator from a bounded non-empty bearer token.
    ///
    /// # Errors
    /// Rejects empty or excessively large credentials.
    pub fn new(token: &[u8]) -> Result<Self, ProductionError> {
        if token.is_empty() || token.len() > 4096 {
            return Err(ProductionError::InvalidCredential);
        }
        Ok(Self {
            mode: AuthenticationMode::Bearer(Sha256::digest(token).into()),
        })
    }

    /// Loads a token from a credential file, trimming one line ending.
    ///
    /// # Errors
    /// Rejects unreadable or invalid credential material.
    pub fn load(path: &Path) -> Result<Self, ProductionError> {
        let mut token = fs::read(path).map_err(|_| ProductionError::CredentialRead)?;
        while token
            .last()
            .is_some_and(|byte| matches!(byte, b'\n' | b'\r'))
        {
            token.pop();
        }
        Self::new(&token)
    }

    /// Creates an authenticator for a listener whose TLS layer requires a client certificate.
    #[must_use]
    pub fn mutual_tls() -> Self {
        Self {
            mode: AuthenticationMode::MutualTls,
        }
    }

    fn accepts(&self, value: Option<&[u8]>) -> bool {
        let AuthenticationMode::Bearer(expected) = &self.mode else {
            return true;
        };
        let Some(value) = value else {
            return false;
        };
        let actual: [u8; 32] = Sha256::digest(value).into();
        actual
            .iter()
            .zip(expected.iter())
            .fold(0_u8, |difference, (left, right)| {
                difference | (left ^ right)
            })
            == 0
    }

    fn requires_tls(&self) -> bool {
        matches!(self.mode, AuthenticationMode::MutualTls)
    }
}

/// PEM identity and client trust roots for a mutual-TLS public listener.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsFiles {
    /// PEM certificate chain presented by the service.
    pub certificate: std::path::PathBuf,
    /// PEM PKCS#8, SEC1, or RSA private key.
    pub private_key: std::path::PathBuf,
    /// PEM roots used to authenticate client certificates.
    pub client_ca: std::path::PathBuf,
}

impl TlsFiles {
    fn load(&self) -> Result<Arc<ServerConfig>, ProductionError> {
        validate_tls_material(&self.certificate)?;
        validate_tls_material(&self.private_key)?;
        validate_tls_material(&self.client_ca)?;
        let certificates = CertificateDer::pem_file_iter(&self.certificate)
            .map_err(|_| ProductionError::TlsConfiguration)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ProductionError::TlsConfiguration)?;
        if certificates.is_empty() {
            return Err(ProductionError::TlsConfiguration);
        }
        let key = PrivateKeyDer::from_pem_file(&self.private_key)
            .map_err(|_| ProductionError::TlsConfiguration)?;
        let roots = CertificateDer::pem_file_iter(&self.client_ca)
            .map_err(|_| ProductionError::TlsConfiguration)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ProductionError::TlsConfiguration)?;
        let mut store = RootCertStore::empty();
        let (accepted, _) = store.add_parsable_certificates(roots);
        if accepted == 0 {
            return Err(ProductionError::TlsConfiguration);
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(store),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|_| ProductionError::TlsConfiguration)?;
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| ProductionError::TlsConfiguration)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certificates, key)
            .map_err(|_| ProductionError::TlsConfiguration)?;
        Ok(Arc::new(config))
    }

    pub(crate) fn load_client(&self) -> Result<Arc<ClientConfig>, ProductionError> {
        validate_tls_material(&self.certificate)?;
        validate_tls_material(&self.private_key)?;
        validate_tls_material(&self.client_ca)?;
        let authorities = CertificateDer::pem_file_iter(&self.client_ca)
            .map_err(|_| ProductionError::TlsConfiguration)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ProductionError::TlsConfiguration)?;
        let mut roots = RootCertStore::empty();
        let (accepted, _) = roots.add_parsable_certificates(authorities);
        if accepted == 0 {
            return Err(ProductionError::TlsConfiguration);
        }
        let certificates = CertificateDer::pem_file_iter(&self.certificate)
            .map_err(|_| ProductionError::TlsConfiguration)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ProductionError::TlsConfiguration)?;
        if certificates.is_empty() {
            return Err(ProductionError::TlsConfiguration);
        }
        let key = PrivateKeyDer::from_pem_file(&self.private_key)
            .map_err(|_| ProductionError::TlsConfiguration)?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| ProductionError::TlsConfiguration)?
            .with_root_certificates(roots)
            .with_client_auth_cert(certificates, key)
            .map_err(|_| ProductionError::TlsConfiguration)?;
        Ok(Arc::new(config))
    }
}

fn validate_tls_material(path: &Path) -> Result<(), ProductionError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| ProductionError::TlsConfiguration)?;
    if !metadata.file_type().is_file() || metadata.len() == 0 || metadata.len() > 1024 * 1024 {
        return Err(ProductionError::TlsConfiguration);
    }
    Ok(())
}

/// Parsed bounded HTTP request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpRequest {
    /// Uppercase method.
    pub method: String,
    /// Origin-form request target.
    pub path: String,
    /// Normalized lowercase headers.
    pub headers: BTreeMap<String, String>,
    /// Bounded body bytes.
    pub body: Vec<u8>,
    /// Authenticated peer address.
    pub peer: SocketAddr,
    /// SHA-256 of the mutually authenticated leaf certificate DER.
    pub peer_certificate_sha256: Option<String>,
}

/// Bounded HTTP response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Machine-readable media type.
    pub content_type: &'static str,
    /// Bounded response body.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Creates a compact JSON response.
    #[must_use]
    pub fn json(status: u16, body: &'static str) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: body.as_bytes().to_vec(),
        }
    }
}

/// Authenticated request handler invoked only after admission.
pub trait RequestHandler: Send + Sync + 'static {
    /// Handles one authenticated bounded request.
    fn handle(&self, request: HttpRequest) -> HttpResponse;
    /// Reports whether required upstream state is current.
    fn is_ready(&self) -> bool;
}

/// Handle used to trigger graceful listener shutdown.
pub struct ServerHandle {
    shutdown: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    /// Bound public address, including an assigned ephemeral port.
    pub listen: SocketAddr,
    /// Bound loopback health address.
    pub health_listen: SocketAddr,
}

impl ServerHandle {
    /// Requests shutdown and waits for listener and admitted request threads.
    pub fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::Release);
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

/// Starts authenticated public and loopback health listeners.
///
/// Plain HTTP is permitted only when the caller has explicitly established TLS
/// termination and supplies the bearer token through a protected credential.
///
/// # Errors
/// Returns bind or listener setup failures without exposing credential material.
pub fn serve(
    listen: SocketAddr,
    health_listen: SocketAddr,
    policy: ListenerPolicy,
    authentication: Authentication,
    tls: Option<TlsFiles>,
    handler: Arc<dyn RequestHandler>,
) -> Result<ServerHandle, ProductionError> {
    if !health_listen.ip().is_loopback() {
        return Err(ProductionError::InvalidConfig("health listener"));
    }
    let public = TcpListener::bind(listen).map_err(|_| ProductionError::Bind)?;
    let health = TcpListener::bind(health_listen).map_err(|_| ProductionError::Bind)?;
    public
        .set_nonblocking(true)
        .map_err(|_| ProductionError::Bind)?;
    health
        .set_nonblocking(true)
        .map_err(|_| ProductionError::Bind)?;
    let public_address = public.local_addr().map_err(|_| ProductionError::Bind)?;
    let health_address = health.local_addr().map_err(|_| ProductionError::Bind)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicUsize::new(0));
    let tls = tls.map(|files| files.load()).transpose()?;
    if authentication.requires_tls() && tls.is_none() {
        return Err(ProductionError::TlsConfiguration);
    }
    let public_thread = spawn_public(
        public,
        policy,
        authentication,
        Arc::clone(&handler),
        Arc::clone(&shutdown),
        active,
        tls,
    );
    let health_thread = spawn_health(health, handler, Arc::clone(&shutdown));
    Ok(ServerHandle {
        shutdown,
        threads: vec![public_thread, health_thread],
        listen: public_address,
        health_listen: health_address,
    })
}

fn spawn_public(
    listener: TcpListener,
    policy: ListenerPolicy,
    authentication: Authentication,
    handler: Arc<dyn RequestHandler>,
    shutdown: Arc<AtomicBool>,
    active: Arc<AtomicUsize>,
    tls: Option<Arc<ServerConfig>>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut workers = Vec::new();
        while !shutdown.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    if active
                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                            (current < policy.maximum_concurrency.get())
                                .then_some(current.saturating_add(1))
                        })
                        .is_err()
                    {
                        if tls.is_none() {
                            reject_overloaded(stream);
                        }
                        continue;
                    }
                    let worker_handler = Arc::clone(&handler);
                    let worker_active = Arc::clone(&active);
                    let worker_policy = policy.clone();
                    let worker_authentication = authentication.clone();
                    let worker_tls = tls.clone();
                    workers.push(thread::spawn(move || {
                        if let Some(tls_config) = worker_tls {
                            handle_tls(
                                stream,
                                peer,
                                &worker_policy,
                                &worker_authentication,
                                worker_handler.as_ref(),
                                tls_config,
                            );
                        } else {
                            handle_public(
                                stream,
                                peer,
                                &worker_policy,
                                &worker_authentication,
                                worker_handler.as_ref(),
                            );
                        }
                        worker_active.fetch_sub(1, Ordering::AcqRel);
                    }));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
            workers.retain(|worker| !worker.is_finished());
        }
        for worker in workers {
            let _ = worker.join();
        }
    })
}

fn spawn_health(
    listener: TcpListener,
    handler: Arc<dyn RequestHandler>,
    shutdown: Arc<AtomicBool>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        while !shutdown.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let response = if handler.is_ready() {
                        HttpResponse::json(200, "{\"status\":\"ready\"}")
                    } else {
                        HttpResponse::json(503, "{\"status\":\"not_ready\"}")
                    };
                    let _ = write_response(&mut stream, &response);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    })
}

fn handle_public(
    mut stream: TcpStream,
    peer: SocketAddr,
    policy: &ListenerPolicy,
    authentication: &Authentication,
    handler: &dyn RequestHandler,
) {
    let _ = stream.set_read_timeout(Some(policy.request_timeout));
    let _ = stream.set_write_timeout(Some(policy.request_timeout));
    handle_io(&mut stream, peer, None, policy, authentication, handler);
}

fn handle_tls(
    stream: TcpStream,
    peer: SocketAddr,
    policy: &ListenerPolicy,
    authentication: &Authentication,
    handler: &dyn RequestHandler,
    tls: Arc<ServerConfig>,
) {
    let _ = stream.set_read_timeout(Some(policy.request_timeout));
    let _ = stream.set_write_timeout(Some(policy.request_timeout));
    let Ok(connection) = ServerConnection::new(tls) else {
        return;
    };
    let mut stream = StreamOwned::new(connection, stream);
    while stream.conn.is_handshaking() {
        if stream.conn.complete_io(&mut stream.sock).is_err() {
            return;
        }
    }
    let peer_certificate_sha256 = stream
        .conn
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .map(|certificate| format!("{:x}", Sha256::digest(certificate.as_ref())));
    handle_io(
        &mut stream,
        peer,
        peer_certificate_sha256,
        policy,
        authentication,
        handler,
    );
}

fn handle_io(
    stream: &mut (impl Read + Write),
    peer: SocketAddr,
    peer_certificate_sha256: Option<String>,
    policy: &ListenerPolicy,
    authentication: &Authentication,
    handler: &dyn RequestHandler,
) {
    let response = match read_request(stream, peer, policy.maximum_body_bytes) {
        Ok(mut request) => {
            request.peer_certificate_sha256 = peer_certificate_sha256;
            let token = request
                .headers
                .get("authorization")
                .and_then(|header| header.strip_prefix("Bearer "));
            if authentication.accepts(token.map(str::as_bytes)) {
                handler.handle(request)
            } else {
                HttpResponse::json(401, "{\"error\":\"unauthorized\"}")
            }
        }
        Err(ProductionError::RequestTooLarge) => {
            HttpResponse::json(413, "{\"error\":\"request_too_large\"}")
        }
        Err(_) => HttpResponse::json(400, "{\"error\":\"invalid_request\"}"),
    };
    let _ = write_response(stream, &response);
}

fn read_request(
    stream: &mut impl Read,
    peer: SocketAddr,
    max_body: usize,
) -> Result<HttpRequest, ProductionError> {
    let maximum = MAX_HEADER_BYTES
        .checked_add(max_body)
        .ok_or(ProductionError::RequestTooLarge)?;
    let mut bytes = Vec::with_capacity(MAX_HEADER_BYTES.min(maximum));
    let mut buffer = [0_u8; 4096];
    let header_end = loop {
        if bytes.len() >= maximum {
            return Err(ProductionError::RequestTooLarge);
        }
        let read = stream
            .read(&mut buffer)
            .map_err(|_| ProductionError::Protocol)?;
        if read == 0 {
            return Err(ProductionError::Protocol);
        }
        bytes.extend_from_slice(&buffer[..read]);
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        if bytes.len() > MAX_HEADER_BYTES {
            return Err(ProductionError::RequestTooLarge);
        }
    };
    let header =
        std::str::from_utf8(&bytes[..header_end]).map_err(|_| ProductionError::Protocol)?;
    let mut lines = header.split("\r\n");
    let mut request_line = lines
        .next()
        .ok_or(ProductionError::Protocol)?
        .split_ascii_whitespace();
    let method = request_line.next().ok_or(ProductionError::Protocol)?;
    let path = request_line.next().ok_or(ProductionError::Protocol)?;
    let version = request_line.next().ok_or(ProductionError::Protocol)?;
    if request_line.next().is_some()
        || version != "HTTP/1.1"
        || method.is_empty()
        || method.len() > 16
        || !method.bytes().all(|byte| byte.is_ascii_uppercase())
        || !path.starts_with('/')
        || path.len() > 4096
    {
        return Err(ProductionError::Protocol);
    }
    let method = method.to_owned();
    let path = path.to_owned();
    let mut headers = BTreeMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').ok_or(ProductionError::Protocol)?;
        if headers.len() >= 128
            || name.is_empty()
            || name.len() > 128
            || value.len() > 8192
            || value
                .bytes()
                .any(|byte| byte.is_ascii_control() && byte != b'\t')
        {
            return Err(ProductionError::RequestTooLarge);
        }
        let normalized = name.to_ascii_lowercase();
        if !normalized
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            || headers
                .insert(normalized, value.trim().to_owned())
                .is_some()
        {
            return Err(ProductionError::Protocol);
        }
    }
    let content_length = headers
        .get("content-length")
        .map(|value| {
            value
                .parse::<usize>()
                .map_err(|_| ProductionError::Protocol)
        })
        .transpose()?
        .unwrap_or(0);
    if content_length > max_body {
        return Err(ProductionError::RequestTooLarge);
    }
    while bytes.len().saturating_sub(header_end) < content_length {
        let read = stream
            .read(&mut buffer)
            .map_err(|_| ProductionError::Protocol)?;
        if read == 0 {
            return Err(ProductionError::Protocol);
        }
        bytes.extend_from_slice(&buffer[..read]);
        if bytes.len().saturating_sub(header_end) > max_body {
            return Err(ProductionError::RequestTooLarge);
        }
    }
    if bytes.len().saturating_sub(header_end) != content_length {
        return Err(ProductionError::Protocol);
    }
    Ok(HttpRequest {
        method,
        path,
        headers,
        body: bytes[header_end..].to_vec(),
        peer,
        peer_certificate_sha256: None,
    })
}

fn reject_overloaded(mut stream: TcpStream) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let _ = write_response(
        &mut stream,
        &HttpResponse::json(503, "{\"error\":\"overloaded\"}"),
    );
}

fn write_response(stream: &mut impl Write, response: &HttpResponse) -> io::Result<()> {
    let reason = match response.status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Content Too Large",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    write!(
        stream,
        "HTTP/1.1 {} {}\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        response.status,
        reason,
        response.content_type,
        response.body.len()
    )?;
    stream.write_all(&response.body)
}

/// Production runtime failure with deliberately non-sensitive diagnostics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProductionError {
    /// Configuration could not be read.
    ConfigRead,
    /// Configuration exceeded its fixed bound.
    ConfigTooLarge,
    /// A named configuration invariant failed.
    InvalidConfig(&'static str),
    /// Credential material could not be read.
    CredentialRead,
    /// Credential material violated bounds.
    InvalidCredential,
    /// A listener could not be bound or configured.
    Bind,
    /// TLS identity or client trust roots were invalid.
    TlsConfiguration,
    /// Request framing was malformed or incomplete.
    Protocol,
    /// Header or body bounds were exceeded.
    RequestTooLarge,
}

impl fmt::Display for ProductionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfigRead => formatter.write_str("unable to read configuration"),
            Self::ConfigTooLarge => formatter.write_str("configuration exceeds size limit"),
            Self::InvalidConfig(field) => write!(formatter, "invalid configuration: {field}"),
            Self::CredentialRead => formatter.write_str("unable to read listener credential"),
            Self::InvalidCredential => formatter.write_str("invalid listener credential"),
            Self::Bind => formatter.write_str("unable to bind listener"),
            Self::TlsConfiguration => formatter.write_str("invalid TLS configuration"),
            Self::Protocol => formatter.write_str("invalid request protocol"),
            Self::RequestTooLarge => formatter.write_str("request exceeds configured limit"),
        }
    }
}

impl Error for ProductionError {}

/// Returns whether an address is safe for an unauthenticated health endpoint.
#[must_use]
pub fn is_health_address(address: IpAddr) -> bool {
    address.is_loopback()
}
