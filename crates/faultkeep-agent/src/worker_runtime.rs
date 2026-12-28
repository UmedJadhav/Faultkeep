//! Bounded gateway invocation admission and per-generation SDK secret delivery.

use ring::hmac;
use rustls::{
    RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use x509_parser::prelude::FromDer;

#[cfg(unix)]
use std::os::unix::net::UnixListener;

#[cfg(unix)]
use crate::{
    admission::{
        AdmissionRegistry, AdmittedIdentity, PeerCredentials, SocketAccessPolicy,
        validate_socket_access,
    },
    protocol::{
        DecodedMessageKind, Envelope, FrameDecoder, FrameEncoder, MessageKind,
        ProtocolCompatibility, ProtocolLimits,
    },
};

/// Maximum framed gateway message.
pub const MAX_INVOCATION_FRAME_BYTES: usize = 64 * 1024;
/// Maximum gateway identities configured on one worker.
pub const MAX_GATEWAY_IDENTITIES: usize = 64;
#[cfg(unix)]
static NEXT_RUNTIME_REQUEST: AtomicU64 = AtomicU64::new(1);

/// Extracts and hashes the complete DER SubjectPublicKeyInfo from a leaf certificate.
pub fn leaf_spki_sha256(certificate_der: &[u8]) -> Result<String, WorkerRuntimeError> {
    let (_, certificate) = x509_parser::certificate::X509Certificate::from_der(certificate_der)
        .map_err(|_| WorkerRuntimeError::InvalidPeerCertificate)?;
    Ok(format!(
        "{:x}",
        Sha256::digest(certificate.tbs_certificate.subject_pki.raw)
    ))
}

/// Bounded handler invoked only after mTLS and gateway SPKI authorization.
pub trait GatewayFrameHandler: Send + Sync + 'static {
    /// Processes one complete bounded frame body and returns one bounded response body.
    fn handle(&self, request: &[u8], now_unix_ms: u64) -> Result<Vec<u8>, WorkerRuntimeError>;
}

struct RegisteredRuntime {
    fence: InvocationFence,
    secret: Arc<GenerationSecret>,
    sdk: Arc<AuthenticatedSdkStream>,
}

/// Concurrent registry bridging fenced gateway requests to authenticated local SDK streams.
#[derive(Default)]
pub struct WorkerInvocationRegistry {
    runtimes: Mutex<BTreeMap<String, RegisteredRuntime>>,
}

impl WorkerInvocationRegistry {
    /// Creates an empty fail-closed registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Atomically installs the current authenticated stream for an exact placement fence.
    pub fn register(
        &self,
        fence: InvocationFence,
        secret: GenerationSecret,
        sdk: Arc<AuthenticatedSdkStream>,
    ) -> Result<(), WorkerRuntimeError> {
        self.stage(fence, secret, sdk)?.commit();
        Ok(())
    }

    /// Stages a replacement which restores the prior runtime unless committed.
    pub fn stage(
        &self,
        fence: InvocationFence,
        secret: GenerationSecret,
        sdk: Arc<AuthenticatedSdkStream>,
    ) -> Result<RuntimeRegistration<'_>, WorkerRuntimeError> {
        validate_fence(&fence)?;
        let placement_id = fence.placement_id.clone();
        let mut runtimes = self
            .runtimes
            .lock()
            .map_err(|_| WorkerRuntimeError::ListenerStopped)?;
        let previous = runtimes.insert(
            placement_id.clone(),
            RegisteredRuntime {
                fence,
                secret: Arc::new(secret),
                sdk,
            },
        );
        Ok(RuntimeRegistration {
            registry: self,
            placement_id,
            previous,
            committed: false,
        })
    }

    /// Removes one placement before process termination or replacement.
    pub fn remove(&self, placement_id: &str) {
        if let Ok(mut runtimes) = self.runtimes.lock() {
            runtimes.remove(placement_id);
        }
    }
}

/// Rollback guard for an authenticated SDK runtime replacement.
pub struct RuntimeRegistration<'a> {
    registry: &'a WorkerInvocationRegistry,
    placement_id: String,
    previous: Option<RegisteredRuntime>,
    committed: bool,
}

impl RuntimeRegistration<'_> {
    /// Makes the staged generation authoritative.
    pub fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for RuntimeRegistration<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Ok(mut runtimes) = self.registry.runtimes.lock() {
            if let Some(previous) = self.previous.take() {
                runtimes.insert(self.placement_id.clone(), previous);
            } else {
                runtimes.remove(&self.placement_id);
            }
        }
    }
}

impl GatewayFrameHandler for WorkerInvocationRegistry {
    fn handle(&self, request: &[u8], now_unix_ms: u64) -> Result<Vec<u8>, WorkerRuntimeError> {
        let request: InvocationRequest =
            serde_json::from_slice(request).map_err(|_| WorkerRuntimeError::MalformedFrame)?;
        let (fence, secret, sdk) = {
            let runtimes = self
                .runtimes
                .lock()
                .map_err(|_| WorkerRuntimeError::ListenerStopped)?;
            let runtime = runtimes
                .get(&request.placement_id)
                .ok_or(WorkerRuntimeError::StaleFence)?;
            (
                runtime.fence.clone(),
                Arc::clone(&runtime.secret),
                Arc::clone(&runtime.sdk),
            )
        };
        validate_request(&request, &fence, &secret, now_unix_ms)?;
        let response = sdk.invoke(&request, now_unix_ms)?;
        serde_json::to_vec(&response).map_err(|_| WorkerRuntimeError::InvalidRequest)
    }
}

/// Validated server-side mTLS worker listener configuration.
#[derive(Clone, Debug)]
pub struct WorkerListenerConfig {
    /// Explicit worker bind address.
    pub bind: SocketAddr,
    /// Client trust bundle.
    pub tls_ca: PathBuf,
    /// Worker certificate chain.
    pub tls_certificate: PathBuf,
    /// Worker private key.
    pub tls_private_key: PathBuf,
    /// Exact gateway SPKI identities.
    pub allowed_gateways: GatewayAllowList,
    /// Maximum accepted concurrent connections.
    pub maximum_connections: usize,
    /// Per-connection I/O deadline.
    pub io_timeout: Duration,
}

impl WorkerListenerConfig {
    fn tls(&self) -> Result<Arc<ServerConfig>, WorkerRuntimeError> {
        if self.bind.ip().is_multicast()
            || self.maximum_connections == 0
            || self.maximum_connections > 1024
            || self.io_timeout.is_zero()
            || self.io_timeout > Duration::from_secs(60)
        {
            return Err(WorkerRuntimeError::InvalidConfiguration);
        }
        let mut roots = RootCertStore::empty();
        let authorities = CertificateDer::pem_file_iter(&self.tls_ca)
            .map_err(|_| WorkerRuntimeError::InvalidConfiguration)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| WorkerRuntimeError::InvalidConfiguration)?;
        if roots.add_parsable_certificates(authorities).0 == 0 {
            return Err(WorkerRuntimeError::InvalidConfiguration);
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .map_err(|_| WorkerRuntimeError::InvalidConfiguration)?;
        let certificates = CertificateDer::pem_file_iter(&self.tls_certificate)
            .map_err(|_| WorkerRuntimeError::InvalidConfiguration)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| WorkerRuntimeError::InvalidConfiguration)?;
        let key = PrivateKeyDer::from_pem_file(&self.tls_private_key)
            .map_err(|_| WorkerRuntimeError::InvalidConfiguration)?;
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| WorkerRuntimeError::InvalidConfiguration)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certificates, key)
            .map(Arc::new)
            .map_err(|_| WorkerRuntimeError::InvalidConfiguration)
    }
}

/// Owned bounded worker listener with cooperative shutdown and readiness.
pub struct WorkerListener {
    shutdown: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<Result<(), WorkerRuntimeError>>>,
}

impl WorkerListener {
    /// Starts the server-side mutual-TLS worker listener.
    pub fn start(
        config: WorkerListenerConfig,
        handler: Arc<dyn GatewayFrameHandler>,
    ) -> Result<Self, WorkerRuntimeError> {
        let tls = config.tls()?;
        let listener = TcpListener::bind(config.bind).map_err(WorkerRuntimeError::Io)?;
        listener
            .set_nonblocking(true)
            .map_err(WorkerRuntimeError::Io)?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let ready = Arc::new(AtomicBool::new(false));
        let thread_shutdown = Arc::clone(&shutdown);
        let thread_ready = Arc::clone(&ready);
        let thread = thread::spawn(move || {
            thread_ready.store(true, Ordering::Release);
            let result = (|| {
                while !thread_shutdown.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = serve_gateway_connection(
                                stream,
                                Arc::clone(&tls),
                                &config.allowed_gateways,
                                config.io_timeout,
                                handler.as_ref(),
                            );
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(error) => return Err(WorkerRuntimeError::Io(error)),
                    }
                }
                Ok(())
            })();
            thread_ready.store(false, Ordering::Release);
            result
        });
        Ok(Self {
            shutdown,
            ready,
            thread: Some(thread),
        })
    }

    /// Returns true only after bind and before shutdown.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Stops accepting and joins the listener thread.
    pub fn shutdown(mut self) -> Result<(), WorkerRuntimeError> {
        self.shutdown.store(true, Ordering::Release);
        self.thread
            .take()
            .ok_or(WorkerRuntimeError::ListenerStopped)?
            .join()
            .map_err(|_| WorkerRuntimeError::ListenerStopped)?
    }
}

impl Drop for WorkerListener {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve_gateway_connection(
    mut stream: TcpStream,
    tls: Arc<ServerConfig>,
    allowed: &GatewayAllowList,
    timeout: Duration,
    handler: &dyn GatewayFrameHandler,
) -> Result<(), WorkerRuntimeError> {
    use std::io::{Read as _, Write as _};
    stream
        .set_read_timeout(Some(timeout))
        .map_err(WorkerRuntimeError::Io)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(WorkerRuntimeError::Io)?;
    let mut connection = ServerConnection::new(tls).map_err(|_| WorkerRuntimeError::Tls)?;
    connection
        .complete_io(&mut stream)
        .map_err(WorkerRuntimeError::Io)?;
    let certificate = connection
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .ok_or(WorkerRuntimeError::Unauthorized)?;
    let fingerprint = leaf_spki_sha256(certificate.as_ref())?;
    if !allowed.permits(&fingerprint) {
        return Err(WorkerRuntimeError::Unauthorized);
    }
    let mut stream = StreamOwned::new(connection, stream);
    let mut length = [0_u8; 4];
    stream
        .read_exact(&mut length)
        .map_err(WorkerRuntimeError::Io)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_INVOCATION_FRAME_BYTES {
        return Err(WorkerRuntimeError::MalformedFrame);
    }
    let mut request = vec![0_u8; length];
    stream
        .read_exact(&mut request)
        .map_err(WorkerRuntimeError::Io)?;
    let response = handler.handle(&request, epoch_millis())?;
    if response.is_empty() || response.len() > MAX_INVOCATION_FRAME_BYTES {
        return Err(WorkerRuntimeError::InvalidRequest);
    }
    let length = u32::try_from(response.len()).map_err(|_| WorkerRuntimeError::InvalidRequest)?;
    stream
        .write_all(&length.to_be_bytes())
        .and_then(|()| stream.write_all(&response))
        .and_then(|()| stream.flush())
        .map_err(WorkerRuntimeError::Io)
}

fn epoch_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_millis().min(u128::from(u64::MAX)) as u64
        })
}

/// Validated gateway SPKI SHA-256 allow-list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayAllowList(BTreeSet<String>);

impl GatewayAllowList {
    /// Validates a non-empty, bounded lowercase digest set.
    pub fn new(values: BTreeSet<String>) -> Result<Self, WorkerRuntimeError> {
        if values.is_empty()
            || values.len() > MAX_GATEWAY_IDENTITIES
            || values.iter().any(|value| !valid_digest(value))
        {
            return Err(WorkerRuntimeError::InvalidConfiguration);
        }
        Ok(Self(values))
    }

    /// Performs a constant-time comparison against every configured identity.
    #[must_use]
    pub fn permits(&self, presented: &str) -> bool {
        if !valid_digest(presented) {
            return false;
        }
        let mut matched = 0_u8;
        for allowed in &self.0 {
            let mut difference = 0_u8;
            for (expected, actual) in allowed.bytes().zip(presented.bytes()) {
                difference |= expected ^ actual;
            }
            matched |= u8::from(difference == 0);
        }
        matched == 1
    }
}

/// Current locally authenticated placement fence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvocationFence {
    /// Placement identity.
    pub placement_id: String,
    /// Immutable revision identity.
    pub revision_id: String,
    /// Placement generation.
    pub placement_generation: u64,
    /// Controller leadership epoch.
    pub controller_epoch: u64,
    /// Node session epoch.
    pub node_session_epoch: u64,
}

/// Versioned invocation request carried after the four-byte big-endian length.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InvocationRequest {
    /// Wire schema.
    pub schema_version: u16,
    /// Bounded request correlation identity.
    pub request_id: String,
    /// Globally unique invocation identity.
    pub invocation_id: String,
    /// Exact placement target.
    pub placement_id: String,
    /// Logical function identity.
    pub function_id: String,
    /// Immutable revision target.
    pub revision_id: String,
    /// Placement generation fence.
    pub placement_generation: u64,
    /// Controller epoch fence.
    pub controller_epoch: u64,
    /// Node session fence.
    pub node_session_epoch: u64,
    /// Absolute Unix millisecond deadline.
    pub deadline_unix_ms: u64,
    /// SHA-256 of the payload.
    pub payload_sha256: String,
    /// Bounded invocation bytes.
    pub payload: Vec<u8>,
    /// HMAC-SHA256 over the canonical request without this field.
    pub proof: String,
}

impl InvocationRequest {
    /// Computes the canonical per-generation HMAC proof.
    pub fn sign(&mut self, secret: &GenerationSecret) -> Result<(), WorkerRuntimeError> {
        let bytes = serde_json::to_vec(&CanonicalRequest::from(&*self))
            .map_err(|_| WorkerRuntimeError::InvalidRequest)?;
        self.proof = hex_bytes(
            hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, secret.expose()), &bytes).as_ref(),
        );
        Ok(())
    }

    /// Encodes one bounded four-byte-length-prefixed frame.
    pub fn encode_frame(&self) -> Result<Vec<u8>, WorkerRuntimeError> {
        let body = serde_json::to_vec(self).map_err(|_| WorkerRuntimeError::InvalidRequest)?;
        if body.is_empty() || body.len() > MAX_INVOCATION_FRAME_BYTES {
            return Err(WorkerRuntimeError::MalformedFrame);
        }
        let length = u32::try_from(body.len()).map_err(|_| WorkerRuntimeError::MalformedFrame)?;
        let mut frame = Vec::with_capacity(body.len() + 4);
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(&body);
        Ok(frame)
    }
}

/// Successfully admitted invocation safe to bridge to an authenticated SDK stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedInvocation {
    /// Validated request.
    pub request: InvocationRequest,
}

/// Versioned response returned through the authenticated SDK bridge.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InvocationResponse {
    /// Wire schema.
    pub schema_version: u16,
    /// Request correlation identity.
    pub request_id: String,
    /// Invocation identity.
    pub invocation_id: String,
    /// Placement identity.
    pub placement_id: String,
    /// Placement generation fence.
    pub placement_generation: u64,
    /// Controller epoch fence.
    pub controller_epoch: u64,
    /// Node session epoch fence.
    pub node_session_epoch: u64,
    /// Application status code.
    pub status_code: u16,
    /// Bounded response bytes.
    pub body: Vec<u8>,
}

/// Secret bytes with redacted diagnostics and zeroing on drop.
pub struct GenerationSecret(Vec<u8>);

impl GenerationSecret {
    /// Constructs a bounded non-empty per-generation secret.
    pub fn new(bytes: Vec<u8>) -> Result<Self, WorkerRuntimeError> {
        if bytes.is_empty() || bytes.len() > 64 * 1024 {
            return Err(WorkerRuntimeError::InvalidSecret);
        }
        Ok(Self(bytes))
    }

    fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for GenerationSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GenerationSecret(<redacted>)")
    }
}

impl Drop for GenerationSecret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

/// Admits one complete gateway frame under identity, fence, deadline, digest, and HMAC checks.
pub fn admit_invocation(
    frame: &[u8],
    presented_gateway_spki_sha256: &str,
    allowed_gateways: &GatewayAllowList,
    fence: &InvocationFence,
    secret: &GenerationSecret,
    now_unix_ms: u64,
) -> Result<AdmittedInvocation, WorkerRuntimeError> {
    if !allowed_gateways.permits(presented_gateway_spki_sha256) {
        return Err(WorkerRuntimeError::Unauthorized);
    }
    if frame.len() < 5 || frame.len() > MAX_INVOCATION_FRAME_BYTES + 4 {
        return Err(WorkerRuntimeError::MalformedFrame);
    }
    let announced = u32::from_be_bytes(
        frame[..4]
            .try_into()
            .map_err(|_| WorkerRuntimeError::MalformedFrame)?,
    ) as usize;
    if announced == 0 || announced > MAX_INVOCATION_FRAME_BYTES || announced + 4 != frame.len() {
        return Err(WorkerRuntimeError::MalformedFrame);
    }
    let request: InvocationRequest =
        serde_json::from_slice(&frame[4..]).map_err(|_| WorkerRuntimeError::MalformedFrame)?;
    validate_request(&request, fence, secret, now_unix_ms)?;
    Ok(AdmittedInvocation { request })
}

fn validate_request(
    request: &InvocationRequest,
    fence: &InvocationFence,
    secret: &GenerationSecret,
    now_unix_ms: u64,
) -> Result<(), WorkerRuntimeError> {
    validate_fence(fence)?;
    if request.schema_version != 1
        || !valid_id(&request.request_id)
        || !valid_id(&request.invocation_id)
        || !valid_id(&request.function_id)
        || request.payload.len() > MAX_INVOCATION_FRAME_BYTES / 2
    {
        return Err(WorkerRuntimeError::InvalidRequest);
    }
    if request.placement_id != fence.placement_id
        || request.revision_id != fence.revision_id
        || request.placement_generation != fence.placement_generation
        || request.controller_epoch != fence.controller_epoch
        || request.node_session_epoch != fence.node_session_epoch
    {
        return Err(WorkerRuntimeError::StaleFence);
    }
    if request.deadline_unix_ms <= now_unix_ms {
        return Err(WorkerRuntimeError::DeadlineExpired);
    }
    if format!("{:x}", Sha256::digest(&request.payload)) != request.payload_sha256 {
        return Err(WorkerRuntimeError::DigestMismatch);
    }
    let canonical = CanonicalRequest::from(request);
    let bytes = serde_json::to_vec(&canonical).map_err(|_| WorkerRuntimeError::InvalidRequest)?;
    let proof = decode_hex_32(&request.proof)?;
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, secret.expose()),
        &bytes,
        &proof,
    )
    .map_err(|_| WorkerRuntimeError::InvalidProof)
}

fn validate_fence(fence: &InvocationFence) -> Result<(), WorkerRuntimeError> {
    if !valid_id(&fence.placement_id)
        || !valid_id(&fence.revision_id)
        || fence.placement_generation == 0
        || fence.controller_epoch == 0
        || fence.node_session_epoch == 0
    {
        Err(WorkerRuntimeError::StaleFence)
    } else {
        Ok(())
    }
}

fn validate_response(
    response: &InvocationResponse,
    request: &InvocationRequest,
) -> Result<(), WorkerRuntimeError> {
    if response.schema_version != 1
        || response.request_id != request.request_id
        || response.invocation_id != request.invocation_id
        || response.placement_id != request.placement_id
        || response.placement_generation != request.placement_generation
        || response.controller_epoch != request.controller_epoch
        || response.node_session_epoch != request.node_session_epoch
        || !(100..=599).contains(&response.status_code)
        || response.body.len() > MAX_INVOCATION_FRAME_BYTES / 2
    {
        Err(WorkerRuntimeError::StaleFence)
    } else {
        Ok(())
    }
}

#[derive(Serialize)]
struct CanonicalRequest<'a> {
    schema_version: u16,
    request_id: &'a str,
    invocation_id: &'a str,
    placement_id: &'a str,
    function_id: &'a str,
    revision_id: &'a str,
    placement_generation: u64,
    controller_epoch: u64,
    node_session_epoch: u64,
    deadline_unix_ms: u64,
    payload_sha256: &'a str,
    payload: &'a [u8],
}

impl<'a> From<&'a InvocationRequest> for CanonicalRequest<'a> {
    fn from(value: &'a InvocationRequest) -> Self {
        Self {
            schema_version: value.schema_version,
            request_id: &value.request_id,
            invocation_id: &value.invocation_id,
            placement_id: &value.placement_id,
            function_id: &value.function_id,
            revision_id: &value.revision_id,
            placement_generation: value.placement_generation,
            controller_epoch: value.controller_epoch,
            node_session_epoch: value.node_session_epoch,
            deadline_unix_ms: value.deadline_unix_ms,
            payload_sha256: &value.payload_sha256,
            payload: &value.payload,
        }
    }
}

/// Owned exact-mode secret file removed when the generation ends.
pub struct GenerationSecretFile {
    path: PathBuf,
}

impl GenerationSecretFile {
    /// Creates a new 0600 secret file and assigns it to the workload identity.
    #[cfg(unix)]
    pub fn create(
        runtime_directory: &Path,
        file_name: &str,
        secret: &GenerationSecret,
        uid: u32,
        gid: u32,
    ) -> Result<Self, WorkerRuntimeError> {
        use rustix::{
            fs::{Mode, fchmod, fchown},
            process::{Gid, Uid},
        };
        if !runtime_directory.is_absolute()
            || !valid_id(file_name)
            || !fs::symlink_metadata(runtime_directory)
                .map_err(WorkerRuntimeError::Io)?
                .file_type()
                .is_dir()
        {
            return Err(WorkerRuntimeError::UnsafeSecretPath);
        }
        let path = runtime_directory.join(file_name);
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .map_err(WorkerRuntimeError::Io)?;
        fchmod(&file, Mode::from_raw_mode(0o600))
            .map_err(|error| WorkerRuntimeError::Io(error.into()))?;
        fchown(&file, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
            .map_err(|error| WorkerRuntimeError::Io(error.into()))?;
        file.write_all(secret.expose())
            .and_then(|()| file.sync_all())
            .map_err(WorkerRuntimeError::Io)?;
        File::open(runtime_directory)
            .and_then(|directory| directory.sync_all())
            .map_err(WorkerRuntimeError::Io)?;
        Ok(Self { path })
    }

    /// Returns the pathname that may be passed to the child without secret bytes.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for GenerationSecretFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Owned authenticated SDK registration socket for one workload generation.
#[cfg(unix)]
pub struct SdkRegistrationListener {
    listener: UnixListener,
    directory: PathBuf,
    socket: PathBuf,
}

/// Authenticated SDK stream retained for invocation bridging.
#[cfg(unix)]
pub struct AuthenticatedSdkStream {
    identity: AdmittedIdentity,
    stream: Mutex<std::os::unix::net::UnixStream>,
    limits: ProtocolLimits,
}

#[cfg(unix)]
impl AuthenticatedSdkStream {
    /// Performs a correlated health exchange on the authenticated generation.
    ///
    /// Authentication alone is deliberately insufficient for readiness: the
    /// peer must acknowledge this keepalive within the manifest health budget.
    pub fn probe_health(&self, timeout: Duration) -> Result<(), WorkerRuntimeError> {
        let request_id = NEXT_RUNTIME_REQUEST.fetch_add(1, Ordering::Relaxed);
        let mut envelope = Envelope::current();
        envelope.plugin_id = self.identity.plugin.as_str().to_owned();
        envelope.generation = self.identity.generation.get();
        envelope.request_id = request_id;
        envelope.message_kind = MessageKind::Keepalive as i32;
        envelope.payload_type = "faultkeep.health.v1".to_owned();
        let frame = FrameEncoder::new(ProtocolCompatibility::default(), self.limits)
            .and_then(|encoder| encoder.encode(&envelope))
            .map_err(|_| WorkerRuntimeError::MalformedFrame)?;
        let mut stream = self
            .stream
            .lock()
            .map_err(|_| WorkerRuntimeError::ListenerStopped)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(WorkerRuntimeError::Io)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(WorkerRuntimeError::Io)?;
        use std::io::{Read as _, Write as _};
        stream
            .write_all(&frame)
            .and_then(|()| stream.flush())
            .map_err(WorkerRuntimeError::Io)?;
        let mut decoder = FrameDecoder::new(ProtocolCompatibility::default(), self.limits)
            .map_err(|_| WorkerRuntimeError::MalformedFrame)?;
        let mut buffer = [0_u8; 4096];
        let response = loop {
            let count = stream.read(&mut buffer).map_err(WorkerRuntimeError::Io)?;
            if count == 0 {
                return Err(WorkerRuntimeError::MalformedFrame);
            }
            let frames = decoder
                .feed(&buffer[..count])
                .map_err(|_| WorkerRuntimeError::MalformedFrame)?;
            if frames.len() > 1 {
                return Err(WorkerRuntimeError::MalformedFrame);
            }
            if let Some(response) = frames.into_iter().next() {
                break response;
            }
        };
        if response.kind() != DecodedMessageKind::Known(MessageKind::Keepalive)
            || response.plugin_id != self.identity.plugin.as_str()
            || response.generation != self.identity.generation.get()
            || response.request_id != request_id
            || response.payload_type != "faultkeep.health.v1"
            || !response.payload_bytes.is_empty()
        {
            return Err(WorkerRuntimeError::StaleFence);
        }
        Ok(())
    }

    /// Invokes the authenticated exact-generation SDK peer.
    pub fn invoke(
        &self,
        request: &InvocationRequest,
        now_unix_ms: u64,
    ) -> Result<InvocationResponse, WorkerRuntimeError> {
        if request.deadline_unix_ms <= now_unix_ms {
            return Err(WorkerRuntimeError::DeadlineExpired);
        }
        let mut envelope = Envelope::current();
        envelope.plugin_id = self.identity.plugin.as_str().to_owned();
        envelope.generation = self.identity.generation.get();
        envelope.request_id = u64::from_be_bytes(
            Sha256::digest(request.request_id.as_bytes())[..8]
                .try_into()
                .map_err(|_| WorkerRuntimeError::InvalidRequest)?,
        );
        envelope.message_kind = MessageKind::Request as i32;
        envelope.deadline_unix_ms = request.deadline_unix_ms;
        envelope.payload_type = "faultkeep.invocation.v1".to_owned();
        envelope.payload_bytes =
            serde_json::to_vec(request).map_err(|_| WorkerRuntimeError::InvalidRequest)?;
        let frame = FrameEncoder::new(ProtocolCompatibility::default(), self.limits)
            .and_then(|encoder| encoder.encode(&envelope))
            .map_err(|_| WorkerRuntimeError::MalformedFrame)?;
        let timeout = Duration::from_millis(request.deadline_unix_ms.saturating_sub(now_unix_ms))
            .min(Duration::from_secs(60));
        let mut stream = self
            .stream
            .lock()
            .map_err(|_| WorkerRuntimeError::ListenerStopped)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(WorkerRuntimeError::Io)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(WorkerRuntimeError::Io)?;
        use std::io::{Read as _, Write as _};
        stream
            .write_all(&frame)
            .and_then(|()| stream.flush())
            .map_err(WorkerRuntimeError::Io)?;
        let mut decoder = FrameDecoder::new(ProtocolCompatibility::default(), self.limits)
            .map_err(|_| WorkerRuntimeError::MalformedFrame)?;
        let mut buffer = [0_u8; 4096];
        let response_envelope = loop {
            let count = stream.read(&mut buffer).map_err(WorkerRuntimeError::Io)?;
            if count == 0 {
                return Err(WorkerRuntimeError::MalformedFrame);
            }
            let frames = decoder
                .feed(&buffer[..count])
                .map_err(|_| WorkerRuntimeError::MalformedFrame)?;
            if frames.len() > 1 {
                return Err(WorkerRuntimeError::MalformedFrame);
            }
            if let Some(response) = frames.into_iter().next() {
                break response;
            }
        };
        if response_envelope.kind() != DecodedMessageKind::Known(MessageKind::Response)
            || response_envelope.plugin_id != self.identity.plugin.as_str()
            || response_envelope.generation != self.identity.generation.get()
            || response_envelope.request_id != envelope.request_id
            // The typed SDK intentionally uses one operation type for both
            // directions. Correlation and response structure are validated below.
            || response_envelope.payload_type != "faultkeep.invocation.v1"
        {
            return Err(WorkerRuntimeError::StaleFence);
        }
        let response: InvocationResponse = serde_json::from_slice(&response_envelope.payload_bytes)
            .map_err(|_| WorkerRuntimeError::InvalidRequest)?;
        validate_response(&response, request)?;
        Ok(response)
    }
}

#[cfg(unix)]
impl SdkRegistrationListener {
    /// Creates a nonblocking bounded socket with exact owner and access mode.
    pub fn bind(
        directory: PathBuf,
        socket_name: &str,
        uid: u32,
        gid: u32,
    ) -> Result<Self, WorkerRuntimeError> {
        use rustix::{
            fs::chown,
            process::{Gid, Uid},
        };
        use std::os::unix::fs::PermissionsExt;
        if !directory.is_absolute() || !valid_id(socket_name) {
            return Err(WorkerRuntimeError::UnsafeSecretPath);
        }
        fs::create_dir(&directory).map_err(WorkerRuntimeError::Io)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o770))
            .map_err(WorkerRuntimeError::Io)?;
        chown(
            &directory,
            Some(Uid::from_raw(uid)),
            Some(Gid::from_raw(gid)),
        )
        .map_err(|error| WorkerRuntimeError::Io(error.into()))?;
        let socket = directory.join(socket_name);
        let listener = UnixListener::bind(&socket).map_err(WorkerRuntimeError::Io)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o660))
            .map_err(WorkerRuntimeError::Io)?;
        chown(&socket, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
            .map_err(|error| WorkerRuntimeError::Io(error.into()))?;
        validate_socket_access(
            &directory,
            &socket,
            SocketAccessPolicy {
                uid,
                gid,
                directory_mode: 0o770,
                socket_mode: 0o660,
            },
        )
        .map_err(|_| WorkerRuntimeError::UnsafeSecretPath)?;
        listener
            .set_nonblocking(true)
            .map_err(WorkerRuntimeError::Io)?;
        Ok(Self {
            listener,
            directory,
            socket,
        })
    }

    /// Accepts and authenticates exactly one registration before the deadline.
    pub fn admit_once(
        &self,
        registry: &AdmissionRegistry,
        secret: &GenerationSecret,
        deadline: Instant,
    ) -> Result<AuthenticatedSdkStream, WorkerRuntimeError> {
        let (mut stream, _) = loop {
            match self.listener.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(WorkerRuntimeError::DeadlineExpired);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => return Err(WorkerRuntimeError::Io(error)),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(WorkerRuntimeError::Io)?;
        let peer = PeerCredentials::from_socket(&stream).map_err(WorkerRuntimeError::Io)?;
        let registration_limits = ProtocolLimits {
            max_frame_bytes: MAX_INVOCATION_FRAME_BYTES,
            max_message_bytes: MAX_INVOCATION_FRAME_BYTES,
            max_payload_bytes: 64,
            max_identifier_bytes: 128,
            max_trace_parent_bytes: 256,
        };
        let mut decoder = FrameDecoder::new(ProtocolCompatibility::default(), registration_limits)
            .map_err(|_| WorkerRuntimeError::MalformedFrame)?;
        let mut read = 0usize;
        let mut buffer = [0_u8; 4096];
        let envelope = loop {
            use std::io::Read as _;
            let count = stream.read(&mut buffer).map_err(WorkerRuntimeError::Io)?;
            if count == 0 {
                return Err(WorkerRuntimeError::MalformedFrame);
            }
            read = read
                .checked_add(count)
                .ok_or(WorkerRuntimeError::MalformedFrame)?;
            if read > MAX_INVOCATION_FRAME_BYTES + 4 {
                return Err(WorkerRuntimeError::MalformedFrame);
            }
            let frames = decoder
                .feed(&buffer[..count])
                .map_err(|_| WorkerRuntimeError::MalformedFrame)?;
            if let Some(envelope) = frames.into_iter().next() {
                break envelope;
            }
        };
        if envelope.payload_type != "faultkeep.registration.hmac-sha256"
            || envelope.payload_bytes.len() != 32
        {
            return Err(WorkerRuntimeError::InvalidProof);
        }
        let registration = format!("{}\0{}", envelope.plugin_id, envelope.generation);
        hmac::verify(
            &hmac::Key::new(hmac::HMAC_SHA256, secret.expose()),
            registration.as_bytes(),
            &envelope.payload_bytes,
        )
        .map_err(|_| WorkerRuntimeError::InvalidProof)?;
        let identity = registry
            .admit_envelope(&envelope, peer, Instant::now())
            .map_err(|_| WorkerRuntimeError::Unauthorized)?;
        let invocation_limits = ProtocolLimits {
            max_frame_bytes: MAX_INVOCATION_FRAME_BYTES * 2,
            max_message_bytes: MAX_INVOCATION_FRAME_BYTES * 2,
            max_payload_bytes: MAX_INVOCATION_FRAME_BYTES,
            max_identifier_bytes: 128,
            max_trace_parent_bytes: 256,
        };
        Ok(AuthenticatedSdkStream {
            identity,
            stream: Mutex::new(stream),
            limits: invocation_limits,
        })
    }

    /// Returns the child-visible socket pathname.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.socket
    }
}

#[cfg(unix)]
impl Drop for SdkRegistrationListener {
    fn drop(&mut self) {
        use std::os::unix::fs::FileTypeExt;
        if fs::symlink_metadata(&self.socket).is_ok_and(|metadata| metadata.file_type().is_socket())
        {
            let _ = fs::remove_file(&self.socket);
        }
        let _ = fs::remove_dir(&self.directory);
    }
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn decode_hex_32(value: &str) -> Result<[u8; 32], WorkerRuntimeError> {
    if !valid_digest(value) {
        return Err(WorkerRuntimeError::InvalidProof);
    }
    let mut bytes = [0_u8; 32];
    for (index, output) in bytes.iter_mut().enumerate() {
        let offset = index * 2;
        *output = u8::from_str_radix(&value[offset..offset + 2], 16)
            .map_err(|_| WorkerRuntimeError::InvalidProof)?;
    }
    Ok(bytes)
}

fn hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut encoded, "{byte:02x}");
    }
    encoded
}

/// Redacted worker invocation failure.
#[derive(Debug)]
pub enum WorkerRuntimeError {
    /// Policy is empty or malformed.
    InvalidConfiguration,
    /// Peer certificate could not be parsed for SPKI authorization.
    InvalidPeerCertificate,
    /// Mutual-TLS state could not be established.
    Tls,
    /// Peer certificate identity is not allowed.
    Unauthorized,
    /// Frame length or JSON encoding is malformed.
    MalformedFrame,
    /// Required bounded request fields are invalid.
    InvalidRequest,
    /// Placement, revision, generation, or epoch is stale.
    StaleFence,
    /// Absolute invocation deadline elapsed.
    DeadlineExpired,
    /// Payload content address differs.
    DigestMismatch,
    /// Per-generation HMAC proof is invalid.
    InvalidProof,
    /// Secret is empty or exceeds its bound.
    InvalidSecret,
    /// Secret file path or parent is unsafe.
    UnsafeSecretPath,
    /// Listener thread stopped or panicked.
    ListenerStopped,
    /// Filesystem operation failed.
    Io(io::Error),
}

impl fmt::Display for WorkerRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidConfiguration => "worker runtime configuration rejected",
            Self::InvalidPeerCertificate => "gateway certificate rejected",
            Self::Tls => "worker mutual TLS failed",
            Self::Unauthorized => "gateway identity rejected",
            Self::MalformedFrame => "invocation frame rejected",
            Self::InvalidRequest => "invocation request rejected",
            Self::StaleFence => "invocation fence rejected",
            Self::DeadlineExpired => "invocation deadline expired",
            Self::DigestMismatch => "invocation payload digest rejected",
            Self::InvalidProof => "invocation proof rejected",
            Self::InvalidSecret => "generation secret rejected",
            Self::UnsafeSecretPath => "generation secret path rejected",
            Self::ListenerStopped => "worker listener stopped unexpectedly",
            Self::Io(_) => "worker runtime filesystem operation failed",
        })
    }
}

impl Error for WorkerRuntimeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(source) => Some(source),
            _ => None,
        }
    }
}
