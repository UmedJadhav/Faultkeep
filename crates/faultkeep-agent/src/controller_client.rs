//! Bounded mutually authenticated controller session for node reconciliation.

use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::{IpAddr, TcpStream, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_ASSIGNMENTS: usize = 1_024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
static NEXT_REQUEST: AtomicU64 = AtomicU64::new(1);

/// Client identity and trust material for a controller session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControllerIdentity {
    /// Stable node identity.
    pub node_id: String,
    /// Host boot identity.
    pub boot_id: String,
    /// Unique agent-process incarnation.
    pub agent_incarnation: String,
    /// Routable worker address advertised to the placement catalog.
    pub advertise_address: IpAddr,
    /// CA bundle.
    pub tls_ca: PathBuf,
    /// Client certificate chain.
    pub tls_certificate: PathBuf,
    /// Client private key.
    pub tls_private_key: PathBuf,
    /// Root containing administrator-installed artifact verification keys.
    pub artifact_trust_root: PathBuf,
}

/// Integer node capacity sent to the controller.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCapacity {
    /// CPU capacity in milli-CPU.
    pub cpu_millis: u64,
    /// Memory capacity in bytes.
    pub memory_bytes: u64,
    /// Task capacity.
    pub tasks: u32,
}

/// Stable assignment cached from a fenced controller snapshot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    /// Stable placement identity.
    pub id: String,
    /// Owning service.
    pub service_id: String,
    /// Replica ordinal.
    pub replica_ordinal: u32,
    /// Assigned node.
    pub node_id: String,
    /// Immutable revision identity.
    pub revision_id: String,
    /// Reserved ports.
    pub ports: BTreeMap<String, u16>,
    /// Controller fencing epoch.
    pub controller_epoch: u64,
    /// Node-session fencing epoch.
    pub node_session_epoch: u64,
    /// Placement generation.
    pub placement_generation: u64,
}

/// One controller pass outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControllerProgress {
    /// Current durable assignment revision.
    pub revision: u64,
    /// Number of assignments blocked on the missing artifact descriptor contract.
    pub unresolved_assignments: usize,
    /// Exact placement generations in the current snapshot.
    pub assignments: Vec<ObservedAssignment>,
}

/// One generation-fenced placement observed in the durable snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedAssignment {
    /// Placement identity.
    pub placement_id: String,
    /// Placement generation.
    pub placement_generation: u64,
    /// Locally derived immutable release identity for the assigned digest.
    pub release_id: String,
}

/// Bounded HTTP transport boundary, injectable for protocol tests.
pub trait ControllerTransport {
    /// Posts one JSON request and returns one bounded JSON response body.
    fn post(&self, path: &str, body: &[u8]) -> Result<Vec<u8>, ControllerError>;
}

/// Mutual-TLS HTTP/1.1 transport.
pub struct MtlsControllerTransport {
    authority: String,
    server_name: ServerName<'static>,
    tls: Arc<ClientConfig>,
}

impl MtlsControllerTransport {
    /// Loads an mTLS client for a strict HTTPS authority.
    pub fn new(endpoint: &str, identity: &ControllerIdentity) -> Result<Self, ControllerError> {
        let authority = endpoint
            .strip_prefix("https://")
            .filter(|value| !value.is_empty() && !value.contains(['/', '@', '#']))
            .ok_or(ControllerError::InvalidConfig)?
            .to_owned();
        let host = authority
            .rsplit_once(':')
            .map(|(host, _)| host)
            .unwrap_or(authority.as_str());
        let server_name =
            ServerName::try_from(host.to_owned()).map_err(|_| ControllerError::InvalidConfig)?;
        let mut roots = RootCertStore::empty();
        let authorities = CertificateDer::pem_file_iter(&identity.tls_ca)
            .map_err(|_| ControllerError::Tls)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ControllerError::Tls)?;
        if roots.add_parsable_certificates(authorities).0 == 0 {
            return Err(ControllerError::Tls);
        }
        let certificates = CertificateDer::pem_file_iter(&identity.tls_certificate)
            .map_err(|_| ControllerError::Tls)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ControllerError::Tls)?;
        let key = PrivateKeyDer::from_pem_file(&identity.tls_private_key)
            .map_err(|_| ControllerError::Tls)?;
        let tls = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(certificates, key)
            .map_err(|_| ControllerError::Tls)?;
        Ok(Self {
            authority,
            server_name,
            tls: Arc::new(tls),
        })
    }
}

impl ControllerTransport for MtlsControllerTransport {
    fn post(&self, path: &str, body: &[u8]) -> Result<Vec<u8>, ControllerError> {
        if !path.starts_with('/') || body.len() > MAX_BODY_BYTES {
            return Err(ControllerError::Protocol);
        }
        let mut addresses = self
            .authority
            .to_socket_addrs()
            .map_err(ControllerError::Io)?;
        let mut stream = None;
        for address in addresses.by_ref().take(8) {
            if let Ok(candidate) = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
                stream = Some(candidate);
                break;
            }
        }
        let stream = stream.ok_or(ControllerError::Unavailable)?;
        stream
            .set_read_timeout(Some(IO_TIMEOUT))
            .map_err(ControllerError::Io)?;
        stream
            .set_write_timeout(Some(IO_TIMEOUT))
            .map_err(ControllerError::Io)?;
        let connection = ClientConnection::new(Arc::clone(&self.tls), self.server_name.clone())
            .map_err(|_| ControllerError::Tls)?;
        let mut stream = StreamOwned::new(connection, stream);
        write!(stream, "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", self.authority, body.len()).map_err(ControllerError::Io)?;
        stream
            .write_all(body)
            .and_then(|()| stream.flush())
            .map_err(ControllerError::Io)?;
        read_response(&mut stream)
    }
}
/// Stateful fenced controller reconciliation session.
pub struct ControllerSession<T> {
    transport: T,
    identity: ControllerIdentity,
    capacity: NodeCapacity,
    state_path: PathBuf,
    session: Option<SessionFence>,
    revision: u64,
    observed: BTreeMap<String, u64>,
    observed_releases: BTreeMap<String, String>,
    next_heartbeat: Instant,
}

impl<T: ControllerTransport> ControllerSession<T> {
    /// Creates a session with no assumed server-side state.
    pub fn new(
        transport: T,
        identity: ControllerIdentity,
        capacity: NodeCapacity,
        state_path: PathBuf,
    ) -> Result<Self, ControllerError> {
        validate_identity(&identity.node_id)?;
        validate_identity(&identity.boot_id)?;
        validate_identity(&identity.agent_incarnation)?;
        if capacity.cpu_millis == 0
            || capacity.memory_bytes == 0
            || capacity.tasks == 0
            || !state_path.is_absolute()
        {
            return Err(ControllerError::InvalidConfig);
        }
        Ok(Self {
            transport,
            identity,
            capacity,
            state_path,
            session: None,
            revision: 0,
            observed: BTreeMap::new(),
            observed_releases: BTreeMap::new(),
            next_heartbeat: Instant::now(),
        })
    }

    /// Enrolls if needed, heartbeats, watches, durably caches, and reports one bounded snapshot.
    pub fn reconcile(&mut self, now: Instant) -> Result<ControllerProgress, ControllerError> {
        let result = self.reconcile_fenced(now);
        if matches!(
            result,
            Err(ControllerError::Fenced | ControllerError::Rejected(_))
        ) {
            self.session = None;
            self.revision = 0;
            self.observed.clear();
            self.observed_releases.clear();
        }
        result
    }

    fn reconcile_fenced(&mut self, now: Instant) -> Result<ControllerProgress, ControllerError> {
        if self.session.is_none() {
            self.enroll(now)?;
        }
        if now >= self.next_heartbeat {
            self.heartbeat(now)?;
        }
        let fence = self
            .session
            .as_ref()
            .ok_or(ControllerError::Fenced)?
            .clone();
        let request = WatchRequest {
            schema_version: 1,
            request_id: request_id("watch"),
            node_id: self.identity.node_id.clone(),
            session_epoch: fence.session_epoch,
            controller_epoch: fence.controller_epoch,
            cluster_incarnation: fence.cluster_incarnation.clone(),
            after_revision: self.revision,
            limit: MAX_ASSIGNMENTS,
        };
        let response: WatchResponse = self.call("/v1/node/assignments/watch", &request)?;
        response.validate(&request, &fence.cluster_incarnation)?;
        if response.mode == "snapshot" {
            validate_assignments(&response.assignments, &self.identity.node_id, &fence)?;
            persist_snapshot(&self.state_path, &response)?;
            self.revision = response.revision;
            self.observed = response
                .assignments
                .iter()
                .map(|item| {
                    (
                        item.placement.id.clone(),
                        item.placement.placement_generation,
                    )
                })
                .collect();
            self.observed_releases = response
                .assignments
                .iter()
                .map(|item| {
                    (
                        item.placement.id.clone(),
                        format!("r-{}", &item.revision.artifact_digest[..61]),
                    )
                })
                .collect();
        }
        Ok(ControllerProgress {
            revision: self.revision,
            unresolved_assignments: self.observed.len(),
            assignments: self
                .observed
                .iter()
                .map(|(placement_id, placement_generation)| ObservedAssignment {
                    placement_id: placement_id.clone(),
                    placement_generation: *placement_generation,
                    release_id: self
                        .observed_releases
                        .get(placement_id)
                        .cloned()
                        .unwrap_or_default(),
                })
                .collect(),
        })
    }

    fn enroll(&mut self, now: Instant) -> Result<(), ControllerError> {
        let request = EnrollRequest {
            schema_version: 1,
            request_id: request_id("enroll"),
            node_id: self.identity.node_id.clone(),
            boot_id: self.identity.boot_id.clone(),
            agent_incarnation: self.identity.agent_incarnation.clone(),
            advertise_address: self.identity.advertise_address,
            agent_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            platform_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            protocol_major: 1,
            protocol_minor: 2,
            capacity: self.capacity,
            allocatable: self.capacity,
            labels: BTreeMap::new(),
        };
        let response: EnrollResponse = self.call("/v1/node/enroll", &request)?;
        response.validate(&request)?;
        let interval = Duration::from_millis(response.heartbeat_interval_ms);
        self.session = Some(SessionFence {
            session_epoch: response.session_epoch,
            controller_epoch: response.controller_epoch,
            cluster_incarnation: response.cluster_incarnation,
            heartbeat_interval: interval,
        });
        // Always begin at zero so the initial watch cannot skip an existing snapshot.
        self.revision = 0;
        self.next_heartbeat = now + interval;
        Ok(())
    }

    fn heartbeat(&mut self, now: Instant) -> Result<(), ControllerError> {
        let fence = self
            .session
            .as_ref()
            .ok_or(ControllerError::Fenced)?
            .clone();
        let request = HeartbeatRequest {
            schema_version: 1,
            request_id: request_id("heartbeat"),
            node_id: self.identity.node_id.clone(),
            session_epoch: fence.session_epoch,
            controller_epoch: fence.controller_epoch,
            cluster_incarnation: fence.cluster_incarnation.clone(),
            boot_id: self.identity.boot_id.clone(),
            agent_incarnation: self.identity.agent_incarnation.clone(),
            advertise_address: self.identity.advertise_address,
            agent_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            platform_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            observed_revision: self.revision,
            observed_assignments: self.observed.clone(),
            capacity: self.capacity,
            allocatable: self.capacity,
            labels: BTreeMap::new(),
            conditions: BTreeSet::new(),
        };
        let response: HeartbeatResponse = self.call("/v1/node/heartbeat", &request)?;
        response.validate(&request, &fence.cluster_incarnation)?;
        if response.assignment_revision < self.revision {
            return Err(ControllerError::Fenced);
        }
        self.next_heartbeat = now + fence.heartbeat_interval;
        Ok(())
    }

    fn call<R: Serialize, S: DeserializeOwned>(
        &self,
        path: &str,
        request: &R,
    ) -> Result<S, ControllerError> {
        let body = serde_json::to_vec(request).map_err(|_| ControllerError::Protocol)?;
        if body.len() > MAX_BODY_BYTES {
            return Err(ControllerError::Protocol);
        }
        let response = self.transport.post(path, &body)?;
        if response.len() > MAX_BODY_BYTES {
            return Err(ControllerError::Protocol);
        }
        serde_json::from_slice(&response).map_err(|_| ControllerError::Protocol)
    }
}

#[derive(Clone)]
struct SessionFence {
    session_epoch: u64,
    controller_epoch: u64,
    cluster_incarnation: String,
    heartbeat_interval: Duration,
}
#[derive(Serialize)]
struct EnrollRequest {
    schema_version: u16,
    request_id: String,
    node_id: String,
    boot_id: String,
    agent_incarnation: String,
    advertise_address: IpAddr,
    agent_version: Option<String>,
    platform_version: Option<String>,
    protocol_major: u16,
    protocol_minor: u16,
    capacity: NodeCapacity,
    allocatable: NodeCapacity,
    labels: BTreeMap<String, String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollResponse {
    schema_version: u16,
    request_id: String,
    node_id: String,
    session_epoch: u64,
    controller_epoch: u64,
    cluster_incarnation: String,
    heartbeat_interval_ms: u64,
    #[serde(rename = "assignment_revision")]
    _assignment_revision: u64,
}
#[derive(Serialize)]
struct HeartbeatRequest {
    schema_version: u16,
    request_id: String,
    node_id: String,
    session_epoch: u64,
    controller_epoch: u64,
    cluster_incarnation: String,
    boot_id: String,
    agent_incarnation: String,
    advertise_address: IpAddr,
    agent_version: Option<String>,
    platform_version: Option<String>,
    observed_revision: u64,
    observed_assignments: BTreeMap<String, u64>,
    capacity: NodeCapacity,
    allocatable: NodeCapacity,
    labels: BTreeMap<String, String>,
    conditions: BTreeSet<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeartbeatResponse {
    schema_version: u16,
    request_id: String,
    node_id: String,
    session_epoch: u64,
    controller_epoch: u64,
    cluster_incarnation: String,
    state: String,
    assignment_revision: u64,
}
#[derive(Serialize)]
struct WatchRequest {
    schema_version: u16,
    request_id: String,
    node_id: String,
    session_epoch: u64,
    controller_epoch: u64,
    cluster_incarnation: String,
    after_revision: u64,
    limit: usize,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WatchResponse {
    schema_version: u16,
    request_id: String,
    node_id: String,
    session_epoch: u64,
    controller_epoch: u64,
    cluster_incarnation: String,
    mode: String,
    revision: u64,
    assignments: Vec<ExecutableAssignment>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ExecutableAssignment {
    placement: Assignment,
    service_generation: u64,
    service_spec: serde_json::Value,
    revision: RevisionDescriptor,
    artifact_url: String,
    artifact_signature: ArtifactSignature,
    secret_provider: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ArtifactSignature {
    algorithm: String,
    signature_encoding: String,
    signed_payload: String,
    key_id: String,
    signature_url: String,
    signed_sha256: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RevisionDescriptor {
    metadata: ResourceMetadata,
    service_id: String,
    artifact_digest: String,
    artifact_size_bytes: u64,
    config_schema: String,
    protocol_major: u16,
    minimum_protocol_minor: u16,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ResourceMetadata {
    id: String,
    resource_version: u64,
    generation: u64,
    name: String,
}

impl EnrollResponse {
    fn validate(&self, request: &EnrollRequest) -> Result<(), ControllerError> {
        if self.schema_version == 1
            && self.request_id == request.request_id
            && self.node_id == request.node_id
            && self.session_epoch > 0
            && self.controller_epoch > 0
            && validate_identity(&self.cluster_incarnation).is_ok()
            && (100..=300_000).contains(&self.heartbeat_interval_ms)
        {
            Ok(())
        } else {
            Err(ControllerError::Fenced)
        }
    }
}
impl HeartbeatResponse {
    fn validate(
        &self,
        request: &HeartbeatRequest,
        cluster_incarnation: &str,
    ) -> Result<(), ControllerError> {
        if self.schema_version == 1
            && self.request_id == request.request_id
            && self.node_id == request.node_id
            && self.session_epoch == request.session_epoch
            && self.controller_epoch == request.controller_epoch
            && self.cluster_incarnation == cluster_incarnation
            && self.state == "ready"
        {
            Ok(())
        } else {
            Err(ControllerError::Fenced)
        }
    }
}
impl WatchResponse {
    fn validate(
        &self,
        request: &WatchRequest,
        cluster_incarnation: &str,
    ) -> Result<(), ControllerError> {
        if self.schema_version == 1
            && self.request_id == request.request_id
            && self.node_id == request.node_id
            && self.session_epoch == request.session_epoch
            && self.controller_epoch == request.controller_epoch
            && self.cluster_incarnation == cluster_incarnation
            && matches!(self.mode.as_str(), "unchanged" | "snapshot")
            && self.assignments.len() <= request.limit
            && (self.mode != "unchanged" || self.assignments.is_empty())
            && self.revision >= request.after_revision
        {
            Ok(())
        } else {
            Err(ControllerError::Fenced)
        }
    }
}

fn validate_assignments(
    assignments: &[ExecutableAssignment],
    node_id: &str,
    fence: &SessionFence,
) -> Result<(), ControllerError> {
    let mut ids = BTreeSet::new();
    if assignments.iter().any(|item| {
        let placement = &item.placement;
        let spec_revision = item
            .service_spec
            .get("revision")
            .and_then(|value| value.as_str());
        !ids.insert(&placement.id)
            || placement.node_id != node_id
            || placement.controller_epoch != fence.controller_epoch
            || placement.node_session_epoch != fence.session_epoch
            || placement.placement_generation == 0
            || item.service_generation == 0
            || item.revision.metadata.id != placement.revision_id
            || item.revision.service_id != placement.service_id
            || spec_revision != Some(placement.revision_id.as_str())
            || !valid_service_spec(&item.service_spec)
            || item.revision.protocol_major != 1
            || item.revision.minimum_protocol_minor > 1
            || !valid_digest(&item.revision.artifact_digest)
            || item.revision.artifact_size_bytes == 0
            || !valid_provider_url(&item.artifact_url)
            || item.artifact_signature.algorithm != "ed25519"
            || item.artifact_signature.signature_encoding != "raw-64"
            || item.artifact_signature.signed_payload != "sha256-bytes"
            || !valid_key_id(&item.artifact_signature.key_id)
            || item.artifact_signature.signed_sha256 != item.revision.artifact_digest
            || item.artifact_signature.signature_url != format!("{}.sig", item.artifact_url)
            || !valid_provider_url(&item.artifact_signature.signature_url)
            || !valid_provider_url(&item.secret_provider)
    }) {
        Err(ControllerError::Fenced)
    } else {
        Ok(())
    }
}

fn valid_service_spec(value: &serde_json::Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let string_field = |name: &str| {
        object
            .get(name)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|value| !value.is_empty() && value.len() <= 512)
    };
    let bounded_references = |name: &str| {
        object
            .get(name)
            .and_then(serde_json::Value::as_array)
            .is_some_and(|items| {
                items.len() <= 256
                    && items.iter().all(|item| {
                        item.as_str()
                            .is_some_and(|value| !value.is_empty() && value.len() <= 512)
                    })
            })
    };
    string_field("project")
        && string_field("revision")
        && string_field("execution_policy_ref")
        && bounded_references("config_refs")
        && bounded_references("secret_refs")
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn valid_key_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_provider_url(value: &str) -> bool {
    value.len() <= 2_048
        && value
            .strip_prefix("https://")
            .is_some_and(|authority| !authority.is_empty() && !authority.contains(['@', '#']))
}

fn persist_snapshot(path: &Path, response: &WatchResponse) -> Result<(), ControllerError> {
    persist_json(path, response)
}

fn persist_json(path: &Path, value: &impl Serialize) -> Result<(), ControllerError> {
    let parent = path.parent().ok_or(ControllerError::InvalidConfig)?;
    fs::create_dir_all(parent).map_err(ControllerError::Io)?;
    let bytes = serde_json::to_vec(value).map_err(|_| ControllerError::Protocol)?;
    let temporary = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        NEXT_REQUEST.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)
        .map_err(ControllerError::Io)?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(ControllerError::Io)?;
    fs::rename(&temporary, path).map_err(ControllerError::Io)?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(ControllerError::Io)
}

fn request_id(prefix: &str) -> String {
    format!(
        "{prefix}-{}-{}",
        std::process::id(),
        NEXT_REQUEST.fetch_add(1, Ordering::Relaxed)
    )
}
fn validate_identity(value: &str) -> Result<(), ControllerError> {
    if !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        Ok(())
    } else {
        Err(ControllerError::InvalidConfig)
    }
}

fn response_status(line: &str) -> Result<u16, ControllerError> {
    let (status, reason) = line
        .strip_prefix("HTTP/1.1 ")
        .and_then(|line| line.split_once(' '))
        .ok_or(ControllerError::Protocol)?;
    let status = status
        .parse::<u16>()
        .map_err(|_| ControllerError::Protocol)?;
    if !(100..=599).contains(&status) || reason.is_empty() || reason.contains(['\0', '\r', '\n']) {
        return Err(ControllerError::Protocol);
    }
    Ok(status)
}

fn read_response(stream: &mut impl Read) -> Result<Vec<u8>, ControllerError> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 1024];
    let header_end = loop {
        if bytes.len() >= 16 * 1024 {
            return Err(ControllerError::Protocol);
        }
        let count = stream.read(&mut buffer).map_err(ControllerError::Io)?;
        if count == 0 {
            return Err(ControllerError::Protocol);
        }
        bytes.extend_from_slice(&buffer[..count]);
        if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
    };
    let header =
        std::str::from_utf8(&bytes[..header_end]).map_err(|_| ControllerError::Protocol)?;
    let mut lines = header.lines();
    let status = response_status(lines.next().ok_or(ControllerError::Protocol)?)?;
    if status != 200 {
        return Err(ControllerError::Rejected(status));
    }
    let mut length = None;
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(ControllerError::Protocol)?;
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(ControllerError::Protocol);
            }
            length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| ControllerError::Protocol)?,
            );
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(ControllerError::Protocol);
        }
    }
    let length = length.ok_or(ControllerError::Protocol)?;
    if length > MAX_BODY_BYTES {
        return Err(ControllerError::Protocol);
    }
    while bytes.len().saturating_sub(header_end) < length {
        let count = stream.read(&mut buffer).map_err(ControllerError::Io)?;
        if count == 0 {
            return Err(ControllerError::Protocol);
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    Ok(bytes[header_end..header_end + length].to_vec())
}
/// Stable redacted controller-client failure.
#[derive(Debug)]
pub enum ControllerError {
    /// Endpoint, identity, or durable path is invalid.
    InvalidConfig,
    /// No bounded connection attempt succeeded.
    Unavailable,
    /// Trust material or the TLS handshake was rejected.
    Tls,
    /// A response violated the bounded wire contract.
    Protocol,
    /// The server returned a bounded non-success HTTP status.
    Rejected(u16),
    /// A response or assignment violated the active epochs.
    Fenced,
    /// Artifact transport, digest, archive validation, or promotion failed.
    Artifact,
    /// A redacted operating-system transport failure.
    Io(io::Error),
}
impl fmt::Display for ControllerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidConfig => "controller client configuration rejected",
            Self::Unavailable => "controller is unavailable",
            Self::Tls => "controller TLS authentication failed",
            Self::Protocol => "controller protocol response rejected",
            Self::Rejected(status) => {
                return write!(
                    formatter,
                    "controller rejected the node request with HTTP {status}"
                );
            }
            Self::Fenced => "controller session or assignment was fenced",
            Self::Artifact => "artifact verification or promotion failed",
            Self::Io(_) => "controller transport failed",
        })
    }
}
impl Error for ControllerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(source) => Some(source),
            _ => None,
        }
    }
}
