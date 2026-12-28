//! Bounded mutually authenticated controller session for node reconciliation.

use crate::artifact_store::{
    ArtifactSource, DesiredPlugin, DesiredStateDocument, ReleaseId, Sha256Digest,
};
use crate::worker_runtime::{GenerationSecret, InvocationFence};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{
        CertificateDer, PrivateKeyDer, ServerName, SubjectPublicKeyInfoDer, pem::PemObject,
    },
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Digest;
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
const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
const DESIRED_STATE_REFRESH_SECONDS: u64 = 120;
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

/// Node-local lifecycle state reported for an assignment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssignmentState {
    /// Artifact or process preparation is in progress.
    Starting,
    /// The exact generation is running and ready.
    Ready,
    /// The exact generation is stopped.
    Stopped,
    /// The exact generation failed closed.
    Failed,
}

/// Exact assignment status derived from the local handshake and owned process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssignmentStatus {
    /// Placement identity.
    pub placement_id: String,
    /// Placement generation.
    pub placement_generation: u64,
    /// Lifecycle state.
    pub state: AssignmentState,
    /// Optional bounded machine-readable failure code.
    pub detail_code: Option<String>,
}

/// Complete immutable inputs required to verify and promote one artifact.
#[derive(Clone, Copy, Debug)]
pub struct ArtifactPreparation<'a> {
    /// Authenticated artifact locator.
    pub locator: &'a str,
    /// Expected archive digest.
    pub digest: &'a Sha256Digest,
    /// Local content-addressed store root.
    pub artifact_root: &'a Path,
    /// Authenticated detached-signature locator.
    pub signature_url: &'a str,
    /// Administrator-selected local trust key identifier.
    pub signature_key_id: &'a str,
    /// Local administrator-owned key directory.
    pub trust_root: &'a Path,
}

/// Bounded HTTP transport boundary, injectable for protocol tests.
pub trait ControllerTransport {
    /// Posts one JSON request and returns one bounded JSON response body.
    fn post(&self, path: &str, body: &[u8]) -> Result<Vec<u8>, ControllerError>;

    /// Fetches, verifies, safely extracts, and atomically promotes one immutable artifact.
    fn prepare_artifact(&self, _request: ArtifactPreparation<'_>) -> Result<(), ControllerError> {
        Err(ControllerError::Unavailable)
    }

    /// Resolves one exact scoped secret through the mutually authenticated provider.
    fn resolve_secret(
        &self,
        _provider: &str,
        _reference: &str,
    ) -> Result<GenerationSecret, ControllerError> {
        Err(ControllerError::Unavailable)
    }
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
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| ControllerError::Tls)?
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

    fn prepare_artifact(&self, request: ArtifactPreparation<'_>) -> Result<(), ControllerError> {
        prepare_artifact(self, request)
    }

    fn resolve_secret(
        &self,
        provider: &str,
        reference: &str,
    ) -> Result<GenerationSecret, ControllerError> {
        fetch_generation_secret(self, provider, reference)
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
    observed_secrets: BTreeMap<String, (String, BTreeSet<String>)>,
    invocation_fences: BTreeMap<String, InvocationFence>,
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
            observed_secrets: BTreeMap::new(),
            invocation_fences: BTreeMap::new(),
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
            self.observed_secrets.clear();
            self.invocation_fences.clear();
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
            prepare_assignment_artifacts(
                &self.transport,
                &self.identity,
                &self.state_path,
                &response,
            )?;
            persist_snapshot(&self.state_path, &response)?;
            persist_desired_state(&self.state_path, &response)?;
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
            self.observed_secrets = response
                .assignments
                .iter()
                .map(|item| {
                    let references = item
                        .service_spec
                        .get("secret_refs")
                        .and_then(serde_json::Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .collect();
                    (
                        item.placement.id.clone(),
                        (item.secret_provider.clone(), references),
                    )
                })
                .collect();
            self.invocation_fences = response
                .assignments
                .iter()
                .map(|item| {
                    (
                        item.placement.id.clone(),
                        InvocationFence {
                            placement_id: item.placement.id.clone(),
                            revision_id: item.placement.revision_id.clone(),
                            placement_generation: item.placement.placement_generation,
                            controller_epoch: item.placement.controller_epoch,
                            node_session_epoch: item.placement.node_session_epoch,
                        },
                    )
                })
                .collect();
        } else {
            refresh_desired_state(&self.state_path)?;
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

    /// Reports exact locally observed lifecycle states under the active session fence.
    pub fn report_statuses(&self, statuses: &[AssignmentStatus]) -> Result<(), ControllerError> {
        if statuses.len() > MAX_ASSIGNMENTS {
            return Err(ControllerError::Protocol);
        }
        let fence = self.session.as_ref().ok_or(ControllerError::Fenced)?;
        let reports = statuses
            .iter()
            .map(|status| {
                if self.observed.get(&status.placement_id) != Some(&status.placement_generation)
                    || status.detail_code.as_ref().is_some_and(|value| {
                        value.is_empty()
                            || value.len() > 128
                            || !value.bytes().all(|byte| {
                                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                            })
                    })
                {
                    return Err(ControllerError::Fenced);
                }
                Ok(AssignmentReport {
                    placement_id: status.placement_id.clone(),
                    placement_generation: status.placement_generation,
                    state: match status.state {
                        AssignmentState::Starting => "starting",
                        AssignmentState::Ready => "ready",
                        AssignmentState::Stopped => "stopped",
                        AssignmentState::Failed => "failed",
                    },
                    detail_code: status.detail_code.clone(),
                })
            })
            .collect::<Result<Vec<_>, ControllerError>>()?;
        if reports.is_empty() {
            return Ok(());
        }
        let report = ReportRequest {
            schema_version: 1,
            request_id: request_id("report"),
            node_id: self.identity.node_id.clone(),
            session_epoch: fence.session_epoch,
            controller_epoch: fence.controller_epoch,
            cluster_incarnation: fence.cluster_incarnation.clone(),
            reports,
        };
        let acknowledgement: ReportResponse = self.call("/v1/node/assignments/report", &report)?;
        acknowledgement.validate(&report, &fence.cluster_incarnation)?;
        if acknowledgement.assignment_revision < self.revision {
            return Err(ControllerError::Fenced);
        }
        Ok(())
    }

    /// Resolves an exact-version secret authorized by the assignment snapshot.
    pub fn resolve_generation_secret(
        &self,
        placement_id: &str,
        reference: &str,
    ) -> Result<GenerationSecret, ControllerError> {
        let (provider, references) = self
            .observed_secrets
            .get(placement_id)
            .ok_or(ControllerError::Fenced)?;
        if !references.contains(reference) {
            return Err(ControllerError::Fenced);
        }
        self.transport.resolve_secret(provider, reference)
    }

    /// Returns the exact current invocation fence for a placement.
    pub fn invocation_fence(&self, placement_id: &str) -> Result<InvocationFence, ControllerError> {
        self.invocation_fences
            .get(placement_id)
            .cloned()
            .ok_or(ControllerError::Fenced)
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
#[derive(Serialize)]
struct AssignmentReport {
    placement_id: String,
    placement_generation: u64,
    state: &'static str,
    detail_code: Option<String>,
}
#[derive(Serialize)]
struct ReportRequest {
    schema_version: u16,
    request_id: String,
    node_id: String,
    session_epoch: u64,
    controller_epoch: u64,
    cluster_incarnation: String,
    reports: Vec<AssignmentReport>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportResponse {
    schema_version: u16,
    request_id: String,
    node_id: String,
    session_epoch: u64,
    controller_epoch: u64,
    cluster_incarnation: String,
    accepted: usize,
    assignment_revision: u64,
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
impl ReportResponse {
    fn validate(
        &self,
        request: &ReportRequest,
        cluster_incarnation: &str,
    ) -> Result<(), ControllerError> {
        if self.schema_version == 1
            && self.request_id == request.request_id
            && self.node_id == request.node_id
            && self.session_epoch == request.session_epoch
            && self.controller_epoch == request.controller_epoch
            && self.cluster_incarnation == cluster_incarnation
            && self.accepted == request.reports.len()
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

fn prepare_assignment_artifacts<T: ControllerTransport>(
    transport: &T,
    identity: &ControllerIdentity,
    state_path: &Path,
    response: &WatchResponse,
) -> Result<(), ControllerError> {
    let state_root = state_path
        .parent()
        .and_then(Path::parent)
        .ok_or(ControllerError::InvalidConfig)?;
    let artifact_root = state_root.join("handoff");
    for assignment in &response.assignments {
        let digest = Sha256Digest::new(&assignment.revision.artifact_digest)
            .map_err(|_| ControllerError::Protocol)?;
        transport.prepare_artifact(ArtifactPreparation {
            locator: &assignment.artifact_url,
            digest: &digest,
            artifact_root: &artifact_root,
            signature_url: &assignment.artifact_signature.signature_url,
            signature_key_id: &assignment.artifact_signature.key_id,
            trust_root: &identity.artifact_trust_root,
        })?;
    }
    Ok(())
}

fn prepare_artifact(
    transport: &MtlsControllerTransport,
    request: ArtifactPreparation<'_>,
) -> Result<(), ControllerError> {
    verify_artifact_signature(
        transport,
        request.digest,
        request.signature_url,
        request.signature_key_id,
        request.trust_root,
    )?;
    create_private_dir_all(&request.artifact_root.join("objects")).map_err(ControllerError::Io)?;
    let object = request
        .artifact_root
        .join("objects")
        .join(request.digest.as_str());
    if object.exists() {
        verify_file_digest(&object, request.digest)?;
    } else {
        download_verified(transport, request.locator, request.digest, &object)?;
    }
    Ok(())
}

fn verify_artifact_signature(
    transport: &MtlsControllerTransport,
    digest: &Sha256Digest,
    signature_url: &str,
    key_id: &str,
    trust_root: &Path,
) -> Result<(), ControllerError> {
    if !trust_root.is_absolute() || !valid_key_id(key_id) {
        return Err(ControllerError::InvalidConfig);
    }
    let trust_metadata = fs::symlink_metadata(trust_root).map_err(ControllerError::Io)?;
    if !trust_metadata.file_type().is_dir() {
        return Err(ControllerError::Artifact);
    }
    let key_path = trust_root.join(format!("{key_id}.pub"));
    let metadata = fs::symlink_metadata(&key_path).map_err(ControllerError::Io)?;
    if !metadata.file_type().is_file() {
        return Err(ControllerError::Artifact);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if trust_metadata.uid() != 0
            || trust_metadata.mode() & 0o022 != 0
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
        {
            return Err(ControllerError::Artifact);
        }
    }
    #[cfg(not(unix))]
    return Err(ControllerError::Artifact);

    let public_key =
        SubjectPublicKeyInfoDer::from_pem_file(&key_path).map_err(|_| ControllerError::Artifact)?;
    const ED25519_SPKI_PREFIX: &[u8] = &[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let key_der = public_key.as_ref();
    let raw_key = key_der
        .strip_prefix(ED25519_SPKI_PREFIX)
        .filter(|value| value.len() == 32)
        .ok_or(ControllerError::Artifact)?;
    let signature = fetch_exact_signature(transport, signature_url)?;
    let digest_bytes = decode_digest(digest.as_str())?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, raw_key)
        .verify(&digest_bytes, &signature)
        .map_err(|_| ControllerError::Artifact)
}

fn fetch_exact_signature(
    transport: &MtlsControllerTransport,
    locator: &str,
) -> Result<[u8; 64], ControllerError> {
    let (authority, request_path, server_name) = parse_https_locator(locator)?;
    let mut addresses = authority.to_socket_addrs().map_err(ControllerError::Io)?;
    let socket = addresses
        .by_ref()
        .take(8)
        .find_map(|address| TcpStream::connect_timeout(&address, CONNECT_TIMEOUT).ok())
        .ok_or(ControllerError::Unavailable)?;
    socket
        .set_read_timeout(Some(IO_TIMEOUT))
        .and_then(|()| socket.set_write_timeout(Some(IO_TIMEOUT)))
        .map_err(ControllerError::Io)?;
    let connection = ClientConnection::new(Arc::clone(&transport.tls), server_name)
        .map_err(|_| ControllerError::Tls)?;
    let mut stream = StreamOwned::new(connection, socket);
    write!(
        stream,
        "GET {request_path} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/octet-stream\r\nConnection: close\r\n\r\n"
    )
    .and_then(|()| stream.flush())
    .map_err(ControllerError::Io)?;
    let (initial, length, content_type) = read_success_header(&mut stream, 64)?;
    if length != 64 || content_type.as_deref() != Some("application/octet-stream") {
        return Err(ControllerError::Artifact);
    }
    let mut signature = [0_u8; 64];
    signature[..initial.len()].copy_from_slice(&initial);
    stream
        .read_exact(&mut signature[initial.len()..])
        .map_err(ControllerError::Io)?;
    Ok(signature)
}

fn fetch_generation_secret(
    transport: &MtlsControllerTransport,
    provider: &str,
    reference: &str,
) -> Result<GenerationSecret, ControllerError> {
    let authority = provider
        .strip_prefix("https://")
        .filter(|value| !value.is_empty() && !value.contains(['/', '@', '#']))
        .ok_or(ControllerError::Protocol)?;
    let components = reference.split('/').collect::<Vec<_>>();
    if components.len() != 3
        || components.iter().any(|value| {
            value.is_empty()
                || value.len() > 128
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
    {
        return Err(ControllerError::Protocol);
    }
    let locator = format!("{provider}/v1/secrets/{reference}");
    let (_, request_path, server_name) = parse_https_locator(&locator)?;
    let mut addresses = authority.to_socket_addrs().map_err(ControllerError::Io)?;
    let socket = addresses
        .by_ref()
        .take(8)
        .find_map(|address| TcpStream::connect_timeout(&address, CONNECT_TIMEOUT).ok())
        .ok_or(ControllerError::Unavailable)?;
    socket
        .set_read_timeout(Some(IO_TIMEOUT))
        .and_then(|()| socket.set_write_timeout(Some(IO_TIMEOUT)))
        .map_err(ControllerError::Io)?;
    let connection = ClientConnection::new(Arc::clone(&transport.tls), server_name)
        .map_err(|_| ControllerError::Tls)?;
    let mut stream = StreamOwned::new(connection, socket);
    write!(
        stream,
        "GET {request_path} HTTP/1.1\r\nHost: {authority}\r\nX-Faultkeep-Scope: {}\r\nAccept: application/octet-stream\r\nConnection: close\r\n\r\n",
        components[0]
    )
    .and_then(|()| stream.flush())
    .map_err(ControllerError::Io)?;
    let (initial, length, content_type) = read_success_header(&mut stream, 64 * 1024)?;
    if content_type.as_deref() != Some("application/octet-stream") {
        return Err(ControllerError::Protocol);
    }
    let length = usize::try_from(length).map_err(|_| ControllerError::Protocol)?;
    let mut secret = Vec::with_capacity(length);
    secret.extend_from_slice(&initial);
    secret.resize(length, 0);
    stream
        .read_exact(&mut secret[initial.len()..])
        .map_err(ControllerError::Io)?;
    GenerationSecret::new(secret).map_err(|_| ControllerError::Artifact)
}

fn decode_digest(value: &str) -> Result<[u8; 32], ControllerError> {
    if !valid_digest(value) {
        return Err(ControllerError::Artifact);
    }
    let mut result = [0_u8; 32];
    for (index, output) in result.iter_mut().enumerate() {
        let offset = index * 2;
        *output = u8::from_str_radix(&value[offset..offset + 2], 16)
            .map_err(|_| ControllerError::Artifact)?;
    }
    Ok(result)
}

fn download_verified(
    transport: &MtlsControllerTransport,
    locator: &str,
    digest: &Sha256Digest,
    destination: &Path,
) -> Result<(), ControllerError> {
    let (authority, request_path, server_name) = parse_https_locator(locator)?;
    let mut addresses = authority.to_socket_addrs().map_err(ControllerError::Io)?;
    let mut socket = None;
    for address in addresses.by_ref().take(8) {
        if let Ok(candidate) = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
            socket = Some(candidate);
            break;
        }
    }
    let socket = socket.ok_or(ControllerError::Unavailable)?;
    socket
        .set_read_timeout(Some(IO_TIMEOUT))
        .and_then(|()| socket.set_write_timeout(Some(IO_TIMEOUT)))
        .map_err(ControllerError::Io)?;
    let connection = ClientConnection::new(Arc::clone(&transport.tls), server_name)
        .map_err(|_| ControllerError::Tls)?;
    let mut stream = StreamOwned::new(connection, socket);
    write!(
        stream,
        "GET {request_path} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/octet-stream\r\nConnection: close\r\n\r\n"
    )
    .and_then(|()| stream.flush())
    .map_err(ControllerError::Io)?;
    let (initial, length, _) = read_success_header(&mut stream, MAX_ARTIFACT_BYTES)?;
    let temporary = destination.with_extension(format!(
        "part-{}-{}",
        std::process::id(),
        NEXT_REQUEST.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = create_private_file(&temporary).map_err(ControllerError::Io)?;
        let mut hasher = sha2::Sha256::new();
        let mut written = 0_u64;
        write_artifact_chunk(&mut file, &mut hasher, &initial, &mut written, length)?;
        let mut buffer = [0_u8; 64 * 1024];
        while written < length {
            let remaining = usize::try_from((length - written).min(buffer.len() as u64))
                .map_err(|_| ControllerError::Protocol)?;
            let count = stream
                .read(&mut buffer[..remaining])
                .map_err(ControllerError::Io)?;
            if count == 0 {
                return Err(ControllerError::Protocol);
            }
            write_artifact_chunk(
                &mut file,
                &mut hasher,
                &buffer[..count],
                &mut written,
                length,
            )?;
        }
        file.sync_all().map_err(ControllerError::Io)?;
        if format!("{:x}", hasher.finalize()) != digest.as_str() {
            return Err(ControllerError::Artifact);
        }
        fs::rename(&temporary, destination).map_err(ControllerError::Io)?;
        File::open(destination.parent().ok_or(ControllerError::InvalidConfig)?)
            .and_then(|directory| directory.sync_all())
            .map_err(ControllerError::Io)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

fn write_artifact_chunk(
    file: &mut File,
    hasher: &mut sha2::Sha256,
    bytes: &[u8],
    written: &mut u64,
    expected: u64,
) -> Result<(), ControllerError> {
    *written = written
        .checked_add(u64::try_from(bytes.len()).map_err(|_| ControllerError::Protocol)?)
        .ok_or(ControllerError::Protocol)?;
    if *written > expected {
        return Err(ControllerError::Protocol);
    }
    file.write_all(bytes).map_err(ControllerError::Io)?;
    hasher.update(bytes);
    Ok(())
}

fn verify_file_digest(path: &Path, expected: &Sha256Digest) -> Result<(), ControllerError> {
    let mut file = File::open(path).map_err(ControllerError::Io)?;
    let mut hasher = sha2::Sha256::new();
    let mut bytes = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer).map_err(ControllerError::Io)?;
        if count == 0 {
            break;
        }
        bytes = bytes
            .checked_add(u64::try_from(count).map_err(|_| ControllerError::Protocol)?)
            .ok_or(ControllerError::Protocol)?;
        if bytes > MAX_ARTIFACT_BYTES {
            return Err(ControllerError::Artifact);
        }
        hasher.update(&buffer[..count]);
    }
    if format!("{:x}", hasher.finalize()) == expected.as_str() {
        Ok(())
    } else {
        Err(ControllerError::Artifact)
    }
}

fn parse_https_locator(
    locator: &str,
) -> Result<(String, String, ServerName<'static>), ControllerError> {
    let remainder = locator
        .strip_prefix("https://")
        .ok_or(ControllerError::Protocol)?;
    let (authority, path) = remainder.split_once('/').ok_or(ControllerError::Protocol)?;
    if authority.is_empty() || authority.contains(['@', '#']) || path.is_empty() {
        return Err(ControllerError::Protocol);
    }
    let host = authority
        .rsplit_once(':')
        .map(|(host, _)| host)
        .ok_or(ControllerError::Protocol)?;
    let server_name = ServerName::try_from(host.to_owned()).map_err(|_| ControllerError::Tls)?;
    Ok((authority.to_owned(), format!("/{path}"), server_name))
}

fn persist_desired_state(path: &Path, response: &WatchResponse) -> Result<(), ControllerError> {
    let state_root = path
        .parent()
        .and_then(Path::parent)
        .ok_or(ControllerError::InvalidConfig)?;
    let issued_at_unix_seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ControllerError::Protocol)?
        .as_secs();
    let plugins = response
        .assignments
        .iter()
        .map(|assignment| {
            let digest = Sha256Digest::new(&assignment.revision.artifact_digest)
                .map_err(|_| ControllerError::Protocol)?;
            let release =
                ReleaseId::new(&format!("r-{}", &assignment.revision.artifact_digest[..61]))
                    .map_err(|_| ControllerError::Protocol)?;
            Ok(DesiredPlugin {
                id: assignment.placement.id.clone(),
                release,
                artifact: ArtifactSource {
                    locator: assignment.artifact_url.clone(),
                },
                sha256: digest,
                signature: None,
                disabled: false,
            })
        })
        .collect::<Result<Vec<_>, ControllerError>>()?;
    let desired = DesiredStateDocument {
        schema_version: 1,
        revision: response.revision,
        issued_at_unix_seconds,
        maximum_age_seconds: 300,
        plugins,
    };
    desired
        .validate(issued_at_unix_seconds)
        .map_err(|_| ControllerError::Protocol)?;
    persist_json(&state_root.join("handoff/desired-state.json"), &desired)
}

fn refresh_desired_state(path: &Path) -> Result<(), ControllerError> {
    let desired_path = path
        .parent()
        .and_then(Path::parent)
        .ok_or(ControllerError::InvalidConfig)?
        .join("handoff/desired-state.json");
    let metadata = fs::metadata(&desired_path).map_err(ControllerError::Io)?;
    if metadata.len() > MAX_BODY_BYTES as u64 {
        return Err(ControllerError::Protocol);
    }
    let bytes = fs::read(&desired_path).map_err(ControllerError::Io)?;
    let mut desired: DesiredStateDocument =
        serde_json::from_slice(&bytes).map_err(|_| ControllerError::Protocol)?;
    desired
        .validate(desired.issued_at_unix_seconds)
        .map_err(|_| ControllerError::Protocol)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ControllerError::Protocol)?
        .as_secs();
    if desired.issued_at_unix_seconds > now {
        return Err(ControllerError::Protocol);
    }
    if now.saturating_sub(desired.issued_at_unix_seconds) < DESIRED_STATE_REFRESH_SECONDS {
        return Ok(());
    }
    desired.issued_at_unix_seconds = now;
    desired
        .validate(now)
        .map_err(|_| ControllerError::Protocol)?;
    persist_json(&desired_path, &desired)
}

fn persist_json(path: &Path, value: &impl Serialize) -> Result<(), ControllerError> {
    let parent = path.parent().ok_or(ControllerError::InvalidConfig)?;
    create_private_dir_all(parent).map_err(ControllerError::Io)?;
    let bytes = serde_json::to_vec(value).map_err(|_| ControllerError::Protocol)?;
    let temporary = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        NEXT_REQUEST.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = create_private_file(&temporary).map_err(ControllerError::Io)?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(ControllerError::Io)?;
    fs::rename(&temporary, path).map_err(ControllerError::Io)?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(ControllerError::Io)
}

fn create_private_dir_all(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o640);
    }
    options.open(path)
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

fn read_success_header(
    stream: &mut impl Read,
    maximum_body: u64,
) -> Result<(Vec<u8>, u64, Option<String>), ControllerError> {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 1024];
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
    let mut content_type = None;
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
                    .parse::<u64>()
                    .map_err(|_| ControllerError::Protocol)?,
            );
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(ControllerError::Protocol);
        } else if name.eq_ignore_ascii_case("content-type") {
            if content_type.is_some() {
                return Err(ControllerError::Protocol);
            }
            content_type = Some(value.trim().to_ascii_lowercase());
        }
    }
    let length = length
        .filter(|length| *length > 0 && *length <= maximum_body)
        .ok_or(ControllerError::Protocol)?;
    let initial = bytes.split_off(header_end);
    if u64::try_from(initial.len()).map_err(|_| ControllerError::Protocol)? > length {
        return Err(ControllerError::Protocol);
    }
    Ok((initial, length, content_type))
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
