//! Bounded mutually authenticated worker invocation client protocol.

use crate::production::TlsFiles;
use faultkeep_functions::protocol::{WorkerInvocation, WorkerResponse};
use ring::hmac;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fmt, fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Maximum encoded request or response envelope.
pub const MAX_INVOCATION_FRAME_BYTES: usize = 64 * 1024;
static REQUEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Exact-generation invocation proof secret obtained through the authenticated control path.
pub struct GenerationSecret(Vec<u8>);

impl GenerationSecret {
    /// Copies bounded non-empty secret material into a redacted owner.
    ///
    /// # Errors
    /// Rejects empty or excessively large material.
    pub fn new(bytes: Vec<u8>) -> Result<Self, WorkerClientError> {
        if bytes.is_empty() || bytes.len() > MAX_INVOCATION_FRAME_BYTES {
            return Err(WorkerClientError::InvalidConfig);
        }
        Ok(Self(bytes))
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

/// Validated worker transport policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerClientPolicy {
    /// Connect, handshake, request, and response deadline.
    pub timeout: Duration,
    /// Maximum response body accepted after envelope decoding.
    pub maximum_response_bytes: usize,
}

impl WorkerClientPolicy {
    /// Creates a bounded policy.
    ///
    /// # Errors
    /// Rejects zero, excessive, or frame-incompatible bounds.
    pub fn new(
        timeout: Duration,
        maximum_response_bytes: usize,
    ) -> Result<Self, WorkerClientError> {
        if timeout.is_zero()
            || timeout > Duration::from_secs(300)
            || maximum_response_bytes == 0
            || maximum_response_bytes > MAX_INVOCATION_FRAME_BYTES
        {
            return Err(WorkerClientError::InvalidConfig);
        }
        Ok(Self {
            timeout,
            maximum_response_bytes,
        })
    }
}

/// Fenced placement selected from an authenticated controller snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerTarget {
    /// Stable placement identity.
    pub placement_id: String,
    /// Assigned invocation listener address.
    pub address: SocketAddr,
    /// TLS server name or IP SAN expected in the worker certificate.
    pub server_name: String,
}

/// Successful, fully correlated worker result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerInvocationResult {
    /// HTTP-compatible application status returned by the handler.
    pub status_code: u16,
    /// Bounded handler output bytes.
    pub body: Vec<u8>,
    /// Completion fences validated against the request.
    pub response: WorkerResponse,
}

/// Mutual-TLS worker client. Construction performs no network I/O.
pub struct MtlsWorkerInvocationClient {
    tls: Arc<ClientConfig>,
    policy: WorkerClientPolicy,
}

impl MtlsWorkerInvocationClient {
    /// Loads a client identity and trusted worker roots.
    ///
    /// # Errors
    /// Rejects unreadable, oversized, or invalid TLS material.
    pub fn new(files: &TlsFiles, policy: WorkerClientPolicy) -> Result<Self, WorkerClientError> {
        Ok(Self {
            tls: Arc::new(load_tls(files)?),
            policy,
        })
    }

    /// Connects to one controller-selected worker and exchanges one framed request.
    ///
    /// This client is intentionally not wired into the production gateway until
    /// the worker listener enforces an explicit gateway certificate allow-list.
    ///
    /// # Errors
    /// Returns a bounded connect, TLS, framing, deadline, or fencing failure.
    pub fn invoke(
        &self,
        target: &WorkerTarget,
        invocation: &WorkerInvocation,
        deadline_unix_ms: u64,
        payload: &[u8],
        generation_secret: &GenerationSecret,
    ) -> Result<WorkerInvocationResult, WorkerClientError> {
        validate_target(target)?;
        if payload.len() > MAX_INVOCATION_FRAME_BYTES || deadline_unix_ms <= unix_millis() {
            return Err(WorkerClientError::DeadlineOrSize);
        }
        let deadline = Instant::now()
            .checked_add(self.policy.timeout)
            .ok_or(WorkerClientError::DeadlineOrSize)?;
        let stream = TcpStream::connect_timeout(&target.address, self.policy.timeout)
            .map_err(|_| WorkerClientError::Transport)?;
        stream
            .set_read_timeout(Some(self.policy.timeout))
            .map_err(|_| WorkerClientError::Transport)?;
        stream
            .set_write_timeout(Some(self.policy.timeout))
            .map_err(|_| WorkerClientError::Transport)?;
        let server_name = ServerName::try_from(target.server_name.clone())
            .map_err(|_| WorkerClientError::InvalidConfig)?;
        let connection = ClientConnection::new(Arc::clone(&self.tls), server_name)
            .map_err(|_| WorkerClientError::Tls)?;
        let mut stream = StreamOwned::new(connection, stream);
        exchange_framed(
            &mut stream,
            InvocationExchange {
                target,
                invocation,
                deadline_unix_ms,
                payload,
                generation_secret,
                maximum_response_bytes: self.policy.maximum_response_bytes,
            },
            deadline,
        )
    }
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct InvocationRequest<'a> {
    schema_version: u16,
    request_id: String,
    invocation_id: &'a str,
    placement_id: &'a str,
    function_id: &'a str,
    revision_id: &'a str,
    placement_generation: u64,
    controller_epoch: u64,
    node_session_epoch: u64,
    deadline_unix_ms: u64,
    payload: &'a [u8],
    payload_sha256: String,
    proof: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InvocationResponse {
    schema_version: u16,
    request_id: String,
    invocation_id: String,
    placement_id: String,
    placement_generation: u64,
    controller_epoch: u64,
    node_session_epoch: u64,
    status_code: u16,
    body: Vec<u8>,
}

struct InvocationExchange<'a> {
    target: &'a WorkerTarget,
    invocation: &'a WorkerInvocation,
    deadline_unix_ms: u64,
    payload: &'a [u8],
    generation_secret: &'a GenerationSecret,
    maximum_response_bytes: usize,
}

fn exchange_framed(
    stream: &mut (impl Read + Write),
    exchange: InvocationExchange<'_>,
    deadline: Instant,
) -> Result<WorkerInvocationResult, WorkerClientError> {
    let InvocationExchange {
        target,
        invocation,
        deadline_unix_ms,
        payload,
        generation_secret,
        maximum_response_bytes,
    } = exchange;
    let request_id = next_request_id();
    let payload_sha256 = format!("{:x}", Sha256::digest(payload));
    let mut request = InvocationRequest {
        schema_version: 1,
        request_id: request_id.clone(),
        invocation_id: &invocation.invocation_id.0,
        placement_id: &target.placement_id,
        function_id: &invocation.function_id.0,
        revision_id: &invocation.revision_id.0,
        placement_generation: invocation.worker_generation,
        controller_epoch: invocation.controller_epoch,
        node_session_epoch: invocation.node_session_epoch,
        deadline_unix_ms,
        payload,
        payload_sha256,
        proof: String::new(),
    };
    let canonical = CanonicalRequest::from(&request);
    let canonical = serde_json::to_vec(&canonical).map_err(|_| WorkerClientError::Protocol)?;
    request.proof = hex_bytes(
        hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, &generation_secret.0),
            &canonical,
        )
        .as_ref(),
    );
    let bytes = serde_json::to_vec(&request).map_err(|_| WorkerClientError::Protocol)?;
    write_frame(stream, &bytes)?;
    stream.flush().map_err(|_| WorkerClientError::Transport)?;
    if Instant::now() >= deadline {
        return Err(WorkerClientError::DeadlineOrSize);
    }
    let response = read_frame(stream)?;
    if Instant::now() >= deadline || unix_millis() >= deadline_unix_ms {
        return Err(WorkerClientError::DeadlineOrSize);
    }
    decode_response(
        &response,
        &request_id,
        target,
        invocation,
        maximum_response_bytes,
    )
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

impl<'a> From<&'a InvocationRequest<'a>> for CanonicalRequest<'a> {
    fn from(value: &'a InvocationRequest<'a>) -> Self {
        Self {
            schema_version: value.schema_version,
            request_id: &value.request_id,
            invocation_id: value.invocation_id,
            placement_id: value.placement_id,
            function_id: value.function_id,
            revision_id: value.revision_id,
            placement_generation: value.placement_generation,
            controller_epoch: value.controller_epoch,
            node_session_epoch: value.node_session_epoch,
            deadline_unix_ms: value.deadline_unix_ms,
            payload_sha256: &value.payload_sha256,
            payload: value.payload,
        }
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

fn decode_response(
    bytes: &[u8],
    request_id: &str,
    target: &WorkerTarget,
    invocation: &WorkerInvocation,
    maximum_response_bytes: usize,
) -> Result<WorkerInvocationResult, WorkerClientError> {
    let response: InvocationResponse =
        serde_json::from_slice(bytes).map_err(|_| WorkerClientError::Protocol)?;
    if response.schema_version != 1
        || response.request_id != request_id
        || response.invocation_id != invocation.invocation_id.0
        || response.placement_id != target.placement_id
        || response.placement_generation != invocation.worker_generation
        || response.controller_epoch != invocation.controller_epoch
        || response.node_session_epoch != invocation.node_session_epoch
        || !(100..=599).contains(&response.status_code)
    {
        return Err(WorkerClientError::Fenced);
    }
    if response.body.len() > maximum_response_bytes {
        return Err(WorkerClientError::DeadlineOrSize);
    }
    Ok(WorkerInvocationResult {
        status_code: response.status_code,
        body: response.body,
        response: WorkerResponse {
            invocation_id: invocation.invocation_id.clone(),
            worker_generation: response.placement_generation,
            controller_epoch: response.controller_epoch,
            node_session_epoch: response.node_session_epoch,
        },
    })
}

fn write_frame(stream: &mut impl Write, bytes: &[u8]) -> Result<(), WorkerClientError> {
    let length = u32::try_from(bytes.len()).map_err(|_| WorkerClientError::DeadlineOrSize)?;
    if bytes.is_empty() || bytes.len() > MAX_INVOCATION_FRAME_BYTES {
        return Err(WorkerClientError::DeadlineOrSize);
    }
    stream
        .write_all(&length.to_be_bytes())
        .and_then(|()| stream.write_all(bytes))
        .map_err(|_| WorkerClientError::Transport)
}

fn read_frame(stream: &mut impl Read) -> Result<Vec<u8>, WorkerClientError> {
    let mut prefix = [0_u8; 4];
    stream
        .read_exact(&mut prefix)
        .map_err(|_| WorkerClientError::Transport)?;
    let length = usize::try_from(u32::from_be_bytes(prefix))
        .map_err(|_| WorkerClientError::DeadlineOrSize)?;
    if length == 0 || length > MAX_INVOCATION_FRAME_BYTES {
        return Err(WorkerClientError::DeadlineOrSize);
    }
    let mut bytes = vec![0_u8; length];
    stream
        .read_exact(&mut bytes)
        .map_err(|_| WorkerClientError::Transport)?;
    Ok(bytes)
}

fn validate_target(target: &WorkerTarget) -> Result<(), WorkerClientError> {
    if target.placement_id.is_empty()
        || target.placement_id.len() > 128
        || !target
            .placement_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        || target.address.port() == 0
        || target.server_name.is_empty()
        || target.server_name.len() > 253
    {
        return Err(WorkerClientError::InvalidConfig);
    }
    Ok(())
}

fn load_tls(files: &TlsFiles) -> Result<ClientConfig, WorkerClientError> {
    validate_file(&files.client_ca, false)?;
    validate_file(&files.certificate, false)?;
    validate_file(&files.private_key, true)?;
    let authorities = CertificateDer::pem_file_iter(&files.client_ca)
        .map_err(|_| WorkerClientError::Tls)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| WorkerClientError::Tls)?;
    let mut roots = RootCertStore::empty();
    let (accepted, _) = roots.add_parsable_certificates(authorities);
    if accepted == 0 {
        return Err(WorkerClientError::Tls);
    }
    let certificates = CertificateDer::pem_file_iter(&files.certificate)
        .map_err(|_| WorkerClientError::Tls)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| WorkerClientError::Tls)?;
    if certificates.is_empty() {
        return Err(WorkerClientError::Tls);
    }
    let key =
        PrivateKeyDer::from_pem_file(&files.private_key).map_err(|_| WorkerClientError::Tls)?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| WorkerClientError::Tls)?
        .with_root_certificates(roots)
        .with_client_auth_cert(certificates, key)
        .map_err(|_| WorkerClientError::Tls)
}

fn validate_file(path: &std::path::Path, private: bool) -> Result<(), WorkerClientError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| WorkerClientError::Tls)?;
    if !metadata.file_type().is_file() || metadata.len() == 0 || metadata.len() > 1024 * 1024 {
        return Err(WorkerClientError::Tls);
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o007 != 0 {
            return Err(WorkerClientError::Tls);
        }
    }
    Ok(())
}

fn next_request_id() -> String {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let sequence = REQUEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("invoke-{}-{timestamp:x}-{sequence:x}", std::process::id())
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or(u64::MAX)
}

/// Worker client configuration, transport, framing, or fencing failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkerClientError {
    /// Invalid target or resource policy.
    InvalidConfig,
    /// TLS identity or peer validation failed.
    Tls,
    /// Connect, read, or write failed.
    Transport,
    /// Frame or JSON schema was invalid.
    Protocol,
    /// Request or response exceeded a size or deadline bound.
    DeadlineOrSize,
    /// The response did not echo the selected placement and all fences.
    Fenced,
}

impl fmt::Display for WorkerClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "worker invocation client error: {self:?}")
    }
}

impl Error for WorkerClientError {}

#[cfg(test)]
mod tests {
    use super::*;
    use faultkeep_agent::worker_runtime::{
        GatewayAllowList, GenerationSecret as AgentSecret, InvocationFence, admit_invocation,
    };
    use faultkeep_functions::model::{FunctionId, FunctionRevisionId, InvocationId};
    use std::{collections::BTreeSet, io::Cursor, net::TcpListener, thread};

    fn invocation() -> WorkerInvocation {
        WorkerInvocation {
            invocation_id: InvocationId("invocation-1".into()),
            function_id: FunctionId("function-1".into()),
            revision_id: FunctionRevisionId("revision-1".into()),
            worker_generation: 7,
            controller_epoch: 8,
            node_session_epoch: 9,
            protocol_major: 1,
            protocol_minor: 0,
        }
    }

    #[test]
    fn framed_mock_rejects_oversize_before_allocation() {
        let mut stream =
            Cursor::new((u32::try_from(MAX_INVOCATION_FRAME_BYTES + 1).unwrap()).to_be_bytes());
        assert_eq!(
            read_frame(&mut stream),
            Err(WorkerClientError::DeadlineOrSize)
        );
    }

    #[test]
    fn mock_response_requires_every_fence_and_bound() {
        let invocation = invocation();
        let target = WorkerTarget {
            placement_id: "placement-1".into(),
            address: "127.0.0.1:9000".parse().unwrap(),
            server_name: "127.0.0.1".into(),
        };
        let valid = InvocationResponse {
            schema_version: 1,
            request_id: "request-1".into(),
            invocation_id: invocation.invocation_id.0.clone(),
            placement_id: target.placement_id.clone(),
            placement_generation: invocation.worker_generation,
            controller_epoch: invocation.controller_epoch,
            node_session_epoch: invocation.node_session_epoch,
            status_code: 200,
            body: b"ok".to_vec(),
        };
        let encoded = serde_json::to_vec(&valid).unwrap();
        assert!(decode_response(&encoded, "request-1", &target, &invocation, 2).is_ok());
        let mut stale = valid;
        stale.node_session_epoch += 1;
        assert_eq!(
            decode_response(
                &serde_json::to_vec(&stale).unwrap(),
                "request-1",
                &target,
                &invocation,
                2,
            ),
            Err(WorkerClientError::Fenced)
        );
    }

    #[test]
    fn client_request_is_admitted_by_worker_contract() {
        let invocation = invocation();
        let payload = b"bounded-input";
        let secret_bytes = b"exact-generation-secret".to_vec();
        let mut request = InvocationRequest {
            schema_version: 1,
            request_id: "request-1".into(),
            invocation_id: &invocation.invocation_id.0,
            placement_id: "placement-1",
            function_id: &invocation.function_id.0,
            revision_id: &invocation.revision_id.0,
            placement_generation: invocation.worker_generation,
            controller_epoch: invocation.controller_epoch,
            node_session_epoch: invocation.node_session_epoch,
            deadline_unix_ms: unix_millis().saturating_add(30_000),
            payload,
            payload_sha256: format!("{:x}", Sha256::digest(payload)),
            proof: String::new(),
        };
        let canonical = serde_json::to_vec(&CanonicalRequest::from(&request)).unwrap();
        request.proof = hex_bytes(
            hmac::sign(
                &hmac::Key::new(hmac::HMAC_SHA256, &secret_bytes),
                &canonical,
            )
            .as_ref(),
        );
        let body = serde_json::to_vec(&request).unwrap();
        let mut frame = Vec::new();
        write_frame(&mut frame, &body).unwrap();
        let gateways = GatewayAllowList::new(BTreeSet::from(["ab".repeat(32)])).unwrap();
        let fence = InvocationFence {
            placement_id: "placement-1".into(),
            revision_id: invocation.revision_id.0.clone(),
            placement_generation: invocation.worker_generation,
            controller_epoch: invocation.controller_epoch,
            node_session_epoch: invocation.node_session_epoch,
        };
        let secret = AgentSecret::new(secret_bytes).unwrap();
        let admitted = admit_invocation(
            &frame,
            &"ab".repeat(32),
            &gateways,
            &fence,
            &secret,
            unix_millis(),
        )
        .expect("shared worker admission");
        assert_eq!(admitted.request.payload, payload);
    }

    #[test]
    fn local_mock_round_trip_returns_only_correlated_result() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_frame(&mut stream).unwrap();
            let request: serde_json::Value = serde_json::from_slice(&request).unwrap();
            let response = InvocationResponse {
                schema_version: 1,
                request_id: request["request_id"].as_str().unwrap().into(),
                invocation_id: request["invocation_id"].as_str().unwrap().into(),
                placement_id: request["placement_id"].as_str().unwrap().into(),
                placement_generation: request["placement_generation"].as_u64().unwrap(),
                controller_epoch: request["controller_epoch"].as_u64().unwrap(),
                node_session_epoch: request["node_session_epoch"].as_u64().unwrap(),
                status_code: 200,
                body: b"result".to_vec(),
            };
            write_frame(&mut stream, &serde_json::to_vec(&response).unwrap()).unwrap();
        });
        let target = WorkerTarget {
            placement_id: "placement-1".into(),
            address,
            server_name: "localhost".into(),
        };
        let invocation = invocation();
        let secret = GenerationSecret::new(b"test-secret".to_vec()).unwrap();
        let mut stream = TcpStream::connect(address).unwrap();
        let result = exchange_framed(
            &mut stream,
            InvocationExchange {
                target: &target,
                invocation: &invocation,
                deadline_unix_ms: unix_millis().saturating_add(30_000),
                payload: b"request",
                generation_secret: &secret,
                maximum_response_bytes: 64,
            },
            Instant::now() + Duration::from_secs(2),
        )
        .expect("local mock result");
        assert_eq!(result.status_code, 200);
        assert_eq!(result.body, b"result");
        server.join().unwrap();
    }
}
