//! Bounded gateway invocation admission and per-generation SDK secret delivery.

use ring::hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

/// Maximum framed gateway message.
pub const MAX_INVOCATION_FRAME_BYTES: usize = 64 * 1024;
/// Maximum gateway identities configured on one worker.
pub const MAX_GATEWAY_IDENTITIES: usize = 64;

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
