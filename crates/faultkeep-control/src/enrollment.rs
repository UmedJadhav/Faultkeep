//! Explicit node enrollment, certificate lifecycle, and fenced control sessions.

use crate::model::{Capacity, NodeId, NodeState, ProjectId, ResourceVersion};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
#[cfg(unix)]
use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum accepted wall-clock difference for certificate validity checks.
pub const MAX_CERTIFICATE_CLOCK_SKEW_SECONDS: u64 = 300;
/// Maximum private-key or CSR size accepted by local identity storage.
pub const MAX_KEY_MATERIAL_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const KEY_DIRECTORY_MODE: u32 = 0o700;
#[cfg(unix)]
const KEY_FILE_MODE: u32 = 0o600;
#[cfg(unix)]
const KEY_FILE_NAME: &str = "node-identity.bin";
#[cfg(unix)]
static NEXT_TEMPORARY_KEY_FILE: AtomicU64 = AtomicU64::new(1);

/// Private key and its corresponding certificate signing request.
pub struct NodeKeyMaterial {
    private_key: Vec<u8>,
    csr: Vec<u8>,
}

impl NodeKeyMaterial {
    /// Validates bounded private key and CSR bytes.
    pub fn new(private_key: Vec<u8>, csr: Vec<u8>) -> Result<Self, EnrollmentError> {
        if !(32..=MAX_KEY_MATERIAL_BYTES).contains(&private_key.len())
            || csr.is_empty()
            || csr.len() > MAX_KEY_MATERIAL_BYTES
        {
            return Err(EnrollmentError::InvalidKeyMaterial);
        }
        Ok(Self { private_key, csr })
    }

    /// Private key bytes for a certificate signer.
    #[must_use]
    pub fn private_key(&self) -> &[u8] {
        &self.private_key
    }

    /// DER-encoded certificate signing request.
    #[must_use]
    pub fn csr(&self) -> &[u8] {
        &self.csr
    }
}

impl fmt::Debug for NodeKeyMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NodeKeyMaterial(<redacted>)")
    }
}

impl Drop for NodeKeyMaterial {
    fn drop(&mut self) {
        self.private_key.fill(0);
    }
}

/// Local node key persistence boundary.
pub trait NodeKeyStore {
    /// Creates identity material only if none exists.
    fn create(&self, material: &NodeKeyMaterial) -> Result<(), EnrollmentError>;
    /// Atomically replaces existing identity material.
    fn rotate(&self, material: &NodeKeyMaterial) -> Result<(), EnrollmentError>;
    /// Loads identity material after revalidating file safety.
    fn load(&self) -> Result<NodeKeyMaterial, EnrollmentError>;
}

/// Strict Unix filesystem key store using one atomically replaced bundle.
#[cfg(unix)]
#[derive(Clone, Debug)]
pub struct FileNodeKeyStore {
    directory: PathBuf,
}

#[cfg(unix)]
impl FileNodeKeyStore {
    /// Creates a store rooted in a private node-owned directory.
    pub fn new(directory: impl Into<PathBuf>) -> Result<Self, EnrollmentError> {
        let directory = directory.into();
        ensure_private_directory(&directory)?;
        Ok(Self { directory })
    }

    fn path(&self) -> PathBuf {
        self.directory.join(KEY_FILE_NAME)
    }

    fn write_new(path: &Path, material: &NodeKeyMaterial) -> Result<(), EnrollmentError> {
        let encoded = encode_key_material(material)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(KEY_FILE_MODE)
            .open(path)
            .map_err(|_| EnrollmentError::UnsafeKeyStorage)?;
        file.write_all(&encoded)
            .and_then(|()| file.sync_all())
            .map_err(|_| EnrollmentError::KeyStorageUnavailable)?;
        validate_key_file(path)?;
        Ok(())
    }
}

#[cfg(unix)]
impl NodeKeyStore for FileNodeKeyStore {
    fn create(&self, material: &NodeKeyMaterial) -> Result<(), EnrollmentError> {
        ensure_private_directory(&self.directory)?;
        Self::write_new(&self.path(), material)
    }

    fn rotate(&self, material: &NodeKeyMaterial) -> Result<(), EnrollmentError> {
        ensure_private_directory(&self.directory)?;
        let target = self.path();
        validate_key_file(&target)?;
        let temporary = self.directory.join(format!(
            ".node-identity.{}.{}.tmp",
            std::process::id(),
            NEXT_TEMPORARY_KEY_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        Self::write_new(&temporary, material)?;
        if let Err(error) = fs::rename(&temporary, &target) {
            let _ = fs::remove_file(&temporary);
            return Err(if error.kind() == std::io::ErrorKind::PermissionDenied {
                EnrollmentError::UnsafeKeyStorage
            } else {
                EnrollmentError::KeyStorageUnavailable
            });
        }
        File::open(&self.directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| EnrollmentError::KeyStorageUnavailable)?;
        validate_key_file(&target)
    }

    fn load(&self) -> Result<NodeKeyMaterial, EnrollmentError> {
        ensure_private_directory(&self.directory)?;
        let path = self.path();
        validate_key_file(&path)?;
        let mut encoded = Vec::new();
        File::open(path)
            .and_then(|mut file| file.read_to_end(&mut encoded))
            .map_err(|_| EnrollmentError::KeyStorageUnavailable)?;
        decode_key_material(&encoded)
    }
}

#[cfg(unix)]
fn ensure_private_directory(path: &Path) -> Result<(), EnrollmentError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_dir()
                || metadata.file_type().is_symlink()
                || metadata.permissions().mode() & 0o777 != KEY_DIRECTORY_MODE
            {
                return Err(EnrollmentError::UnsafeKeyStorage);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(KEY_DIRECTORY_MODE)
                .create(path)
                .map_err(|_| EnrollmentError::KeyStorageUnavailable)?;
        }
        Err(_) => return Err(EnrollmentError::KeyStorageUnavailable),
    }
    Ok(())
}

#[cfg(unix)]
fn validate_key_file(path: &Path) -> Result<(), EnrollmentError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| EnrollmentError::UnsafeKeyStorage)?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.permissions().mode() & 0o777 != KEY_FILE_MODE
        || usize::try_from(metadata.len())
            .map_or(true, |length| length > MAX_KEY_MATERIAL_BYTES * 2 + 12)
    {
        return Err(EnrollmentError::UnsafeKeyStorage);
    }
    Ok(())
}

fn encode_key_material(material: &NodeKeyMaterial) -> Result<Vec<u8>, EnrollmentError> {
    let key_len = u32::try_from(material.private_key.len())
        .map_err(|_| EnrollmentError::InvalidKeyMaterial)?;
    let csr_len =
        u32::try_from(material.csr.len()).map_err(|_| EnrollmentError::InvalidKeyMaterial)?;
    let mut encoded = Vec::with_capacity(12 + material.private_key.len() + material.csr.len());
    encoded.extend_from_slice(b"FKID");
    encoded.extend_from_slice(&key_len.to_be_bytes());
    encoded.extend_from_slice(&csr_len.to_be_bytes());
    encoded.extend_from_slice(&material.private_key);
    encoded.extend_from_slice(&material.csr);
    Ok(encoded)
}

fn decode_key_material(encoded: &[u8]) -> Result<NodeKeyMaterial, EnrollmentError> {
    let header = encoded
        .get(..12)
        .ok_or(EnrollmentError::InvalidKeyMaterial)?;
    if &header[..4] != b"FKID" {
        return Err(EnrollmentError::InvalidKeyMaterial);
    }
    let key_len = usize::try_from(u32::from_be_bytes(
        header[4..8]
            .try_into()
            .map_err(|_| EnrollmentError::InvalidKeyMaterial)?,
    ))
    .map_err(|_| EnrollmentError::InvalidKeyMaterial)?;
    let csr_len = usize::try_from(u32::from_be_bytes(
        header[8..12]
            .try_into()
            .map_err(|_| EnrollmentError::InvalidKeyMaterial)?,
    ))
    .map_err(|_| EnrollmentError::InvalidKeyMaterial)?;
    if encoded.len()
        != 12_usize
            .checked_add(key_len)
            .and_then(|length| length.checked_add(csr_len))
            .ok_or(EnrollmentError::InvalidKeyMaterial)?
    {
        return Err(EnrollmentError::InvalidKeyMaterial);
    }
    NodeKeyMaterial::new(
        encoded[12..12 + key_len].to_vec(),
        encoded[12 + key_len..].to_vec(),
    )
}

/// Bootstrap secret presented exactly once.
pub struct EnrollmentToken(Vec<u8>);

impl EnrollmentToken {
    /// Wraps secret bytes without exposing them through formatting traits.
    pub fn new(bytes: Vec<u8>) -> Result<Self, EnrollmentError> {
        if !(32..=256).contains(&bytes.len()) {
            return Err(EnrollmentError::InvalidToken);
        }
        Ok(Self(bytes))
    }

    fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for EnrollmentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnrollmentToken(<redacted>)")
    }
}

/// Opaque token digest stored instead of the bootstrap secret.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct TokenDigest(Vec<u8>);

impl TokenDigest {
    /// Wraps output from a cryptographic digest adapter.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, EnrollmentError> {
        if bytes.len() < 32 || bytes.len() > 128 {
            return Err(EnrollmentError::InvalidToken);
        }
        Ok(Self(bytes))
    }
}

impl fmt::Debug for TokenDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenDigest(<redacted>)")
    }
}

/// Cryptographic one-way token digest supplied by the production adapter.
pub trait TokenHasher {
    /// Computes a keyed, password-safe or collision-resistant digest.
    fn digest(&self, token: &[u8]) -> TokenDigest;
}

/// Production token digest using SHA-256 over high-entropy enrollment tokens.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sha256TokenHasher;

impl TokenHasher for Sha256TokenHasher {
    fn digest(&self, token: &[u8]) -> TokenDigest {
        let mut hasher = Sha256::new();
        hasher.update(token);
        TokenDigest(hasher.finalize().to_vec())
    }
}

/// Enrollment scope limiting where a token can create a node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrollmentScope {
    /// Owning project.
    pub project_id: ProjectId,
    /// Fleet within that project.
    pub fleet: String,
}

/// Stored single-use bootstrap grant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenGrant {
    /// Digest only; cleartext is never retained.
    pub digest: TokenDigest,
    /// Authorized scope.
    pub scope: EnrollmentScope,
    /// Controller monotonic deadline.
    pub expires_at_ms: u64,
    /// Consumption marker.
    pub consumed_at_ms: Option<u64>,
}

/// Certificate signing request with identity-binding metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateRequest {
    /// Opaque DER-encoded CSR.
    pub der: Vec<u8>,
    /// Public-key fingerprint derived by the node.
    pub public_key_fingerprint: String,
    /// Optional attestation profile and evidence digest.
    pub attestation: Option<Attestation>,
}

/// Non-secret attestation metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attestation {
    /// Policy profile.
    pub profile: String,
    /// Digest of verified evidence.
    pub evidence_digest: String,
}

/// Short-lived client certificate returned by an issuer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientCertificate {
    /// Issuer serial used for revocation.
    pub serial: String,
    /// Certificate bytes.
    pub der: Vec<u8>,
    /// Bound node identity.
    pub node_id: NodeId,
    /// Bound public-key fingerprint.
    pub public_key_fingerprint: String,
    /// Validity interval.
    pub not_before_unix_seconds: u64,
    /// Expiration time.
    pub not_after_unix_seconds: u64,
}

/// Certificate authority boundary used by enrollment and rotation.
pub trait CertificateIssuer {
    /// Validates a CSR and issues a short-lived node certificate.
    fn issue(
        &mut self,
        node_id: &NodeId,
        request: &CertificateRequest,
        now_unix_seconds: u64,
    ) -> Result<ClientCertificate, EnrollmentError>;
}

/// Successful enrollment response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrollmentResult {
    /// Stable server-assigned identity.
    pub node_id: NodeId,
    /// Short-lived identity certificate.
    pub certificate: ClientCertificate,
}

#[derive(Clone, Debug)]
struct IdentityRecord {
    scope: EnrollmentScope,
    key_fingerprint: String,
    active_serial: String,
    revoked: bool,
    next_session_epoch: u64,
}

/// In-memory enrollment authority whose adapters persist grants and identities transactionally.
pub struct EnrollmentAuthority<H, I> {
    hasher: H,
    issuer: I,
    grants: BTreeMap<TokenDigest, TokenGrant>,
    identities: BTreeMap<NodeId, IdentityRecord>,
    revoked_serials: BTreeSet<String>,
    next_node_id: u64,
}

impl<H: TokenHasher, I: CertificateIssuer> EnrollmentAuthority<H, I> {
    /// Creates an empty authority.
    pub fn new(hasher: H, issuer: I) -> Self {
        Self {
            hasher,
            issuer,
            grants: BTreeMap::new(),
            identities: BTreeMap::new(),
            revoked_serials: BTreeSet::new(),
            next_node_id: 1,
        }
    }

    /// Registers a short-lived token after hashing it.
    pub fn create_grant(
        &mut self,
        token: &EnrollmentToken,
        scope: EnrollmentScope,
        now_ms: u64,
        lifetime_ms: u64,
    ) -> Result<(), EnrollmentError> {
        if scope.fleet.is_empty() || lifetime_ms == 0 {
            return Err(EnrollmentError::InvalidScope);
        }
        let digest = self.hasher.digest(token.expose());
        if self.grants.contains_key(&digest) {
            return Err(EnrollmentError::DuplicateToken);
        }
        let expires_at_ms = now_ms
            .checked_add(lifetime_ms)
            .ok_or(EnrollmentError::Exhausted)?;
        self.grants.insert(
            digest.clone(),
            TokenGrant {
                digest,
                scope,
                expires_at_ms,
                consumed_at_ms: None,
            },
        );
        Ok(())
    }

    /// Consumes a token and issues a stable node identity exactly once.
    pub fn enroll(
        &mut self,
        token: &EnrollmentToken,
        expected_scope: &EnrollmentScope,
        request: &CertificateRequest,
        now_ms: u64,
        now_unix_seconds: u64,
    ) -> Result<EnrollmentResult, EnrollmentError> {
        validate_csr(request)?;
        let digest = self.hasher.digest(token.expose());
        let grant = self
            .grants
            .get_mut(&digest)
            .ok_or(EnrollmentError::InvalidToken)?;
        if !constant_time_eq(&grant.digest.0, &digest.0) {
            return Err(EnrollmentError::InvalidToken);
        }
        if &grant.scope != expected_scope {
            return Err(EnrollmentError::ScopeMismatch);
        }
        if grant.consumed_at_ms.is_some() {
            return Err(EnrollmentError::TokenConsumed);
        }
        if now_ms >= grant.expires_at_ms {
            return Err(EnrollmentError::TokenExpired);
        }

        let node_number = self.next_node_id;
        self.next_node_id = self
            .next_node_id
            .checked_add(1)
            .ok_or(EnrollmentError::Exhausted)?;
        let node_id = NodeId(format!("node-{node_number:016x}"));
        let certificate = self.issuer.issue(&node_id, request, now_unix_seconds)?;
        validate_issued(&node_id, request, &certificate, now_unix_seconds)?;

        grant.consumed_at_ms = Some(now_ms);
        self.identities.insert(
            node_id.clone(),
            IdentityRecord {
                scope: expected_scope.clone(),
                key_fingerprint: request.public_key_fingerprint.clone(),
                active_serial: certificate.serial.clone(),
                revoked: false,
                next_session_epoch: 1,
            },
        );
        Ok(EnrollmentResult {
            node_id,
            certificate,
        })
    }

    /// Rotates a certificate while preserving the node ID and key binding.
    pub fn rotate(
        &mut self,
        node_id: &NodeId,
        request: &CertificateRequest,
        now_unix_seconds: u64,
    ) -> Result<ClientCertificate, EnrollmentError> {
        validate_csr(request)?;
        let record = self
            .identities
            .get_mut(node_id)
            .ok_or(EnrollmentError::UnknownNode)?;
        if record.revoked {
            return Err(EnrollmentError::Revoked);
        }
        if record.key_fingerprint != request.public_key_fingerprint {
            return Err(EnrollmentError::IdentityMismatch);
        }
        let certificate = self.issuer.issue(node_id, request, now_unix_seconds)?;
        validate_issued(node_id, request, &certificate, now_unix_seconds)?;
        self.revoked_serials.insert(record.active_serial.clone());
        record.active_serial = certificate.serial.clone();
        Ok(certificate)
    }

    /// Revokes a node and its current certificate.
    pub fn revoke_node(&mut self, node_id: &NodeId) -> Result<(), EnrollmentError> {
        let record = self
            .identities
            .get_mut(node_id)
            .ok_or(EnrollmentError::UnknownNode)?;
        record.revoked = true;
        self.revoked_serials.insert(record.active_serial.clone());
        Ok(())
    }

    /// Opens a new outbound control session and fences every previous incarnation.
    pub fn open_session(
        &mut self,
        identity: &StreamIdentity,
        boot_id: &str,
        agent_incarnation: &str,
    ) -> Result<NodeSession, EnrollmentError> {
        let record = self
            .identities
            .get_mut(&identity.node_id)
            .ok_or(EnrollmentError::UnknownNode)?;
        if record.revoked || self.revoked_serials.contains(&identity.certificate_serial) {
            return Err(EnrollmentError::Revoked);
        }
        if record.active_serial != identity.certificate_serial
            || record.key_fingerprint != identity.public_key_fingerprint
            || boot_id.is_empty()
            || agent_incarnation.is_empty()
        {
            return Err(EnrollmentError::IdentityMismatch);
        }
        let epoch = record.next_session_epoch;
        record.next_session_epoch = epoch.checked_add(1).ok_or(EnrollmentError::Exhausted)?;
        Ok(NodeSession {
            node_id: identity.node_id.clone(),
            session_epoch: epoch,
            boot_id: boot_id.to_owned(),
            agent_incarnation: agent_incarnation.to_owned(),
            state: NodeState::Ready,
            last_heartbeat_ms: 0,
            observed_revision: ResourceVersion(0),
        })
    }

    /// Returns the scope associated with a stable node identity.
    #[must_use]
    pub fn scope(&self, node_id: &NodeId) -> Option<&EnrollmentScope> {
        self.identities.get(node_id).map(|record| &record.scope)
    }
}

/// Mutually authenticated stream identity extracted from the peer certificate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamIdentity {
    /// Certificate node identity.
    pub node_id: NodeId,
    /// Presented certificate serial.
    pub certificate_serial: String,
    /// Presented public-key fingerprint.
    pub public_key_fingerprint: String,
}

/// Heartbeat content used for failure detection and reconciliation resume.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Heartbeat {
    /// Certificate-bound node ID.
    pub node_id: NodeId,
    /// Controller-issued session fence.
    pub session_epoch: u64,
    /// Current boot identity.
    pub boot_id: String,
    /// Process incarnation identity.
    pub agent_incarnation: String,
    /// Latest store event/resource revision applied.
    pub observed_revision: ResourceVersion,
    /// Latest assignment versions by placement ID.
    pub observed_assignments: BTreeMap<String, u64>,
    /// Physical node capacity.
    pub capacity: Capacity,
    /// Currently allocatable capacity.
    pub allocatable: Capacity,
    /// Current labels.
    pub labels: BTreeMap<String, String>,
    /// Reported condition kinds.
    pub conditions: BTreeSet<String>,
}

/// One fenced live node stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeSession {
    /// Stable node identity.
    pub node_id: NodeId,
    /// Monotonic session fence.
    pub session_epoch: u64,
    /// Boot identity.
    pub boot_id: String,
    /// Agent process incarnation.
    pub agent_incarnation: String,
    /// Failure-detector state.
    pub state: NodeState,
    /// Controller monotonic receipt time.
    pub last_heartbeat_ms: u64,
    /// Last applied durable revision.
    pub observed_revision: ResourceVersion,
}

impl NodeSession {
    /// Applies a heartbeat only when all identity fences match.
    pub fn heartbeat(
        &mut self,
        heartbeat: &Heartbeat,
        received_at_ms: u64,
    ) -> Result<(), EnrollmentError> {
        if heartbeat.node_id != self.node_id
            || heartbeat.session_epoch != self.session_epoch
            || heartbeat.boot_id != self.boot_id
            || heartbeat.agent_incarnation != self.agent_incarnation
        {
            return Err(EnrollmentError::StaleSession);
        }
        self.last_heartbeat_ms = received_at_ms;
        self.observed_revision = heartbeat.observed_revision;
        if self.state != NodeState::Draining && self.state != NodeState::Deleted {
            self.state = NodeState::Ready;
        }
        Ok(())
    }

    /// Advances the loss detector; loss means suspicion before unavailability.
    pub fn detect_loss(&mut self, now_ms: u64, suspect_after_ms: u64, not_ready_after_ms: u64) {
        if matches!(self.state, NodeState::Draining | NodeState::Deleted) {
            return;
        }
        let elapsed = now_ms.saturating_sub(self.last_heartbeat_ms);
        self.state = if elapsed >= not_ready_after_ms {
            NodeState::NotReady
        } else if elapsed >= suspect_after_ms {
            NodeState::Suspect
        } else {
            NodeState::Ready
        };
    }

    /// Selects delta replay or a full snapshot after reconnect.
    #[must_use]
    pub fn resume(
        &self,
        oldest_available: ResourceVersion,
        current: ResourceVersion,
    ) -> ResumePlan {
        if self.observed_revision.0 >= oldest_available.0.saturating_sub(1)
            && self.observed_revision <= current
        {
            ResumePlan::EventsAfter(self.observed_revision)
        } else {
            ResumePlan::FullSnapshot(current)
        }
    }

    /// Checks whether this exact session may receive an assignment.
    #[must_use]
    pub fn accepts_epoch(&self, node_id: &NodeId, session_epoch: u64) -> bool {
        self.state != NodeState::Deleted
            && &self.node_id == node_id
            && self.session_epoch == session_epoch
    }
}

/// Reconnect synchronization choice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResumePlan {
    /// Replay contiguous events strictly after the supplied revision.
    EventsAfter(ResourceVersion),
    /// Replace local state with a snapshot at the supplied revision.
    FullSnapshot(ResourceVersion),
}

fn validate_csr(request: &CertificateRequest) -> Result<(), EnrollmentError> {
    if request.der.is_empty()
        || request.der.len() > 64 * 1024
        || request.public_key_fingerprint.is_empty()
        || request.public_key_fingerprint.len() > 256
        || request.attestation.as_ref().is_some_and(|attestation| {
            attestation.profile.is_empty()
                || attestation.profile.len() > 128
                || attestation.evidence_digest.is_empty()
                || attestation.evidence_digest.len() > 256
                || !attestation
                    .profile
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
                || !attestation
                    .evidence_digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b':' | b'-'))
        })
    {
        Err(EnrollmentError::InvalidCsr)
    } else {
        Ok(())
    }
}

fn validate_issued(
    node_id: &NodeId,
    request: &CertificateRequest,
    certificate: &ClientCertificate,
    now: u64,
) -> Result<(), EnrollmentError> {
    if &certificate.node_id != node_id
        || certificate.public_key_fingerprint != request.public_key_fingerprint
    {
        return Err(EnrollmentError::IdentityMismatch);
    }
    if certificate.not_after_unix_seconds <= certificate.not_before_unix_seconds
        || now.saturating_add(MAX_CERTIFICATE_CLOCK_SKEW_SECONDS)
            < certificate.not_before_unix_seconds
        || now
            > certificate
                .not_after_unix_seconds
                .saturating_add(MAX_CERTIFICATE_CLOCK_SKEW_SECONDS)
    {
        return Err(EnrollmentError::InvalidCertificate);
    }
    Ok(())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

/// Enrollment and session error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EnrollmentError {
    /// Token syntax or digest did not match.
    InvalidToken,
    /// Digest is already registered.
    DuplicateToken,
    /// Grant has already been used.
    TokenConsumed,
    /// Grant lifetime elapsed.
    TokenExpired,
    /// Project or fleet scope is invalid.
    InvalidScope,
    /// Requested enrollment scope differs from the grant.
    ScopeMismatch,
    /// CSR is empty, oversized, or malformed at the boundary.
    InvalidCsr,
    /// Issued certificate has an invalid validity interval.
    InvalidCertificate,
    /// Certificate, key, node, or stream identity differs.
    IdentityMismatch,
    /// Node identity is absent.
    UnknownNode,
    /// Node or certificate was revoked.
    Revoked,
    /// Session epoch or incarnation is stale.
    StaleSession,
    /// Monotonic identity or epoch space was exhausted.
    Exhausted,
    /// Certificate issuer could not complete the operation.
    IssuerUnavailable,
    /// Private key or CSR bytes violate size bounds.
    InvalidKeyMaterial,
    /// Filesystem object type or permissions are unsafe for a private key.
    UnsafeKeyStorage,
    /// Local key persistence failed.
    KeyStorageUnavailable,
}

impl fmt::Display for EnrollmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "node enrollment error: {self:?}")
    }
}

impl Error for EnrollmentError {}
