//! Immutable configuration and narrowly authorized secret delivery.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::fs::chown;
use std::{
    collections::BTreeMap,
    error::Error,
    fmt, fs, io,
    path::{Path, PathBuf},
};

const MAX_KEY_COUNT: usize = 128;
const MAX_VALUE_BYTES: usize = 1_048_576;
const MAX_NAME_BYTES: usize = 128;

/// SHA-256 content identity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ContentDigest(pub [u8; 32]);

/// Returns a stable SHA-256 digest without retaining input bytes.
#[must_use]
pub fn digest_bytes(bytes: &[u8]) -> ContentDigest {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let bit_len = (bytes.len() as u128).wrapping_mul(8) as u64;
    let mut data = Vec::with_capacity(bytes.len().saturating_add(72));
    data.extend_from_slice(bytes);
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());
    let mut h = [
        0x6a09e667_u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    for chunk in data.chunks_exact(64) {
        let mut w = [0_u32; 64];
        for (index, word) in chunk.chunks_exact(4).enumerate() {
            w[index] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (value, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *value = value.wrapping_add(add);
        }
    }
    let mut out = [0_u8; 32];
    for (slot, value) in out.chunks_exact_mut(4).zip(h) {
        slot.copy_from_slice(&value.to_be_bytes());
    }
    ContentDigest(out)
}

/// Immutable content-addressed non-secret configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigRevision {
    /// Digest verified at construction.
    pub digest: ContentDigest,
    entries: BTreeMap<String, Vec<u8>>,
}
impl ConfigRevision {
    /// Validates and hashes sorted entries.
    /// # Errors
    /// Rejects invalid names, counts, or values.
    pub fn new(entries: BTreeMap<String, Vec<u8>>) -> Result<Self, ConfigError> {
        validate_entries(&entries)?;
        let mut encoded = Vec::new();
        for (name, value) in &entries {
            encoded.extend_from_slice(&(name.len() as u64).to_be_bytes());
            encoded.extend_from_slice(name.as_bytes());
            encoded.extend_from_slice(&(value.len() as u64).to_be_bytes());
            encoded.extend_from_slice(value);
        }
        Ok(Self {
            digest: digest_bytes(&encoded),
            entries,
        })
    }
    /// Returns immutable entries.
    #[must_use]
    pub fn entries(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.entries
    }
}

/// A provider reference; it never contains secret bytes.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SecretReference {
    /// Provider-specific opaque name.
    pub name: String,
    /// Immutable version selector.
    pub version: String,
}

/// Desired configuration contains immutable public content identity and secret references only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DesiredConfiguration {
    /// Immutable public configuration digest.
    pub config: ContentDigest,
    /// Provider references keyed by validated delivery file name.
    pub secrets: BTreeMap<String, SecretReference>,
}

impl DesiredConfiguration {
    /// Validates key count and delivery names without resolving secret material.
    ///
    /// # Errors
    /// Rejects too many keys or an invalid delivery file name.
    pub fn new(
        config: ContentDigest,
        secrets: BTreeMap<String, SecretReference>,
    ) -> Result<Self, ConfigError> {
        if secrets.len() > MAX_KEY_COUNT {
            return Err(ConfigError::TooManyKeys);
        }
        if secrets.keys().any(|name| !valid_name(name)) {
            return Err(ConfigError::InvalidName);
        }
        Ok(Self { config, secrets })
    }
}

/// Workload behavior after atomically installing a new configuration generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RotationAction {
    /// Signal the process using its declared reload contract.
    SignalReload,
    /// Replace placements through normal rolling deployment.
    RollService,
}

/// Coordinates all-or-safe-old generation delivery across a bounded replica set.
pub struct RotationCoordinator {
    target_generation: u64,
    delivered: BTreeMap<String, bool>,
}

impl RotationCoordinator {
    /// Starts a rotation for the exact expected replica identities.
    ///
    /// # Errors
    /// Rejects an empty, oversized, duplicate, or invalid replica set.
    pub fn new(
        target_generation: u64,
        replicas: impl IntoIterator<Item = String>,
    ) -> Result<Self, ConfigError> {
        let mut delivered = BTreeMap::new();
        for replica in replicas {
            if !valid_name(&replica) || delivered.insert(replica, false).is_some() {
                return Err(ConfigError::InvalidName);
            }
            if delivered.len() > 10_000 {
                return Err(ConfigError::TooManyKeys);
            }
        }
        if delivered.is_empty() {
            return Err(ConfigError::InvalidValue);
        }
        Ok(Self {
            target_generation,
            delivered,
        })
    }

    /// Records an atomic successful delivery for one expected replica.
    ///
    /// # Errors
    /// Rejects unknown replicas or a stale/wrong generation acknowledgement.
    pub fn record_delivered(&mut self, replica: &str, generation: u64) -> Result<(), ConfigError> {
        if generation != self.target_generation {
            return Err(ConfigError::StaleGeneration);
        }
        let delivered = self
            .delivered
            .get_mut(replica)
            .ok_or(ConfigError::UnknownReplica)?;
        *delivered = true;
        Ok(())
    }

    /// Whether all expected replicas acknowledged the exact target generation.
    #[must_use]
    pub fn is_converged(&self) -> bool {
        self.delivered.values().all(|delivered| *delivered)
    }

    /// Removes an old generation only after every replacement is delivered.
    ///
    /// # Errors
    /// Propagates runtime-store cleanup failure.
    pub fn cleanup_old(
        &self,
        store: &mut impl GenerationStore,
        old_generation: u64,
    ) -> Result<bool, ConfigError> {
        if !self.is_converged() {
            return Ok(false);
        }
        store.cleanup(old_generation)?;
        Ok(true)
    }
}
impl SecretReference {
    /// Validates a bounded provider reference.
    /// # Errors
    /// Rejects invalid provider names or versions.
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Result<Self, ConfigError> {
        let value = Self {
            name: name.into(),
            version: version.into(),
        };
        if !valid_name(&value.name) || !valid_name(&value.version) {
            return Err(ConfigError::InvalidName);
        }
        Ok(value)
    }
}

/// Authenticated workload identity exchanged at the provider boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkloadIdentity {
    /// Owning project.
    pub project: String,
    /// Service identity.
    pub service: String,
    /// Placement identity.
    pub placement: String,
    /// Generation fence.
    pub generation: u64,
}

/// Sensitive bytes. Debug output is always redacted and drop clears the allocation.
pub struct SecretValue(Vec<u8>);
impl SecretValue {
    /// Constructs a bounded secret value.
    /// # Errors
    /// Rejects empty or oversized values.
    pub fn new(value: Vec<u8>) -> Result<Self, ConfigError> {
        if value.is_empty() || value.len() > MAX_VALUE_BYTES {
            return Err(ConfigError::InvalidValue);
        }
        Ok(Self(value))
    }
    /// Borrows bytes for immediate delivery.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}
impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}
impl Drop for SecretValue {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

/// Auditable provider decision containing no value material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderAudit {
    /// Workload project.
    pub project: String,
    /// Service identity.
    pub service: String,
    /// Reference name.
    pub reference: String,
    /// Authorization outcome.
    pub allowed: bool,
}

/// Narrow provider interface shared by development and external adapters.
pub trait SecretProvider {
    /// Fetches exactly one authorized reference and returns a redacted audit record.
    fn fetch(
        &mut self,
        identity: &WorkloadIdentity,
        reference: &SecretReference,
    ) -> Result<(SecretValue, ProviderAudit), ConfigError>;
}

/// Non-production in-memory provider for local development and deterministic tests.
#[derive(Default)]
pub struct DevelopmentProvider {
    values: BTreeMap<(String, String, String), Vec<u8>>,
}
impl DevelopmentProvider {
    /// Inserts a project-scoped test value.
    pub fn insert(
        &mut self,
        project: &str,
        reference: &SecretReference,
        value: Vec<u8>,
    ) -> Result<(), ConfigError> {
        SecretValue::new(value.clone())?;
        self.values.insert(
            (
                project.to_owned(),
                reference.name.clone(),
                reference.version.clone(),
            ),
            value,
        );
        Ok(())
    }
}
impl SecretProvider for DevelopmentProvider {
    fn fetch(
        &mut self,
        identity: &WorkloadIdentity,
        reference: &SecretReference,
    ) -> Result<(SecretValue, ProviderAudit), ConfigError> {
        let audit = ProviderAudit {
            project: identity.project.clone(),
            service: identity.service.clone(),
            reference: reference.name.clone(),
            allowed: self.values.contains_key(&(
                identity.project.clone(),
                reference.name.clone(),
                reference.version.clone(),
            )),
        };
        let bytes = self
            .values
            .get(&(
                identity.project.clone(),
                reference.name.clone(),
                reference.version.clone(),
            ))
            .ok_or(ConfigError::MissingSecret)?
            .clone();
        Ok((SecretValue::new(bytes)?, audit))
    }
}

/// Request shape for a production external-provider transport.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalSecretRequest {
    /// Authenticated workload identity.
    pub identity: WorkloadIdentity,
    /// Provider reference.
    pub reference: SecretReference,
}
/// Production-provider transport contract, implemented by an authenticated client.
pub trait ExternalSecretTransport {
    /// Exchanges one authorized request with the provider.
    fn exchange(&mut self, request: ExternalSecretRequest) -> Result<Vec<u8>, ConfigError>;
}
/// Adapter that enforces common limits and redacted audit behavior around a real transport.
pub struct ExternalProvider<T> {
    transport: T,
}
impl<T> ExternalProvider<T> {
    /// Wraps an authenticated provider transport.
    #[must_use]
    pub const fn new(transport: T) -> Self {
        Self { transport }
    }
}
impl<T: ExternalSecretTransport> SecretProvider for ExternalProvider<T> {
    fn fetch(
        &mut self,
        identity: &WorkloadIdentity,
        reference: &SecretReference,
    ) -> Result<(SecretValue, ProviderAudit), ConfigError> {
        let value = self.transport.exchange(ExternalSecretRequest {
            identity: identity.clone(),
            reference: reference.clone(),
        })?;
        Ok((
            SecretValue::new(value)?,
            ProviderAudit {
                project: identity.project.clone(),
                service: identity.service.clone(),
                reference: reference.name.clone(),
                allowed: true,
            },
        ))
    }
}

/// Exact file ownership and mode policy for one generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FilePolicy {
    /// Numeric owner identity.
    pub uid: u32,
    /// Numeric group identity.
    pub gid: u32,
    /// Exact permission bits.
    pub mode: u32,
}
/// Abstract generation-scoped store; production implementations must honor all fields.
pub trait GenerationStore {
    /// Atomically writes a named value.
    fn write(
        &mut self,
        generation: u64,
        name: &str,
        value: &[u8],
        policy: FilePolicy,
    ) -> Result<(), ConfigError>;
    /// Removes all material after generation exit.
    fn cleanup(&mut self, generation: u64) -> Result<(), ConfigError>;
}

/// Filesystem delivery rooted in a dedicated runtime directory.
pub struct FileGenerationStore {
    root: PathBuf,
}
impl FileGenerationStore {
    /// Creates a rooted store.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
}
impl GenerationStore for FileGenerationStore {
    fn write(
        &mut self,
        generation: u64,
        name: &str,
        value: &[u8],
        policy: FilePolicy,
    ) -> Result<(), ConfigError> {
        if !valid_name(name) || value.len() > MAX_VALUE_BYTES || policy.mode & !0o777 != 0 {
            return Err(ConfigError::InvalidValue);
        }
        let dir = self.root.join(generation.to_string());
        fs::create_dir_all(&dir)?;
        if !fs::symlink_metadata(&dir)?.file_type().is_dir() {
            return Err(ConfigError::InvalidName);
        }
        let target = dir.join(name);
        let temporary = dir.join(format!(".{name}.new"));
        fs::write(&temporary, value)?;
        #[cfg(unix)]
        {
            chown(&dir, Some(policy.uid), Some(policy.gid))?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
            chown(&temporary, Some(policy.uid), Some(policy.gid))?;
            fs::set_permissions(&temporary, fs::Permissions::from_mode(policy.mode))?;
        }
        fs::rename(temporary, target)?;
        Ok(())
    }
    fn cleanup(&mut self, generation: u64) -> Result<(), ConfigError> {
        let dir = self.root.join(generation.to_string());
        if dir.exists() {
            fs::remove_dir_all(dir)?;
        }
        Ok(())
    }
}

fn validate_entries(entries: &BTreeMap<String, Vec<u8>>) -> Result<(), ConfigError> {
    if entries.len() > MAX_KEY_COUNT {
        return Err(ConfigError::TooManyKeys);
    }
    for (name, value) in entries {
        if !valid_name(name) {
            return Err(ConfigError::InvalidName);
        }
        if value.len() > MAX_VALUE_BYTES {
            return Err(ConfigError::InvalidValue);
        }
    }
    Ok(())
}
fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_NAME_BYTES
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Configuration or delivery failure with no secret material.
#[derive(Debug)]
pub enum ConfigError {
    /// Invalid file or reference name.
    InvalidName,
    /// Invalid size or file policy.
    InvalidValue,
    /// Key count exceeded.
    TooManyKeys,
    /// Provider denied, revoked, or cannot find the reference.
    MissingSecret,
    /// Delivery acknowledgement names an unexpected replica.
    UnknownReplica,
    /// Delivery acknowledgement does not match the target generation.
    StaleGeneration,
    /// Runtime storage operation failed.
    Io(io::Error),
}
impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidName => "invalid configuration name",
            Self::InvalidValue => "invalid configuration value",
            Self::TooManyKeys => "configuration key limit exceeded",
            Self::MissingSecret => "required secret is unavailable",
            Self::UnknownReplica => "unknown configuration replica",
            Self::StaleGeneration => "stale configuration generation",
            Self::Io(_) => "runtime configuration storage failed",
        })
    }
}
impl Error for ConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}
impl From<io::Error> for ConfigError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Verifies a path is below a generation store root without following a supplied name.
#[must_use]
pub fn is_generation_path(root: &Path, generation: u64, path: &Path) -> bool {
    path.starts_with(root.join(generation.to_string()))
}
