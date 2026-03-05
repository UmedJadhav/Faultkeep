//! Versioned desired state and a quota-bounded content-addressed artifact store.

use crate::manifest::PluginId;
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};

/// Supported desired-state schema.
pub const DESIRED_STATE_SCHEMA_VERSION: u32 = 1;

/// Validated immutable release identifier.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct ReleaseId(String);

impl ReleaseId {
    /// Parses a bounded release identifier.
    ///
    /// # Errors
    ///
    /// Rejects values outside the lowercase identifier grammar.
    pub fn new(value: &str) -> Result<Self, DesiredStateError> {
        let valid = (1..=63).contains(&value.len())
            && value
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && value
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
            && value
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if !valid {
            return Err(DesiredStateError::InvalidReleaseId);
        }
        Ok(Self(value.to_owned()))
    }

    /// Returns identifier text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ReleaseId {
    type Error = DesiredStateError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(&value)
    }
}

impl From<ReleaseId> for String {
    fn from(value: ReleaseId) -> Self {
        value.0
    }
}

/// Lowercase SHA-256 digest.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Digest(String);

impl Sha256Digest {
    /// Validates a lowercase hexadecimal digest.
    ///
    /// # Errors
    ///
    /// Rejects values other than 64 lowercase hexadecimal characters.
    pub fn new(value: &str) -> Result<Self, DesiredStateError> {
        if value.len() != 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(DesiredStateError::InvalidDigest);
        }
        Ok(Self(value.to_owned()))
    }

    /// Returns the hexadecimal digest.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Sha256Digest {
    type Error = DesiredStateError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(&value)
    }
}

impl From<Sha256Digest> for String {
    fn from(value: Sha256Digest) -> Self {
        value.0
    }
}

/// Location of immutable artifact bytes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactSource {
    /// HTTPS or provider-specific immutable locator.
    pub locator: String,
}

impl ArtifactSource {
    fn validate(&self) -> Result<(), DesiredStateError> {
        if self.locator.is_empty() || self.locator.len() > 2_048 || self.locator.contains('\0') {
            return Err(DesiredStateError::InvalidArtifactSource);
        }
        Ok(())
    }
}

/// Reference to signed artifact metadata.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureReference {
    /// Bounded key identifier.
    pub key_id: String,
    /// Provider-specific signature locator.
    pub locator: String,
}

impl SignatureReference {
    fn validate(&self) -> Result<(), DesiredStateError> {
        if self.key_id.is_empty()
            || self.key_id.len() > 128
            || self.locator.is_empty()
            || self.locator.len() > 2_048
            || !self.key_id.is_ascii()
        {
            return Err(DesiredStateError::InvalidSignatureReference);
        }
        Ok(())
    }
}

/// One desired plugin release.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredPlugin {
    /// Validated plugin identifier text.
    pub id: String,
    /// Immutable release identity.
    pub release: ReleaseId,
    /// Artifact locator.
    pub artifact: ArtifactSource,
    /// Expected bytes digest.
    pub sha256: Sha256Digest,
    /// Optional signed-metadata reference.
    pub signature: Option<SignatureReference>,
    /// Whether the plugin must remain disabled.
    #[serde(default)]
    pub disabled: bool,
}

/// Serialized desired state from the controller.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredStateDocument {
    /// Schema discriminator.
    pub schema_version: u32,
    /// Strictly increasing document revision.
    pub revision: u64,
    /// Controller issue time as Unix seconds.
    pub issued_at_unix_seconds: u64,
    /// Maximum document age in seconds.
    pub maximum_age_seconds: u64,
    /// Desired plugin set.
    pub plugins: Vec<DesiredPlugin>,
}

impl DesiredStateDocument {
    /// Parses and validates a desired-state JSON document at `now_unix_seconds`.
    ///
    /// # Errors
    ///
    /// Rejects malformed, unsupported, stale, future-dated, duplicate, or invalid state.
    pub fn parse(bytes: &[u8], now_unix_seconds: u64) -> Result<Self, DesiredStateError> {
        let document: Self = serde_json::from_slice(bytes).map_err(DesiredStateError::Json)?;
        document.validate(now_unix_seconds)?;
        Ok(document)
    }

    /// Validates schema, freshness, cardinality, and all nested identifiers.
    ///
    /// # Errors
    ///
    /// Returns a typed desired-state validation error.
    pub fn validate(&self, now_unix_seconds: u64) -> Result<(), DesiredStateError> {
        if self.schema_version != DESIRED_STATE_SCHEMA_VERSION {
            return Err(DesiredStateError::UnsupportedSchema);
        }
        if self.revision == 0 || self.maximum_age_seconds == 0 {
            return Err(DesiredStateError::InvalidFreshnessPolicy);
        }
        if self.issued_at_unix_seconds > now_unix_seconds {
            return Err(DesiredStateError::FutureDated);
        }
        if now_unix_seconds.saturating_sub(self.issued_at_unix_seconds) > self.maximum_age_seconds {
            return Err(DesiredStateError::Stale);
        }
        if self.plugins.len() > 4_096 {
            return Err(DesiredStateError::TooManyPlugins);
        }

        let mut ids = BTreeSet::new();
        let mut releases = BTreeSet::new();
        for plugin in &self.plugins {
            PluginId::new(&plugin.id).map_err(|_| DesiredStateError::InvalidPluginId)?;
            plugin.artifact.validate()?;
            if let Some(signature) = &plugin.signature {
                signature.validate()?;
            }
            if !ids.insert(plugin.id.as_str()) {
                return Err(DesiredStateError::DuplicatePlugin);
            }
            if !releases.insert(plugin.release.as_str()) {
                return Err(DesiredStateError::DuplicateRelease);
            }
        }
        Ok(())
    }
}

/// Monotonic acceptance cursor for desired-state revisions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DesiredStateCursor {
    last_revision: Option<u64>,
}

impl DesiredStateCursor {
    /// Accepts a validated document only when its revision advances.
    ///
    /// # Errors
    ///
    /// Rejects a replayed or older revision.
    pub fn accept(&mut self, document: &DesiredStateDocument) -> Result<(), DesiredStateError> {
        if self
            .last_revision
            .is_some_and(|revision| document.revision <= revision)
        {
            return Err(DesiredStateError::RevisionNotNewer);
        }
        self.last_revision = Some(document.revision);
        Ok(())
    }

    /// Last accepted revision, if any.
    #[must_use]
    pub const fn last_revision(self) -> Option<u64> {
        self.last_revision
    }
}

/// Idempotent action derived from desired and reconstructed actual state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconcileAction {
    /// Desired and actual state match.
    Noop,
    /// Plugin is absent and must be installed.
    Install,
    /// Plugin points at a different desired release.
    Update,
    /// Plugin must remain present but stopped.
    Disable,
    /// Plugin is no longer desired.
    Remove,
    /// Desired release failed and the prior known-good release must return.
    Rollback,
}

/// Reconstructed state for one plugin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActualPlugin {
    /// Current release, when a valid pointer is present.
    pub current: Option<ReleaseId>,
    /// Previous known-good release, when present.
    pub previous: Option<ReleaseId>,
    /// Durable disabled marker.
    pub disabled: bool,
}

/// One planned idempotent reconciliation action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlannedAction {
    /// Plugin identifier.
    pub plugin: String,
    /// Required action.
    pub action: ReconcileAction,
}

/// Computes deterministic actions without mutating disk.
#[must_use]
pub fn plan_reconciliation(
    desired: &DesiredStateDocument,
    actual: &BTreeMap<String, ActualPlugin>,
) -> Vec<PlannedAction> {
    let desired_by_id = desired
        .plugins
        .iter()
        .map(|plugin| (plugin.id.as_str(), plugin))
        .collect::<BTreeMap<_, _>>();
    let mut actions = Vec::with_capacity(desired.plugins.len() + actual.len());
    for plugin in &desired.plugins {
        let action = match actual.get(&plugin.id) {
            None if plugin.disabled => ReconcileAction::Disable,
            None => ReconcileAction::Install,
            Some(_) if plugin.disabled => ReconcileAction::Disable,
            Some(current)
                if current.current.as_ref() == Some(&plugin.release) && !current.disabled =>
            {
                ReconcileAction::Noop
            }
            Some(_) => ReconcileAction::Update,
        };
        actions.push(PlannedAction {
            plugin: plugin.id.clone(),
            action,
        });
    }
    for plugin in actual.keys() {
        if !desired_by_id.contains_key(plugin.as_str()) {
            actions.push(PlannedAction {
                plugin: plugin.clone(),
                action: ReconcileAction::Remove,
            });
        }
    }
    actions.sort_by(|left, right| left.plugin.cmp(&right.plugin));
    actions
}

/// Disk and retention limits for the immutable store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorePolicy {
    /// Total bytes permitted in the store.
    pub maximum_bytes: u64,
    /// Releases retained per plugin, including current and previous.
    pub releases_per_plugin: usize,
}

/// Content-addressed immutable artifact store.
#[derive(Debug)]
pub struct ArtifactStore {
    root: PathBuf,
    policy: StorePolicy,
}

impl ArtifactStore {
    /// Opens or creates a store.
    ///
    /// # Errors
    ///
    /// Rejects zero limits or an unusable root.
    pub fn open(root: impl Into<PathBuf>, policy: StorePolicy) -> Result<Self, StoreError> {
        if policy.maximum_bytes == 0 || policy.releases_per_plugin == 0 {
            return Err(StoreError::InvalidPolicy);
        }
        let root = root.into();
        fs::create_dir_all(root.join("objects")).map_err(StoreError::Io)?;
        fs::create_dir_all(root.join("plugins")).map_err(StoreError::Io)?;
        Ok(Self { root, policy })
    }

    /// Returns the immutable object path for a digest.
    #[must_use]
    pub fn object_path(&self, digest: &Sha256Digest) -> PathBuf {
        self.root.join("objects").join(digest.as_str())
    }

    /// Atomically publishes bytes under a verified digest identity.
    ///
    /// Existing objects are left untouched, making repeated publication idempotent.
    ///
    /// # Errors
    ///
    /// Returns a quota or filesystem error.
    pub fn publish_verified(
        &self,
        digest: &Sha256Digest,
        bytes: &[u8],
    ) -> Result<bool, StoreError> {
        let actual = format!("{:x}", Sha256::digest(bytes));
        if actual != digest.as_str() {
            return Err(StoreError::DigestMismatch);
        }
        let _quota_guard = self.lock_quota_admission()?;
        self.remove_interrupted_publications()?;
        let destination = self.object_path(digest);
        if destination.exists() {
            let metadata = fs::symlink_metadata(&destination).map_err(StoreError::Io)?;
            if !metadata.file_type().is_file() {
                return Err(StoreError::UnsafeEntry);
            }
            return Ok(false);
        }
        let byte_count = u64::try_from(bytes.len()).map_err(|_| StoreError::QuotaExceeded)?;
        if self.used_bytes()?.saturating_add(byte_count) > self.policy.maximum_bytes {
            return Err(StoreError::QuotaExceeded);
        }
        let temporary = self
            .root
            .join("objects")
            .join(format!(".{}.pending", digest.as_str()));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)
            .map_err(StoreError::Io)?;
        file.write_all(bytes).map_err(StoreError::Io)?;
        file.sync_all().map_err(StoreError::Io)?;
        match fs::rename(&temporary, &destination) {
            Ok(()) => {
                sync_directory(self.root.join("objects"))?;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                fs::remove_file(temporary).map_err(StoreError::Io)?;
                Ok(false)
            }
            Err(error) => Err(StoreError::Io(error)),
        }
    }

    fn lock_quota_admission(&self) -> Result<File, StoreError> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.root.join(".quota.lock"))
            .map_err(StoreError::Io)?;
        if !lock.metadata().map_err(StoreError::Io)?.is_file() {
            return Err(StoreError::UnsafeEntry);
        }
        flock(&lock, FlockOperation::LockExclusive)
            .map_err(|error| StoreError::Io(error.into()))?;
        Ok(lock)
    }

    fn remove_interrupted_publications(&self) -> Result<(), StoreError> {
        let objects = self.root.join("objects");
        let mut removed = false;
        for entry in fs::read_dir(&objects).map_err(StoreError::Io)? {
            let entry = entry.map_err(StoreError::Io)?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| StoreError::UnsafeEntry)?;
            let Some(digest) = name
                .strip_prefix('.')
                .and_then(|value| value.strip_suffix(".pending"))
            else {
                continue;
            };
            Sha256Digest::new(digest).map_err(|_| StoreError::UnsafeEntry)?;
            let metadata = fs::symlink_metadata(entry.path()).map_err(StoreError::Io)?;
            if !metadata.file_type().is_file() {
                return Err(StoreError::UnsafeEntry);
            }
            fs::remove_file(entry.path()).map_err(StoreError::Io)?;
            removed = true;
        }
        if removed {
            sync_directory(objects)?;
        }
        Ok(())
    }

    /// Reconstructs actual plugin pointers and markers entirely from disk.
    ///
    /// # Errors
    ///
    /// Rejects malformed plugin entries or pointer values.
    pub fn reconstruct(&self) -> Result<BTreeMap<String, ActualPlugin>, StoreError> {
        let mut result = BTreeMap::new();
        for entry in fs::read_dir(self.root.join("plugins")).map_err(StoreError::Io)? {
            let entry = entry.map_err(StoreError::Io)?;
            let metadata = fs::symlink_metadata(entry.path()).map_err(StoreError::Io)?;
            if !metadata.file_type().is_dir() {
                return Err(StoreError::UnsafeEntry);
            }
            let id = entry
                .file_name()
                .into_string()
                .map_err(|_| StoreError::UnsafeEntry)?;
            PluginId::new(&id).map_err(|_| StoreError::UnsafeEntry)?;
            let current = read_release(entry.path().join("current"))?;
            let previous = read_release(entry.path().join("previous"))?;
            let disabled = regular_file_exists(entry.path().join(".disabled"))?;
            result.insert(
                id,
                ActualPlugin {
                    current,
                    previous,
                    disabled,
                },
            );
        }
        Ok(result)
    }

    /// Removes unreferenced objects while retaining the configured newest count per plugin.
    ///
    /// `history` must be newest-first and current/previous objects are always retained.
    ///
    /// # Errors
    ///
    /// Returns a filesystem error or rejects unsafe entries.
    pub fn enforce_retention(
        &self,
        history: &BTreeMap<String, Vec<Sha256Digest>>,
    ) -> Result<Vec<Sha256Digest>, StoreError> {
        let _quota_guard = self.lock_quota_admission()?;
        self.remove_interrupted_publications()?;
        let actual = self.reconstruct()?;
        let mut retained = BTreeSet::new();
        for state in actual.values() {
            retained.extend(state.current.iter().filter_map(release_as_digest));
            retained.extend(state.previous.iter().filter_map(release_as_digest));
        }
        for releases in history.values() {
            retained.extend(
                releases
                    .iter()
                    .take(self.policy.releases_per_plugin)
                    .cloned(),
            );
        }

        let mut removed = Vec::new();
        for entry in fs::read_dir(self.root.join("objects")).map_err(StoreError::Io)? {
            let entry = entry.map_err(StoreError::Io)?;
            let digest = entry
                .file_name()
                .into_string()
                .map_err(|_| StoreError::UnsafeEntry)
                .and_then(|value| Sha256Digest::new(&value).map_err(|_| StoreError::UnsafeEntry))?;
            let metadata = fs::symlink_metadata(entry.path()).map_err(StoreError::Io)?;
            if !metadata.file_type().is_file() {
                return Err(StoreError::UnsafeEntry);
            }
            if !retained.contains(&digest) {
                fs::remove_file(entry.path()).map_err(StoreError::Io)?;
                removed.push(digest);
            }
        }
        if !removed.is_empty() {
            sync_directory(self.root.join("objects"))?;
        }
        Ok(removed)
    }

    fn used_bytes(&self) -> Result<u64, StoreError> {
        fs::read_dir(self.root.join("objects"))
            .map_err(StoreError::Io)?
            .try_fold(0_u64, |total, entry| {
                let entry = entry.map_err(StoreError::Io)?;
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| StoreError::UnsafeEntry)?;
                Sha256Digest::new(&name).map_err(|_| StoreError::UnsafeEntry)?;
                let metadata = fs::symlink_metadata(entry.path()).map_err(StoreError::Io)?;
                if !metadata.file_type().is_file() {
                    return Err(StoreError::UnsafeEntry);
                }
                total
                    .checked_add(metadata.len())
                    .ok_or(StoreError::QuotaExceeded)
            })
    }
}

fn release_as_digest(release: &ReleaseId) -> Option<Sha256Digest> {
    Sha256Digest::new(release.as_str()).ok()
}

fn read_release(path: PathBuf) -> Result<Option<ReleaseId>, StoreError> {
    match fs::read_to_string(path) {
        Ok(value) => ReleaseId::new(value.trim())
            .map(Some)
            .map_err(|_| StoreError::UnsafeEntry),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(StoreError::Io(error)),
    }
}

fn regular_file_exists(path: PathBuf) -> Result<bool, StoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(true),
        Ok(_) => Err(StoreError::UnsafeEntry),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(StoreError::Io(error)),
    }
}

fn sync_directory(path: PathBuf) -> Result<(), StoreError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(StoreError::Io)
}

#[derive(Debug, Deserialize, Serialize)]
struct LockRecord {
    owner_pid: u32,
    acquired_unix_seconds: u64,
}

/// Exclusive synchronization guard removed on drop.
#[derive(Debug)]
pub struct SyncLock {
    path: PathBuf,
}

impl SyncLock {
    /// Acquires a filesystem lock, replacing it only when age and liveness prove it stale.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::LockHeld`] for a live or insufficiently old owner.
    pub fn acquire(
        path: impl Into<PathBuf>,
        now_unix_seconds: u64,
        stale_after: Duration,
        owner_is_alive: impl Fn(u32) -> bool,
    ) -> Result<Self, StoreError> {
        if stale_after.is_zero() {
            return Err(StoreError::InvalidPolicy);
        }
        let path = path.into();
        let record = LockRecord {
            owner_pid: std::process::id(),
            acquired_unix_seconds: now_unix_seconds,
        };
        let bytes = serde_json::to_vec(&record).map_err(StoreError::Json)?;
        match write_lock(&path, &bytes) {
            Ok(()) => Ok(Self { path }),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let existing: LockRecord =
                    serde_json::from_slice(&fs::read(&path).map_err(StoreError::Io)?)
                        .map_err(StoreError::Json)?;
                let age = now_unix_seconds.saturating_sub(existing.acquired_unix_seconds);
                if age <= stale_after.as_secs() || owner_is_alive(existing.owner_pid) {
                    return Err(StoreError::LockHeld);
                }
                let stale = path.with_extension(format!("stale-{}", existing.owner_pid));
                fs::rename(&path, stale).map_err(StoreError::Io)?;
                write_lock(&path, &bytes).map_err(StoreError::Io)?;
                Ok(Self { path })
            }
            Err(error) => Err(StoreError::Io(error)),
        }
    }
}

impl Drop for SyncLock {
    fn drop(&mut self) {
        let _remove_result = fs::remove_file(&self.path);
    }
}

fn write_lock(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().create_new(true).write(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Desired-state validation error.
#[derive(Debug)]
pub enum DesiredStateError {
    /// JSON could not be decoded.
    Json(serde_json::Error),
    /// Unsupported schema version.
    UnsupportedSchema,
    /// Revision or maximum age is invalid.
    InvalidFreshnessPolicy,
    /// Document issue time is in the future.
    FutureDated,
    /// Document exceeded its maximum age.
    Stale,
    /// Plugin cardinality exceeds the hard bound.
    TooManyPlugins,
    /// Plugin ID is invalid.
    InvalidPluginId,
    /// Release ID is invalid.
    InvalidReleaseId,
    /// Digest is invalid.
    InvalidDigest,
    /// Artifact locator is invalid.
    InvalidArtifactSource,
    /// Signature reference is invalid.
    InvalidSignatureReference,
    /// Plugin ID was repeated.
    DuplicatePlugin,
    /// Release ID was repeated.
    DuplicateRelease,
    /// Document revision does not advance the last accepted state.
    RevisionNotNewer,
}

impl fmt::Display for DesiredStateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Json(_) => "desired state JSON is invalid",
            Self::UnsupportedSchema => "desired state schema is unsupported",
            Self::InvalidFreshnessPolicy => "desired state freshness policy is invalid",
            Self::FutureDated => "desired state is future-dated",
            Self::Stale => "desired state is stale",
            Self::TooManyPlugins => "desired state has too many plugins",
            Self::InvalidPluginId => "desired plugin identifier is invalid",
            Self::InvalidReleaseId => "desired release identifier is invalid",
            Self::InvalidDigest => "artifact digest is invalid",
            Self::InvalidArtifactSource => "artifact source is invalid",
            Self::InvalidSignatureReference => "signature reference is invalid",
            Self::DuplicatePlugin => "desired plugin identifier is duplicated",
            Self::DuplicateRelease => "desired release identifier is duplicated",
            Self::RevisionNotNewer => "desired state revision did not advance",
        })
    }
}

impl Error for DesiredStateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(source) => Some(source),
            _ => None,
        }
    }
}

/// Artifact store error.
#[derive(Debug)]
pub enum StoreError {
    /// Filesystem operation failed.
    Io(io::Error),
    /// Lock metadata could not be decoded.
    Json(serde_json::Error),
    /// Store limits are zero.
    InvalidPolicy,
    /// Publishing would exceed disk quota.
    QuotaExceeded,
    /// Artifact bytes do not match the requested content address.
    DigestMismatch,
    /// Another live synchronization owner holds the lock.
    LockHeld,
    /// On-disk entry violates the store grammar.
    UnsafeEntry,
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Io(_) => "artifact store filesystem operation failed",
            Self::Json(_) => "artifact store metadata is corrupt",
            Self::InvalidPolicy => "artifact store policy is invalid",
            Self::QuotaExceeded => "artifact store quota is exceeded",
            Self::DigestMismatch => "artifact bytes do not match their content address",
            Self::LockHeld => "artifact synchronization lock is held",
            Self::UnsafeEntry => "artifact store contains an unsafe entry",
        })
    }
}

impl Error for StoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(source) => Some(source),
            Self::Json(source) => Some(source),
            _ => None,
        }
    }
}
