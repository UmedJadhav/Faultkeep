//! Versioned desired state and validated artifact identities.

use crate::manifest::PluginId;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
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

/// Desired-state validation error.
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
