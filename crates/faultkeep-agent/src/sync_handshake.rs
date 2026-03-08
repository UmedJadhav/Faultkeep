//! Durable generation-fenced coordination between artifact sync and process control.

use crate::{
    admission::Generation,
    artifact_store::{ReleaseId, Sha256Digest},
};
use serde::{Deserialize, Serialize};
use std::{
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const INTENT_FILE: &str = "activation.intent";
const PREPARATION_FILE: &str = "sync.preparation";
const READY_FILE: &str = "agent.ready";
const PROGRESS_FILE: &str = "agent.activation";
const DISABLED_FILE: &str = ".disabled";
const REMOVE_FILE: &str = ".remove";
const REMOVAL_COMPLETE_FILE: &str = "removal.complete";
const MUTABLE_DIRECTORY: &str = "state";
static NEXT_TEMPORARY_FILE: AtomicU64 = AtomicU64::new(1);

/// Serializable generation used by durable handshake metadata.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct DurableGeneration(u64);

impl DurableGeneration {
    /// Wraps a validated generation.
    #[must_use]
    pub const fn from_generation(generation: Generation) -> Self {
        Self(generation.get())
    }

    /// Returns the validated shared generation.
    #[must_use]
    pub fn generation(self) -> Generation {
        Generation::new(self.0).expect("durable generation remains non-zero")
    }
}

impl TryFrom<u64> for DurableGeneration {
    type Error = String;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Generation::new(value)
            .map(Self::from_generation)
            .ok_or_else(|| "durable generation must be non-zero".to_owned())
    }
}

impl From<DurableGeneration> for u64 {
    fn from(value: DurableGeneration) -> Self {
        value.0
    }
}

/// Sync-owned durable activation intent.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationIntent {
    /// Metadata schema.
    pub schema_version: u32,
    /// Exact immutable release expected by the agent.
    pub release: ReleaseId,
    /// Exact next process generation.
    pub generation: DurableGeneration,
}

/// Synchronizer-owned artifact preparation progress.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreparationProgress {
    /// Metadata schema.
    pub schema_version: u32,
    /// Exact immutable release being prepared.
    pub release: ReleaseId,
    /// Content address verified for the release.
    pub digest: Sha256Digest,
    /// Exact next process generation.
    pub generation: DurableGeneration,
    /// Last durably completed preparation step.
    pub step: SyncPreparationStep,
}

/// Artifact preparation steps owned exclusively by the synchronizer.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum SyncPreparationStep {
    /// Desired state was accepted for preparation.
    Requested,
    /// Content-addressed bytes are present in the private object store.
    Downloaded,
    /// Stored bytes match the desired digest.
    Verified,
    /// The immutable release tree is complete and safe to activate.
    Staged,
}

impl SyncPreparationStep {
    const fn successor(self) -> Option<Self> {
        match self {
            Self::Requested => Some(Self::Downloaded),
            Self::Downloaded => Some(Self::Verified),
            Self::Verified => Some(Self::Staged),
            Self::Staged => None,
        }
    }
}

/// Crash-consistent view of one activation transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationTransaction {
    /// Latest synchronizer-owned preparation state.
    pub preparation: Option<PreparationProgress>,
    /// Published synchronizer-owned activation intent.
    pub intent: Option<ActivationIntent>,
    /// Latest agent-owned runtime progress.
    pub agent: Option<ActivationProgress>,
    /// Agent-owned readiness publication.
    pub ready: Option<ReadyMarker>,
}

/// Agent-owned readiness acknowledgement.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReadyMarker {
    /// Metadata schema.
    pub schema_version: u32,
    /// Release that authenticated and passed checks.
    pub release: ReleaseId,
    /// Generation that authenticated and passed checks.
    pub generation: DurableGeneration,
}

/// Agent-owned activation progress persisted across process restarts.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationProgress {
    /// Metadata schema.
    pub schema_version: u32,
    /// Exact immutable release being activated.
    pub release: ReleaseId,
    /// Exact process generation being activated.
    pub generation: DurableGeneration,
    /// Last durably completed runtime step.
    pub step: AgentActivationStep,
}

/// Runtime activation steps owned by the agent.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum AgentActivationStep {
    /// The process was launched in its owned resource scope.
    Launched,
    /// Authenticated health checks passed.
    Ready,
    /// Readiness was published to durable coordination state.
    Published,
    /// The prior process generation was fully reaped.
    Retired,
}

/// Operator policy for mutable state during removal.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum MutableDataPolicy {
    /// Preserve operator-designated mutable state.
    Preserve,
    /// Remove mutable state explicitly.
    Delete,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct RemovalIntent {
    schema_version: u32,
    mutable_data: MutableDataPolicy,
}

/// Reconciliation decision derived from durable truth.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HandshakeAction {
    /// No pending durable work.
    Noop,
    /// Plugin must remain stopped; activation intent is ignored while disabled.
    EnsureDisabled,
    /// Start or inspect this exact release and generation.
    Activate(ActivationIntent),
    /// Exact activation already has a matching agent-owned readiness marker.
    Ready(ReadyMarker),
    /// Remove process/release pointers according to mutable-data policy.
    Remove(MutableDataPolicy),
}

/// Result of recording agent readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadyWrite {
    /// Marker changed to the requested release and generation.
    Written,
    /// An identical marker already existed.
    Unchanged,
}

/// Durable per-plugin handshake root.
#[derive(Clone, Debug)]
pub struct HandshakeStore {
    sync_root: PathBuf,
    agent_root: PathBuf,
    immutable_releases_root: PathBuf,
}

impl HandshakeStore {
    /// Creates a handshake store with separate mutable and immutable roots.
    ///
    /// # Errors
    ///
    /// Returns an error when roots cannot be created or overlap.
    pub fn open(
        sync_root: impl Into<PathBuf>,
        agent_root: impl Into<PathBuf>,
        immutable_releases_root: impl Into<PathBuf>,
    ) -> Result<Self, HandshakeError> {
        let sync_root = sync_root.into();
        let agent_root = agent_root.into();
        let immutable_releases_root = immutable_releases_root.into();
        fs::create_dir_all(&sync_root).map_err(HandshakeError::Io)?;
        fs::create_dir_all(&agent_root).map_err(HandshakeError::Io)?;
        fs::create_dir_all(&immutable_releases_root).map_err(HandshakeError::Io)?;
        let sync = fs::canonicalize(&sync_root).map_err(HandshakeError::Io)?;
        let agent = fs::canonicalize(&agent_root).map_err(HandshakeError::Io)?;
        let releases = fs::canonicalize(&immutable_releases_root).map_err(HandshakeError::Io)?;
        if roots_overlap(&sync, &agent)
            || roots_overlap(&sync, &releases)
            || roots_overlap(&agent, &releases)
        {
            return Err(HandshakeError::OverlappingRoots);
        }
        Ok(Self {
            sync_root,
            agent_root,
            immutable_releases_root,
        })
    }

    /// Persists one monotonic synchronizer-owned preparation step.
    ///
    /// The first step for a generation must be [`SyncPreparationStep::Requested`].
    /// Later calls may repeat an already durable step, but cannot skip a step or
    /// change the release or digest within a generation.
    ///
    /// # Errors
    ///
    /// Rejects unsafe identifiers, disabled or removing state, stale or mixed
    /// generations, invalid transitions, corrupt metadata, and filesystem failures.
    pub fn sync_record_preparation_step(
        &self,
        plugin: &str,
        release: &ReleaseId,
        digest: &Sha256Digest,
        generation: Generation,
        step: SyncPreparationStep,
    ) -> Result<bool, HandshakeError> {
        let directory = self.sync_plugin_directory(plugin)?;
        fs::create_dir_all(&directory).map_err(HandshakeError::Io)?;
        if marker_exists(&directory.join(DISABLED_FILE))?
            || marker_exists(&directory.join(REMOVE_FILE))?
        {
            return Err(HandshakeError::Disabled);
        }
        let path = directory.join(PREPARATION_FILE);
        if let Some(existing) = read_json::<PreparationProgress>(&path)? {
            validate_schema(existing.schema_version)?;
            let requested_generation = DurableGeneration::from_generation(generation);
            if existing.generation > requested_generation {
                return Err(HandshakeError::StaleGeneration);
            }
            if existing.generation == requested_generation {
                if existing.release != *release || existing.digest != *digest {
                    return Err(HandshakeError::IntentMismatch);
                }
                if existing.step >= step {
                    return Ok(false);
                }
                if existing.step.successor() != Some(step) {
                    return Err(HandshakeError::InvalidTransition);
                }
            } else if step != SyncPreparationStep::Requested {
                return Err(HandshakeError::InvalidTransition);
            }
        } else if step != SyncPreparationStep::Requested {
            return Err(HandshakeError::InvalidTransition);
        }
        write_json(
            &path,
            &PreparationProgress {
                schema_version: 1,
                release: release.clone(),
                digest: digest.clone(),
                generation: DurableGeneration::from_generation(generation),
                step,
            },
        )?;
        Ok(true)
    }

    /// Reads and validates the combined synchronizer and agent transaction.
    ///
    /// # Errors
    ///
    /// Rejects corrupt metadata, impossible ownership transitions, mixed
    /// generations, and unsafe identifiers.
    pub fn activation_transaction(
        &self,
        plugin: &str,
    ) -> Result<ActivationTransaction, HandshakeError> {
        let sync_directory = self.sync_plugin_directory(plugin)?;
        let agent_directory = self.agent_plugin_directory(plugin)?;
        read_transaction(&sync_directory, &agent_directory)
    }

    /// Sync-owned operation that atomically records activation intent.
    ///
    /// A durable disabled marker takes precedence and prevents silent re-enabling.
    /// Repeating an identical request performs no mutation.
    ///
    /// # Errors
    ///
    /// Rejects unsafe plugin identifiers, disabled state, stale generations, or I/O errors.
    pub fn sync_request_activation(
        &self,
        plugin: &str,
        release: ReleaseId,
        generation: Generation,
    ) -> Result<bool, HandshakeError> {
        let directory = self.sync_plugin_directory(plugin)?;
        fs::create_dir_all(&directory).map_err(HandshakeError::Io)?;
        if marker_exists(&directory.join(DISABLED_FILE))? {
            return Err(HandshakeError::Disabled);
        }
        if marker_exists(&directory.join(REMOVE_FILE))? {
            return Err(HandshakeError::Disabled);
        }
        let requested = ActivationIntent {
            schema_version: 1,
            release,
            generation: DurableGeneration::from_generation(generation),
        };
        let preparation = read_json::<PreparationProgress>(&directory.join(PREPARATION_FILE))?
            .ok_or(HandshakeError::IncompletePreparation)?;
        validate_schema(preparation.schema_version)?;
        if preparation.release != requested.release
            || preparation.generation != requested.generation
            || preparation.step != SyncPreparationStep::Staged
        {
            return Err(HandshakeError::IncompletePreparation);
        }
        let path = directory.join(INTENT_FILE);
        if let Some(existing) = read_json::<ActivationIntent>(&path)? {
            if existing == requested {
                return Ok(false);
            }
            if existing.generation >= requested.generation {
                return Err(HandshakeError::StaleGeneration);
            }
        }
        write_json(&path, &requested)?;
        Ok(true)
    }

    /// Sync-owned operation that sets or clears durable disabled intent.
    ///
    /// Clearing disabled state is explicit; activation publication never clears it.
    ///
    /// # Errors
    ///
    /// Returns an unsafe-identifier or filesystem error.
    pub fn sync_set_disabled(&self, plugin: &str, disabled: bool) -> Result<bool, HandshakeError> {
        let directory = self.sync_plugin_directory(plugin)?;
        fs::create_dir_all(&directory).map_err(HandshakeError::Io)?;
        update_marker(&directory.join(DISABLED_FILE), disabled)
    }

    /// Sync-owned operation that records an explicit removal policy.
    ///
    /// # Errors
    ///
    /// Returns an unsafe-identifier or filesystem error.
    pub fn sync_request_removal(
        &self,
        plugin: &str,
        mutable_data: MutableDataPolicy,
    ) -> Result<bool, HandshakeError> {
        let directory = self.sync_plugin_directory(plugin)?;
        fs::create_dir_all(&directory).map_err(HandshakeError::Io)?;
        let requested = RemovalIntent {
            schema_version: 1,
            mutable_data,
        };
        let path = directory.join(REMOVE_FILE);
        if read_json::<RemovalIntent>(&path)?.as_ref() == Some(&requested) {
            return Ok(false);
        }
        write_json(&path, &requested)?;
        Ok(true)
    }

    /// Agent-owned scan of durable intent and readiness.
    ///
    /// Signals and RPC notifications are unnecessary for correctness because a
    /// startup or periodic scan produces the same action.
    ///
    /// # Errors
    ///
    /// Rejects corrupt metadata and unsafe plugin identifiers.
    pub fn agent_scan(&self, plugin: &str) -> Result<HandshakeAction, HandshakeError> {
        let sync_directory = self.sync_plugin_directory(plugin)?;
        let agent_directory = self.agent_plugin_directory(plugin)?;
        let removal = read_json::<RemovalIntent>(&sync_directory.join(REMOVE_FILE))?;
        let completion = agent_directory.join(REMOVAL_COMPLETE_FILE);
        if marker_exists(&completion)? {
            if removal.is_some() {
                return Ok(HandshakeAction::Noop);
            }
            update_marker(&completion, false)?;
        }
        if let Some(removal) = removal {
            return Ok(HandshakeAction::Remove(removal.mutable_data));
        }
        if marker_exists(&sync_directory.join(DISABLED_FILE))? {
            return Ok(HandshakeAction::EnsureDisabled);
        }
        let transaction = read_transaction(&sync_directory, &agent_directory)?;
        let Some(intent) = transaction.intent else {
            return Ok(HandshakeAction::Noop);
        };
        match (transaction.ready, transaction.agent) {
            (Some(ready), Some(progress))
                if ready.release == intent.release
                    && ready.generation == intent.generation
                    && progress.generation == intent.generation
                    && progress.step >= AgentActivationStep::Published =>
            {
                Ok(HandshakeAction::Ready(ready))
            }
            (Some(ready), _) if ready.generation > intent.generation => {
                Err(HandshakeError::MixedGeneration)
            }
            _ => Ok(HandshakeAction::Activate(intent)),
        }
    }

    /// Agent-owned operation that records exact authenticated readiness.
    ///
    /// The release and generation must match current sync-owned intent. The sync
    /// side has no API that can clear this marker.
    ///
    /// # Errors
    ///
    /// Rejects missing/mismatched intent, disabled/removal state, or filesystem errors.
    pub fn agent_mark_ready(
        &self,
        plugin: &str,
        release: &ReleaseId,
        generation: Generation,
    ) -> Result<ReadyWrite, HandshakeError> {
        let sync_directory = self.sync_plugin_directory(plugin)?;
        let agent_directory = self.agent_plugin_directory(plugin)?;
        fs::create_dir_all(&agent_directory).map_err(HandshakeError::Io)?;
        if marker_exists(&sync_directory.join(DISABLED_FILE))?
            || marker_exists(&sync_directory.join(REMOVE_FILE))?
        {
            return Err(HandshakeError::Disabled);
        }
        let intent = read_json::<ActivationIntent>(&sync_directory.join(INTENT_FILE))?
            .ok_or(HandshakeError::MissingIntent)?;
        if intent.release != *release || intent.generation.generation() != generation {
            return Err(HandshakeError::IntentMismatch);
        }
        let progress = read_json::<ActivationProgress>(&agent_directory.join(PROGRESS_FILE))?
            .ok_or(HandshakeError::InvalidTransition)?;
        validate_schema(progress.schema_version)?;
        if progress.release != *release
            || progress.generation.generation() != generation
            || progress.step < AgentActivationStep::Ready
        {
            return Err(HandshakeError::InvalidTransition);
        }
        let ready = ReadyMarker {
            schema_version: 1,
            release: release.clone(),
            generation: DurableGeneration::from_generation(generation),
        };
        let path = agent_directory.join(READY_FILE);
        if read_json::<ReadyMarker>(&path)?.as_ref() == Some(&ready) {
            return Ok(ReadyWrite::Unchanged);
        }
        write_json(&path, &ready)?;
        Ok(ReadyWrite::Written)
    }

    /// Persists one monotonic runtime activation step.
    ///
    /// Repeating an already completed step is harmless. A newer durable step
    /// is never moved backwards, including when recovery repeats launch work.
    ///
    /// # Errors
    ///
    /// Rejects a step that does not match current durable intent, mixed
    /// generations, disabled or removing state, and filesystem failures.
    pub fn agent_record_activation_step(
        &self,
        plugin: &str,
        release: &ReleaseId,
        generation: Generation,
        step: AgentActivationStep,
    ) -> Result<bool, HandshakeError> {
        let sync_directory = self.sync_plugin_directory(plugin)?;
        let agent_directory = self.agent_plugin_directory(plugin)?;
        fs::create_dir_all(&agent_directory).map_err(HandshakeError::Io)?;
        if marker_exists(&sync_directory.join(DISABLED_FILE))?
            || marker_exists(&sync_directory.join(REMOVE_FILE))?
        {
            return Err(HandshakeError::Disabled);
        }
        let intent = read_json::<ActivationIntent>(&sync_directory.join(INTENT_FILE))?
            .ok_or(HandshakeError::MissingIntent)?;
        if intent.release != *release || intent.generation.generation() != generation {
            return Err(HandshakeError::IntentMismatch);
        }
        let path = agent_directory.join(PROGRESS_FILE);
        if let Some(existing) = read_json::<ActivationProgress>(&path)? {
            validate_schema(existing.schema_version)?;
            if existing.generation > intent.generation {
                return Err(HandshakeError::MixedGeneration);
            }
            if existing.generation == intent.generation {
                if existing.release != *release {
                    return Err(HandshakeError::IntentMismatch);
                }
                if existing.step >= step {
                    return Ok(false);
                }
                if agent_successor(existing.step) != Some(step) {
                    return Err(HandshakeError::InvalidTransition);
                }
            } else if step != AgentActivationStep::Launched {
                return Err(HandshakeError::InvalidTransition);
            }
        } else if step != AgentActivationStep::Launched {
            return Err(HandshakeError::InvalidTransition);
        }
        if step == AgentActivationStep::Published {
            let ready = read_json::<ReadyMarker>(&agent_directory.join(READY_FILE))?
                .ok_or(HandshakeError::InvalidTransition)?;
            validate_schema(ready.schema_version)?;
            if ready.release != *release || ready.generation.generation() != generation {
                return Err(HandshakeError::IntentMismatch);
            }
        }
        write_json(
            &path,
            &ActivationProgress {
                schema_version: 1,
                release: release.clone(),
                generation: DurableGeneration::from_generation(generation),
                step,
            },
        )?;
        Ok(true)
    }

    /// Reads durable runtime progress for recovery diagnostics.
    ///
    /// # Errors
    ///
    /// Rejects unsafe identifiers, unsupported schemas, and corrupt state.
    pub fn agent_activation_progress(
        &self,
        plugin: &str,
    ) -> Result<Option<ActivationProgress>, HandshakeError> {
        let directory = self.agent_plugin_directory(plugin)?;
        let progress = read_json::<ActivationProgress>(&directory.join(PROGRESS_FILE))?;
        if let Some(record) = &progress {
            validate_schema(record.schema_version)?;
        }
        Ok(progress)
    }

    /// Agent-owned completion of a removal after the process has exited.
    ///
    /// Immutable releases are never mutated here. Mutable state is preserved
    /// unless the operator explicitly selected [`MutableDataPolicy::Delete`].
    ///
    /// # Errors
    ///
    /// Returns an error for missing intent, unsafe state, or filesystem failure.
    pub fn agent_complete_removal(&self, plugin: &str) -> Result<(), HandshakeError> {
        let sync_plugin = self.sync_plugin_directory(plugin)?;
        let agent_directory = self.agent_plugin_directory(plugin)?;
        fs::create_dir_all(&agent_directory).map_err(HandshakeError::Io)?;
        let removal = read_json::<RemovalIntent>(&sync_plugin.join(REMOVE_FILE))?
            .ok_or(HandshakeError::MissingRemovalIntent)?;
        remove_if_file(&agent_directory.join(READY_FILE))?;
        remove_if_file(&agent_directory.join(PROGRESS_FILE))?;
        if removal.mutable_data == MutableDataPolicy::Delete {
            let mutable = agent_directory.join(MUTABLE_DIRECTORY);
            match fs::symlink_metadata(&mutable) {
                Ok(metadata) if metadata.file_type().is_dir() => {
                    fs::remove_dir_all(mutable).map_err(HandshakeError::Io)?;
                }
                Ok(_) => return Err(HandshakeError::UnsafeMutableState),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(HandshakeError::Io(error)),
            }
        }
        update_marker(&agent_directory.join(REMOVAL_COMPLETE_FILE), true)?;
        sync_directory(&agent_directory)
    }

    /// Synchronizer-owned finalization after the agent durably confirms process removal.
    pub fn sync_finalize_completed_removal(&self, plugin: &str) -> Result<bool, HandshakeError> {
        let sync_plugin = self.sync_plugin_directory(plugin)?;
        let agent_directory = self.agent_plugin_directory(plugin)?;
        if !marker_exists(&agent_directory.join(REMOVAL_COMPLETE_FILE))? {
            return Ok(false);
        }
        if !marker_exists(&sync_plugin.join(REMOVE_FILE))? {
            return Err(HandshakeError::MissingRemovalIntent);
        }
        fs::remove_dir_all(&sync_plugin).map_err(HandshakeError::Io)?;
        sync_directory(&self.sync_root)?;
        Ok(true)
    }

    /// Immutable release root, exposed read-only by API design.
    #[must_use]
    pub fn immutable_releases_root(&self) -> &Path {
        &self.immutable_releases_root
    }

    fn sync_plugin_directory(&self, plugin: &str) -> Result<PathBuf, HandshakeError> {
        plugin_directory_at(&self.sync_root, plugin)
    }

    fn agent_plugin_directory(&self, plugin: &str) -> Result<PathBuf, HandshakeError> {
        plugin_directory_at(&self.agent_root, plugin)
    }
}

fn plugin_directory_at(root: &Path, plugin: &str) -> Result<PathBuf, HandshakeError> {
    let bytes = plugin.as_bytes();
    let valid = (1..=63).contains(&bytes.len())
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-');
    if !valid {
        return Err(HandshakeError::InvalidPlugin);
    }
    let directory = root.join(plugin);
    match fs::symlink_metadata(&directory) {
        Ok(metadata) if metadata.file_type().is_dir() => {}
        Ok(_) => return Err(HandshakeError::UnsafePath),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(HandshakeError::Io(error)),
    }
    Ok(directory)
}

const fn agent_successor(step: AgentActivationStep) -> Option<AgentActivationStep> {
    match step {
        AgentActivationStep::Launched => Some(AgentActivationStep::Ready),
        AgentActivationStep::Ready => Some(AgentActivationStep::Published),
        AgentActivationStep::Published => Some(AgentActivationStep::Retired),
        AgentActivationStep::Retired => None,
    }
}

fn validate_schema(schema_version: u32) -> Result<(), HandshakeError> {
    if schema_version == 1 {
        Ok(())
    } else {
        Err(HandshakeError::UnsupportedSchema)
    }
}

fn roots_overlap(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

fn read_transaction(
    sync_directory: &Path,
    agent_directory: &Path,
) -> Result<ActivationTransaction, HandshakeError> {
    let preparation = read_json::<PreparationProgress>(&sync_directory.join(PREPARATION_FILE))?;
    let intent = read_json::<ActivationIntent>(&sync_directory.join(INTENT_FILE))?;
    let agent = read_json::<ActivationProgress>(&agent_directory.join(PROGRESS_FILE))?;
    let ready = read_json::<ReadyMarker>(&agent_directory.join(READY_FILE))?;
    for schema in [
        preparation.as_ref().map(|state| state.schema_version),
        intent.as_ref().map(|state| state.schema_version),
        agent.as_ref().map(|state| state.schema_version),
        ready.as_ref().map(|state| state.schema_version),
    ]
    .into_iter()
    .flatten()
    {
        validate_schema(schema)?;
    }
    if let Some(intent_state) = &intent {
        let preparation_state = preparation
            .as_ref()
            .ok_or(HandshakeError::IncompletePreparation)?;
        if preparation_state.generation < intent_state.generation {
            return Err(HandshakeError::MixedGeneration);
        }
        if preparation_state.generation == intent_state.generation
            && (preparation_state.release != intent_state.release
                || preparation_state.step != SyncPreparationStep::Staged)
        {
            return Err(HandshakeError::IncompletePreparation);
        }
        validate_agent_target(agent.as_ref(), intent_state)?;
        validate_ready_target(ready.as_ref(), intent_state)?;
        if agent.as_ref().is_some_and(|state| {
            state.generation == intent_state.generation
                && state.step >= AgentActivationStep::Published
        }) && !ready.as_ref().is_some_and(|state| {
            state.generation == intent_state.generation && state.release == intent_state.release
        }) {
            return Err(HandshakeError::InvalidTransition);
        }
    } else if agent.is_some() || ready.is_some() {
        return Err(HandshakeError::MixedGeneration);
    }
    Ok(ActivationTransaction {
        preparation,
        intent,
        agent,
        ready,
    })
}

fn validate_agent_target(
    agent: Option<&ActivationProgress>,
    intent: &ActivationIntent,
) -> Result<(), HandshakeError> {
    let Some(agent) = agent else {
        return Ok(());
    };
    if agent.generation > intent.generation {
        return Err(HandshakeError::MixedGeneration);
    }
    if agent.generation == intent.generation && agent.release != intent.release {
        return Err(HandshakeError::IntentMismatch);
    }
    Ok(())
}

fn validate_ready_target(
    ready: Option<&ReadyMarker>,
    intent: &ActivationIntent,
) -> Result<(), HandshakeError> {
    let Some(ready) = ready else {
        return Ok(());
    };
    if ready.generation > intent.generation {
        return Err(HandshakeError::MixedGeneration);
    }
    if ready.generation == intent.generation && ready.release != intent.release {
        return Err(HandshakeError::IntentMismatch);
    }
    Ok(())
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<(), HandshakeError> {
    let bytes = serde_json::to_vec(value).map_err(HandshakeError::Json)?;
    let parent = path.parent().ok_or(HandshakeError::UnsafePath)?;
    fs::create_dir_all(parent).map_err(HandshakeError::Io)?;
    let temporary = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        NEXT_TEMPORARY_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)
        .map_err(HandshakeError::Io)?;
    file.write_all(&bytes).map_err(HandshakeError::Io)?;
    file.sync_all().map_err(HandshakeError::Io)?;
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(HandshakeError::Io(error));
    }
    sync_directory(parent)
}

fn read_json<T>(path: &Path) -> Result<Option<T>, HandshakeError>
where
    T: for<'de> Deserialize<'de>,
{
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => fs::read(path)
            .map_err(HandshakeError::Io)
            .and_then(|bytes| {
                serde_json::from_slice(&bytes)
                    .map(Some)
                    .map_err(HandshakeError::Json)
            }),
        Ok(_) => Err(HandshakeError::UnsafePath),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(HandshakeError::Io(error)),
    }
}

fn update_marker(path: &Path, present: bool) -> Result<bool, HandshakeError> {
    if present {
        match OpenOptions::new().create_new(true).write(true).open(path) {
            Ok(file) => {
                file.sync_all().map_err(HandshakeError::Io)?;
                sync_directory(path.parent().ok_or(HandshakeError::UnsafePath)?)?;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                marker_exists(path).map(|_| false)
            }
            Err(error) => Err(HandshakeError::Io(error)),
        }
    } else {
        match fs::remove_file(path) {
            Ok(()) => {
                sync_directory(path.parent().ok_or(HandshakeError::UnsafePath)?)?;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(HandshakeError::Io(error)),
        }
    }
}

fn marker_exists(path: &Path) -> Result<bool, HandshakeError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(true),
        Ok(_) => Err(HandshakeError::UnsafePath),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(HandshakeError::Io(error)),
    }
}

fn remove_if_file(path: &Path) -> Result<(), HandshakeError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => {
            fs::remove_file(path).map_err(HandshakeError::Io)
        }
        Ok(_) => Err(HandshakeError::UnsafePath),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(HandshakeError::Io(error)),
    }
}

fn sync_directory(path: &Path) -> Result<(), HandshakeError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(HandshakeError::Io)
}

/// Durable handshake failure.
#[derive(Debug)]
pub enum HandshakeError {
    /// Plugin identifier cannot safely name a directory.
    InvalidPlugin,
    /// Mutable and immutable roots overlap.
    OverlappingRoots,
    /// Disabled intent prevents activation.
    Disabled,
    /// Proposed generation is not newer than durable intent.
    StaleGeneration,
    /// A participant attempted to skip or reorder an owned durable step.
    InvalidTransition,
    /// Activation intent was published before matching preparation completed.
    IncompletePreparation,
    /// Agent readiness is newer than sync intent, indicating mixed state.
    MixedGeneration,
    /// Agent cannot acknowledge readiness without durable intent.
    MissingIntent,
    /// Ready release or generation differs from durable intent.
    IntentMismatch,
    /// Removal completion requires explicit sync-owned intent.
    MissingRemovalIntent,
    /// Mutable state entry is not a real directory.
    UnsafeMutableState,
    /// Marker or metadata path is not a regular file.
    UnsafePath,
    /// Durable metadata is corrupt.
    Json(serde_json::Error),
    /// Durable metadata uses an unsupported schema.
    UnsupportedSchema,
    /// Filesystem operation failed.
    Io(io::Error),
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPlugin => "handshake plugin identifier is invalid",
            Self::OverlappingRoots => "mutable and immutable roots overlap",
            Self::Disabled => "disabled intent prevents activation",
            Self::StaleGeneration => "activation generation is stale",
            Self::InvalidTransition => "activation transaction step is invalid",
            Self::IncompletePreparation => "activation preparation is incomplete",
            Self::MixedGeneration => "handshake contains mixed generations",
            Self::MissingIntent => "activation intent is missing",
            Self::IntentMismatch => "readiness does not match activation intent",
            Self::MissingRemovalIntent => "removal intent is missing",
            Self::UnsafeMutableState => "mutable state entry is unsafe",
            Self::UnsafePath => "handshake metadata path is unsafe",
            Self::Json(_) => "handshake metadata is corrupt",
            Self::UnsupportedSchema => "handshake metadata schema is unsupported",
            Self::Io(_) => "handshake filesystem operation failed",
        })
    }
}

impl Error for HandshakeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(source) => Some(source),
            Self::Io(source) => Some(source),
            _ => None,
        }
    }
}
