//! Crash-recoverable release activation with readiness commit and verified rollback.

use crate::{admission::Generation, artifact_store::ReleaseId};
use serde::{Deserialize, Serialize};
use std::{
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

/// Durable activation step completed before a crash can be injected.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum ActivationStep {
    /// Artifact bytes were fetched into private staging.
    Fetched,
    /// Digest and signature policy passed.
    Verified,
    /// Archive was unpacked privately.
    Unpacked,
    /// Manifest and executable passed validation.
    Validated,
    /// Staging file and directory metadata became durable.
    Synced,
    /// Immutable release became visible.
    Published,
    /// Previous known-good release was recorded durably.
    PreviousRecorded,
    /// Agent received the generation-fenced activation intent.
    GenerationRequested,
    /// Target generation passed authenticated readiness.
    ReadinessObserved,
    /// Current metadata committed the target release.
    Committed,
    /// Prior release entered retention rather than immediate deletion.
    RetirementScheduled,
    /// Target readiness failed and rollback was requested.
    RollbackRequested,
    /// Previous release passed readiness after rollback.
    RollbackReady,
}

/// Persisted transaction state used for deterministic recovery.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationRecord {
    /// Schema version for forward-compatible recovery.
    pub schema_version: u32,
    /// Plugin identifier.
    pub plugin: String,
    /// Target immutable release.
    pub target: ReleaseId,
    /// Previous known-good release, retained throughout the transaction.
    pub previous: Option<ReleaseId>,
    /// Generation expected for the target activation.
    pub next_generation: GenerationValue,
    /// Last durably completed step.
    pub step: ActivationStep,
}

/// Serializable non-zero generation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct GenerationValue(u64);

impl GenerationValue {
    /// Creates a serializable generation from the shared validated type.
    #[must_use]
    pub const fn from_generation(generation: Generation) -> Self {
        Self(generation.get())
    }

    /// Returns the shared generation type.
    #[must_use]
    pub fn generation(self) -> Generation {
        Generation::new(self.0).expect("validated generation remains non-zero")
    }
}

impl TryFrom<u64> for GenerationValue {
    type Error = String;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Generation::new(value)
            .map(Self::from_generation)
            .ok_or_else(|| "activation generation must be non-zero".to_owned())
    }
}

impl From<GenerationValue> for u64 {
    fn from(value: GenerationValue) -> Self {
        value.0
    }
}

/// Idempotent operations supplied by download, archive, and agent integrations.
pub trait ActivationBackend {
    /// Fetches target bytes to private staging.
    fn fetch(&mut self, plugin: &str, target: &ReleaseId) -> Result<(), ActivationError>;
    /// Verifies digest and signature policy.
    fn verify(&mut self, plugin: &str, target: &ReleaseId) -> Result<(), ActivationError>;
    /// Unpacks the archive privately.
    fn unpack(&mut self, plugin: &str, target: &ReleaseId) -> Result<(), ActivationError>;
    /// Validates manifest and executable.
    fn validate(&mut self, plugin: &str, target: &ReleaseId) -> Result<(), ActivationError>;
    /// Makes staging content durable.
    fn sync_staging(&mut self, plugin: &str, target: &ReleaseId) -> Result<(), ActivationError>;
    /// Atomically publishes immutable release content.
    fn publish(&mut self, plugin: &str, target: &ReleaseId) -> Result<(), ActivationError>;
    /// Reads the current committed release.
    fn current(&mut self, plugin: &str) -> Result<Option<ReleaseId>, ActivationError>;
    /// Durably records the previous known-good release.
    fn record_previous(
        &mut self,
        plugin: &str,
        previous: Option<&ReleaseId>,
    ) -> Result<(), ActivationError>;
    /// Requests activation of an exact release and generation.
    fn request_generation(
        &mut self,
        plugin: &str,
        release: &ReleaseId,
        generation: Generation,
    ) -> Result<(), ActivationError>;
    /// Returns whether an exact release and generation is authenticated and ready.
    fn is_ready(
        &mut self,
        plugin: &str,
        release: &ReleaseId,
        generation: Generation,
    ) -> Result<bool, ActivationError>;
    /// Atomically commits current release metadata.
    fn commit_current(&mut self, plugin: &str, release: &ReleaseId) -> Result<(), ActivationError>;
    /// Schedules old content for retention-aware retirement.
    fn schedule_retirement(
        &mut self,
        plugin: &str,
        release: &ReleaseId,
    ) -> Result<(), ActivationError>;
}

/// Observer used for exhaustive crash injection after durable steps.
pub trait ActivationObserver {
    /// Observes a durably completed step.
    fn completed(&mut self, record: &ActivationRecord) -> Result<(), ActivationError>;
}

/// Observer that never interrupts a transaction.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopActivationObserver;

impl ActivationObserver for NoopActivationObserver {
    fn completed(&mut self, _record: &ActivationRecord) -> Result<(), ActivationError> {
        Ok(())
    }
}

/// Final transaction outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ActivationOutcome {
    /// Target release became ready and committed.
    Committed {
        /// Newly committed release.
        release: ReleaseId,
    },
    /// Target failed readiness and the previous release became ready again.
    RolledBack {
        /// Restored last-known-good release.
        release: ReleaseId,
    },
    /// Initial installation failed readiness and no release was committed.
    InitialReadinessFailed,
}

/// Recovery action associated with every persisted state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryAction {
    /// Resume staging or publication from the next idempotent operation.
    ResumePreparation,
    /// Reissue the generation-fenced activation request.
    ResumeActivation,
    /// Recheck target readiness before committing.
    RecheckTargetReadiness,
    /// Finish retention scheduling.
    FinishCommit,
    /// Reissue rollback and require previous readiness.
    ResumeRollback,
    /// Finish a proven rollback.
    FinishRollback,
}

impl ActivationRecord {
    /// Returns the normative recovery action for the persisted state.
    #[must_use]
    pub const fn recovery_action(&self) -> RecoveryAction {
        match self.step {
            ActivationStep::Fetched
            | ActivationStep::Verified
            | ActivationStep::Unpacked
            | ActivationStep::Validated
            | ActivationStep::Synced
            | ActivationStep::Published => RecoveryAction::ResumePreparation,
            ActivationStep::PreviousRecorded | ActivationStep::GenerationRequested => {
                RecoveryAction::ResumeActivation
            }
            ActivationStep::ReadinessObserved => RecoveryAction::RecheckTargetReadiness,
            ActivationStep::Committed | ActivationStep::RetirementScheduled => {
                RecoveryAction::FinishCommit
            }
            ActivationStep::RollbackRequested => RecoveryAction::ResumeRollback,
            ActivationStep::RollbackReady => RecoveryAction::FinishRollback,
        }
    }
}

/// Transaction owner backed by one durable journal per plugin.
#[derive(Debug)]
pub struct ActivationEngine<B, O = NoopActivationObserver> {
    journal_root: PathBuf,
    backend: B,
    observer: O,
}

impl<B> ActivationEngine<B, NoopActivationObserver>
where
    B: ActivationBackend,
{
    /// Creates an activation engine without fault injection.
    #[must_use]
    pub fn new(journal_root: impl Into<PathBuf>, backend: B) -> Self {
        Self {
            journal_root: journal_root.into(),
            backend,
            observer: NoopActivationObserver,
        }
    }
}

impl<B, O> ActivationEngine<B, O>
where
    B: ActivationBackend,
    O: ActivationObserver,
{
    /// Creates an activation engine with a durable-step observer.
    #[must_use]
    pub fn with_observer(journal_root: impl Into<PathBuf>, backend: B, observer: O) -> Self {
        Self {
            journal_root: journal_root.into(),
            backend,
            observer,
        }
    }

    /// Starts or resumes activation of an immutable release.
    ///
    /// # Errors
    ///
    /// Returns an integration, readiness, journal, or crash-injection error.
    pub fn activate(
        &mut self,
        plugin: &str,
        target: ReleaseId,
        next_generation: Generation,
    ) -> Result<ActivationOutcome, ActivationError> {
        fs::create_dir_all(&self.journal_root).map_err(ActivationError::Io)?;
        let path = self.journal_path(plugin)?;
        let record = match read_record(&path)? {
            Some(record)
                if record.target == target
                    && record.next_generation.generation() == next_generation =>
            {
                record
            }
            Some(_) => return Err(ActivationError::TransactionConflict),
            None => {
                let previous = self.backend.current(plugin)?;
                self.backend.fetch(plugin, &target)?;
                let record = ActivationRecord {
                    schema_version: 1,
                    plugin: plugin.to_owned(),
                    target,
                    previous,
                    next_generation: GenerationValue::from_generation(next_generation),
                    step: ActivationStep::Fetched,
                };
                self.persist(&path, record)?
            }
        };
        self.resume(path, record)
    }

    /// Recovers an incomplete transaction from durable state.
    ///
    /// # Errors
    ///
    /// Returns a corrupt-journal, integration, readiness, or filesystem error.
    pub fn recover(&mut self, plugin: &str) -> Result<Option<ActivationOutcome>, ActivationError> {
        let path = self.journal_path(plugin)?;
        read_record(&path)?
            .map(|record| self.resume(path, record))
            .transpose()
    }

    /// Returns the owned backend.
    #[must_use]
    pub fn into_backend(self) -> B {
        self.backend
    }

    fn resume(
        &mut self,
        path: PathBuf,
        mut record: ActivationRecord,
    ) -> Result<ActivationOutcome, ActivationError> {
        let generation = record.next_generation.generation();
        if record.step < ActivationStep::Verified {
            self.backend.verify(&record.plugin, &record.target)?;
            record = self.advance(&path, record, ActivationStep::Verified)?;
        }
        if record.step < ActivationStep::Unpacked {
            self.backend.unpack(&record.plugin, &record.target)?;
            record = self.advance(&path, record, ActivationStep::Unpacked)?;
        }
        if record.step < ActivationStep::Validated {
            self.backend.validate(&record.plugin, &record.target)?;
            record = self.advance(&path, record, ActivationStep::Validated)?;
        }
        if record.step < ActivationStep::Synced {
            self.backend.sync_staging(&record.plugin, &record.target)?;
            record = self.advance(&path, record, ActivationStep::Synced)?;
        }
        if record.step < ActivationStep::Published {
            self.backend.publish(&record.plugin, &record.target)?;
            record = self.advance(&path, record, ActivationStep::Published)?;
        }
        if record.step < ActivationStep::PreviousRecorded {
            self.backend
                .record_previous(&record.plugin, record.previous.as_ref())?;
            record = self.advance(&path, record, ActivationStep::PreviousRecorded)?;
        }
        if record.step == ActivationStep::RollbackRequested
            || record.step == ActivationStep::RollbackReady
        {
            return self.resume_rollback(path, record);
        }
        if record.step < ActivationStep::GenerationRequested {
            self.backend
                .request_generation(&record.plugin, &record.target, generation)?;
            record = self.advance(&path, record, ActivationStep::GenerationRequested)?;
        }
        if record.step == ActivationStep::GenerationRequested {
            if !self
                .backend
                .is_ready(&record.plugin, &record.target, generation)?
            {
                return self.begin_rollback(path, record);
            }
            record = self.advance(&path, record, ActivationStep::ReadinessObserved)?;
        }
        if record.step == ActivationStep::ReadinessObserved {
            self.backend
                .commit_current(&record.plugin, &record.target)?;
            record = self.advance(&path, record, ActivationStep::Committed)?;
        }
        if record.step == ActivationStep::Committed {
            if let Some(previous) = &record.previous {
                self.backend.schedule_retirement(&record.plugin, previous)?;
            }
            record = self.advance(&path, record, ActivationStep::RetirementScheduled)?;
        }
        let outcome = ActivationOutcome::Committed {
            release: record.target,
        };
        remove_journal(&path)?;
        Ok(outcome)
    }

    fn begin_rollback(
        &mut self,
        path: PathBuf,
        record: ActivationRecord,
    ) -> Result<ActivationOutcome, ActivationError> {
        let Some(previous) = record.previous.clone() else {
            remove_journal(&path)?;
            return Ok(ActivationOutcome::InitialReadinessFailed);
        };
        let rollback_generation = next_generation(record.next_generation.generation())?;
        self.backend
            .request_generation(&record.plugin, &previous, rollback_generation)?;
        let record = self.advance(&path, record, ActivationStep::RollbackRequested)?;
        self.resume_rollback(path, record)
    }

    fn resume_rollback(
        &mut self,
        path: PathBuf,
        mut record: ActivationRecord,
    ) -> Result<ActivationOutcome, ActivationError> {
        let previous = record
            .previous
            .clone()
            .ok_or(ActivationError::CorruptJournal)?;
        let rollback_generation = next_generation(record.next_generation.generation())?;
        if record.step == ActivationStep::RollbackRequested {
            self.backend
                .request_generation(&record.plugin, &previous, rollback_generation)?;
            if !self
                .backend
                .is_ready(&record.plugin, &previous, rollback_generation)?
            {
                return Err(ActivationError::RollbackNotReady);
            }
            record = self.advance(&path, record, ActivationStep::RollbackReady)?;
        }
        self.backend.commit_current(&record.plugin, &previous)?;
        remove_journal(&path)?;
        Ok(ActivationOutcome::RolledBack { release: previous })
    }

    fn advance(
        &mut self,
        path: &Path,
        mut record: ActivationRecord,
        step: ActivationStep,
    ) -> Result<ActivationRecord, ActivationError> {
        record.step = step;
        self.persist(path, record)
    }

    fn persist(
        &mut self,
        path: &Path,
        record: ActivationRecord,
    ) -> Result<ActivationRecord, ActivationError> {
        write_record(path, &record)?;
        self.observer.completed(&record)?;
        Ok(record)
    }

    fn journal_path(&self, plugin: &str) -> Result<PathBuf, ActivationError> {
        if plugin.is_empty()
            || plugin.len() > 63
            || !plugin
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(ActivationError::InvalidPlugin);
        }
        Ok(self.journal_root.join(format!("{plugin}.activation")))
    }
}

fn next_generation(generation: Generation) -> Result<Generation, ActivationError> {
    generation
        .get()
        .checked_add(1)
        .and_then(Generation::new)
        .ok_or(ActivationError::GenerationExhausted)
}

fn write_record(path: &Path, record: &ActivationRecord) -> Result<(), ActivationError> {
    let bytes = serde_json::to_vec(record).map_err(ActivationError::Json)?;
    let parent = path.parent().ok_or(ActivationError::CorruptJournal)?;
    fs::create_dir_all(parent).map_err(ActivationError::Io)?;
    let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&temporary)
        .map_err(ActivationError::Io)?;
    file.write_all(&bytes).map_err(ActivationError::Io)?;
    file.sync_all().map_err(ActivationError::Io)?;
    fs::rename(&temporary, path).map_err(ActivationError::Io)?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(ActivationError::Io)
}

fn read_record(path: &Path) -> Result<Option<ActivationRecord>, ActivationError> {
    match fs::read(path) {
        Ok(bytes) => {
            let record: ActivationRecord =
                serde_json::from_slice(&bytes).map_err(ActivationError::Json)?;
            if record.schema_version != 1 || record.plugin.is_empty() {
                return Err(ActivationError::CorruptJournal);
            }
            Ok(Some(record))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(ActivationError::Io(error)),
    }
}

fn remove_journal(path: &Path) -> Result<(), ActivationError> {
    match fs::remove_file(path) {
        Ok(()) => {
            let parent = path.parent().ok_or(ActivationError::CorruptJournal)?;
            File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(ActivationError::Io)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ActivationError::Io(error)),
    }
}

/// Activation transaction failure.
#[derive(Debug)]
pub enum ActivationError {
    /// Plugin identifier is unsafe for a journal path.
    InvalidPlugin,
    /// A different target already owns the plugin transaction.
    TransactionConflict,
    /// Persisted state violates the supported schema or invariants.
    CorruptJournal,
    /// No later non-zero generation can be represented.
    GenerationExhausted,
    /// Target readiness failed and previous release did not become ready.
    RollbackNotReady,
    /// Artifact or agent integration failed.
    Backend(String),
    /// Journal serialization failed.
    Json(serde_json::Error),
    /// Journal filesystem operation failed.
    Io(io::Error),
    /// Test or audit observer simulated a crash after a durable step.
    Interrupted(ActivationStep),
}

impl fmt::Display for ActivationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPlugin => "activation plugin identifier is invalid",
            Self::TransactionConflict => "another activation target is already in progress",
            Self::CorruptJournal => "activation journal is corrupt",
            Self::GenerationExhausted => "activation generation is exhausted",
            Self::RollbackNotReady => "previous release did not become ready during rollback",
            Self::Backend(_) => "activation backend operation failed",
            Self::Json(_) => "activation journal serialization failed",
            Self::Io(_) => "activation journal filesystem operation failed",
            Self::Interrupted(_) => "activation was interrupted after a durable step",
        })
    }
}

impl Error for ActivationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(source) => Some(source),
            Self::Io(source) => Some(source),
            _ => None,
        }
    }
}
