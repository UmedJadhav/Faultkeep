//! Typed compatibility matrix and deterministic upgrade/recovery gates.

use std::{error::Error, fmt};

/// Semantic software version used by the compatibility matrix.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SoftwareVersion {
    /// Breaking version.
    pub major: u16,
    /// Additive version.
    pub minor: u16,
    /// Patch version.
    pub patch: u16,
}

/// Wire protocol offer with an explicit backwards-compatible minor floor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtocolOffer {
    /// Protocol major.
    pub major: u16,
    /// Highest supported minor.
    pub minor: u16,
    /// Oldest supported minor.
    pub minimum_minor: u16,
}

impl ProtocolOffer {
    /// Negotiates the greatest mutually supported minor revision.
    ///
    /// # Errors
    /// Major mismatch fails closed; disjoint minor ranges fail explicitly.
    pub fn negotiate(self, peer: Self) -> Result<NegotiatedProtocol, CompatibilityError> {
        if self.major != peer.major {
            return Err(CompatibilityError::MajorMismatch {
                local: self.major,
                peer: peer.major,
            });
        }
        let selected = self.minor.min(peer.minor);
        let floor = self.minimum_minor.max(peer.minimum_minor);
        if selected < floor {
            return Err(CompatibilityError::MinorIncompatible {
                selected,
                required: floor,
            });
        }
        Ok(NegotiatedProtocol {
            major: self.major,
            minor: selected,
        })
    }
}

/// Mutually selected protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NegotiatedProtocol {
    /// Protocol major.
    pub major: u16,
    /// Protocol minor.
    pub minor: u16,
}

/// Versioned persisted or wire fixture used by N-1 conformance tests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VersionedFixture {
    /// Surface represented by the fixture.
    pub surface: Surface,
    /// Fixture protocol/schema offer.
    pub offer: ProtocolOffer,
}

/// Validates a fixture with the same explicit major/minor rule as live peers.
///
/// # Errors
/// Returns the corresponding protocol incompatibility.
pub fn validate_fixture(
    reader: ProtocolOffer,
    fixture: VersionedFixture,
) -> Result<NegotiatedProtocol, CompatibilityError> {
    reader.negotiate(fixture.offer)
}

/// Versioned integration surface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Surface {
    /// Agent with plugin SDK.
    AgentPlugin,
    /// Declarative manifest fixture.
    Manifest,
    /// Local process protocol.
    ProcessProtocol,
    /// Controller API with client.
    ControllerApi,
    /// Controller with worker node.
    ControllerNode,
    /// Endpoint watch consumed by router.
    RouterWatch,
    /// Artifact reference.
    ArtifactReference,
    /// Configuration reference.
    ConfigurationReference,
    /// Secret provider reference.
    SecretReference,
    /// Function invocation protocol.
    FunctionProtocol,
    /// Durable queued invocation schema.
    InvocationSchema,
}

/// Immutable external reference envelope kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferenceKind {
    /// Artifact digest and location.
    Artifact,
    /// Content-addressed public configuration.
    Configuration,
    /// Provider name and immutable secret version selector.
    Secret,
}

/// Versioned digest-bound external reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReferenceEnvelope {
    /// Reference kind.
    pub kind: ReferenceKind,
    /// Additive schema revision.
    pub schema_minor: u16,
    /// Non-empty immutable digest.
    pub digest: [u8; 32],
    /// Provider version selector where applicable.
    pub version_selector: String,
}

/// Validates current and N-1 references with an explicit minor support floor.
///
/// # Errors
/// Rejects out-of-range schemas, zero digests, or absent version selectors.
pub fn validate_reference(
    reference: &ReferenceEnvelope,
    current_minor: u16,
    minimum_minor: u16,
) -> Result<(), CompatibilityError> {
    if reference.schema_minor < minimum_minor
        || reference.schema_minor > current_minor
        || reference.digest == [0; 32]
        || reference.version_selector.is_empty()
    {
        return Err(CompatibilityError::InvalidReference);
    }
    Ok(())
}

/// One executable row in the compatibility matrix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompatibilityRow {
    /// Integration surface.
    pub surface: Surface,
    /// Local/current side.
    pub current: SoftwareVersion,
    /// Previous stable peer.
    pub previous: SoftwareVersion,
    /// Whether current must accept previous.
    pub current_accepts_previous: bool,
    /// Whether previous must accept current.
    pub previous_accepts_current: bool,
}

/// Compatibility matrix kept as typed release data.
#[must_use]
pub fn compatibility_matrix() -> [CompatibilityRow; 11] {
    let current = SoftwareVersion {
        major: 1,
        minor: 2,
        patch: 0,
    };
    let previous = SoftwareVersion {
        major: 1,
        minor: 1,
        patch: 9,
    };
    [
        row(Surface::AgentPlugin, current, previous, true, true),
        row(Surface::Manifest, current, previous, true, false),
        row(Surface::ProcessProtocol, current, previous, true, true),
        row(Surface::ControllerApi, current, previous, true, true),
        row(Surface::ControllerNode, current, previous, true, true),
        row(Surface::RouterWatch, current, previous, true, true),
        row(Surface::ArtifactReference, current, previous, true, true),
        row(
            Surface::ConfigurationReference,
            current,
            previous,
            true,
            true,
        ),
        row(Surface::SecretReference, current, previous, true, true),
        row(Surface::FunctionProtocol, current, previous, true, true),
        row(Surface::InvocationSchema, current, previous, true, false),
    ]
}
const fn row(
    surface: Surface,
    current: SoftwareVersion,
    previous: SoftwareVersion,
    current_accepts_previous: bool,
    previous_accepts_current: bool,
) -> CompatibilityRow {
    CompatibilityRow {
        surface,
        current,
        previous,
        current_accepts_previous,
        previous_accepts_current,
    }
}

/// Desired plugin disposition during agent reconciliation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PluginDisposition {
    /// Plugin should run.
    Enabled,
    /// Plugin should remain stopped but installed.
    Disabled,
    /// Plugin should be absent.
    Removed,
    /// Plugin is being replaced.
    Updating,
}

/// Durable system image used by upgrade and recovery tests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryImage {
    /// Agent binary version.
    pub agent: SoftwareVersion,
    /// Controller version.
    pub controller: SoftwareVersion,
    /// Node protocol offer.
    pub node_protocol: ProtocolOffer,
    /// Database schema version.
    pub database_schema: u16,
    /// Queue schema version.
    pub invocation_schema: u16,
    /// Active plugin release.
    pub plugin_revision: u16,
    /// Plugin process is running.
    pub plugin_running: bool,
    /// Desired disposition.
    pub disposition: PluginDisposition,
    /// Durable metadata validity.
    pub metadata_valid: bool,
    /// Last-known-good metadata revision.
    pub last_known_good_revision: u16,
    /// Endpoint watch revision.
    pub endpoint_watch_revision: u64,
    /// Router applied revision.
    pub router_revision: u64,
    /// Host boot identity.
    pub boot_epoch: u64,
}

impl Default for RecoveryImage {
    fn default() -> Self {
        Self {
            agent: SoftwareVersion {
                major: 1,
                minor: 1,
                patch: 9,
            },
            controller: SoftwareVersion {
                major: 1,
                minor: 1,
                patch: 9,
            },
            node_protocol: ProtocolOffer {
                major: 1,
                minor: 1,
                minimum_minor: 0,
            },
            database_schema: 1,
            invocation_schema: 1,
            plugin_revision: 1,
            plugin_running: true,
            disposition: PluginDisposition::Enabled,
            metadata_valid: true,
            last_known_good_revision: 1,
            endpoint_watch_revision: 10,
            router_revision: 10,
            boot_epoch: 1,
        }
    }
}

impl RecoveryImage {
    /// Upgrades the agent while reconciling its already-running plugin.
    ///
    /// # Errors
    /// Rejects a breaking agent major change.
    pub fn upgrade_agent(&mut self, target: SoftwareVersion) -> Result<(), CompatibilityError> {
        if target.major != self.agent.major {
            return Err(CompatibilityError::BreakingDowngrade);
        }
        self.agent = target;
        self.plugin_running = self.disposition == PluginDisposition::Enabled;
        Ok(())
    }
    /// Updates a plugin and preserves enough state for rollback.
    #[must_use]
    pub fn update_plugin(&mut self, target: u16) -> u16 {
        let prior = self.plugin_revision;
        self.disposition = PluginDisposition::Updating;
        self.plugin_revision = target;
        self.plugin_running = true;
        self.disposition = PluginDisposition::Enabled;
        prior
    }
    /// Rolls back to a prior plugin revision.
    pub fn rollback_plugin(&mut self, prior: u16) {
        self.plugin_revision = prior;
        self.plugin_running = true;
        self.disposition = PluginDisposition::Enabled;
    }
    /// Rejects an agent downgrade that cannot read durable schemas.
    ///
    /// # Errors
    /// Returns a typed incompatibility rather than editing state.
    pub fn downgrade_agent(
        &mut self,
        target: SoftwareVersion,
        maximum_schema: u16,
    ) -> Result<(), CompatibilityError> {
        if target.major != self.agent.major || self.database_schema > maximum_schema {
            return Err(CompatibilityError::BreakingDowngrade);
        }
        self.agent = target;
        Ok(())
    }
    /// Simulates host reboot or abrupt agent death and reconstructs desired state.
    pub fn restart_host(&mut self) {
        self.boot_epoch = self.boot_epoch.saturating_add(1);
        self.plugin_running = self.disposition == PluginDisposition::Enabled;
    }
    /// Recovers corrupt/partial metadata from last-known-good state.
    ///
    /// # Errors
    /// Rejects absence of a usable last-known-good revision.
    pub fn recover_metadata(&mut self) -> Result<(), CompatibilityError> {
        if self.metadata_valid {
            return Ok(());
        }
        if self.last_known_good_revision == 0 {
            return Err(CompatibilityError::NoLastKnownGood);
        }
        self.plugin_revision = self.last_known_good_revision;
        self.metadata_valid = true;
        Ok(())
    }
    /// Applies remove/disable/update intent without resurrection.
    pub fn reconcile_disposition(&mut self, desired: PluginDisposition, new_revision: Option<u16>) {
        self.disposition = desired;
        match desired {
            PluginDisposition::Enabled => self.plugin_running = true,
            PluginDisposition::Disabled | PluginDisposition::Removed => self.plugin_running = false,
            PluginDisposition::Updating => {
                if let Some(revision) = new_revision {
                    self.plugin_revision = revision;
                }
                self.disposition = PluginDisposition::Enabled;
                self.plugin_running = true;
            }
        }
    }
    /// Relists endpoints after a controller upgrade invalidates a watch cursor.
    pub fn router_relist(&mut self) {
        self.router_revision = self.endpoint_watch_revision;
    }
}

/// Executable upgrade/rollback step sequence requiring no internal-state edits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpgradeStep {
    /// Capture a restorable schema/controller backup.
    Backup,
    /// Upgrade one controller while retaining quorum.
    UpgradeController(u8),
    /// Upgrade node agents while preserving running workloads.
    UpgradeAgents,
    /// Verify protocol, schema, and workload health.
    Verify,
}

/// Typed upgrade runbook executed by operator tooling.
pub struct UpgradeRunbook;
impl UpgradeRunbook {
    /// Returns the stable one-at-a-time execution plan.
    #[must_use]
    pub fn plan() -> [UpgradeStep; 6] {
        [
            UpgradeStep::Backup,
            UpgradeStep::UpgradeController(0),
            UpgradeStep::UpgradeController(1),
            UpgradeStep::UpgradeController(2),
            UpgradeStep::UpgradeAgents,
            UpgradeStep::Verify,
        ]
    }

    /// Executes the supported upgrade transaction and preserves running plugins.
    ///
    /// # Errors
    /// Rejects breaking targets before mutating the image.
    pub fn execute(
        image: &mut RecoveryImage,
        target: SoftwareVersion,
    ) -> Result<RecoveryImage, CompatibilityError> {
        if target.major != image.controller.major || target.major != image.agent.major {
            return Err(CompatibilityError::BreakingDowngrade);
        }
        let backup = image.clone();
        for step in Self::plan() {
            match step {
                UpgradeStep::Backup | UpgradeStep::Verify => {}
                UpgradeStep::UpgradeController(_) => image.controller = target,
                UpgradeStep::UpgradeAgents => image.upgrade_agent(target)?,
            }
        }
        Ok(backup)
    }

    /// Rolls back using the exact captured pre-upgrade image.
    pub fn rollback(image: &mut RecoveryImage, backup: RecoveryImage) {
        *image = backup;
    }
}

/// Supported database migrations and backup/rollback behavior.
pub struct MigrationCatalog;
impl MigrationCatalog {
    /// Applies every sequential supported migration.
    ///
    /// # Errors
    /// Rejects non-sequential or unsupported schema transitions.
    pub fn migrate(image: &mut RecoveryImage, target: u16) -> Result<(), CompatibilityError> {
        if target < image.database_schema || target > 3 {
            return Err(CompatibilityError::UnsupportedSchema);
        }
        while image.database_schema < target {
            image.database_schema = image
                .database_schema
                .checked_add(1)
                .ok_or(CompatibilityError::UnsupportedSchema)?;
        }
        Ok(())
    }
    /// Restores a backup schema and controller version after a failed upgrade.
    ///
    /// # Errors
    /// Rejects backups outside the supported schema range.
    pub fn restore(
        image: &mut RecoveryImage,
        backup_schema: u16,
        controller: SoftwareVersion,
    ) -> Result<(), CompatibilityError> {
        if !(1..=3).contains(&backup_schema) {
            return Err(CompatibilityError::UnsupportedSchema);
        }
        image.database_schema = backup_schema;
        image.controller = controller;
        Ok(())
    }
    /// Migrates the durable invocation queue without changing terminal outcomes.
    ///
    /// # Errors
    /// Rejects unsupported or backwards transitions.
    pub fn migrate_invocations(
        image: &mut RecoveryImage,
        target: u16,
    ) -> Result<(), CompatibilityError> {
        if target < image.invocation_schema || target > 2 {
            return Err(CompatibilityError::UnsupportedSchema);
        }
        image.invocation_schema = target;
        Ok(())
    }
}

/// Durable function queue state used to verify migration and dead-letter replay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvocationQueueState {
    /// Queue schema revision.
    pub schema: u16,
    /// Durable pending invocation identities.
    pub queued: Vec<u64>,
    /// Terminal invocation identities.
    pub terminal: Vec<u64>,
    /// Dead-letter invocation identities available for authorized replay.
    pub dead_letters: Vec<u64>,
}

impl InvocationQueueState {
    /// Migrates the queue without dropping or duplicating identities.
    ///
    /// # Errors
    /// Rejects unsupported backwards or future transitions and duplicate IDs.
    pub fn migrate(&mut self, target: u16) -> Result<(), CompatibilityError> {
        if target < self.schema || target > 2 {
            return Err(CompatibilityError::UnsupportedSchema);
        }
        let mut ids = std::collections::BTreeSet::new();
        if self
            .queued
            .iter()
            .chain(&self.terminal)
            .chain(&self.dead_letters)
            .any(|id| !ids.insert(*id))
        {
            return Err(CompatibilityError::DuplicateInvocation);
        }
        self.schema = target;
        Ok(())
    }

    /// Replays one dead-letter with the same stable invocation identity.
    ///
    /// # Errors
    /// Rejects an unknown dead-letter identity.
    pub fn replay(&mut self, invocation: u64) -> Result<(), CompatibilityError> {
        let Some(index) = self.dead_letters.iter().position(|id| *id == invocation) else {
            return Err(CompatibilityError::UnknownDeadLetter);
        };
        self.dead_letters.remove(index);
        self.queued.push(invocation);
        Ok(())
    }
}

/// Compatibility or recovery rejection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompatibilityError {
    /// Protocol majors differ.
    MajorMismatch {
        /// Local major.
        local: u16,
        /// Peer major.
        peer: u16,
    },
    /// Compatible minor ranges do not intersect.
    MinorIncompatible {
        /// Greatest common minor.
        selected: u16,
        /// Required floor.
        required: u16,
    },
    /// State or schema makes downgrade unsafe.
    BreakingDowngrade,
    /// Schema transition is unsupported.
    UnsupportedSchema,
    /// Corrupt metadata has no usable fallback.
    NoLastKnownGood,
    /// External immutable reference is incompatible or malformed.
    InvalidReference,
    /// Invocation identity appears in more than one durable state.
    DuplicateInvocation,
    /// Requested dead-letter identity does not exist.
    UnknownDeadLetter,
}

impl fmt::Display for CompatibilityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MajorMismatch { local, peer } => write!(
                formatter,
                "protocol major mismatch: local {local}, peer {peer}"
            ),
            Self::MinorIncompatible { selected, required } => write!(
                formatter,
                "protocol minor {selected} is below required {required}"
            ),
            Self::BreakingDowngrade => {
                formatter.write_str("downgrade is incompatible with durable state")
            }
            Self::UnsupportedSchema => formatter.write_str("unsupported schema transition"),
            Self::NoLastKnownGood => formatter.write_str("no last-known-good metadata available"),
            Self::InvalidReference => formatter.write_str("invalid versioned external reference"),
            Self::DuplicateInvocation => {
                formatter.write_str("duplicate durable invocation identity")
            }
            Self::UnknownDeadLetter => formatter.write_str("unknown dead-letter invocation"),
        }
    }
}
impl Error for CompatibilityError {}
