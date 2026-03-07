//! Composed shutdown ordering and executable failure contracts.

use std::{error::Error, fmt, time::Instant};

/// Ordered host shutdown boundary.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub enum ShutdownBoundary {
    /// External work is still admitted.
    Serving,
    /// External admission has stopped.
    ExternalAdmissionStopped,
    /// Proxy work is completed, cancelled, or expired.
    ProxyRequestsStopped,
    /// Plugins have received their drain request.
    PluginsDraining,
    /// Plugin actor topologies have stopped.
    ActorTopologiesStopped,
    /// Plugin I/O is cancelled or drained.
    PluginIoDrained,
    /// Plugin IPC is closed and cooperative processes have exited.
    PluginIpcClosed,
    /// Remaining process scopes were terminated and reaped.
    StragglersTerminated,
    /// Local listener and telemetry exporters are closed.
    ListenerAndTelemetryClosed,
    /// Host service shutdown is complete.
    Complete,
}

/// Enforces the composed shutdown contract against one absolute deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShutdownCoordinator {
    boundary: ShutdownBoundary,
    deadline: Instant,
}

impl ShutdownCoordinator {
    /// Starts an ordered shutdown coordinator.
    #[must_use]
    pub const fn new(deadline: Instant) -> Self {
        Self {
            boundary: ShutdownBoundary::Serving,
            deadline,
        }
    }

    /// Advances exactly one cooperative shutdown boundary.
    ///
    /// # Errors
    ///
    /// Returns an error for skipped/repeated boundaries or cooperative
    /// progress attempted after its deadline.
    pub fn advance(&mut self, next: ShutdownBoundary, now: Instant) -> Result<(), ShutdownError> {
        if now > self.deadline && self.boundary < ShutdownBoundary::StragglersTerminated {
            return Err(ShutdownError::DeadlineExpired);
        }
        let expected = successor(self.boundary).ok_or(ShutdownError::AlreadyComplete)?;
        if next != expected {
            return Err(ShutdownError::OutOfOrder {
                current: self.boundary,
                attempted: next,
            });
        }
        self.boundary = next;
        Ok(())
    }

    /// Records forced termination after a cooperative deadline expires.
    ///
    /// This transition is valid only after plugins were told to drain. A
    /// process-scope kill subsumes its topology, I/O, and IPC close boundaries.
    ///
    /// # Errors
    ///
    /// Returns an error before the deadline or before plugin draining begins.
    pub fn force_stragglers(&mut self, now: Instant) -> Result<(), ShutdownError> {
        if now <= self.deadline {
            return Err(ShutdownError::DeadlineActive);
        }
        if self.boundary < ShutdownBoundary::PluginsDraining
            || self.boundary >= ShutdownBoundary::StragglersTerminated
        {
            return Err(ShutdownError::OutOfOrder {
                current: self.boundary,
                attempted: ShutdownBoundary::StragglersTerminated,
            });
        }
        self.boundary = ShutdownBoundary::StragglersTerminated;
        Ok(())
    }

    /// Returns the current shutdown boundary.
    #[must_use]
    pub const fn boundary(self) -> ShutdownBoundary {
        self.boundary
    }
}

const fn successor(boundary: ShutdownBoundary) -> Option<ShutdownBoundary> {
    match boundary {
        ShutdownBoundary::Serving => Some(ShutdownBoundary::ExternalAdmissionStopped),
        ShutdownBoundary::ExternalAdmissionStopped => Some(ShutdownBoundary::ProxyRequestsStopped),
        ShutdownBoundary::ProxyRequestsStopped => Some(ShutdownBoundary::PluginsDraining),
        ShutdownBoundary::PluginsDraining => Some(ShutdownBoundary::ActorTopologiesStopped),
        ShutdownBoundary::ActorTopologiesStopped => Some(ShutdownBoundary::PluginIoDrained),
        ShutdownBoundary::PluginIoDrained => Some(ShutdownBoundary::PluginIpcClosed),
        ShutdownBoundary::PluginIpcClosed => Some(ShutdownBoundary::StragglersTerminated),
        ShutdownBoundary::StragglersTerminated => {
            Some(ShutdownBoundary::ListenerAndTelemetryClosed)
        }
        ShutdownBoundary::ListenerAndTelemetryClosed => Some(ShutdownBoundary::Complete),
        ShutdownBoundary::Complete => None,
    }
}

/// Invalid shutdown transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ShutdownError {
    /// Cooperative progress exceeded the deadline.
    DeadlineExpired,
    /// Forced termination was attempted while the deadline remains active.
    DeadlineActive,
    /// A transition skipped or reversed a boundary.
    OutOfOrder {
        /// Current boundary.
        current: ShutdownBoundary,
        /// Attempted boundary.
        attempted: ShutdownBoundary,
    },
    /// Shutdown was already complete.
    AlreadyComplete,
}

impl fmt::Display for ShutdownError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::DeadlineExpired => "cooperative shutdown deadline expired",
            Self::DeadlineActive => "forced termination deadline is still active",
            Self::OutOfOrder { .. } => "shutdown boundary is out of order",
            Self::AlreadyComplete => "shutdown is already complete",
        })
    }
}

impl Error for ShutdownError {}

/// Supported composed failure injection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailureInjection {
    /// One internal actor panics.
    ActorPanic,
    /// Internal actor restart intensity is exhausted.
    ActorRestartStorm,
    /// The plugin process exits abnormally.
    PluginAbort,
    /// The plugin ignores its shutdown deadline.
    PluginShutdownHang,
    /// The agent is killed without cleanup.
    AgentKilled,
    /// Artifact synchronization stops before publication.
    SyncKilledDuringDownload,
    /// Artifact synchronization stops after durable publication.
    SyncKilledAfterPublish,
    /// A local peer attempts to spoof registration.
    PeerSpoof,
    /// An earlier generation responds to a current request.
    StaleGenerationResponse,
    /// Storage fills during an update.
    DiskFullDuringUpdate,
    /// A plugin exceeds its memory domain.
    ResourceOutOfMemory,
    /// The host restarts.
    HostRestart,
}

/// Stable executable contract identifier for a failure boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailureContractId {
    /// Internal restart preserves process generation.
    InternalRestart,
    /// Internal failure intensity makes process health fail.
    HealthEscalation,
    /// Process ownership reaps and generation-fences replacement.
    ProcessReplacement,
    /// Shutdown deadline escalates to owned-scope termination.
    ForcedTermination,
    /// Startup reconciliation removes stale scopes and restores releases.
    StartupReconciliation,
    /// Private staging never mutates the active release.
    PrivateStaging,
    /// Durable activation intent converges after notification loss.
    DurableActivation,
    /// Kernel-authenticated registration rejects impersonation.
    PeerAdmission,
    /// Request routing is generation fenced.
    GenerationRouting,
    /// Last-known-good activation survives storage failure.
    LastKnownGood,
    /// Resource-domain failure remains plugin local.
    ResourceContainment,
}

/// Required observable outcome for an injected failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequiredFailureOutcome {
    /// Contract proving the boundary.
    pub contract: FailureContractId,
    /// Whether the current process generation must change.
    pub generation_changes: bool,
    /// Whether the last-known-good release remains active.
    pub current_release_preserved: bool,
    /// Whether startup or periodic reconciliation is required.
    pub reconciliation_required: bool,
}

/// Returns the normative outcome for one fault injection.
#[must_use]
pub const fn required_outcome(injection: FailureInjection) -> RequiredFailureOutcome {
    match injection {
        FailureInjection::ActorPanic => RequiredFailureOutcome {
            contract: FailureContractId::InternalRestart,
            generation_changes: false,
            current_release_preserved: true,
            reconciliation_required: false,
        },
        FailureInjection::ActorRestartStorm => RequiredFailureOutcome {
            contract: FailureContractId::HealthEscalation,
            generation_changes: true,
            current_release_preserved: true,
            reconciliation_required: false,
        },
        FailureInjection::PluginAbort => RequiredFailureOutcome {
            contract: FailureContractId::ProcessReplacement,
            generation_changes: true,
            current_release_preserved: true,
            reconciliation_required: false,
        },
        FailureInjection::PluginShutdownHang => RequiredFailureOutcome {
            contract: FailureContractId::ForcedTermination,
            generation_changes: true,
            current_release_preserved: true,
            reconciliation_required: false,
        },
        FailureInjection::AgentKilled | FailureInjection::HostRestart => RequiredFailureOutcome {
            contract: FailureContractId::StartupReconciliation,
            generation_changes: true,
            current_release_preserved: true,
            reconciliation_required: true,
        },
        FailureInjection::SyncKilledDuringDownload => RequiredFailureOutcome {
            contract: FailureContractId::PrivateStaging,
            generation_changes: false,
            current_release_preserved: true,
            reconciliation_required: true,
        },
        FailureInjection::SyncKilledAfterPublish => RequiredFailureOutcome {
            contract: FailureContractId::DurableActivation,
            generation_changes: true,
            current_release_preserved: true,
            reconciliation_required: true,
        },
        FailureInjection::PeerSpoof => RequiredFailureOutcome {
            contract: FailureContractId::PeerAdmission,
            generation_changes: false,
            current_release_preserved: true,
            reconciliation_required: false,
        },
        FailureInjection::StaleGenerationResponse => RequiredFailureOutcome {
            contract: FailureContractId::GenerationRouting,
            generation_changes: false,
            current_release_preserved: true,
            reconciliation_required: false,
        },
        FailureInjection::DiskFullDuringUpdate => RequiredFailureOutcome {
            contract: FailureContractId::LastKnownGood,
            generation_changes: false,
            current_release_preserved: true,
            reconciliation_required: true,
        },
        FailureInjection::ResourceOutOfMemory => RequiredFailureOutcome {
            contract: FailureContractId::ResourceContainment,
            generation_changes: true,
            current_release_preserved: true,
            reconciliation_required: false,
        },
    }
}
