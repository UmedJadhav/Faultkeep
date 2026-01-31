//! Bounded completion-backend selection and kernel-independent lifecycle logic.

use std::fmt;

/// Runtime I/O backend requested by configuration.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BackendChoice {
    /// Use completion I/O only when the complete startup probe succeeds.
    #[default]
    Auto,
    /// Require completion I/O and fail startup when any requirement is absent.
    IoUring,
    /// Select readiness I/O and bounded blocking work deliberately.
    Epoll,
}

/// Backend selected after applying configuration to a capability report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectedBackend {
    /// A probed completion-queue backend.
    IoUring,
    /// The readiness reactor plus bounded blocking operations.
    Epoll,
}

/// Operations required before completion I/O is considered supported.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RequiredOpcode {
    /// Stream or file read.
    Read,
    /// Stream or file write.
    Write,
    /// Accept a connection.
    Accept,
    /// Connect a socket.
    Connect,
    /// Kernel timeout.
    Timeout,
    /// Asynchronous cancellation.
    Cancel,
    /// Positioned file read.
    ReadAt,
    /// Positioned file write.
    WriteAt,
}

/// Features required from a completion queue.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RequiredFeature {
    /// CQ overflow events are reported without silently losing completions.
    NoDrop,
    /// Submitted operations can be associated with a stable owning task.
    SubmitStable,
}

/// Result of probing the running kernel and every required operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityReport {
    /// Whether ring creation succeeded.
    pub ring_available: bool,
    /// Kernel release recorded for diagnostics and support-matrix decisions.
    pub kernel_release: Option<String>,
    /// Required opcodes that the kernel did not advertise.
    pub missing_opcodes: Vec<RequiredOpcode>,
    /// Required features that the ring did not advertise.
    pub missing_features: Vec<RequiredFeature>,
    /// Stable diagnostic explaining a failed low-level probe.
    pub failure: Option<String>,
    /// Whether this kernel is on the explicitly published support matrix.
    pub published_kernel: bool,
}

impl CapabilityReport {
    /// Returns whether every production requirement was positively established.
    pub fn is_supported(&self) -> bool {
        self.ring_available
            && self.published_kernel
            && self.missing_opcodes.is_empty()
            && self.missing_features.is_empty()
            && self.failure.is_none()
    }
}

/// Startup probe boundary implemented by the platform-specific ring adapter.
pub trait CapabilityProbe {
    /// Creates a disposable ring and probes required features and opcodes.
    fn probe(&self) -> CapabilityReport;
}

/// Runs the startup probe exactly once and applies the configured policy.
pub fn probe_and_select(
    choice: BackendChoice,
    probe: &impl CapabilityProbe,
) -> Result<(SelectedBackend, CapabilityReport), BackendSelectionError> {
    let report = probe.probe();
    select_backend(choice, &report).map(|selected| (selected, report))
}

/// Applies strict or fallback backend policy to one complete probe report.
pub fn select_backend(
    choice: BackendChoice,
    report: &CapabilityReport,
) -> Result<SelectedBackend, BackendSelectionError> {
    match choice {
        BackendChoice::Epoll => Ok(SelectedBackend::Epoll),
        BackendChoice::Auto if report.is_supported() => Ok(SelectedBackend::IoUring),
        BackendChoice::Auto => Ok(SelectedBackend::Epoll),
        BackendChoice::IoUring if report.is_supported() => Ok(SelectedBackend::IoUring),
        BackendChoice::IoUring => Err(BackendSelectionError {
            report: report.clone(),
        }),
    }
}

/// Strict completion-backend startup failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackendSelectionError {
    report: CapabilityReport,
}

impl BackendSelectionError {
    /// Returns the complete probe evidence behind this failure.
    pub const fn report(&self) -> &CapabilityReport {
        &self.report
    }
}

impl fmt::Display for BackendSelectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "completion backend requirements are unavailable")
    }
}

impl std::error::Error for BackendSelectionError {}

/// Operation identity encoded directly into kernel `user_data`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CompletionId {
    slot: u32,
    generation: u32,
}

impl CompletionId {
    /// Returns the bounded slot index.
    pub const fn slot(self) -> u32 {
        self.slot
    }

    /// Returns the generation that fences stale CQEs.
    pub const fn generation(self) -> u32 {
        self.generation
    }

    /// Encodes slot and generation for kernel `user_data`.
    pub const fn user_data(self) -> u64 {
        (self.generation as u64) << 32 | self.slot as u64
    }

    /// Decodes kernel `user_data` without accepting it as live.
    pub const fn from_user_data(value: u64) -> Self {
        Self {
            slot: value as u32,
            generation: (value >> 32) as u32,
        }
    }
}

/// Operation class carried to the single ring owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletionOperation {
    /// One-shot read.
    Read,
    /// One-shot write.
    Write,
    /// One-shot or multishot accept.
    Accept {
        /// Whether one SQE may produce multiple accepted descriptors.
        multishot: bool,
    },
    /// Socket connect.
    Connect,
    /// Kernel timeout.
    Timeout,
    /// Positioned file read.
    ReadAt {
        /// Absolute byte offset in the file.
        offset: u64,
    },
    /// Positioned file write.
    WriteAt {
        /// Absolute byte offset in the file.
        offset: u64,
    },
}

/// Submission whose resource must outlive every kernel reference.
#[derive(Debug)]
pub struct OwnedSubmission<R> {
    /// Operation understood by the syscall adapter.
    pub operation: CompletionOperation,
    /// Descriptor, address storage, buffer, or aggregate owned until final CQE.
    pub resource: R,
}

/// Why bounded admission rejected an operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionErrorKind {
    /// Every configured submission slot is occupied.
    Full,
    /// Shutdown has closed admission.
    Closed,
}

/// Admission failure that preserves caller ownership.
#[derive(Debug)]
pub struct AdmissionError<R> {
    /// Rejection reason.
    pub kind: AdmissionErrorKind,
    /// Original, unsubmitted operation.
    pub submission: OwnedSubmission<R>,
}

/// Non-terminal lifecycle visible to the ring owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveState {
    /// Accepted by userspace but not yet submitted to the kernel.
    Queued,
    /// A successful submit made the kernel a potential resource borrower.
    Submitted,
    /// Cancellation was requested; a terminal CQE still decides the race.
    CancelRequested,
}

/// Exactly-once terminal result retained with the owned resource.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalOutcome {
    /// The operation CQE won, carrying its signed kernel result.
    Completed(i32),
    /// The cancellation CQE won the terminal race.
    Cancelled,
    /// A probed-unsupported operation was rejected permanently.
    UnsupportedOpcode(RequiredOpcode),
    /// The kernel reported a permanent submission fault.
    SubmissionFault(i32),
    /// A multishot operation emitted its final CQE.
    MultishotTerminated(i32),
    /// A multishot result exceeded the bounded result budget.
    ///
    /// This is reported only after a real terminal CQE proves that the kernel
    /// has stopped borrowing the operation's resources.
    MultishotOverflow,
}

/// Result of applying one kernel or submission event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplyResult {
    /// An acknowledgement was recorded but the target operation remains live.
    Pending,
    /// The operation remains live after a multishot CQE.
    More,
    /// The multishot result budget filled and the live operation must be cancelled.
    ///
    /// Callers retain the operation resource and submit cancellation; a later
    /// target CQE establishes the unique terminal outcome.
    CancelRequired,
    /// This event established the unique terminal outcome.
    Finalized(TerminalOutcome),
    /// The slot was absent, stale, or already terminal.
    Stale,
}

/// Terminal operation and its still-owned kernel resource.
#[derive(Debug)]
pub struct TerminalSubmission<R> {
    /// Generation-fenced operation identity.
    pub id: CompletionId,
    /// Unique terminal result.
    pub outcome: TerminalOutcome,
    /// Resource released only after terminal proof.
    pub submission: OwnedSubmission<R>,
    /// Results emitted by prior multishot CQEs.
    pub multishot_results: Vec<i32>,
}
