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
