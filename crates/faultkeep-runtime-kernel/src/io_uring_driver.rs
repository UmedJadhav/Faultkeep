//! Linux completion-queue capability probing.
//!
//! This module performs a real ring creation and opcode registration probe. It
//! intentionally does not claim support when the kernel release is outside the
//! configured matrix or when any production opcode or feature is absent.

use crate::completion_backend::{
    BackendChoice, BackendSelectionError, CapabilityProbe, CapabilityReport, RequiredFeature,
    RequiredOpcode, SelectedBackend, probe_and_select,
};

#[allow(unused_imports)]
pub use faultkeep_io_uring::{
    BuildError, CancelError, Completion, CompletionResult, OperationId, RingConfig, RingDriver,
    ShutdownReport, Submission, SubmitError, SubmitErrorKind,
};

/// Inclusive Linux kernel release admitted by the published support matrix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelReleaseRange {
    /// Lowest supported `(major, minor)` release.
    pub minimum: (u32, u32),
    /// Highest supported `(major, minor)` release.
    pub maximum: (u32, u32),
}

impl KernelReleaseRange {
    /// Returns whether a kernel release string belongs to this explicit range.
    pub fn contains(self, release: &str) -> bool {
        parse_kernel_release(release)
            .is_some_and(|version| version >= self.minimum && version <= self.maximum)
    }

    fn isolated(self) -> faultkeep_io_uring::KernelReleaseRange {
        faultkeep_io_uring::KernelReleaseRange {
            minimum: self.minimum,
            maximum: self.maximum,
        }
    }
}

/// Real Linux startup probe backed by a disposable completion ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxIoUringProbe {
    entries: u32,
    supported_releases: KernelReleaseRange,
}

impl LinuxIoUringProbe {
    /// Creates a validated probe configuration.
    pub fn new(
        entries: u32,
        supported_releases: KernelReleaseRange,
    ) -> Result<Self, ProbeConfigError> {
        if entries < 2
            || !entries.is_power_of_two()
            || supported_releases.minimum > supported_releases.maximum
        {
            return Err(ProbeConfigError);
        }
        Ok(Self {
            entries,
            supported_releases,
        })
    }

    /// Probes once and applies auto, strict, or readiness-only selection.
    pub fn select(
        self,
        choice: BackendChoice,
    ) -> Result<(SelectedBackend, CapabilityReport), BackendSelectionError> {
        probe_and_select(choice, &self)
    }
}

impl CapabilityProbe for LinuxIoUringProbe {
    fn probe(&self) -> CapabilityReport {
        let report = faultkeep_io_uring::probe(self.entries, self.supported_releases.isolated());
        let mut missing_opcodes = report
            .missing_opcodes
            .into_iter()
            .map(|operation| match operation {
                faultkeep_io_uring::RequiredOpcode::Read => RequiredOpcode::Read,
                faultkeep_io_uring::RequiredOpcode::Write => RequiredOpcode::Write,
                faultkeep_io_uring::RequiredOpcode::Accept => RequiredOpcode::Accept,
                faultkeep_io_uring::RequiredOpcode::Connect => RequiredOpcode::Connect,
                faultkeep_io_uring::RequiredOpcode::Timeout => RequiredOpcode::Timeout,
                faultkeep_io_uring::RequiredOpcode::Cancel => RequiredOpcode::Cancel,
            })
            .collect::<Vec<_>>();
        if missing_opcodes.contains(&RequiredOpcode::Read) {
            missing_opcodes.push(RequiredOpcode::ReadAt);
        }
        if missing_opcodes.contains(&RequiredOpcode::Write) {
            missing_opcodes.push(RequiredOpcode::WriteAt);
        }
        CapabilityReport {
            ring_available: report.ring_available,
            kernel_release: report.kernel_release,
            missing_opcodes,
            missing_features: report
                .missing_features
                .into_iter()
                .map(|feature| match feature {
                    faultkeep_io_uring::RequiredFeature::NoDrop => RequiredFeature::NoDrop,
                    faultkeep_io_uring::RequiredFeature::SubmitStable => {
                        RequiredFeature::SubmitStable
                    }
                })
                .collect(),
            failure: report.failure,
            published_kernel: report.published_kernel,
        }
    }
}

/// Invalid ring entry count or kernel support range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeConfigError;

impl std::fmt::Display for ProbeConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "ring entries must be a power of two of at least two and kernel range must be ordered"
        )
    }
}

impl std::error::Error for ProbeConfigError {}

fn parse_kernel_release(release: &str) -> Option<(u32, u32)> {
    let mut components = release.split(['.', '-']);
    let major = components.next()?.parse().ok()?;
    let minor = components.next()?.parse().ok()?;
    Some((major, minor))
}

#[cfg(test)]
mod tests {
    use super::{KernelReleaseRange, LinuxIoUringProbe, parse_kernel_release};

    #[test]
    fn kernel_release_parser_ignores_patch_and_vendor_suffix() {
        assert_eq!(parse_kernel_release("6.12.9-cloud"), Some((6, 12)));
        assert_eq!(parse_kernel_release("invalid"), None);
    }

    #[test]
    fn support_matrix_is_inclusive_and_explicit() {
        let range = KernelReleaseRange {
            minimum: (6, 1),
            maximum: (6, 12),
        };
        assert!(range.contains("6.1.0"));
        assert!(range.contains("6.12.99-vendor"));
        assert!(!range.contains("5.15.0"));
        assert!(!range.contains("6.13.0"));
    }

    #[test]
    fn probe_configuration_rejects_non_power_of_two_rings() {
        let range = KernelReleaseRange {
            minimum: (6, 1),
            maximum: (6, 12),
        };
        assert!(LinuxIoUringProbe::new(0, range).is_err());
        assert!(LinuxIoUringProbe::new(1, range).is_err());
        assert!(LinuxIoUringProbe::new(3, range).is_err());
        assert!(LinuxIoUringProbe::new(4, range).is_ok());
    }
}
