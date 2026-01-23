//! Capability evidence from a disposable Linux completion ring.

#![cfg(target_os = "linux")]
#![deny(unsafe_code)]

use io_uring::{IoUring, Probe, opcode};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::time::Duration;

/// Inclusive supported-kernel range used by explicit startup policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelReleaseRange {
    /// Lowest supported `(major, minor)` release.
    pub minimum: (u32, u32),
    /// Highest supported `(major, minor)` release.
    pub maximum: (u32, u32),
}

impl KernelReleaseRange {
    /// Returns whether `release` is explicitly covered.
    pub fn contains(self, release: &str) -> bool {
        parse_kernel_release(release)
            .is_some_and(|version| version >= self.minimum && version <= self.maximum)
    }
}

/// Required operation advertised by the kernel probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequiredOpcode {
    /// Direct read.
    Read,
    /// Direct write.
    Write,
    /// Accept.
    Accept,
    /// Connect.
    Connect,
    /// Timeout.
    Timeout,
    /// Asynchronous cancellation.
    Cancel,
}

/// Required ring feature advertised during setup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequiredFeature {
    /// Kernel retains CQEs during overflow.
    NoDrop,
    /// Kernel has stable submission semantics.
    SubmitStable,
}

/// Evidence collected from a real disposable ring.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityReport {
    /// Ring setup succeeded.
    pub ring_available: bool,
    /// Running kernel release, when readable.
    pub kernel_release: Option<String>,
    /// Required operations absent from the registered probe.
    pub missing_opcodes: Vec<RequiredOpcode>,
    /// Required setup features absent from the ring.
    pub missing_features: Vec<RequiredFeature>,
    /// Setup or registration failure.
    pub failure: Option<String>,
    /// Kernel belongs to the caller's explicit support matrix.
    pub published_kernel: bool,
}

impl CapabilityReport {
    /// Returns whether every requirement was positively established.
    pub fn is_supported(&self) -> bool {
        self.ring_available
            && self.published_kernel
            && self.missing_opcodes.is_empty()
            && self.missing_features.is_empty()
            && self.failure.is_none()
    }
}

/// Creates a real ring and probes every required operation and feature.
pub fn probe(entries: u32, supported: KernelReleaseRange) -> CapabilityReport {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|value| value.trim().to_owned());
    let Some(release_value) = release.as_deref() else {
        return CapabilityReport {
            ring_available: false,
            kernel_release: None,
            missing_opcodes: Vec::new(),
            missing_features: Vec::new(),
            failure: Some("kernel release is unavailable".into()),
            published_kernel: false,
        };
    };
    let ring = match IoUring::new(entries) {
        Ok(ring) => ring,
        Err(error) => {
            return CapabilityReport {
                ring_available: false,
                kernel_release: release,
                missing_opcodes: Vec::new(),
                missing_features: Vec::new(),
                failure: Some(error.to_string()),
                published_kernel: false,
            };
        }
    };
    let mut operation_probe = Probe::new();
    if let Err(error) = ring.submitter().register_probe(&mut operation_probe) {
        return CapabilityReport {
            ring_available: true,
            kernel_release: release,
            missing_opcodes: Vec::new(),
            missing_features: Vec::new(),
            failure: Some(error.to_string()),
            published_kernel: false,
        };
    }
    let required = [
        (RequiredOpcode::Read, opcode::Read::CODE),
        (RequiredOpcode::Write, opcode::Write::CODE),
        (RequiredOpcode::Accept, opcode::Accept::CODE),
        (RequiredOpcode::Connect, opcode::Connect::CODE),
        (RequiredOpcode::Timeout, opcode::Timeout::CODE),
        (RequiredOpcode::Cancel, opcode::AsyncCancel::CODE),
    ];
    let missing_opcodes = required
        .into_iter()
        .filter_map(|(operation, code)| (!operation_probe.is_supported(code)).then_some(operation))
        .collect();
    let mut missing_features = Vec::with_capacity(2);
    if !ring.params().is_feature_nodrop() {
        missing_features.push(RequiredFeature::NoDrop);
    }
    if !ring.params().is_feature_submit_stable() {
        missing_features.push(RequiredFeature::SubmitStable);
    }
    let published_kernel = supported.contains(release_value);
    drop(ring);
    CapabilityReport {
        ring_available: true,
        kernel_release: release,
        missing_opcodes,
        missing_features,
        failure: None,
        published_kernel,
    }
}

/// Owned operation accepted by the ring.
#[derive(Debug)]
pub enum Submission {
    /// Kernel no-op used for health and conformance checks.
    Nop,
    /// Read into an initialized owned buffer.
    Read {
        /// Owned descriptor retained through the CQE.
        descriptor: OwnedFd,
        /// Initialized destination storage retained through the CQE.
        buffer: Vec<u8>,
        /// Absolute file offset.
        offset: u64,
    },
    /// Write from an owned immutable buffer.
    Write {
        /// Owned descriptor retained through the CQE.
        descriptor: OwnedFd,
        /// Source storage retained through the CQE.
        buffer: Vec<u8>,
        /// Absolute file offset.
        offset: u64,
    },
    /// Relative kernel timeout with stable boxed timespec storage.
    Timeout {
        /// Duration before completion.
        duration: Duration,
    },
    /// Accept one or many connections from an owned listener.
    Accept {
        /// Owned listener retained through every CQE.
        descriptor: OwnedFd,
        /// Whether one SQE may emit multiple accepted descriptors.
        multishot: bool,
    },
    /// Connect an owned socket to a stable owned address.
    Connect {
        /// Owned socket retained through the CQE.
        descriptor: OwnedFd,
        /// Destination retained in kernel layout through the CQE.
        address: SocketAddr,
    },
}

/// Unique terminal result for one accepted operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletionResult {
    /// Operation completed with a nonnegative kernel result.
    Completed(u32),
    /// Cancellation won and the target emitted its terminal CQE.
    Cancelled,
    /// Operation completed with a negative errno result.
    Failed(i32),
    /// A multishot CQE exceeded the bounded userspace completion budget.
    ///
    /// The driver reports this only after a terminal CQE proves that fail-closed
    /// cancellation ended the operation.
    Overflow,
}

fn parse_kernel_release(release: &str) -> Option<(u32, u32)> {
    let mut components = release.split(['.', '-']);
    Some((
        components.next()?.parse().ok()?,
        components.next()?.parse().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::{KernelReleaseRange, parse_kernel_release};

    #[test]
    fn parses_vendor_kernel_release() {
        assert_eq!(parse_kernel_release("6.12.9-cloud"), Some((6, 12)));
        assert_eq!(parse_kernel_release("broken"), None);
    }

    #[test]
    fn support_matrix_is_explicit_and_inclusive() {
        let range = KernelReleaseRange {
            minimum: (6, 1),
            maximum: (6, 12),
        };
        assert!(range.contains("6.1.0"));
        assert!(range.contains("6.12.99-vendor"));
        assert!(!range.contains("6.13.0"));
    }
}

// Temporary ownership lessons; removed when the complete ring suite lands.
#[cfg(test)]
mod ownership_tests {
    use super::{CompletionResult, Submission};
    use std::fs::File;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::time::Duration;

    #[test]
    fn owned_read_storage_moves_without_reallocating() {
        let descriptor = OwnedFd::from(File::open("/dev/null").unwrap());
        let raw = descriptor.as_raw_fd();
        let buffer = vec![0; 32];
        let pointer = buffer.as_ptr();
        let request = Submission::Read {
            descriptor,
            buffer,
            offset: 7,
        };
        let Submission::Read {
            descriptor,
            buffer,
            offset,
        } = request
        else {
            panic!("expected owned read");
        };
        assert_eq!(descriptor.as_raw_fd(), raw);
        assert_eq!(buffer.as_ptr(), pointer);
        assert_eq!(buffer, vec![0; 32]);
        assert_eq!(offset, 7);
    }

    #[test]
    fn owned_write_returns_source_when_matched() {
        let request = Submission::Write {
            descriptor: OwnedFd::from(File::open("/dev/null").unwrap()),
            buffer: b"owned source".to_vec(),
            offset: 9,
        };
        let Submission::Write { buffer, offset, .. } = request else {
            panic!("expected owned write");
        };
        assert_eq!(buffer, b"owned source");
        assert_eq!(offset, 9);
    }

    #[test]
    fn timeout_and_results_are_distinct_values_not_kernel_evidence() {
        let request = Submission::Timeout {
            duration: Duration::from_secs(3),
        };
        assert!(matches!(request, Submission::Timeout { duration }
            if duration == Duration::from_secs(3)));
        assert_ne!(CompletionResult::Cancelled, CompletionResult::Failed(-125));
        assert_ne!(CompletionResult::Overflow, CompletionResult::Completed(0));
        assert!(matches!(Submission::Nop, Submission::Nop));
    }
}
