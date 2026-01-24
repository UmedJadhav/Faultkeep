//! Capability evidence from a disposable Linux completion ring.

#![cfg(target_os = "linux")]
#![deny(unsafe_code)]

use io_uring::{IoUring, Probe, opcode, squeue, types};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::Duration;
use std::{fmt, io};

#[cfg_attr(not(test), allow(dead_code))] // Used by the later ring driver.
const CANCEL_TAG: u64 = 1 << 63;
#[cfg_attr(not(test), allow(dead_code))] // Used by the later ring driver.
const MAX_GENERATION: u32 = i32::MAX as u32;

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

/// Bounded ring and operation-table configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RingConfig {
    /// Power-of-two SQ entry count.
    pub entries: u32,
    /// Maximum operations whose resources may be kernel-held.
    ///
    /// This is also the combined budget for active operations and queued
    /// completions. Multishot CQEs beyond that budget are discarded, any
    /// transferred descriptor is closed, and the operation is cancelled.
    pub maximum_operations: usize,
}

impl RingConfig {
    #[cfg_attr(not(test), allow(dead_code))] // Used by the later ring driver.
    fn validate(self) -> Result<Self, BuildError> {
        if self.entries < 2
            || !self.entries.is_power_of_two()
            || self.maximum_operations == 0
            || self.maximum_operations > i32::MAX as usize
        {
            Err(BuildError::InvalidConfig)
        } else {
            Ok(self)
        }
    }
}

/// Generation-fenced operation identity stored in SQE/CQE user data.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct OperationId {
    slot: u32,
    generation: u32,
}

impl OperationId {
    /// Returns the bounded table slot.
    pub const fn slot(self) -> u32 {
        self.slot
    }

    /// Returns the non-wrapping slot generation.
    pub const fn generation(self) -> u32 {
        self.generation
    }

    #[cfg_attr(not(test), allow(dead_code))] // Used by the later ring driver.
    const fn encode(self) -> u64 {
        (self.generation as u64) << 32 | self.slot as u64
    }

    #[cfg_attr(not(test), allow(dead_code))] // Used by the later ring driver.
    const fn decode(value: u64) -> Self {
        Self {
            slot: value as u32,
            generation: ((value >> 32) as u32) & MAX_GENERATION,
        }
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

#[derive(Debug)]
#[cfg_attr(not(test), allow(dead_code))] // Used by the later ring driver.
enum KernelResource {
    Nop,
    Read {
        descriptor: OwnedFd,
        buffer: Vec<u8>,
        offset: u64,
    },
    Write {
        descriptor: OwnedFd,
        buffer: Vec<u8>,
        offset: u64,
    },
    Timeout {
        duration: Duration,
        timespec: Box<types::Timespec>,
    },
    Accept {
        descriptor: OwnedFd,
        multishot: bool,
        peer: AcceptAddress,
    },
    Connect {
        descriptor: OwnedFd,
        address: SocketAddr,
        storage: SocketAddressStorage,
    },
}

impl From<Submission> for KernelResource {
    fn from(submission: Submission) -> Self {
        match submission {
            Submission::Nop => Self::Nop,
            Submission::Read {
                descriptor,
                buffer,
                offset,
            } => Self::Read {
                descriptor,
                buffer,
                offset,
            },
            Submission::Write {
                descriptor,
                buffer,
                offset,
            } => Self::Write {
                descriptor,
                buffer,
                offset,
            },
            Submission::Timeout { duration } => Self::Timeout {
                duration,
                timespec: Box::new(duration.into()),
            },
            Submission::Accept {
                descriptor,
                multishot,
            } => Self::Accept {
                descriptor,
                multishot,
                peer: AcceptAddress::ipv6(),
            },
            Submission::Connect {
                descriptor,
                address,
            } => Self::Connect {
                descriptor,
                address,
                storage: SocketAddressStorage::new(address),
            },
        }
    }
}

impl From<KernelResource> for Submission {
    fn from(resource: KernelResource) -> Self {
        match resource {
            KernelResource::Nop => Self::Nop,
            KernelResource::Read {
                descriptor,
                buffer,
                offset,
            } => Self::Read {
                descriptor,
                buffer,
                offset,
            },
            KernelResource::Write {
                descriptor,
                buffer,
                offset,
            } => Self::Write {
                descriptor,
                buffer,
                offset,
            },
            KernelResource::Timeout {
                duration,
                timespec: _,
            } => Self::Timeout { duration },
            KernelResource::Accept {
                descriptor,
                multishot,
                peer: _,
            } => Self::Accept {
                descriptor,
                multishot,
            },
            KernelResource::Connect {
                descriptor,
                address,
                storage: _,
            } => Self::Connect {
                descriptor,
                address,
            },
        }
    }
}

#[derive(Debug)]
struct AcceptAddress {
    address: Box<libc::sockaddr_in6>,
    length: Box<libc::socklen_t>,
}

#[cfg_attr(not(test), allow(dead_code))] // Used by the later ring driver.
impl AcceptAddress {
    fn ipv6() -> Self {
        Self {
            address: Box::new(libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr { s6_addr: [0; 16] },
                sin6_scope_id: 0,
            }),
            length: Box::new(std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t),
        }
    }

    fn pointers(&mut self) -> (*mut libc::sockaddr, *mut libc::socklen_t) {
        (
            std::ptr::from_mut(self.address.as_mut()).cast(),
            self.length.as_mut(),
        )
    }
}

#[derive(Debug)]
#[cfg_attr(not(test), allow(dead_code))] // Used by the later ring driver.
enum SocketAddressStorage {
    V4(Box<libc::sockaddr_in>),
    V6(Box<libc::sockaddr_in6>),
}

impl SocketAddressStorage {
    fn new(address: SocketAddr) -> Self {
        match address {
            SocketAddr::V4(address) => Self::V4(Box::new(libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: address.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(address.ip().octets()),
                },
                sin_zero: [0; 8],
            })),
            SocketAddr::V6(address) => Self::V6(Box::new(libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: address.port().to_be(),
                sin6_flowinfo: address.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: address.ip().octets(),
                },
                sin6_scope_id: address.scope_id(),
            })),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))] // Used by the later ring driver.
    fn pointer_and_length(&self) -> (*const libc::sockaddr, libc::socklen_t) {
        match self {
            Self::V4(address) => (
                std::ptr::from_ref(address.as_ref()).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ),
            Self::V6(address) => (
                std::ptr::from_ref(address.as_ref()).cast(),
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            ),
        }
    }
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

/// Terminal completion and its returned owned resources.
#[derive(Debug)]
pub struct Completion {
    /// Generation-fenced identity.
    pub id: OperationId,
    /// Exactly-once result.
    pub result: CompletionResult,
    /// Operation resources returned after terminal kernel proof.
    pub submission: Option<Submission>,
    /// Fresh accepted descriptor for an accept CQE.
    pub accepted_descriptor: Option<OwnedFd>,
    /// Whether a multishot operation remains active after this CQE.
    pub more: bool,
}

/// Ring construction failure.
#[derive(Debug)]
pub enum BuildError {
    /// Invalid ring or operation-table bound.
    InvalidConfig,
    /// Kernel ring creation failed.
    Io(io::Error),
}

impl fmt::Display for BuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for BuildError {}

/// Submission rejection category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmitErrorKind {
    /// Operation or SQ capacity is exhausted.
    Full,
    /// Shutdown has closed admission.
    Closed,
}

/// Submission failure returning all caller-owned resources.
#[derive(Debug)]
pub struct SubmitError {
    kind: SubmitErrorKind,
    submission: Submission,
}

impl SubmitError {
    #[cfg_attr(not(test), allow(dead_code))] // Used by the later ring driver.
    fn new(kind: SubmitErrorKind, submission: Submission) -> Self {
        Self { kind, submission }
    }

    /// Returns the rejection category.
    pub const fn kind(&self) -> SubmitErrorKind {
        self.kind
    }

    /// Returns the original owned operation.
    pub fn into_submission(self) -> Submission {
        self.submission
    }
}

impl fmt::Display for SubmitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ring submission rejected: {:?}", self.kind)
    }
}

impl std::error::Error for SubmitError {}

/// Cancellation request failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancelError {
    /// Identity is stale or unknown.
    Unknown,
    /// SQ has no room for the cancellation request.
    Full,
}

impl fmt::Display for CancelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ring cancellation rejected: {self:?}")
    }
}

impl std::error::Error for CancelError {}

/// Deadline-bounded shutdown evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShutdownReport {
    /// Every submitted operation emitted its terminal CQE.
    pub drained: bool,
    /// Resources still retained because terminal proof is absent.
    pub unfinished: Vec<OperationId>,
}

// Temporary direct resource argument; the driver will supply ActiveOperation.
#[cfg_attr(not(test), allow(dead_code))]
fn build_entry(resource: &mut KernelResource, id: OperationId) -> squeue::Entry {
    let entry = match resource {
        KernelResource::Nop => opcode::Nop::new().build(),
        KernelResource::Read {
            descriptor,
            buffer,
            offset,
        } => opcode::Read::new(
            types::Fd(descriptor.as_raw_fd()),
            buffer.as_mut_ptr(),
            u32::try_from(buffer.len()).unwrap_or(u32::MAX),
        )
        .offset(*offset)
        .build(),
        KernelResource::Write {
            descriptor,
            buffer,
            offset,
        } => opcode::Write::new(
            types::Fd(descriptor.as_raw_fd()),
            buffer.as_ptr(),
            u32::try_from(buffer.len()).unwrap_or(u32::MAX),
        )
        .offset(*offset)
        .build(),
        KernelResource::Timeout { timespec, .. } => opcode::Timeout::new(timespec.as_ref()).build(),
        KernelResource::Accept {
            descriptor,
            multishot,
            peer,
        } => {
            if *multishot {
                opcode::AcceptMulti::new(types::Fd(descriptor.as_raw_fd())).build()
            } else {
                let (address, length) = peer.pointers();
                opcode::Accept::new(types::Fd(descriptor.as_raw_fd()), address, length).build()
            }
        }
        KernelResource::Connect {
            descriptor,
            storage,
            ..
        } => {
            let (address, length) = storage.pointer_and_length();
            opcode::Connect::new(types::Fd(descriptor.as_raw_fd()), address, length).build()
        }
    };
    entry.user_data(id.encode())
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

// Temporary encoding lesson; removed when the complete driver suite lands.
#[cfg(test)]
mod entry_tests {
    use super::*;

    fn descriptor() -> OwnedFd {
        std::fs::File::open("/dev/null").unwrap().into()
    }

    #[test]
    fn each_request_encodes_its_opcode_and_fenced_identity_without_publishing() {
        let id = OperationId {
            slot: 7,
            generation: MAX_GENERATION,
        };
        let cases = [
            (Submission::Nop, opcode::Nop::CODE),
            (
                Submission::Read {
                    descriptor: descriptor(),
                    buffer: vec![0; 16],
                    offset: 9,
                },
                opcode::Read::CODE,
            ),
            (
                Submission::Write {
                    descriptor: descriptor(),
                    buffer: b"owned source".to_vec(),
                    offset: 11,
                },
                opcode::Write::CODE,
            ),
            (
                Submission::Timeout {
                    duration: Duration::from_millis(5),
                },
                opcode::Timeout::CODE,
            ),
            (
                Submission::Accept {
                    descriptor: descriptor(),
                    multishot: false,
                },
                opcode::Accept::CODE,
            ),
            (
                Submission::Accept {
                    descriptor: descriptor(),
                    multishot: true,
                },
                opcode::AcceptMulti::CODE,
            ),
            (
                Submission::Connect {
                    descriptor: descriptor(),
                    address: "127.0.0.1:8000".parse().unwrap(),
                },
                opcode::Connect::CODE,
            ),
            (
                Submission::Connect {
                    descriptor: descriptor(),
                    address: "[::1]:8000".parse().unwrap(),
                },
                opcode::Connect::CODE,
            ),
        ];
        for (request, expected) in cases {
            let mut resource = KernelResource::from(request);
            let entry = build_entry(&mut resource, id);
            assert_eq!(entry.get_opcode(), u32::from(expected));
            assert_eq!(entry.get_user_data(), id.encode());
            assert_eq!(entry.get_user_data() & CANCEL_TAG, 0);
            // Only construction is tested: /dev/null is not a socket and no
            // entry is ever pushed, submitted, or executed by the kernel.
            let _returned = Submission::from(resource);
        }
    }
}

// Temporary boundary tests; removed after frozen driver conformance lands.
#[cfg(test)]
mod identity_tests {
    use super::*;

    #[test]
    fn bounds_reserve_the_cancel_tag_and_reject_invalid_queues() {
        let valid = RingConfig {
            entries: 2,
            maximum_operations: 1,
        };
        assert_eq!(valid.validate().unwrap(), valid);
        for invalid in [
            RingConfig {
                entries: 1,
                ..valid
            },
            RingConfig {
                entries: 3,
                ..valid
            },
            RingConfig {
                maximum_operations: 0,
                ..valid
            },
            RingConfig {
                maximum_operations: i32::MAX as usize + 1,
                ..valid
            },
        ] {
            assert!(matches!(invalid.validate(), Err(BuildError::InvalidConfig)));
        }
        for id in [
            OperationId {
                slot: 0,
                generation: 1,
            },
            OperationId {
                slot: i32::MAX as u32 - 1,
                generation: MAX_GENERATION,
            },
        ] {
            assert_eq!(OperationId::decode(id.encode()), id);
            assert_eq!(id.encode() & CANCEL_TAG, 0);
            assert_eq!(OperationId::decode(id.encode() | CANCEL_TAG), id);
            assert_eq!(id.slot(), id.slot);
            assert_eq!(id.generation(), id.generation);
        }
    }

    #[test]
    fn rejection_returns_original_owned_request() {
        let rejection = SubmitError::new(
            SubmitErrorKind::Full,
            Submission::Timeout {
                duration: Duration::from_secs(5),
            },
        );
        assert_eq!(rejection.kind(), SubmitErrorKind::Full);
        assert!(
            matches!(rejection.into_submission(), Submission::Timeout { duration }
            if duration == Duration::from_secs(5))
        );
    }
}

// Temporary stable-storage lessons; removed after frozen conformance lands.
#[cfg(test)]
mod storage_tests {
    use super::*;

    #[test]
    fn moved_timeout_keeps_boxed_kernel_storage_and_returns_duration() {
        let resource = KernelResource::from(Submission::Timeout {
            duration: Duration::from_secs(2),
        });
        let pointer = match &resource {
            KernelResource::Timeout { timespec, .. } => std::ptr::from_ref(timespec.as_ref()),
            _ => panic!("expected timeout storage"),
        };
        let moved = Box::new(resource);
        let KernelResource::Timeout { timespec, .. } = moved.as_ref() else {
            panic!("expected timeout storage");
        };
        assert_eq!(pointer, std::ptr::from_ref(timespec.as_ref()));
        assert!(
            matches!(Submission::from(*moved), Submission::Timeout { duration }
            if duration == Duration::from_secs(2))
        );
    }

    #[test]
    fn address_storage_has_stable_layout_and_valid_lengths() {
        let mut resource = KernelResource::from(Submission::Accept {
            descriptor: OwnedFd::from(std::fs::File::open("/dev/null").unwrap()),
            multishot: false,
        });
        let KernelResource::Accept { peer, .. } = &mut resource else {
            panic!("expected accept storage");
        };
        let before = peer.pointers();
        let mut moved_resource = Box::new(resource);
        let KernelResource::Accept { peer: moved, .. } = moved_resource.as_mut() else {
            panic!("expected accept storage");
        };
        assert_eq!(before, moved.pointers());
        assert_eq!(
            *moved.length as usize,
            std::mem::size_of::<libc::sockaddr_in6>()
        );
        for (text, expected) in [
            ("127.0.0.1:8000", std::mem::size_of::<libc::sockaddr_in>()),
            ("[::1]:8000", std::mem::size_of::<libc::sockaddr_in6>()),
        ] {
            let resource = KernelResource::from(Submission::Connect {
                descriptor: OwnedFd::from(std::fs::File::open("/dev/null").unwrap()),
                address: text.parse().unwrap(),
            });
            let KernelResource::Connect { storage, .. } = &resource else {
                panic!("expected connect storage");
            };
            let before = storage.pointer_and_length();
            let moved = Box::new(resource);
            let KernelResource::Connect { storage, .. } = moved.as_ref() else {
                panic!("expected connect storage");
            };
            assert_eq!(before, storage.pointer_and_length());
            assert_eq!(before.1 as usize, expected);
        }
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
