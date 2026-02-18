//! One-shot admission for locally launched plugin processes.

use crate::manifest::PluginId;
use std::time::Instant;

/// A monotonically increasing plugin process generation.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Generation(u64);

impl Generation {
    /// Creates a non-zero generation.
    #[must_use]
    pub const fn new(value: u64) -> Option<Self> {
        if value == 0 { None } else { Some(Self(value)) }
    }

    /// Returns the numeric generation.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Stable launch identity assigned by the process owner.
///
/// The nonce distinguishes successive processes even if the kernel reuses a
/// numeric PID. Admission compares the PID reported by the kernel and returns
/// the complete identity to downstream generation-fenced code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessIdentity {
    pid: u32,
    nonce: u64,
}

impl ProcessIdentity {
    /// Creates a process identity from a kernel PID and owner-issued nonce.
    #[must_use]
    pub const fn new(pid: u32, nonce: u64) -> Option<Self> {
        if pid == 0 || nonce == 0 {
            None
        } else {
            Some(Self { pid, nonce })
        }
    }

    /// Returns the kernel PID captured at launch.
    #[must_use]
    pub const fn pid(self) -> u32 {
        self.pid
    }

    /// Returns the process-owner-issued identity nonce.
    #[must_use]
    pub const fn nonce(self) -> u64 {
        self.nonce
    }
}

/// Kernel-authenticated credentials for a connected Unix-domain socket peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerCredentials {
    /// Peer process ID.
    pub pid: u32,
    /// Peer user ID.
    pub uid: u32,
    /// Peer primary group ID.
    pub gid: u32,
}

/// A one-shot authorization created for a newly launched process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaunchExpectation {
    /// Plugin that may register.
    pub plugin: PluginId,
    /// Exact process generation that may register.
    pub generation: Generation,
    /// Stable process identity assigned at launch.
    pub process: ProcessIdentity,
    /// Required kernel user ID.
    pub uid: u32,
    /// Required kernel primary group ID.
    pub gid: u32,
    /// Registration deadline.
    pub expires_at: Instant,
}

/// Registration fields extracted from the first protocol message.
#[derive(Clone, Copy, Debug)]
pub struct Registration<'a> {
    /// Self-reported plugin ID, verified against a launch expectation.
    pub plugin: &'a PluginId,
    /// Self-reported generation, verified against a launch expectation.
    pub generation: Generation,
}

/// The protocol classification of a connection's first complete message.
#[derive(Clone, Copy, Debug)]
pub enum FirstMessage<'a> {
    /// A registration request.
    Registration(Registration<'a>),
    /// Any non-registration message kind.
    Other,
}

/// Identity bound to an admitted stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedIdentity {
    /// Authenticated plugin ID.
    pub plugin: PluginId,
    /// Authenticated process generation.
    pub generation: Generation,
    /// Stable identity of the launched process.
    pub process: ProcessIdentity,
}
