//! One-shot admission for locally launched plugin processes.

use crate::{
    manifest::PluginId,
    protocol::{DecodedMessageKind, Envelope, MessageKind},
};
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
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

impl PeerCredentials {
    /// Reads the credentials captured by Linux when the socket connected.
    ///
    /// # Errors
    ///
    /// Returns an operating-system error when the descriptor is not a
    /// connected socket or its peer credentials cannot be read.
    #[cfg(target_os = "linux")]
    pub fn from_socket(socket: impl std::os::fd::AsFd) -> io::Result<Self> {
        let credentials = rustix::net::sockopt::socket_peercred(socket)?;
        let pid = u32::try_from(credentials.pid.as_raw_pid())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "peer PID is negative"))?;
        Ok(Self {
            pid,
            uid: credentials.uid.as_raw(),
            gid: credentials.gid.as_raw(),
        })
    }

    /// Reports that peer credential acquisition is unavailable off Linux.
    ///
    /// # Errors
    ///
    /// Always returns [`io::ErrorKind::Unsupported`].
    #[cfg(not(target_os = "linux"))]
    pub fn from_socket(_socket: impl std::os::fd::AsFd) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "peer credentials require Linux",
        ))
    }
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

/// Atomic store for current, unconsumed launch expectations.
#[derive(Debug, Default)]
pub struct AdmissionRegistry {
    expectations: Mutex<BTreeMap<PluginId, LaunchExpectation>>,
}

impl AdmissionRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Installs a launch expectation, replacing only an older generation.
    ///
    /// # Errors
    ///
    /// Returns [`AdmissionError::StaleExpectation`] if the same or a newer
    /// generation is already current, or [`AdmissionError::RegistryPoisoned`]
    /// if a prior panic poisoned the registry.
    pub fn install(&self, expectation: LaunchExpectation) -> Result<(), AdmissionError> {
        let mut expectations = self.lock()?;
        if let Some(current) = expectations.get(&expectation.plugin)
            && current.generation >= expectation.generation
        {
            return Err(AdmissionError::StaleExpectation {
                current: current.generation,
                proposed: expectation.generation,
            });
        }
        expectations.insert(expectation.plugin.clone(), expectation);
        Ok(())
    }

    /// Authenticates and atomically consumes the expectation for a stream.
    ///
    /// The caller must invoke this exactly once for the first decoded message.
    /// Failed authentication never consumes a live expectation. An expired
    /// expectation is removed immediately and cannot be replayed.
    ///
    /// # Errors
    ///
    /// Returns a typed rejection when the first message is not registration,
    /// no current expectation exists, the deadline passed, or any reported or
    /// kernel-authenticated identity component differs.
    pub fn admit(
        &self,
        first: FirstMessage<'_>,
        peer: PeerCredentials,
        now: Instant,
    ) -> Result<AdmittedIdentity, AdmissionError> {
        let FirstMessage::Registration(registration) = first else {
            return Err(AdmissionError::RegistrationRequired);
        };
        let mut expectations = self.lock()?;
        let Some(expected) = expectations.get(registration.plugin) else {
            return Err(AdmissionError::NoExpectation);
        };
        if now >= expected.expires_at {
            expectations.remove(registration.plugin);
            return Err(AdmissionError::ExpectationExpired);
        }
        if registration.generation != expected.generation {
            return Err(AdmissionError::GenerationMismatch);
        }
        if peer.pid != expected.process.pid() {
            return Err(AdmissionError::ProcessMismatch);
        }
        if peer.uid != expected.uid {
            return Err(AdmissionError::UserMismatch);
        }
        if peer.gid != expected.gid {
            return Err(AdmissionError::GroupMismatch);
        }

        let consumed = expectations
            .remove(registration.plugin)
            .ok_or(AdmissionError::NoExpectation)?;
        Ok(AdmittedIdentity {
            plugin: consumed.plugin,
            generation: consumed.generation,
            process: consumed.process,
        })
    }

    /// Authenticates the first decoded protocol envelope and atomically consumes
    /// its launch expectation.
    ///
    /// # Errors
    ///
    /// Returns a typed rejection if the envelope is not a well-formed
    /// registration or its reported and kernel-authenticated identity does not
    /// match the current launch expectation.
    pub fn admit_envelope(
        &self,
        envelope: &Envelope,
        peer: PeerCredentials,
        now: Instant,
    ) -> Result<AdmittedIdentity, AdmissionError> {
        if envelope.kind() != DecodedMessageKind::Known(MessageKind::Registration) {
            return Err(AdmissionError::RegistrationRequired);
        }
        let plugin =
            PluginId::new(&envelope.plugin_id).map_err(|_| AdmissionError::InvalidRegistration)?;
        let generation =
            Generation::new(envelope.generation).ok_or(AdmissionError::InvalidRegistration)?;
        self.admit(
            FirstMessage::Registration(Registration {
                plugin: &plugin,
                generation,
            }),
            peer,
            now,
        )
    }

    fn lock(
        &self,
    ) -> Result<MutexGuard<'_, BTreeMap<PluginId, LaunchExpectation>>, AdmissionError> {
        self.expectations
            .lock()
            .map_err(|_| AdmissionError::RegistryPoisoned)
    }
}

/// Exact ownership and mode required for an IPC directory and socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocketAccessPolicy {
    /// Required owner user ID.
    pub uid: u32,
    /// Required owner group ID.
    pub gid: u32,
    /// Required directory permission bits, excluding the file-type bits.
    pub directory_mode: u32,
    /// Required socket permission bits, excluding the file-type bits.
    pub socket_mode: u32,
}

/// Verifies that the IPC directory and socket have explicit safe metadata.
///
/// Symlinks and non-socket files are rejected. Modes must match the policy
/// exactly, preventing newly added group or world access from going unnoticed.
///
/// # Errors
///
/// Returns a typed metadata or policy error for either path.
#[cfg(unix)]
pub fn validate_socket_access(
    directory: &Path,
    socket: &Path,
    policy: SocketAccessPolicy,
) -> Result<(), SocketAccessError> {
    use std::os::unix::fs::FileTypeExt;

    if policy.directory_mode & !0o770 != 0 {
        return Err(SocketAccessError::UnsafePolicy {
            component: "directory",
            mode: policy.directory_mode,
        });
    }
    if policy.socket_mode & !0o660 != 0 {
        return Err(SocketAccessError::UnsafePolicy {
            component: "socket",
            mode: policy.socket_mode,
        });
    }

    let directory_metadata = metadata(directory)?;
    if !directory_metadata.file_type().is_dir() {
        return Err(SocketAccessError::WrongFileType {
            path: directory.to_path_buf(),
            expected: "directory",
        });
    }
    validate_metadata(
        directory,
        &directory_metadata,
        policy.uid,
        policy.gid,
        policy.directory_mode,
    )?;

    let socket_metadata = metadata(socket)?;
    if !socket_metadata.file_type().is_socket() {
        return Err(SocketAccessError::WrongFileType {
            path: socket.to_path_buf(),
            expected: "Unix-domain socket",
        });
    }
    validate_metadata(
        socket,
        &socket_metadata,
        policy.uid,
        policy.gid,
        policy.socket_mode,
    )
}

#[cfg(not(unix))]
pub fn validate_socket_access(
    _directory: &Path,
    _socket: &Path,
    _policy: SocketAccessPolicy,
) -> Result<(), SocketAccessError> {
    Err(SocketAccessError::Unsupported)
}

#[cfg(unix)]
fn metadata(path: &Path) -> Result<fs::Metadata, SocketAccessError> {
    fs::symlink_metadata(path).map_err(|source| SocketAccessError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(unix)]
fn validate_metadata(
    path: &Path,
    metadata: &fs::Metadata,
    expected_uid: u32,
    expected_gid: u32,
    expected_mode: u32,
) -> Result<(), SocketAccessError> {
    use std::os::unix::fs::MetadataExt;

    if metadata.uid() != expected_uid || metadata.gid() != expected_gid {
        return Err(SocketAccessError::WrongOwner {
            path: path.to_path_buf(),
            expected_uid,
            expected_gid,
            actual_uid: metadata.uid(),
            actual_gid: metadata.gid(),
        });
    }
    let actual_mode = metadata.mode() & 0o7777;
    if actual_mode != expected_mode {
        return Err(SocketAccessError::WrongMode {
            path: path.to_path_buf(),
            expected: expected_mode,
            actual: actual_mode,
        });
    }
    Ok(())
}

/// A peer-admission rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AdmissionError {
    /// The first message was not registration.
    RegistrationRequired,
    /// The registration did not contain a valid plugin or generation.
    InvalidRegistration,
    /// No launch expectation exists for the reported plugin.
    NoExpectation,
    /// The launch expectation reached its deadline.
    ExpectationExpired,
    /// The reported generation is not current.
    GenerationMismatch,
    /// The kernel-authenticated PID differs from the launched process.
    ProcessMismatch,
    /// The kernel-authenticated UID differs from the launch identity.
    UserMismatch,
    /// The kernel-authenticated GID differs from the launch identity.
    GroupMismatch,
    /// An expectation attempted to replace the same or a newer generation.
    StaleExpectation {
        /// Current generation.
        current: Generation,
        /// Rejected generation.
        proposed: Generation,
    },
    /// A prior panic poisoned the registry lock.
    RegistryPoisoned,
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RegistrationRequired => {
                formatter.write_str("registration must be the first message")
            }
            Self::InvalidRegistration => formatter.write_str("registration identity is invalid"),
            Self::NoExpectation => formatter.write_str("no current launch expectation"),
            Self::ExpectationExpired => formatter.write_str("launch expectation expired"),
            Self::GenerationMismatch => {
                formatter.write_str("registration generation does not match")
            }
            Self::ProcessMismatch => formatter.write_str("peer process does not match"),
            Self::UserMismatch => formatter.write_str("peer user does not match"),
            Self::GroupMismatch => formatter.write_str("peer group does not match"),
            Self::StaleExpectation { .. } => formatter.write_str("launch expectation is not newer"),
            Self::RegistryPoisoned => formatter.write_str("admission registry is poisoned"),
        }
    }
}

impl Error for AdmissionError {}

/// Unsafe ownership, file type, or mode on an IPC path.
#[derive(Debug)]
#[non_exhaustive]
pub enum SocketAccessError {
    /// Metadata could not be read.
    Io {
        /// Path whose metadata was requested.
        path: PathBuf,
        /// Underlying operating-system error.
        source: io::Error,
    },
    /// A path had the wrong filesystem type.
    WrongFileType {
        /// Rejected path.
        path: PathBuf,
        /// Required filesystem type.
        expected: &'static str,
    },
    /// A path's owner or group did not match policy.
    WrongOwner {
        /// Rejected path.
        path: PathBuf,
        /// Required user ID.
        expected_uid: u32,
        /// Required group ID.
        expected_gid: u32,
        /// Observed user ID.
        actual_uid: u32,
        /// Observed group ID.
        actual_gid: u32,
    },
    /// A path's permission mode did not match policy.
    WrongMode {
        /// Rejected path.
        path: PathBuf,
        /// Required permission bits.
        expected: u32,
        /// Observed permission bits.
        actual: u32,
    },
    /// Configured permission bits would expose an IPC path too broadly.
    UnsafePolicy {
        /// Policy component that was unsafe.
        component: &'static str,
        /// Rejected permission bits.
        mode: u32,
    },
    /// Filesystem metadata cannot be validated on this platform.
    Unsupported,
}

impl fmt::Display for SocketAccessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, .. } => write!(formatter, "cannot inspect {}", path.display()),
            Self::WrongFileType { path, expected } => {
                write!(formatter, "{} is not a {expected}", path.display())
            }
            Self::WrongOwner { path, .. } => {
                write!(formatter, "{} has an unexpected owner", path.display())
            }
            Self::WrongMode { path, .. } => {
                write!(formatter, "{} has an unexpected mode", path.display())
            }
            Self::UnsafePolicy { component, .. } => {
                write!(formatter, "configured {component} mode is unsafe")
            }
            Self::Unsupported => formatter.write_str("socket access validation is unsupported"),
        }
    }
}

impl Error for SocketAccessError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
