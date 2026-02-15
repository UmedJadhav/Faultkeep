//! Versioned correlation schema and resource contracts for local agent streams.

use prost::Message;
use std::{error::Error, fmt, num::NonZeroUsize, time::Duration};

/// Protocol major emitted by this release.
pub const PROTOCOL_MAJOR: u32 = 1;
/// Protocol minor emitted by this release.
pub const PROTOCOL_MINOR: u32 = 1;
/// Oldest peer minor supported by this release.
pub const MINIMUM_PROTOCOL_MINOR: u32 = 0;

/// Correlation envelope carried by every stream frame.
///
/// Fields use stable protobuf tags. New optional fields may be added, but tags
/// must never be reused.
#[derive(Clone, PartialEq, Message)]
pub struct Envelope {
    /// Incompatible wire-contract revision.
    #[prost(uint32, tag = "1")]
    pub protocol_major: u32,
    /// Backwards-compatible wire-contract revision.
    #[prost(uint32, tag = "2")]
    pub protocol_minor: u32,
    /// Logical plugin identifier.
    #[prost(string, tag = "3")]
    pub plugin_id: String,
    /// Monotonic launch generation for the plugin.
    #[prost(uint64, tag = "4")]
    pub generation: u64,
    /// Request correlation identifier.
    #[prost(uint64, tag = "5")]
    pub request_id: u64,
    /// Numeric [`MessageKind`] value. Unknown values are retained for forwards
    /// compatibility and reported by [`Envelope::kind`].
    #[prost(int32, tag = "6")]
    pub message_kind: i32,
    /// Absolute request deadline in Unix milliseconds, or zero when absent.
    #[prost(uint64, tag = "7")]
    pub deadline_unix_ms: u64,
    /// Application-defined payload type identifier.
    #[prost(string, tag = "8")]
    pub payload_type: String,
    /// Opaque application payload.
    #[prost(bytes = "vec", tag = "9")]
    pub payload_bytes: Vec<u8>,
    /// Optional W3C trace-parent value.
    #[prost(string, tag = "10")]
    pub trace_parent: String,
}

impl Envelope {
    /// Creates an empty envelope using the version emitted by this release.
    #[must_use]
    pub fn current() -> Self {
        Self {
            protocol_major: PROTOCOL_MAJOR,
            protocol_minor: PROTOCOL_MINOR,
            plugin_id: String::new(),
            generation: 0,
            request_id: 0,
            message_kind: MessageKind::Unspecified as i32,
            deadline_unix_ms: 0,
            payload_type: String::new(),
            payload_bytes: Vec::new(),
            trace_parent: String::new(),
        }
    }

    /// Interprets the numeric message kind without rejecting future values.
    #[must_use]
    pub fn kind(&self) -> DecodedMessageKind {
        MessageKind::try_from(self.message_kind).map_or(
            DecodedMessageKind::Unknown(self.message_kind),
            DecodedMessageKind::Known,
        )
    }
}

/// Stable kinds understood by this release.
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum MessageKind {
    /// No kind was provided.
    Unspecified = 0,
    /// Initial stream registration.
    Registration = 1,
    /// Correlated request.
    Request = 2,
    /// Correlated response.
    Response = 3,
    /// Unsolicited event.
    Event = 4,
    /// Liveness probe or acknowledgement.
    Keepalive = 5,
}

/// A known message kind or an unrecognized future numeric value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodedMessageKind {
    /// Kind supported by this release.
    Known(MessageKind),
    /// Kind introduced by a newer peer.
    Unknown(i32),
}

/// Version range accepted from a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolCompatibility {
    /// Required major revision.
    pub major: u32,
    /// Oldest compatible peer minor revision.
    pub minimum_minor: u32,
}

impl ProtocolCompatibility {
    /// Checks a peer version.
    ///
    /// Minor revisions at or above the minimum are accepted, including newer
    /// revisions, because protobuf fields and message kinds are extensible.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::IncompatibleVersion`] for another major or an
    /// obsolete minor revision.
    pub fn check(self, major: u32, minor: u32) -> Result<(), ProtocolError> {
        if major != self.major || minor < self.minimum_minor {
            return Err(ProtocolError::IncompatibleVersion {
                major,
                minor,
                expected_major: self.major,
                minimum_minor: self.minimum_minor,
            });
        }
        Ok(())
    }
}

impl Default for ProtocolCompatibility {
    fn default() -> Self {
        Self {
            major: PROTOCOL_MAJOR,
            minimum_minor: MINIMUM_PROTOCOL_MINOR,
        }
    }
}

/// Hard allocation and wire-size limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolLimits {
    /// Largest length-prefixed protobuf message.
    pub max_frame_bytes: usize,
    /// Largest decoded protobuf envelope.
    pub max_message_bytes: usize,
    /// Largest opaque payload.
    pub max_payload_bytes: usize,
    /// Largest plugin or payload-type identifier.
    pub max_identifier_bytes: usize,
    /// Largest trace-parent value.
    pub max_trace_parent_bytes: usize,
}

impl ProtocolLimits {
    /// Validates internal limit relationships.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidConfiguration`] for zero limits or when
    /// the message limit exceeds the frame limit.
    pub fn validate(self) -> Result<(), ProtocolError> {
        if self.max_frame_bytes == 0
            || self.max_message_bytes == 0
            || self.max_payload_bytes == 0
            || self.max_identifier_bytes == 0
            || self.max_trace_parent_bytes == 0
            || self.max_message_bytes > self.max_frame_bytes
            || self.max_payload_bytes > self.max_message_bytes
        {
            return Err(ProtocolError::InvalidConfiguration);
        }
        Ok(())
    }
}

impl Default for ProtocolLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: 1_048_576,
            max_message_bytes: 1_048_576,
            max_payload_bytes: 786_432,
            max_identifier_bytes: 256,
            max_trace_parent_bytes: 512,
        }
    }
}

/// Keepalive and backpressure policy for one stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamPolicy {
    /// Interval between idle liveness probes.
    pub keepalive_interval: Duration,
    /// Maximum time to wait for a liveness acknowledgement.
    pub keepalive_timeout: Duration,
    /// Maximum number of messages waiting to be written.
    pub queue_capacity: NonZeroUsize,
    /// Wire and allocation limits.
    pub limits: ProtocolLimits,
}

impl StreamPolicy {
    /// Validates the stream policy.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidConfiguration`] when durations are zero,
    /// the timeout is not shorter than the interval, or limits are inconsistent.
    pub fn validate(self) -> Result<(), ProtocolError> {
        self.limits.validate()?;
        if self.keepalive_interval.is_zero()
            || self.keepalive_timeout.is_zero()
            || self.keepalive_timeout >= self.keepalive_interval
        {
            return Err(ProtocolError::InvalidConfiguration);
        }
        Ok(())
    }
}

impl Default for StreamPolicy {
    fn default() -> Self {
        Self {
            keepalive_interval: Duration::from_secs(30),
            keepalive_timeout: Duration::from_secs(10),
            queue_capacity: NonZeroUsize::new(64).expect("the default queue capacity is non-zero"),
            limits: ProtocolLimits::default(),
        }
    }
}

/// Wire-protocol failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProtocolError {
    /// The peer version is not compatible.
    IncompatibleVersion {
        /// Peer major revision.
        major: u32,
        /// Peer minor revision.
        minor: u32,
        /// Required major revision.
        expected_major: u32,
        /// Oldest accepted peer minor revision.
        minimum_minor: u32,
    },
    /// Limits or keepalive values are internally inconsistent.
    InvalidConfiguration,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IncompatibleVersion {
                major,
                minor,
                expected_major,
                minimum_minor,
            } => write!(
                formatter,
                "peer protocol {major}.{minor} is incompatible with major {expected_major} and minimum minor {minimum_minor}"
            ),
            Self::InvalidConfiguration => formatter.write_str("invalid protocol configuration"),
        }
    }
}

impl Error for ProtocolError {}
