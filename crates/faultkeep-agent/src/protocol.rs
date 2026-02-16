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
    /// Checks version, identity, and configured message limits.
    ///
    /// Unknown protobuf fields, payload types, and message-kind values are
    /// intentionally tolerated so a newer peer can be handled explicitly by
    /// the application layer.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] when the version is incompatible, required
    /// correlation fields are absent, or a configured limit is exceeded.
    pub fn validate(
        &self,
        compatibility: ProtocolCompatibility,
        limits: ProtocolLimits,
    ) -> Result<(), ProtocolError> {
        compatibility.check(self.protocol_major, self.protocol_minor)?;
        limits.validate()?;

        if self.plugin_id.is_empty() {
            return Err(ProtocolError::MissingField("plugin_id"));
        }
        if self.message_kind == MessageKind::Unspecified as i32 {
            return Err(ProtocolError::MissingField("message_kind"));
        }
        if self.plugin_id.len() > limits.max_identifier_bytes {
            return Err(ProtocolError::FieldTooLarge {
                field: "plugin_id",
                actual: self.plugin_id.len(),
                maximum: limits.max_identifier_bytes,
            });
        }
        if self.payload_type.len() > limits.max_identifier_bytes {
            return Err(ProtocolError::FieldTooLarge {
                field: "payload_type",
                actual: self.payload_type.len(),
                maximum: limits.max_identifier_bytes,
            });
        }
        if self.trace_parent.len() > limits.max_trace_parent_bytes {
            return Err(ProtocolError::FieldTooLarge {
                field: "trace_parent",
                actual: self.trace_parent.len(),
                maximum: limits.max_trace_parent_bytes,
            });
        }
        if self.payload_bytes.len() > limits.max_payload_bytes {
            return Err(ProtocolError::FieldTooLarge {
                field: "payload_bytes",
                actual: self.payload_bytes.len(),
                maximum: limits.max_payload_bytes,
            });
        }

        let encoded = self.encoded_len();
        if encoded > limits.max_message_bytes {
            return Err(ProtocolError::MessageTooLarge {
                actual: encoded,
                maximum: limits.max_message_bytes,
            });
        }
        Ok(())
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

/// Encodes validated envelopes as big-endian length-prefixed protobuf frames.
#[derive(Clone, Copy, Debug)]
pub struct FrameEncoder {
    compatibility: ProtocolCompatibility,
    limits: ProtocolLimits,
}

impl FrameEncoder {
    /// Creates an encoder after validating its limits.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidConfiguration`] for inconsistent limits.
    pub fn new(
        compatibility: ProtocolCompatibility,
        limits: ProtocolLimits,
    ) -> Result<Self, ProtocolError> {
        limits.validate()?;
        Ok(Self {
            compatibility,
            limits,
        })
    }

    /// Encodes one envelope with a four-byte length prefix.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] when validation fails, the frame is too large,
    /// or protobuf encoding fails.
    pub fn encode(&self, envelope: &Envelope) -> Result<Vec<u8>, ProtocolError> {
        envelope.validate(self.compatibility, self.limits)?;
        let encoded_len = envelope.encoded_len();
        if encoded_len > self.limits.max_frame_bytes {
            return Err(ProtocolError::FrameTooLarge {
                actual: encoded_len,
                maximum: self.limits.max_frame_bytes,
            });
        }
        let wire_len = u32::try_from(encoded_len).map_err(|_| ProtocolError::FrameTooLarge {
            actual: encoded_len,
            maximum: u32::MAX as usize,
        })?;
        let mut frame = Vec::with_capacity(4 + encoded_len);
        frame.extend_from_slice(&wire_len.to_be_bytes());
        envelope.encode(&mut frame).map_err(ProtocolError::Encode)?;
        Ok(frame)
    }
}

/// Stateful decoder for a length-prefixed protobuf stream.
///
/// All partial header and payload bytes are owned by the decoder. Dropping a
/// read future between calls therefore cannot discard protocol state.
#[derive(Debug)]
pub struct FrameDecoder {
    compatibility: ProtocolCompatibility,
    limits: ProtocolLimits,
    header: [u8; 4],
    header_len: usize,
    expected_len: Option<usize>,
    frame: Vec<u8>,
    poisoned: bool,
}

impl FrameDecoder {
    /// Creates a decoder after validating its limits.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidConfiguration`] for inconsistent limits.
    pub fn new(
        compatibility: ProtocolCompatibility,
        limits: ProtocolLimits,
    ) -> Result<Self, ProtocolError> {
        limits.validate()?;
        Ok(Self {
            compatibility,
            limits,
            header: [0; 4],
            header_len: 0,
            expected_len: None,
            frame: Vec::new(),
            poisoned: false,
        })
    }

    /// Consumes any number of stream bytes and returns every complete envelope.
    ///
    /// Partial headers and payloads remain buffered for the next call. The
    /// decoder allocates no more than the configured maximum frame size.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] for malformed or oversized input. Such an error
    /// poisons the decoder because the stream can no longer be resynchronized.
    pub fn feed(&mut self, input: &[u8]) -> Result<Vec<Envelope>, ProtocolError> {
        if self.poisoned {
            return Err(ProtocolError::DecoderPoisoned);
        }

        match self.feed_inner(input) {
            Ok(envelopes) => Ok(envelopes),
            Err(error) => {
                self.poisoned = true;
                Err(error)
            }
        }
    }

    /// Reports whether the stream ended at a frame boundary.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::UnexpectedEof`] when a header or payload is
    /// incomplete, or [`ProtocolError::DecoderPoisoned`] after an earlier error.
    pub fn finish(&self) -> Result<(), ProtocolError> {
        if self.poisoned {
            return Err(ProtocolError::DecoderPoisoned);
        }
        if self.header_len != 0 || self.expected_len.is_some() {
            return Err(ProtocolError::UnexpectedEof {
                buffered: self.header_len + self.frame.len(),
                expected: self.expected_len.map_or(4, |length| 4 + length),
            });
        }
        Ok(())
    }

    fn feed_inner(&mut self, input: &[u8]) -> Result<Vec<Envelope>, ProtocolError> {
        let mut envelopes = Vec::new();
        let mut cursor = 0;

        while cursor < input.len() {
            if self.expected_len.is_none() {
                let needed = 4 - self.header_len;
                let copied = needed.min(input.len() - cursor);
                self.header[self.header_len..self.header_len + copied]
                    .copy_from_slice(&input[cursor..cursor + copied]);
                self.header_len += copied;
                cursor += copied;

                if self.header_len != 4 {
                    continue;
                }

                let frame_len = u32::from_be_bytes(self.header) as usize;
                if frame_len == 0 {
                    return Err(ProtocolError::EmptyFrame);
                }
                if frame_len > self.limits.max_frame_bytes {
                    return Err(ProtocolError::FrameTooLarge {
                        actual: frame_len,
                        maximum: self.limits.max_frame_bytes,
                    });
                }
                if frame_len > self.limits.max_message_bytes {
                    return Err(ProtocolError::MessageTooLarge {
                        actual: frame_len,
                        maximum: self.limits.max_message_bytes,
                    });
                }
                self.frame.clear();
                self.frame.reserve(frame_len);
                self.expected_len = Some(frame_len);
            }

            let expected_len = self
                .expected_len
                .expect("a complete header always establishes a frame length");
            let needed = expected_len - self.frame.len();
            let copied = needed.min(input.len() - cursor);
            self.frame
                .extend_from_slice(&input[cursor..cursor + copied]);
            cursor += copied;

            if self.frame.len() == expected_len {
                let encoded = std::mem::take(&mut self.frame);
                self.expected_len = None;
                self.header_len = 0;
                let envelope =
                    Envelope::decode(encoded.as_slice()).map_err(ProtocolError::Decode)?;
                envelope.validate(self.compatibility, self.limits)?;
                envelopes.push(envelope);
            }
        }

        Ok(envelopes)
    }
}

/// Wire-protocol failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProtocolError {
    /// Stream ended in the middle of a header or payload.
    UnexpectedEof {
        /// Bytes retained by the decoder.
        buffered: usize,
        /// Total bytes required to complete the current frame.
        expected: usize,
    },
    /// The peer announced an empty frame.
    EmptyFrame,
    /// A frame exceeded its configured maximum.
    FrameTooLarge {
        /// Observed frame length.
        actual: usize,
        /// Configured maximum.
        maximum: usize,
    },
    /// An encoded envelope exceeded its configured maximum.
    MessageTooLarge {
        /// Observed message length.
        actual: usize,
        /// Configured maximum.
        maximum: usize,
    },
    /// A string or byte field exceeded its configured maximum.
    FieldTooLarge {
        /// Field name.
        field: &'static str,
        /// Observed byte length.
        actual: usize,
        /// Configured maximum.
        maximum: usize,
    },
    /// A required correlation field was absent.
    MissingField(&'static str),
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
    /// The decoder already observed unrecoverable stream corruption.
    DecoderPoisoned,
    /// Protobuf encoding failed.
    Encode(prost::EncodeError),
    /// Protobuf decoding failed.
    Decode(prost::DecodeError),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof { buffered, expected } => write!(
                formatter,
                "stream ended with {buffered} buffered bytes; {expected} bytes were required"
            ),
            Self::EmptyFrame => formatter.write_str("empty protocol frame"),
            Self::FrameTooLarge { actual, maximum } => {
                write!(formatter, "frame is {actual} bytes; maximum is {maximum}")
            }
            Self::MessageTooLarge { actual, maximum } => {
                write!(formatter, "message is {actual} bytes; maximum is {maximum}")
            }
            Self::FieldTooLarge {
                field,
                actual,
                maximum,
            } => write!(
                formatter,
                "field {field} is {actual} bytes; maximum is {maximum}"
            ),
            Self::MissingField(field) => write!(formatter, "required field {field} is missing"),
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
            Self::DecoderPoisoned => formatter.write_str("protocol decoder is poisoned"),
            Self::Encode(error) => write!(formatter, "protobuf encoding failed: {error}"),
            Self::Decode(error) => write!(formatter, "protobuf decoding failed: {error}"),
        }
    }
}

impl Error for ProtocolError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            Self::Decode(error) => Some(error),
            _ => None,
        }
    }
}
