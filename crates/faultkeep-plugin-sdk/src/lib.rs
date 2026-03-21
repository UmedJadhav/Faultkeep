//! Typed, generation-fenced sessions for local plugins.

use faultkeep_agent::{
    admission::Generation,
    manifest::PluginId,
    protocol::{
        DecodedMessageKind, Envelope, FrameDecoder, FrameEncoder, MessageKind,
        ProtocolCompatibility, ProtocolError, ProtocolLimits,
    },
};
use std::{
    error::Error,
    fmt,
    io::{self, Read, Write},
    time::Duration,
};

/// A bounded typed operation exposed by a plugin.
pub trait PluginOperation {
    /// Typed request delivered inside the process.
    type Request;
    /// Typed response returned across the local session.
    type Response;
    /// Stable registered payload type URL.
    const TYPE_URL: &'static str;

    /// Decodes and validates a bounded request payload.
    fn decode_request(payload: &[u8]) -> Result<Self::Request, OperationError>;

    /// Encodes a response while enforcing the configured response limit.
    fn encode_response(
        response: &Self::Response,
        maximum_bytes: usize,
    ) -> Result<Vec<u8>, OperationError>;
}

/// Handles one typed operation without exposing runtime identities over IPC.
pub trait OperationHandler<O: PluginOperation> {
    /// Handles one validated request.
    fn handle(&mut self, request: O::Request) -> Result<O::Response, OperationError>;
}

/// Stable operation failures suitable for a wire-level error mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum OperationError {
    /// Request bytes did not satisfy the operation schema.
    InvalidPayload,
    /// A bounded response would exceed its configured maximum.
    ResponseTooLarge,
    /// The internal runtime could not accept or complete the request.
    RuntimeUnavailable,
}

impl fmt::Display for OperationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPayload => "operation payload is invalid",
            Self::ResponseTooLarge => "operation response exceeds its limit",
            Self::RuntimeUnavailable => "operation runtime is unavailable",
        })
    }
}

impl Error for OperationError {}

/// Authenticated identity of one local plugin session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionIdentity {
    /// Validated plugin identifier.
    pub plugin: PluginId,
    /// Current process generation.
    pub generation: Generation,
}

/// Limits applied by a typed session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionLimits {
    /// Wire protocol allocation limits.
    pub protocol: ProtocolLimits,
    /// Maximum encoded response body.
    pub maximum_response_bytes: usize,
    /// Blocking stream read/write deadline.
    pub stream_timeout: Duration,
}

impl SessionLimits {
    fn validate(self) -> Result<Self, SessionError> {
        if self.maximum_response_bytes == 0 || self.stream_timeout.is_zero() {
            return Err(SessionError::InvalidConfiguration);
        }
        FrameEncoder::new(ProtocolCompatibility::default(), self.protocol)
            .map_err(SessionError::Protocol)?;
        Ok(self)
    }
}

/// A generation-fenced typed adapter for one registered operation.
#[derive(Debug)]
pub struct TypedSession<O, H> {
    identity: SessionIdentity,
    limits: SessionLimits,
    decoder: FrameDecoder,
    encoder: FrameEncoder,
    handler: H,
    _operation: std::marker::PhantomData<fn() -> O>,
}

impl<O, H> TypedSession<O, H>
where
    O: PluginOperation,
    H: OperationHandler<O>,
{
    /// Creates a typed session after validating all bounds.
    ///
    /// # Errors
    ///
    /// Returns an error for zero bounds or inconsistent protocol limits.
    pub fn new(
        identity: SessionIdentity,
        limits: SessionLimits,
        handler: H,
    ) -> Result<Self, SessionError> {
        let limits = limits.validate()?;
        let compatibility = ProtocolCompatibility::default();
        Ok(Self {
            identity,
            limits,
            decoder: FrameDecoder::new(compatibility, limits.protocol)
                .map_err(SessionError::Protocol)?,
            encoder: FrameEncoder::new(compatibility, limits.protocol)
                .map_err(SessionError::Protocol)?,
            handler,
            _operation: std::marker::PhantomData,
        })
    }

    /// Maps one validated wire request into a typed local operation.
    ///
    /// # Errors
    ///
    /// Rejects stale identities, non-request messages, unregistered payload
    /// types, invalid bodies, and handler failures.
    pub fn handle_envelope(&mut self, request: Envelope) -> Result<Envelope, SessionError> {
        if request.plugin_id != self.identity.plugin.as_str()
            || request.generation != self.identity.generation.get()
        {
            return Err(SessionError::StaleGeneration);
        }
        if request.kind() != DecodedMessageKind::Known(MessageKind::Request) {
            return Err(SessionError::UnexpectedMessage);
        }
        if request.payload_type != O::TYPE_URL {
            return Err(SessionError::UnsupportedOperation);
        }
        let typed = O::decode_request(&request.payload_bytes).map_err(SessionError::Operation)?;
        let response = self
            .handler
            .handle(typed)
            .map_err(SessionError::Operation)?;
        let payload = O::encode_response(&response, self.limits.maximum_response_bytes)
            .map_err(SessionError::Operation)?;
        let mut envelope = Envelope::current();
        envelope.plugin_id = request.plugin_id;
        envelope.generation = request.generation;
        envelope.request_id = request.request_id;
        envelope.message_kind = MessageKind::Response as i32;
        envelope.deadline_unix_ms = request.deadline_unix_ms;
        envelope.payload_type = O::TYPE_URL.to_owned();
        envelope.payload_bytes = payload;
        envelope.trace_parent = request.trace_parent;
        Ok(envelope)
    }

    /// Serves exactly one framed request on an authenticated Unix stream.
    ///
    /// The caller owns registration and peer authentication. This method keeps
    /// framing bounded and never exports internal actor handles or identifiers.
    ///
    /// # Errors
    ///
    /// Returns an error for timeout, EOF, malformed framing, identity mismatch,
    /// handler failure, or response write failure.
    #[cfg(unix)]
    pub fn serve_one(
        &mut self,
        stream: &mut std::os::unix::net::UnixStream,
    ) -> Result<(), SessionError> {
        stream
            .set_read_timeout(Some(self.limits.stream_timeout))
            .map_err(SessionError::Io)?;
        stream
            .set_write_timeout(Some(self.limits.stream_timeout))
            .map_err(SessionError::Io)?;
        let mut chunk = [0_u8; 8 * 1024];
        let request = loop {
            let read = stream.read(&mut chunk).map_err(SessionError::Io)?;
            if read == 0 {
                return Err(SessionError::UnexpectedEof);
            }
            let mut frames = self
                .decoder
                .feed(&chunk[..read])
                .map_err(SessionError::Protocol)?;
            if frames.len() > 1 {
                return Err(SessionError::UnexpectedMessage);
            }
            if let Some(frame) = frames.pop() {
                break frame;
            }
        };
        let response = self.handle_envelope(request)?;
        let encoded = self
            .encoder
            .encode(&response)
            .map_err(SessionError::Protocol)?;
        stream.write_all(&encoded).map_err(SessionError::Io)
    }
}

/// Local session failure without payload disclosure.
#[derive(Debug)]
#[non_exhaustive]
pub enum SessionError {
    /// Session limits were zero or inconsistent.
    InvalidConfiguration,
    /// Stream ended before a complete request arrived.
    UnexpectedEof,
    /// Request belongs to another plugin generation.
    StaleGeneration,
    /// The frame kind was not a request.
    UnexpectedMessage,
    /// The payload type is not registered for this adapter.
    UnsupportedOperation,
    /// Typed operation processing failed.
    Operation(OperationError),
    /// Wire framing failed.
    Protocol(ProtocolError),
    /// Local stream I/O failed.
    Io(io::Error),
}

impl fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidConfiguration => "session configuration is invalid",
            Self::UnexpectedEof => "session ended before a request arrived",
            Self::StaleGeneration => "request belongs to a stale generation",
            Self::UnexpectedMessage => "session received an unexpected message",
            Self::UnsupportedOperation => "operation is not registered",
            Self::Operation(_) => "typed operation failed",
            Self::Protocol(_) => "session protocol failed",
            Self::Io(_) => "session I/O failed",
        })
    }
}

impl Error for SessionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Operation(error) => Some(error),
            Self::Protocol(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}
