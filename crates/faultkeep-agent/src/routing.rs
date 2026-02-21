//! Generation-fenced request routing with one mutable owner.

use crate::{admission::Generation, manifest::PluginId};
use std::error::Error;
use std::fmt;
use std::num::NonZeroUsize;
use std::time::Instant;

/// A caller-supplied correlation identifier that is never reused.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RequestId(u64);

impl RequestId {
    /// Creates a non-zero request identifier.
    #[must_use]
    pub const fn new(value: u64) -> Option<Self> {
        if value == 0 { None } else { Some(Self(value)) }
    }

    /// Returns the wire representation.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Bounds all router-owned work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouterLimits {
    /// Maximum requests pending across all plugins.
    pub global_in_flight: NonZeroUsize,
    /// Maximum requests pending for one plugin.
    pub per_plugin_in_flight: NonZeroUsize,
    /// Maximum data messages queued for one writer.
    pub writer_queue_capacity: NonZeroUsize,
    /// Maximum cancellation messages queued for one writer.
    pub control_queue_capacity: NonZeroUsize,
}

impl Default for RouterLimits {
    fn default() -> Self {
        Self {
            global_in_flight: NonZeroUsize::new(1024).expect("constant is non-zero"),
            per_plugin_in_flight: NonZeroUsize::new(64).expect("constant is non-zero"),
            writer_queue_capacity: NonZeroUsize::new(64).expect("constant is non-zero"),
            control_queue_capacity: NonZeroUsize::new(16).expect("constant is non-zero"),
        }
    }
}

/// A request accepted by the router.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteRequest {
    /// Globally unique correlation identifier.
    pub id: RequestId,
    /// Authenticated destination.
    pub plugin: PluginId,
    /// Exact destination generation.
    pub generation: Generation,
    /// Operation selected by the validated contract.
    pub operation: String,
    /// Registered payload type.
    pub payload_type: String,
    /// Validated request bytes.
    pub payload: Vec<u8>,
    /// Absolute deadline fixed at external admission, including queueing.
    pub deadline: Instant,
}

/// A bounded message for a plugin writer.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum OutboundMessage {
    /// A newly admitted request.
    Request {
        /// Correlation identifier.
        id: RequestId,
        /// Admission-time absolute deadline.
        deadline: Instant,
        /// Validated operation name.
        operation: String,
        /// Registered payload type.
        payload_type: String,
        /// Validated body.
        payload: Vec<u8>,
    },
    /// Best-effort cancellation for a request already delivered to the writer.
    Cancel {
        /// Correlation identifier to cancel.
        id: RequestId,
    },
}

/// The sole terminal result for an accepted request.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RouteOutcome {
    /// A valid response arrived from the expected stream.
    Response(Vec<u8>),
    /// Its admission-time deadline elapsed.
    Timeout,
    /// Its caller cancelled it.
    Cancelled,
    /// Its exact stream disconnected.
    Disconnected,
    /// A newer stream replaced its generation.
    StaleGeneration,
}

/// One exactly-once terminal transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Resolution {
    /// Resolved request.
    pub id: RequestId,
    /// Terminal result.
    pub outcome: RouteOutcome,
}

/// Rejection before a request becomes pending.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AdmissionError {
    /// The identifier was previously admitted or is below the high-water mark.
    DuplicateRequest,
    /// No stream exists for the plugin.
    Disconnected,
    /// The request names a non-current generation.
    StaleGeneration,
    /// The global in-flight limit was reached.
    GlobalOverloaded,
    /// The plugin in-flight limit was reached.
    PluginOverloaded,
    /// The plugin writer queue was full.
    WriterOverloaded,
    /// The timeout was zero or could not be represented.
    InvalidDeadline,
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::DuplicateRequest => "duplicate request identifier",
            Self::Disconnected => "plugin stream is disconnected",
            Self::StaleGeneration => "plugin generation is stale",
            Self::GlobalOverloaded => "global request limit reached",
            Self::PluginOverloaded => "plugin request limit reached",
            Self::WriterOverloaded => "plugin writer queue is full",
            Self::InvalidDeadline => "request deadline is invalid",
        })
    }
}

impl Error for AdmissionError {}

/// Rejection of an inbound response without resolving its waiter.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResponseError {
    /// The response repeats or arrives after a terminal transition.
    DuplicateResponse,
    /// The identifier has never been admitted.
    UnknownRequest,
    /// The response came from another plugin.
    WrongPlugin,
    /// The response came from another generation.
    WrongGeneration,
}

impl fmt::Display for ResponseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::DuplicateResponse => "request was already resolved",
            Self::UnknownRequest => "request is unknown",
            Self::WrongPlugin => "response came from the wrong plugin",
            Self::WrongGeneration => "response came from the wrong generation",
        })
    }
}

impl Error for ResponseError {}

/// Stream registration rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ConnectError {
    /// The generation is older than the active generation.
    StaleGeneration,
    /// The exact stream is already connected.
    DuplicateStream,
}
