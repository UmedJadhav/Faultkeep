//! Generation-fenced request routing with one mutable owner.

use crate::{admission::Generation, manifest::PluginId};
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
