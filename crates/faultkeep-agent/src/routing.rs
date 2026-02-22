//! Generation-fenced request routing with one mutable owner.

use crate::{admission::Generation, manifest::PluginId};
use std::collections::{BTreeMap, VecDeque};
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

#[derive(Debug)]
struct StreamState {
    generation: Generation,
    data: VecDeque<OutboundMessage>,
    control: VecDeque<OutboundMessage>,
}

#[derive(Debug)]
struct Pending {
    plugin: PluginId,
    generation: Generation,
    deadline: Instant,
    delivered: bool,
}

/// Mutable request state intended to live in one owner task.
///
/// All state transitions require `&mut self`; callers communicate with the
/// owner through their runtime's bounded command channel. No pending-table
/// lock is exposed or required.
#[derive(Debug)]
pub struct RequestRouter {
    limits: RouterLimits,
    streams: BTreeMap<PluginId, StreamState>,
    pending: BTreeMap<RequestId, Pending>,
    per_plugin: BTreeMap<PluginId, usize>,
    highest_request: Option<RequestId>,
}

impl RequestRouter {
    /// Creates an empty router with validated non-zero limits.
    #[must_use]
    pub fn new(limits: RouterLimits) -> Self {
        Self {
            limits,
            streams: BTreeMap::new(),
            pending: BTreeMap::new(),
            per_plugin: BTreeMap::new(),
            highest_request: None,
        }
    }

    /// Connects a generation and resolves requests belonging to a replaced one.
    ///
    /// # Errors
    ///
    /// Rejects duplicate or older streams.
    pub fn connect(
        &mut self,
        plugin: PluginId,
        generation: Generation,
    ) -> Result<Vec<Resolution>, ConnectError> {
        if let Some(current) = self.streams.get(&plugin) {
            if generation < current.generation {
                return Err(ConnectError::StaleGeneration);
            }
            if generation == current.generation {
                return Err(ConnectError::DuplicateStream);
            }
        }
        let resolutions = self.resolve_generation(&plugin, None, RouteOutcome::StaleGeneration);
        self.streams.insert(
            plugin,
            StreamState {
                generation,
                data: VecDeque::with_capacity(self.limits.writer_queue_capacity.get()),
                control: VecDeque::with_capacity(self.limits.control_queue_capacity.get()),
            },
        );
        Ok(resolutions)
    }

    /// Admits and enqueues a request, fixing its deadline before queueing.
    ///
    /// # Errors
    ///
    /// Rejects reused identifiers, stale destinations, invalid deadlines, or
    /// any exceeded bound without creating pending state.
    pub fn admit(
        &mut self,
        now: Instant,
        request: RouteRequest,
    ) -> Result<Instant, AdmissionError> {
        if self
            .highest_request
            .is_some_and(|highest| request.id <= highest)
        {
            return Err(AdmissionError::DuplicateRequest);
        }
        if request.deadline <= now {
            return Err(AdmissionError::InvalidDeadline);
        }
        let deadline = request.deadline;
        let stream = self
            .streams
            .get_mut(&request.plugin)
            .ok_or(AdmissionError::Disconnected)?;
        if stream.generation != request.generation {
            return Err(AdmissionError::StaleGeneration);
        }
        if self.pending.len() >= self.limits.global_in_flight.get() {
            return Err(AdmissionError::GlobalOverloaded);
        }
        if self.per_plugin.get(&request.plugin).copied().unwrap_or(0)
            >= self.limits.per_plugin_in_flight.get()
        {
            return Err(AdmissionError::PluginOverloaded);
        }
        if stream.data.len() >= self.limits.writer_queue_capacity.get() {
            return Err(AdmissionError::WriterOverloaded);
        }

        stream.data.push_back(OutboundMessage::Request {
            id: request.id,
            deadline,
            operation: request.operation,
            payload_type: request.payload_type,
            payload: request.payload,
        });
        self.pending.insert(
            request.id,
            Pending {
                plugin: request.plugin.clone(),
                generation: request.generation,
                deadline,
                delivered: false,
            },
        );
        *self.per_plugin.entry(request.plugin).or_default() += 1;
        self.highest_request = Some(request.id);
        Ok(deadline)
    }

    /// Takes the next message for one stream, prioritizing control traffic.
    ///
    /// Separate per-plugin queues ensure a blocked writer cannot block another
    /// plugin's writer or control traffic.
    #[must_use]
    pub fn next_write(&mut self, plugin: &PluginId) -> Option<OutboundMessage> {
        let stream = self.streams.get_mut(plugin)?;
        if let Some(message) = stream.control.pop_front() {
            return Some(message);
        }
        let message = stream.data.pop_front()?;
        if let OutboundMessage::Request { id, .. } = &message
            && let Some(pending) = self.pending.get_mut(id)
        {
            pending.delivered = true;
        }
        Some(message)
    }

    /// Accepts a response only from its exact authenticated generation.
    ///
    /// # Errors
    ///
    /// Rejects unknown, duplicate, cross-plugin, and cross-generation replies.
    pub fn respond(
        &mut self,
        now: Instant,
        plugin: &PluginId,
        generation: Generation,
        id: RequestId,
        payload: Vec<u8>,
    ) -> Result<Resolution, ResponseError> {
        let Some(pending) = self.pending.get(&id) else {
            return Err(
                if self.highest_request.is_some_and(|highest| id <= highest) {
                    ResponseError::DuplicateResponse
                } else {
                    ResponseError::UnknownRequest
                },
            );
        };
        if &pending.plugin != plugin {
            return Err(ResponseError::WrongPlugin);
        }
        if pending.generation != generation {
            return Err(ResponseError::WrongGeneration);
        }
        if pending.deadline <= now {
            return Ok(self.resolve(id, RouteOutcome::Timeout));
        }
        Ok(self.resolve(id, RouteOutcome::Response(payload)))
    }

    /// Cancels a request once and queues best-effort propagation if delivered.
    #[must_use]
    pub fn cancel(&mut self, id: RequestId) -> Option<Resolution> {
        let pending = self.pending.get(&id)?;
        let plugin = pending.plugin.clone();
        let delivered = pending.delivered;
        if !delivered {
            if let Some(stream) = self.streams.get_mut(&plugin) {
                stream.data.retain(|message| {
                    !matches!(message, OutboundMessage::Request { id: queued, .. } if *queued == id)
                });
            }
        } else if let Some(stream) = self.streams.get_mut(&plugin)
            && stream.control.len() < self.limits.control_queue_capacity.get()
        {
            stream.control.push_back(OutboundMessage::Cancel { id });
        }
        Some(self.resolve(id, RouteOutcome::Cancelled))
    }

    /// Resolves all deadlines at or before `now` exactly once.
    #[must_use]
    pub fn expire(&mut self, now: Instant) -> Vec<Resolution> {
        let expired: Vec<_> = self
            .pending
            .iter()
            .filter_map(|(id, pending)| (pending.deadline <= now).then_some(*id))
            .collect();
        expired
            .into_iter()
            .map(|id| self.resolve(id, RouteOutcome::Timeout))
            .collect()
    }

    /// Disconnects exactly one generation and fails only its requests.
    #[must_use]
    pub fn disconnect(&mut self, plugin: &PluginId, generation: Generation) -> Vec<Resolution> {
        if self
            .streams
            .get(plugin)
            .is_some_and(|stream| stream.generation == generation)
        {
            self.streams.remove(plugin);
        }
        self.resolve_generation(plugin, Some(generation), RouteOutcome::Disconnected)
    }

    /// Number of requests without a terminal result.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Current generation for an authenticated stream.
    #[must_use]
    pub fn generation(&self, plugin: &PluginId) -> Option<Generation> {
        self.streams.get(plugin).map(|stream| stream.generation)
    }

    fn resolve_generation(
        &mut self,
        plugin: &PluginId,
        generation: Option<Generation>,
        outcome: RouteOutcome,
    ) -> Vec<Resolution> {
        let ids: Vec<_> = self
            .pending
            .iter()
            .filter_map(|(id, pending)| {
                (&pending.plugin == plugin
                    && generation.is_none_or(|value| value == pending.generation))
                .then_some(*id)
            })
            .collect();
        ids.into_iter()
            .map(|id| self.resolve(id, outcome.clone()))
            .collect()
    }

    fn resolve(&mut self, id: RequestId, outcome: RouteOutcome) -> Resolution {
        let pending = self
            .pending
            .remove(&id)
            .expect("resolve is called only for a pending request");
        if let Some(count) = self.per_plugin.get_mut(&pending.plugin) {
            *count -= 1;
            if *count == 0 {
                self.per_plugin.remove(&pending.plugin);
            }
        }
        if let Some(stream) = self.streams.get_mut(&pending.plugin) {
            stream.data.retain(|message| {
                !matches!(message, OutboundMessage::Request { id: queued, .. } if *queued == id)
            });
        }
        Resolution { id, outcome }
    }
}
