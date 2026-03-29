//! Readiness-gated endpoint publication and atomic router configuration.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    error::Error,
    fmt,
    net::IpAddr,
    num::{NonZeroU16, NonZeroUsize},
    time::Duration,
};

/// Stable frontend connection identity.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ConnectionId(pub u64);

/// Service identity.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ServiceId(pub String);
/// Placement identity.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PlacementId(pub u64);
/// Deployment revision identity.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RevisionId(pub String);

/// Protocol subset supported by the router.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum EndpointProtocol {
    /// HTTP/1.1 cleartext within the routed network.
    Http1,
    /// Raw TCP byte stream.
    Tcp,
}

/// Published healthy service endpoint.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ServiceEndpoint {
    /// Service identity.
    pub service: ServiceId,
    /// Placement identity.
    pub placement: PlacementId,
    /// Deployment revision.
    pub revision: RevisionId,
    /// Validated node address.
    pub address: IpAddr,
    /// Transactionally reserved port.
    pub port: NonZeroU16,
    /// Supported protocol.
    pub protocol: EndpointProtocol,
    /// Monotonic watch revision.
    pub resource_version: u64,
}

/// Node inventory allowed for endpoint advertisement.
#[derive(Clone, Debug)]
pub struct NodeInventory {
    addresses: BTreeSet<IpAddr>,
}
impl NodeInventory {
    /// Creates an inventory, excluding unspecified and multicast addresses.
    /// # Errors
    /// Rejects an empty or invalid inventory.
    pub fn new(addresses: impl IntoIterator<Item = IpAddr>) -> Result<Self, EndpointError> {
        let addresses: BTreeSet<_> = addresses.into_iter().collect();
        if addresses.is_empty()
            || addresses
                .iter()
                .any(|ip| ip.is_unspecified() || ip.is_multicast())
        {
            return Err(EndpointError::InvalidAddress);
        }
        Ok(Self { addresses })
    }
    fn contains(&self, address: &IpAddr) -> bool {
        self.addresses.contains(address)
    }
}

/// Endpoint watch event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EndpointEvent {
    /// A ready endpoint was added or updated.
    Upsert(ServiceEndpoint),
    /// An endpoint was removed before unsafe drain.
    Remove {
        /// Removed placement.
        placement: PlacementId,
        /// Event revision.
        resource_version: u64,
    },
}

/// Result of attempting to resume a bounded watch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WatchResult {
    /// Ordered events after the supplied revision.
    Events(Vec<EndpointEvent>),
    /// Revision compacted or a gap requires a full relist.
    Relist {
        /// Current complete healthy set.
        endpoints: Vec<ServiceEndpoint>,
        /// Revision from which a new watch may begin.
        resource_version: u64,
    },
}

/// Readiness-gated endpoint registry with a bounded revision log.
pub struct EndpointRegistry {
    version: u64,
    capacity: NonZeroUsize,
    events: VecDeque<EndpointEvent>,
    current: BTreeMap<PlacementId, ServiceEndpoint>,
}
impl EndpointRegistry {
    /// Creates a registry with a bounded watch history.
    #[must_use]
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            version: 0,
            capacity,
            events: VecDeque::with_capacity(capacity.get()),
            current: BTreeMap::new(),
        }
    }
    /// Publishes only an authenticated ready placement on an inventoried address.
    /// # Errors
    /// Rejects unauthenticated readiness, invalid address, or revision overflow.
    pub fn publish(
        &mut self,
        mut endpoint: ServiceEndpoint,
        inventory: &NodeInventory,
        authenticated_ready: bool,
    ) -> Result<u64, EndpointError> {
        if !authenticated_ready {
            return Err(EndpointError::NotReady);
        }
        if !inventory.contains(&endpoint.address) {
            return Err(EndpointError::InvalidAddress);
        }
        self.version = self
            .version
            .checked_add(1)
            .ok_or(EndpointError::RevisionOverflow)?;
        endpoint.resource_version = self.version;
        self.current
            .insert(endpoint.placement.clone(), endpoint.clone());
        self.push(EndpointEvent::Upsert(endpoint));
        Ok(self.version)
    }
    /// Withdraws before drain exceeds policy. Missing placements are idempotent.
    /// # Errors
    /// Returns revision overflow.
    pub fn withdraw(&mut self, placement: &PlacementId) -> Result<Option<u64>, EndpointError> {
        if self.current.remove(placement).is_none() {
            return Ok(None);
        }
        self.version = self
            .version
            .checked_add(1)
            .ok_or(EndpointError::RevisionOverflow)?;
        self.push(EndpointEvent::Remove {
            placement: placement.clone(),
            resource_version: self.version,
        });
        Ok(Some(self.version))
    }
    /// Resumes after a revision or returns a full relist on compaction/gap.
    #[must_use]
    pub fn watch(&self, after: u64) -> WatchResult {
        let earliest = self
            .events
            .front()
            .map(event_version)
            .unwrap_or(self.version.saturating_add(1));
        if after > self.version || after.saturating_add(1) < earliest {
            return WatchResult::Relist {
                endpoints: self.current.values().cloned().collect(),
                resource_version: self.version,
            };
        }
        WatchResult::Events(
            self.events
                .iter()
                .filter(|event| event_version(event) > after)
                .cloned()
                .collect(),
        )
    }
    fn push(&mut self, event: EndpointEvent) {
        if self.events.len() == self.capacity.get() {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }
}
fn event_version(event: &EndpointEvent) -> u64 {
    match event {
        EndpointEvent::Upsert(value) => value.resource_version,
        EndpointEvent::Remove {
            resource_version, ..
        } => *resource_version,
    }
}

/// Router timing policy that contributes to rollout availability calculations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutingTiming {
    /// Maximum request lifetime.
    pub request_timeout: Duration,
    /// Existing connection drain duration.
    pub connection_drain: Duration,
    /// Publication propagation allowance.
    pub propagation_delay: Duration,
    /// DNS cache allowance, zero when unused.
    pub dns_ttl: Duration,
}
impl RoutingTiming {
    /// Total conservative removal window.
    #[must_use]
    pub fn removal_window(&self) -> Duration {
        self.request_timeout
            .saturating_add(self.connection_drain)
            .saturating_add(self.propagation_delay)
            .saturating_add(self.dns_ttl)
    }
}

/// Bounded metadata accepted by the production frontend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FrontendRequest {
    /// One HTTP/1.1 request on a connection.
    Http {
        /// Validated method token.
        method: String,
        /// Origin-form request path.
        path: String,
        /// Body size forwarded by the I/O layer.
        body_bytes: usize,
    },
    /// Raw TCP bytes currently ready to forward.
    Tcp {
        /// Byte count forwarded by the I/O layer.
        bytes: usize,
    },
}

/// Authenticated connection metadata supplied by the listener.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectionMetadata {
    /// Stable connection identity.
    pub id: ConnectionId,
    /// Requested service.
    pub service: ServiceId,
    /// Listener protocol.
    pub protocol: EndpointProtocol,
}

/// Absolute monotonic deadlines enforced by the transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForwardDeadlines {
    /// Connection establishment deadline.
    pub connect_by_millis: u64,
    /// Request/forward completion deadline.
    pub request_by_millis: u64,
    /// Latest instant the bound connection may remain during drain.
    pub drain_by_millis: u64,
}

/// Successful forwarding observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForwardResult {
    /// Bytes accepted by the upstream transport.
    pub forwarded_bytes: usize,
}

/// Failures reported by an injected production transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportFailure {
    /// Upstream connection did not complete before its deadline.
    ConnectTimeout,
    /// Forwarding did not complete before its request deadline.
    RequestTimeout,
    /// Selected upstream became unavailable.
    Unavailable,
}

/// Production I/O adapter implemented by the supported network stack.
pub trait FrontendTransport {
    /// Connects and forwards one bounded request using all supplied deadlines.
    fn forward(
        &mut self,
        endpoint: &ServiceEndpoint,
        connection: &ConnectionMetadata,
        request: &FrontendRequest,
        deadlines: ForwardDeadlines,
    ) -> Result<ForwardResult, TransportFailure>;
}

/// Frontend admission limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrontendLimits {
    /// Maximum simultaneously bound frontend connections.
    pub max_connections: NonZeroUsize,
    /// Maximum HTTP body or TCP chunk accepted per call.
    pub max_forward_bytes: usize,
    /// Maximum HTTP method length.
    pub max_method_bytes: usize,
    /// Maximum HTTP path length.
    pub max_path_bytes: usize,
    /// Upstream connection timeout.
    pub connect_timeout: Duration,
}

#[derive(Clone, Debug)]
struct ConnectionBinding {
    endpoint: ServiceEndpoint,
    drain_by_millis: u64,
}

/// Executable HTTP/TCP frontend boundary over an injected production transport.
pub struct ProductionFrontend<T> {
    router: AtomicRouter,
    transport: T,
    limits: FrontendLimits,
    connections: BTreeMap<ConnectionId, ConnectionBinding>,
}

impl<T: FrontendTransport> ProductionFrontend<T> {
    /// Creates a frontend around the atomically updated router.
    ///
    /// # Errors
    /// Rejects zero limits or timeouts.
    pub fn new(
        router: AtomicRouter,
        transport: T,
        limits: FrontendLimits,
    ) -> Result<Self, EndpointError> {
        if limits.max_forward_bytes == 0
            || limits.max_method_bytes == 0
            || limits.max_path_bytes == 0
            || limits.connect_timeout.is_zero()
        {
            return Err(EndpointError::InvalidFrontendLimits);
        }
        Ok(Self {
            router,
            transport,
            limits,
            connections: BTreeMap::new(),
        })
    }

    /// Atomically replaces routes. Existing bindings remain until explicitly drained.
    ///
    /// # Errors
    /// Preserves the last known-good routes when validation fails.
    pub fn apply_routes(&mut self, config: RouterConfig) -> Result<(), EndpointError> {
        self.router.apply(config)
    }

    /// Marks every existing connection to a withdrawn placement for bounded drain.
    /// New connections cannot select the placement after its route is removed.
    ///
    /// # Errors
    /// Returns arithmetic overflow when deriving the drain deadline.
    pub fn drain_placement(
        &mut self,
        placement: &PlacementId,
        now_millis: u64,
        timing: &RoutingTiming,
    ) -> Result<(), EndpointError> {
        let drain_ms = duration_millis(timing.connection_drain)?;
        let deadline = now_millis
            .checked_add(drain_ms)
            .ok_or(EndpointError::DeadlineOverflow)?;
        for binding in self.connections.values_mut() {
            if &binding.endpoint.placement == placement {
                binding.drain_by_millis = deadline;
            }
        }
        Ok(())
    }

    /// Validates, selects or reuses a healthy endpoint, and forwards one request.
    ///
    /// A connection opened before withdrawal remains pinned until its drain
    /// deadline. A new connection always selects only the latest healthy routes.
    ///
    /// # Errors
    /// Rejects invalid metadata, missing healthy routes, expired drains, deadline
    /// overflow, or a transport failure.
    pub fn forward(
        &mut self,
        connection: &ConnectionMetadata,
        request: &FrontendRequest,
        now_millis: u64,
        timing: &RoutingTiming,
    ) -> Result<ForwardResult, EndpointError> {
        self.validate_request(connection, request)?;
        let request_by = now_millis
            .checked_add(duration_millis(timing.request_timeout)?)
            .ok_or(EndpointError::DeadlineOverflow)?;
        let connect_by = now_millis
            .checked_add(duration_millis(self.limits.connect_timeout)?)
            .ok_or(EndpointError::DeadlineOverflow)?;
        if !self.connections.contains_key(&connection.id)
            && self.connections.len() >= self.limits.max_connections.get()
        {
            return Err(EndpointError::Overloaded);
        }
        let binding = match self.connections.entry(connection.id.clone()) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let endpoint = self
                    .router
                    .route(&connection.service, connection.protocol)?
                    .clone();
                entry.insert(ConnectionBinding {
                    endpoint,
                    drain_by_millis: u64::MAX,
                })
            }
        };
        if now_millis >= binding.drain_by_millis {
            self.connections.remove(&connection.id);
            return Err(EndpointError::DrainExpired);
        }
        let deadlines = ForwardDeadlines {
            connect_by_millis: connect_by.min(binding.drain_by_millis),
            request_by_millis: request_by.min(binding.drain_by_millis),
            drain_by_millis: binding.drain_by_millis,
        };
        self.transport
            .forward(&binding.endpoint, connection, request, deadlines)
            .map_err(EndpointError::Transport)
    }

    /// Consumes the frontend and returns its production transport.
    #[must_use]
    pub fn into_transport(self) -> T {
        self.transport
    }

    /// Closes one connection and immediately releases its admission capacity.
    #[must_use]
    pub fn close_connection(&mut self, connection: &ConnectionId) -> bool {
        self.connections.remove(connection).is_some()
    }

    /// Removes all connections whose bounded drain window has elapsed.
    ///
    /// Returns the number of capacity slots released.
    pub fn reap_expired(&mut self, now_millis: u64) -> usize {
        let before = self.connections.len();
        self.connections
            .retain(|_, binding| binding.drain_by_millis > now_millis);
        before.saturating_sub(self.connections.len())
    }

    fn validate_request(
        &self,
        connection: &ConnectionMetadata,
        request: &FrontendRequest,
    ) -> Result<(), EndpointError> {
        let valid = match (connection.protocol, request) {
            (
                EndpointProtocol::Http1,
                FrontendRequest::Http {
                    method,
                    path,
                    body_bytes,
                },
            ) => {
                !method.is_empty()
                    && method.len() <= self.limits.max_method_bytes
                    && method.bytes().all(|byte| byte.is_ascii_uppercase())
                    && path.starts_with('/')
                    && path.len() <= self.limits.max_path_bytes
                    && *body_bytes <= self.limits.max_forward_bytes
            }
            (EndpointProtocol::Tcp, FrontendRequest::Tcp { bytes }) => {
                *bytes <= self.limits.max_forward_bytes
            }
            _ => false,
        };
        if valid {
            Ok(())
        } else {
            Err(EndpointError::InvalidRequest)
        }
    }
}

fn duration_millis(duration: Duration) -> Result<u64, EndpointError> {
    u64::try_from(duration.as_millis()).map_err(|_| EndpointError::DeadlineOverflow)
}

/// Transactional port state retained through process exit and a drain window.
#[derive(Default)]
pub struct PortReservations {
    active: BTreeMap<(IpAddr, NonZeroU16), PlacementId>,
    draining: BTreeMap<(IpAddr, NonZeroU16), u64>,
}
impl PortReservations {
    /// Atomically reserves a port without a probe/use race.
    /// # Errors
    /// Rejects active or draining collisions.
    pub fn reserve(
        &mut self,
        address: IpAddr,
        port: NonZeroU16,
        placement: PlacementId,
    ) -> Result<(), EndpointError> {
        let key = (address, port);
        if self.active.contains_key(&key) || self.draining.contains_key(&key) {
            return Err(EndpointError::PortUnavailable);
        }
        self.active.insert(key, placement);
        Ok(())
    }
    /// Moves a reservation into the post-exit drain safety window.
    pub fn process_exited(&mut self, address: IpAddr, port: NonZeroU16, release_at_millis: u64) {
        let key = (address, port);
        self.active.remove(&key);
        self.draining.insert(key, release_at_millis);
    }
    /// Releases expired drain reservations.
    pub fn advance(&mut self, now_millis: u64) {
        self.draining.retain(|_, deadline| *deadline > now_millis);
    }
}

/// Complete validated router snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouterConfig {
    /// Source revision.
    pub resource_version: u64,
    /// Healthy endpoints.
    pub endpoints: Vec<ServiceEndpoint>,
}
/// Consumer which swaps complete valid configurations and preserves last known good data.
#[derive(Default)]
pub struct AtomicRouter {
    current: Option<RouterConfig>,
}
impl AtomicRouter {
    /// Validates an entire snapshot before atomically replacing the active view.
    /// # Errors
    /// Invalid, duplicate, unsupported, or stale data leaves the previous config unchanged.
    pub fn apply(&mut self, config: RouterConfig) -> Result<(), EndpointError> {
        if self
            .current
            .as_ref()
            .is_some_and(|old| config.resource_version <= old.resource_version)
        {
            return Err(EndpointError::StaleConfig);
        }
        let mut placements = BTreeSet::new();
        for endpoint in &config.endpoints {
            if endpoint.resource_version > config.resource_version
                || !placements.insert(endpoint.placement.clone())
                || endpoint.address.is_unspecified()
                || endpoint.address.is_multicast()
            {
                return Err(EndpointError::InvalidConfig);
            }
        }
        self.current = Some(config);
        Ok(())
    }
    /// Returns the last valid complete snapshot.
    #[must_use]
    pub fn current(&self) -> Option<&RouterConfig> {
        self.current.as_ref()
    }

    /// Selects the first healthy endpoint for the requested protocol.
    ///
    /// This is the common validated consumption path used by both the HTTP/1.1
    /// and raw TCP frontends. A frontend retains its own connection until the
    /// configured drain deadline after withdrawal.
    ///
    /// # Errors
    /// Returns [`EndpointError::NoRoute`] when no current endpoint matches.
    pub fn route(
        &self,
        service: &ServiceId,
        protocol: EndpointProtocol,
    ) -> Result<&ServiceEndpoint, EndpointError> {
        self.route_revision(service, protocol, None)
    }

    /// Selects the first healthy endpoint for an optional immutable revision.
    ///
    /// # Errors
    /// Returns [`EndpointError::NoRoute`] when no current endpoint matches.
    pub fn route_revision(
        &self,
        service: &ServiceId,
        protocol: EndpointProtocol,
        revision: Option<&RevisionId>,
    ) -> Result<&ServiceEndpoint, EndpointError> {
        self.current
            .as_ref()
            .and_then(|config| {
                config.endpoints.iter().find(|endpoint| {
                    &endpoint.service == service
                        && endpoint.protocol == protocol
                        && revision.is_none_or(|revision| &endpoint.revision == revision)
                })
            })
            .ok_or(EndpointError::NoRoute)
    }
}

/// Endpoint publication or consumption error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EndpointError {
    /// Readiness was absent or unauthenticated.
    NotReady,
    /// Address is not in authenticated inventory.
    InvalidAddress,
    /// Port is still owned or draining.
    PortUnavailable,
    /// Revision arithmetic overflow.
    RevisionOverflow,
    /// Snapshot content is invalid.
    InvalidConfig,
    /// Snapshot is not newer.
    StaleConfig,
    /// No healthy endpoint supports the requested service and protocol.
    NoRoute,
    /// Frontend limits are zero or otherwise unsafe.
    InvalidFrontendLimits,
    /// Request metadata is invalid, oversized, or mismatched with the listener.
    InvalidRequest,
    /// Deadline arithmetic overflowed.
    DeadlineOverflow,
    /// Existing connection exceeded its bounded drain window.
    DrainExpired,
    /// Injected production transport failed.
    Transport(TransportFailure),
    /// Frontend connection capacity is exhausted.
    Overloaded,
}
impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotReady => "endpoint is not authenticated and ready",
            Self::InvalidAddress => "endpoint address is not in node inventory",
            Self::PortUnavailable => "endpoint port is unavailable",
            Self::RevisionOverflow => "endpoint revision overflow",
            Self::InvalidConfig => "invalid router configuration",
            Self::StaleConfig => "stale router configuration",
            Self::NoRoute => "no healthy endpoint route",
            Self::InvalidFrontendLimits => "invalid frontend limits",
            Self::InvalidRequest => "invalid frontend request",
            Self::DeadlineOverflow => "frontend deadline overflow",
            Self::DrainExpired => "connection drain deadline expired",
            Self::Transport(TransportFailure::ConnectTimeout) => "upstream connect timeout",
            Self::Transport(TransportFailure::RequestTimeout) => "upstream request timeout",
            Self::Transport(TransportFailure::Unavailable) => "upstream unavailable",
            Self::Overloaded => "frontend connection capacity exhausted",
        })
    }
}
impl Error for EndpointError {}
