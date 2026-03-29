//! Concrete endpoint-routing and function-admission HTTP handlers.

use crate::{
    async_dispatch::CurrentRevisionCatalog,
    endpoints::{
        AtomicRouter, EndpointError, EndpointProtocol, PlacementId, RevisionId, RouterConfig,
        ServiceEndpoint, ServiceId,
    },
    production::{HttpRequest, HttpResponse, ProductionError, RequestHandler, TlsFiles},
    router_delivery::{RouterInvocationClient, service_function_target},
};
use faultkeep_control::model::ProjectId;
use faultkeep_functions::{
    delivery::{DeliveryError, DlqPermission, DlqPrincipal},
    gateway::{
        Admission, GatewayError, InvocationGateway, SynchronousRequest, activity_capacity_ticket,
    },
    model::{
        Function, FunctionEndpoint, FunctionId, FunctionRevision, InvocationId, PayloadReference,
        ProjectQuota,
    },
    postgres_store::PostgresInvocationStore,
    protocol::WorkerResponse,
};
use rustls::{ClientConfig, ClientConnection, StreamOwned, pki_types::ServerName};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::IpAddr,
    net::{SocketAddr, TcpStream},
    num::NonZeroU16,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_CALLER_AUTHORIZATION_BYTES: u64 = 256 * 1024;
const MAX_UPSTREAM_HEADER_BYTES: usize = 32 * 1024;
const MAX_UPSTREAM_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Injectable monotonic time source used for deterministic continuity checks.
pub type MonotonicClock = Arc<dyn Fn() -> Duration + Send + Sync>;

static MONOTONIC_ORIGIN: OnceLock<Instant> = OnceLock::new();

fn system_monotonic_clock() -> MonotonicClock {
    let origin = *MONOTONIC_ORIGIN.get_or_init(Instant::now);
    Arc::new(move || origin.elapsed())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CallerAuthorizationFile {
    schema_version: u16,
    callers: Vec<CallerAuthorizationWire>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CallerAuthorizationWire {
    certificate_sha256: String,
    project_id: ProjectId,
    actor: String,
    dead_letter_permissions: Vec<String>,
}

/// Loads strict certificate-to-project authorization bindings.
///
/// # Errors
/// Rejects unreadable, oversized, duplicate, empty, or malformed input.
pub fn load_gateway_callers(
    path: &std::path::Path,
) -> Result<BTreeMap<String, GatewayCaller>, EndpointError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| EndpointError::InvalidConfig)?;
    if !metadata.file_type().is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_CALLER_AUTHORIZATION_BYTES
    {
        return Err(EndpointError::InvalidConfig);
    }
    let bytes = fs::read(path).map_err(|_| EndpointError::InvalidConfig)?;
    let wire: CallerAuthorizationFile =
        serde_json::from_slice(&bytes).map_err(|_| EndpointError::InvalidConfig)?;
    if wire.schema_version != 1 || wire.callers.is_empty() || wire.callers.len() > 1_024 {
        return Err(EndpointError::InvalidConfig);
    }
    let mut callers = BTreeMap::new();
    for caller in wire.callers {
        let mut permissions = std::collections::BTreeSet::new();
        for permission in caller.dead_letter_permissions {
            let permission = match permission.as_str() {
                "inspect" => DlqPermission::Inspect,
                "replay" => DlqPermission::Replay,
                "purge" => DlqPermission::Purge,
                _ => return Err(EndpointError::InvalidConfig),
            };
            if !permissions.insert(permission) {
                return Err(EndpointError::InvalidConfig);
            }
        }
        if caller.certificate_sha256.len() != 64
            || !caller
                .certificate_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            || !valid_wire_id(&caller.actor)
            || callers
                .insert(
                    caller.certificate_sha256,
                    GatewayCaller {
                        project_id: caller.project_id,
                        actor: caller.actor,
                        dead_letter_permissions: permissions,
                    },
                )
                .is_some()
        {
            return Err(EndpointError::InvalidConfig);
        }
    }
    Ok(callers)
}

/// Certificate-bound gateway caller authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayCaller {
    /// Project this certificate may submit and inspect.
    pub project_id: ProjectId,
    /// Bounded audit actor identity.
    pub actor: String,
    /// Explicit dead-letter permissions.
    pub dead_letter_permissions: std::collections::BTreeSet<DlqPermission>,
}

struct AsyncGateway {
    store: Arc<PostgresInvocationStore>,
}

/// Metadata-only scale-from-zero request emitted after synchronous admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapacityDemand {
    /// Authenticated owning project.
    pub project_id: ProjectId,
    /// Function requiring at least one current worker.
    pub function_id: FunctionId,
    /// Immutable revision that must become ready.
    pub revision_id: faultkeep_functions::model::FunctionRevisionId,
    /// Coalesced gateway ticket.
    pub ticket: u64,
    /// Absolute admission deadline.
    pub wait_until_ms: u64,
}

/// Control boundary for metadata-only scale-from-zero demand.
pub trait CapacityDemandSink: Send + Sync + 'static {
    /// Durably requests capacity for one coalesced cold-start ticket.
    ///
    /// # Errors
    /// Returns an error unless the demand was durably accepted by the control plane.
    fn request_capacity(&self, demand: &CapacityDemand) -> Result<(), EndpointError>;
}

/// One ready placement from the authenticated controller snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControllerEndpoint {
    /// Stable placement identity.
    pub placement_id: String,
    /// Service or function identity.
    pub service_id: String,
    /// Immutable release identity.
    pub revision_id: String,
    /// Hosting node identity.
    pub node_id: String,
    /// Inventoried node address.
    pub address: IpAddr,
    /// Transactionally assigned named ports.
    pub ports: BTreeMap<String, u16>,
    /// Current controller leadership fence.
    pub controller_epoch: u64,
    /// Current authenticated node-session fence.
    pub node_session_epoch: u64,
    /// Current placement generation fence.
    pub placement_generation: u64,
    /// Endpoint resource version.
    pub resource_version: u64,
}

/// Complete point-in-time controller endpoint snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControllerEndpointSnapshot {
    /// Snapshot revision used for gap-free pagination and future watches.
    pub revision: u64,
    /// Controller leadership fence attached to the complete snapshot.
    pub controller_epoch: u64,
    /// Controller-owned invocation quotas for authorized projects.
    pub quotas: Vec<ControllerProjectQuota>,
    /// Current functions and immutable active revisions for authorized projects.
    pub functions: Vec<ControllerFunction>,
    /// All currently ready endpoints.
    pub endpoints: Vec<ControllerEndpoint>,
}

/// One controller-owned current function catalog entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControllerFunction {
    /// Current function policy and project ownership.
    pub function: Function,
    /// Immutable active revision referenced by the function.
    pub revision: FunctionRevision,
}

/// One project quota sourced from the authenticated controller snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControllerProjectQuota {
    /// Project that owns and consumes the quota.
    pub project_id: ProjectId,
    /// Project resource version that produced these limits.
    pub project_resource_version: u64,
    /// Validated admission limits.
    pub quota: ProjectQuota,
}

/// Consumer boundary for authenticated endpoint feed snapshots.
pub trait EndpointSnapshotConsumer: Send + Sync + 'static {
    /// Atomically applies one newer complete snapshot.
    ///
    /// # Errors
    /// Rejects stale, conflicting, or invalid endpoint state.
    fn apply_controller_snapshot(
        &self,
        snapshot: ControllerEndpointSnapshot,
    ) -> Result<(), EndpointError>;

    /// Marks an unchanged revision as freshly observed.
    fn mark_controller_snapshot_current(&self, revision: u64);
}

/// Router handler consuming complete monotonically versioned endpoint snapshots.
pub struct RouterHttpHandler {
    state: Mutex<RouterState>,
    stale_after: Duration,
    clock: MonotonicClock,
    upstream_tls: Option<Arc<ClientConfig>>,
}

#[derive(Default)]
struct RouterState {
    router: AtomicRouter,
    refreshed_at: Option<Duration>,
    controller_epoch: u64,
    controller_endpoints: BTreeMap<String, ControllerEndpoint>,
}

impl RouterHttpHandler {
    /// Creates an initially unready router.
    #[must_use]
    pub fn new(stale_after: Duration) -> Self {
        Self::with_clock(stale_after, system_monotonic_clock())
    }

    /// Creates a router using an injected monotonic clock.
    #[doc(hidden)]
    #[must_use]
    pub fn with_clock(stale_after: Duration, clock: MonotonicClock) -> Self {
        Self {
            state: Mutex::new(RouterState::default()),
            stale_after,
            clock,
            upstream_tls: None,
        }
    }

    /// Creates a router that mutually authenticates every worker connection.
    ///
    /// # Errors
    /// Rejects unreadable, empty, oversized, or invalid TLS material.
    pub fn with_upstream_tls(
        stale_after: Duration,
        files: &TlsFiles,
    ) -> Result<Self, ProductionError> {
        Ok(Self {
            state: Mutex::new(RouterState::default()),
            stale_after,
            clock: system_monotonic_clock(),
            upstream_tls: Some(files.load_client()?),
        })
    }

    fn apply_controller(&self, snapshot: ControllerEndpointSnapshot) -> Result<(), EndpointError> {
        if snapshot.revision == 0
            || snapshot.controller_epoch == 0
            || snapshot.endpoints.len() > 1_000_000
        {
            return Err(EndpointError::InvalidConfig);
        }
        let mut placement_ids = BTreeMap::new();
        let mut controller_endpoints = BTreeMap::new();
        let mut endpoints = Vec::with_capacity(snapshot.endpoints.len());
        for endpoint in snapshot.endpoints {
            if endpoint.controller_epoch != snapshot.controller_epoch {
                return Err(EndpointError::InvalidConfig);
            }
            let placement = stable_placement_id(&endpoint.placement_id);
            if placement_ids
                .insert(placement, endpoint.placement_id.clone())
                .is_some_and(|existing| existing != endpoint.placement_id)
            {
                return Err(EndpointError::InvalidConfig);
            }
            let port = endpoint
                .ports
                .get("http")
                .or_else(|| endpoint.ports.get("service"))
                .or_else(|| {
                    (endpoint.ports.len() == 1)
                        .then(|| endpoint.ports.values().next())
                        .flatten()
                })
                .copied()
                .and_then(NonZeroU16::new)
                .ok_or(EndpointError::InvalidConfig)?;
            endpoints.push(ServiceEndpoint {
                service: ServiceId(endpoint.service_id.clone()),
                placement: PlacementId(placement),
                revision: RevisionId(endpoint.revision_id.clone()),
                address: endpoint.address,
                port,
                protocol: EndpointProtocol::Http1,
                resource_version: endpoint.resource_version,
            });
            controller_endpoints.insert(endpoint.placement_id.clone(), endpoint);
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| EndpointError::InvalidConfig)?;
        if snapshot.controller_epoch < state.controller_epoch
            || controller_endpoints.iter().any(|(placement, endpoint)| {
                state
                    .controller_endpoints
                    .get(placement)
                    .is_some_and(|previous| endpoint_fence_regressed(previous, endpoint))
            })
        {
            return Err(EndpointError::StaleConfig);
        }
        state.router.apply(RouterConfig {
            resource_version: snapshot.revision,
            endpoints,
        })?;
        state.controller_epoch = snapshot.controller_epoch;
        state.controller_endpoints = controller_endpoints;
        state.refreshed_at = Some((self.clock)());
        Ok(())
    }

    fn resolve(&self, request: &HttpRequest) -> HttpResponse {
        match self.endpoint(request) {
            Ok(endpoint) => HttpResponse {
                status: 200,
                content_type: "application/json",
                body: format!(
                    "{{\"address\":\"{}\",\"port\":{},\"placement\":{},\"revision\":\"{}\",\"resource_version\":{}}}",
                    endpoint.address,
                    endpoint.port,
                    endpoint.placement.0,
                    json_escape(&endpoint.revision.0),
                    endpoint.resource_version
                )
                .into_bytes(),
            },
            Err(response) => response,
        }
    }

    fn endpoint(&self, request: &HttpRequest) -> Result<ServiceEndpoint, HttpResponse> {
        let Some(service) = request.headers.get("x-faultkeep-service") else {
            return Err(HttpResponse::json(400, "{\"error\":\"missing_service\"}"));
        };
        if service.is_empty() || service.len() > 128 {
            return Err(HttpResponse::json(400, "{\"error\":\"invalid_service\"}"));
        }
        let revision = request
            .headers
            .get("x-faultkeep-revision")
            .map(|value| {
                valid_wire_id(value)
                    .then(|| RevisionId(value.clone()))
                    .ok_or_else(|| HttpResponse::json(400, "{\"error\":\"invalid_revision\"}"))
            })
            .transpose()?;
        let state = self
            .state
            .lock()
            .map_err(|_| HttpResponse::json(503, "{\"error\":\"state_unavailable\"}"))?;
        if !state
            .refreshed_at
            .is_some_and(|updated| (self.clock)().saturating_sub(updated) <= self.stale_after)
        {
            return Err(HttpResponse::json(503, "{\"error\":\"routes_stale\"}"));
        }
        state
            .router
            .route_revision(
                &ServiceId(service.clone()),
                EndpointProtocol::Http1,
                revision.as_ref(),
            )
            .cloned()
            .map_err(|_| HttpResponse::json(404, "{\"error\":\"no_route\"}"))
    }

    fn proxy(&self, request: &HttpRequest) -> HttpResponse {
        let endpoint = match self.endpoint(request) {
            Ok(endpoint) => endpoint,
            Err(response) => return response,
        };
        let Some(tls) = &self.upstream_tls else {
            return HttpResponse::json(503, "{\"error\":\"upstream_tls_required\"}");
        };
        let address = SocketAddr::new(endpoint.address, endpoint.port.get());
        let timeout = Duration::from_secs(10);
        let stream = match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => stream,
            Err(error) => {
                tracing::warn!(%address, %error, "router upstream connect failed");
                return HttpResponse::json(503, "{\"error\":\"upstream_unavailable\"}");
            }
        };
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let Ok(server_name) = ServerName::try_from(endpoint.address.to_string()) else {
            return HttpResponse::json(503, "{\"error\":\"upstream_identity_invalid\"}");
        };
        let connection = match ClientConnection::new(Arc::clone(tls), server_name) {
            Ok(connection) => connection,
            Err(error) => {
                tracing::warn!(%address, %error, "router upstream TLS setup failed");
                return HttpResponse::json(503, "{\"error\":\"upstream_tls_unavailable\"}");
            }
        };
        let mut stream = StreamOwned::new(connection, stream);
        match exchange_upstream(&mut stream, request, address) {
            Ok(response) => response,
            Err(UpstreamExchangeError::Transport(error)) => {
                tracing::warn!(%address, %error, "router upstream TLS exchange failed");
                HttpResponse::json(503, "{\"error\":\"upstream_unavailable\"}")
            }
            Err(UpstreamExchangeError::InvalidResponse) => {
                HttpResponse::json(503, "{\"error\":\"invalid_upstream_response\"}")
            }
        }
    }
}

impl EndpointSnapshotConsumer for RouterHttpHandler {
    fn apply_controller_snapshot(
        &self,
        snapshot: ControllerEndpointSnapshot,
    ) -> Result<(), EndpointError> {
        self.apply_controller(snapshot)
    }

    fn mark_controller_snapshot_current(&self, revision: u64) {
        if let Ok(mut state) = self.state.lock()
            && state
                .router
                .current()
                .is_some_and(|routes| routes.resource_version == revision)
        {
            state.refreshed_at = Some((self.clock)());
        }
    }
}

impl RequestHandler for RouterHttpHandler {
    fn handle(&self, request: HttpRequest) -> HttpResponse {
        match (request.method.as_str(), request.path.as_str()) {
            (_, path) if path.starts_with("/internal/") => {
                HttpResponse::json(404, "{\"error\":\"not_found\"}")
            }
            ("GET", "/v1/route") => self.resolve(&request),
            _ => self.proxy(&request),
        }
    }

    fn is_ready(&self) -> bool {
        self.state.lock().is_ok_and(|state| {
            state.router.current().is_some()
                && state.refreshed_at.is_some_and(|updated| {
                    (self.clock)().saturating_sub(updated) <= self.stale_after
                })
        })
    }
}

/// Invocation handler backed by the existing fenced gateway admission state machine.
pub struct GatewayHttpHandler {
    state: Mutex<GatewayState>,
    stale_after: Duration,
    clock: MonotonicClock,
    async_gateway: Option<AsyncGateway>,
    callers: BTreeMap<String, GatewayCaller>,
    capacity_demand: Option<Arc<dyn CapacityDemandSink>>,
    revision_catalog: Option<Arc<CurrentRevisionCatalog>>,
    function_delivery: Option<Arc<RouterInvocationClient>>,
}

struct GatewayState {
    version: u64,
    catalog_refreshed_at: Option<Duration>,
    edge_revision: u64,
    edge_initialized: bool,
    controller_epoch: u64,
    refreshed_at: Option<Duration>,
    functions: BTreeMap<FunctionId, Function>,
    revisions: BTreeMap<FunctionId, FunctionRevision>,
    quotas: BTreeMap<ProjectId, ProjectQuota>,
    quota_versions: BTreeMap<ProjectId, u64>,
    gateway: InvocationGateway,
    controller_endpoints: BTreeMap<String, ControllerEndpoint>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvokeWire {
    function_id: FunctionId,
    invocation_id: InvocationId,
    deadline_ms: u64,
    body: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AsyncSubmitWire {
    function_id: FunctionId,
    deadline_ms: u64,
    body: Vec<u8>,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct AsyncStatusWire {
    invocation_id: InvocationId,
    project_id: ProjectId,
    function_id: FunctionId,
    revision_id: faultkeep_functions::model::FunctionRevisionId,
    request_sha256: String,
    request_bytes: u64,
    created_at_ms: u64,
    deadline_ms: u64,
    state: faultkeep_functions::model::InvocationState,
}

impl GatewayHttpHandler {
    /// Creates an initially unready invocation gateway.
    #[must_use]
    pub fn new(stale_after: Duration) -> Self {
        Self::with_clock(stale_after, system_monotonic_clock())
    }

    /// Creates a gateway using an injected monotonic clock.
    #[doc(hidden)]
    #[must_use]
    pub fn with_clock(stale_after: Duration, clock: MonotonicClock) -> Self {
        Self {
            state: Mutex::new(GatewayState {
                version: 0,
                catalog_refreshed_at: None,
                edge_revision: 0,
                edge_initialized: false,
                controller_epoch: 0,
                refreshed_at: None,
                functions: BTreeMap::new(),
                revisions: BTreeMap::new(),
                quotas: BTreeMap::new(),
                quota_versions: BTreeMap::new(),
                gateway: InvocationGateway::new(BTreeMap::new()),
                controller_endpoints: BTreeMap::new(),
            }),
            stale_after,
            clock,
            async_gateway: None,
            callers: BTreeMap::new(),
            capacity_demand: None,
            revision_catalog: None,
            function_delivery: None,
        }
    }

    /// Installs the durable metadata-only scale-from-zero control boundary.
    #[must_use]
    pub fn with_capacity_demand(mut self, sink: Arc<dyn CapacityDemandSink>) -> Self {
        self.capacity_demand = Some(sink);
        self
    }

    /// Shares validated immutable revisions with the local durable dispatcher.
    #[must_use]
    pub fn with_revision_catalog(mut self, catalog: Arc<CurrentRevisionCatalog>) -> Self {
        self.revision_catalog = Some(catalog);
        self
    }

    /// Installs the mutually authenticated, revision-pinned function transport.
    #[must_use]
    pub fn with_function_delivery(mut self, delivery: Arc<RouterInvocationClient>) -> Self {
        self.function_delivery = Some(delivery);
        self
    }

    /// Creates a gateway with durable queue storage and certificate-bound callers.
    ///
    /// # Errors
    /// Rejects an empty authorization set, malformed certificate digest, or
    /// invalid audit actor identity.
    pub fn with_async_store(
        stale_after: Duration,
        store: Arc<PostgresInvocationStore>,
        callers: BTreeMap<String, GatewayCaller>,
    ) -> Result<Self, EndpointError> {
        if callers.is_empty()
            || callers.iter().any(|(digest, caller)| {
                digest.len() != 64
                    || !digest
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                    || !valid_wire_id(&caller.project_id.0)
                    || !valid_wire_id(&caller.actor)
            })
        {
            return Err(EndpointError::InvalidConfig);
        }
        let mut handler = Self::new(stale_after);
        handler.async_gateway = Some(AsyncGateway { store });
        handler.callers = callers;
        Ok(handler)
    }

    /// Installs certificate-bound callers for synchronous admission.
    ///
    /// # Errors
    /// Rejects an empty or malformed authorization set.
    pub fn with_callers(
        mut self,
        callers: BTreeMap<String, GatewayCaller>,
    ) -> Result<Self, EndpointError> {
        if callers.is_empty()
            || callers.iter().any(|(digest, caller)| {
                digest.len() != 64
                    || !digest
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                    || !valid_wire_id(&caller.project_id.0)
                    || !valid_wire_id(&caller.actor)
            })
        {
            return Err(EndpointError::InvalidConfig);
        }
        self.callers = callers;
        Ok(self)
    }

    fn apply_controller(&self, snapshot: ControllerEndpointSnapshot) -> Result<(), EndpointError> {
        if snapshot.revision == 0
            || snapshot.controller_epoch == 0
            || snapshot.quotas.len() > 100_000
            || snapshot.functions.len() > 100_000
            || snapshot.endpoints.len() > 1_000_000
        {
            return Err(EndpointError::InvalidConfig);
        }
        let mut quotas = BTreeMap::new();
        let mut quota_versions = BTreeMap::new();
        for item in snapshot.quotas {
            if item.project_resource_version == 0
                || item.quota.invocations_per_window == 0
                || item.quota.window_ms == 0
                || item.quota.queued_limit == 0
                || item.quota.in_flight_limit == 0
                || quotas.insert(item.project_id.clone(), item.quota).is_some()
                || quota_versions
                    .insert(item.project_id, item.project_resource_version)
                    .is_some()
            {
                return Err(EndpointError::InvalidConfig);
            }
        }
        let mut endpoints = BTreeMap::new();
        for endpoint in snapshot.endpoints {
            if endpoint.controller_epoch != snapshot.controller_epoch {
                return Err(EndpointError::InvalidConfig);
            }
            if endpoints
                .insert(endpoint.placement_id.clone(), endpoint)
                .is_some()
            {
                return Err(EndpointError::InvalidConfig);
            }
        }
        let mut functions = BTreeMap::new();
        let mut revisions = BTreeMap::new();
        for item in snapshot.functions {
            let id = FunctionId(item.function.metadata.id.0.clone());
            if item.function.spec.validate().is_err()
                || item.revision.validate().is_err()
                || item.function.spec.revision_id.0 != item.revision.metadata.id.0
                || item.revision.function_id != id
                || !quotas.contains_key(&item.function.spec.project_id)
                || functions.insert(id.clone(), item.function).is_some()
                || revisions.insert(id, item.revision).is_some()
            {
                return Err(EndpointError::InvalidConfig);
            }
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| EndpointError::InvalidConfig)?;
        if (state.edge_initialized && snapshot.revision <= state.edge_revision)
            || snapshot.controller_epoch < state.controller_epoch
            || quota_versions.iter().any(|(project, version)| {
                state
                    .quota_versions
                    .get(project)
                    .is_some_and(|previous| version < previous)
            })
            || endpoints.iter().any(|(placement, endpoint)| {
                state
                    .controller_endpoints
                    .get(placement)
                    .is_some_and(|previous| endpoint_fence_regressed(previous, endpoint))
            })
        {
            return Err(EndpointError::StaleConfig);
        }
        if let Some(async_gateway) = &self.async_gateway {
            async_gateway
                .store
                .replace_quotas(snapshot.revision, quotas.clone())
                .map_err(|_| EndpointError::StaleConfig)?;
        }
        if let Some(catalog) = &self.revision_catalog {
            catalog
                .replace(revisions.clone())
                .map_err(|_| EndpointError::InvalidConfig)?;
        }
        state.controller_epoch = snapshot.controller_epoch;
        state.edge_revision = snapshot.revision;
        state.edge_initialized = true;
        state.controller_endpoints = endpoints;
        state.quotas = quotas;
        state.version = snapshot.revision;
        state.functions = functions;
        state.revisions = revisions;
        state.quota_versions.extend(quota_versions);
        state.refreshed_at = Some((self.clock)());
        state.catalog_refreshed_at = state.refreshed_at;
        rebuild_gateway_endpoints(&mut state);
        Ok(())
    }

    fn invoke(&self, http_request: &HttpRequest) -> HttpResponse {
        let Some(caller) = self.caller(http_request) else {
            return HttpResponse::json(403, "{\"error\":\"forbidden\"}");
        };
        let Ok(request) = serde_json::from_slice::<InvokeWire>(&http_request.body) else {
            return HttpResponse::json(400, "{\"error\":\"invalid_invocation\"}");
        };
        let Ok(mut state) = self.state.lock() else {
            return HttpResponse::json(503, "{\"error\":\"state_unavailable\"}");
        };
        if !state
            .refreshed_at
            .is_some_and(|updated| (self.clock)().saturating_sub(updated) <= self.stale_after)
            || !state
                .catalog_refreshed_at
                .is_some_and(|updated| (self.clock)().saturating_sub(updated) <= self.stale_after)
        {
            return HttpResponse::json(503, "{\"error\":\"catalog_stale\"}");
        }
        let Some(function) = state.functions.get(&request.function_id).cloned() else {
            return HttpResponse::json(404, "{\"error\":\"function_not_found\"}");
        };
        if function.spec.project_id != caller.project_id {
            return HttpResponse::json(403, "{\"error\":\"forbidden\"}");
        }
        let Some(revision) = state.revisions.get(&request.function_id).cloned() else {
            return HttpResponse::json(404, "{\"error\":\"revision_not_found\"}");
        };
        let invocation_id = request.invocation_id.clone();
        let now = epoch_millis();
        let epoch = state.controller_epoch;
        let admission = state.gateway.admit(
            &function,
            &revision,
            SynchronousRequest {
                project_id: caller.project_id.clone(),
                invocation_id: request.invocation_id,
                body: &request.body,
                deadline_ms: request.deadline_ms,
            },
            now,
            epoch,
        );
        match admission {
            Ok(Admission::Reserved(reservation)) => {
                if let Some(sink) = &self.capacity_demand {
                    let demand = CapacityDemand {
                        project_id: caller.project_id.clone(),
                        function_id: revision.function_id.clone(),
                        revision_id: function.spec.revision_id.clone(),
                        ticket: activity_capacity_ticket(&invocation_id),
                        wait_until_ms: request.deadline_ms,
                    };
                    let _ = sink.request_capacity(&demand);
                }
                let Some(delivery) = &self.function_delivery else {
                    return HttpResponse {
                        status: 202,
                        content_type: "application/json",
                        body: format!(
                            "{{\"status\":\"reserved\",\"endpoint_id\":\"{}\",\"worker_generation\":{},\"controller_epoch\":{},\"node_session_epoch\":{}}}",
                            json_escape(&reservation.endpoint_id.0),
                            reservation.invocation.worker_generation,
                            reservation.invocation.controller_epoch,
                            reservation.invocation.node_session_epoch
                        )
                        .into_bytes(),
                    };
                };
                drop(state);
                let result = delivery.invoke(
                    &revision,
                    &reservation.invocation.invocation_id,
                    request.deadline_ms,
                    &request.body,
                );
                let Ok(result) = result else {
                    if let Ok(mut state) = self.state.lock() {
                        let _ = state.gateway.cancel(
                            &reservation.invocation.invocation_id,
                            epoch_millis(),
                            revision.timeout_ms,
                        );
                    }
                    return HttpResponse::json(503, "{\"error\":\"worker_unavailable\"}");
                };
                let response = WorkerResponse {
                    invocation_id: reservation.invocation.invocation_id,
                    worker_generation: reservation.invocation.worker_generation,
                    controller_epoch: reservation.invocation.controller_epoch,
                    node_session_epoch: reservation.invocation.node_session_epoch,
                };
                let Ok(mut state) = self.state.lock() else {
                    return HttpResponse::json(503, "{\"error\":\"state_unavailable\"}");
                };
                if let Err(error) = state.gateway.complete(
                    &response,
                    u64::try_from(result.body.len()).unwrap_or(u64::MAX),
                    &revision,
                    epoch_millis(),
                    result.status < 500,
                ) {
                    return gateway_error(error);
                }
                HttpResponse {
                    status: result.status,
                    content_type: "application/octet-stream",
                    body: result.body,
                }
            }
            Ok(Admission::ColdStart {
                ticket,
                wait_until_ms,
                coalesced_waiters,
            }) => {
                drop(state);
                let Some(sink) = &self.capacity_demand else {
                    return HttpResponse::json(503, "{\"error\":\"demand_control_unavailable\"}");
                };
                let demand = CapacityDemand {
                    project_id: caller.project_id.clone(),
                    function_id: revision.function_id,
                    revision_id: function.spec.revision_id,
                    ticket,
                    wait_until_ms,
                };
                if sink.request_capacity(&demand).is_err() {
                    return HttpResponse::json(503, "{\"error\":\"demand_control_unavailable\"}");
                }
                HttpResponse {
                    status: 202,
                    content_type: "application/json",
                    body: format!(
                        "{{\"status\":\"cold_start\",\"ticket\":{ticket},\"wait_until_ms\":{wait_until_ms},\"coalesced_waiters\":{coalesced_waiters}}}"
                    )
                    .into_bytes(),
                }
            }
            Err(error) => gateway_error(error),
        }
    }

    fn async_submit(&self, request: &HttpRequest) -> HttpResponse {
        let Some((gateway, caller)) = self.authorized_caller(request) else {
            return HttpResponse::json(403, "{\"error\":\"forbidden\"}");
        };
        let Ok(submit) = serde_json::from_slice::<AsyncSubmitWire>(&request.body) else {
            return HttpResponse::json(400, "{\"error\":\"invalid_invocation\"}");
        };
        let (function, revision) =
            {
                let Ok(state) = self.state.lock() else {
                    return HttpResponse::json(503, "{\"error\":\"state_unavailable\"}");
                };
                if !state.refreshed_at.is_some_and(|updated| {
                    (self.clock)().saturating_sub(updated) <= self.stale_after
                }) || !state.catalog_refreshed_at.is_some_and(|updated| {
                    (self.clock)().saturating_sub(updated) <= self.stale_after
                }) {
                    return HttpResponse::json(503, "{\"error\":\"catalog_stale\"}");
                }
                let Some(function) = state.functions.get(&submit.function_id).cloned() else {
                    return HttpResponse::json(404, "{\"error\":\"function_not_found\"}");
                };
                if function.spec.project_id != caller.project_id {
                    return HttpResponse::json(403, "{\"error\":\"forbidden\"}");
                }
                let Some(revision) = state.revisions.get(&submit.function_id).cloned() else {
                    return HttpResponse::json(404, "{\"error\":\"revision_not_found\"}");
                };
                (function, revision)
            };
        let payload = PayloadReference::Inline {
            sha256: format!("{:x}", Sha256::digest(&submit.body)),
            bytes: submit.body,
        };
        match gateway.store.enqueue(
            &function,
            &revision,
            &payload,
            epoch_millis(),
            submit.deadline_ms,
        ) {
            Ok(id) => {
                if let Some(sink) = &self.capacity_demand {
                    let demand = CapacityDemand {
                        project_id: caller.project_id.clone(),
                        function_id: revision.function_id,
                        revision_id: function.spec.revision_id,
                        ticket: activity_capacity_ticket(&id),
                        wait_until_ms: submit.deadline_ms,
                    };
                    let _ = sink.request_capacity(&demand);
                }
                HttpResponse {
                    status: 202,
                    content_type: "application/json",
                    body: format!(
                        "{{\"invocation_id\":\"{}\",\"status\":\"queued\"}}",
                        json_escape(&id.0)
                    )
                    .into_bytes(),
                }
            }
            Err(error) => delivery_error(error),
        }
    }

    fn async_status(&self, request: &HttpRequest, id: &str) -> HttpResponse {
        let Some((gateway, caller)) = self.authorized_caller(request) else {
            return HttpResponse::json(403, "{\"error\":\"forbidden\"}");
        };
        if !valid_wire_id(id) {
            return HttpResponse::json(400, "{\"error\":\"invalid_invocation\"}");
        }
        match gateway
            .store
            .invocation(&caller.project_id, &InvocationId(id.to_owned()))
        {
            Ok(invocation) => {
                let response = AsyncStatusWire {
                    invocation_id: invocation.id,
                    project_id: invocation.project_id,
                    function_id: invocation.function_id,
                    revision_id: invocation.revision_id,
                    request_sha256: invocation.payload.digest().to_owned(),
                    request_bytes: invocation.payload.size_bytes(),
                    created_at_ms: invocation.created_at_ms,
                    deadline_ms: invocation.deadline_ms,
                    state: invocation.state,
                };
                match serde_json::to_vec(&response) {
                    Ok(body) => HttpResponse {
                        status: 200,
                        content_type: "application/json",
                        body,
                    },
                    Err(_) => HttpResponse::json(503, "{\"error\":\"queue_unavailable\"}"),
                }
            }
            Err(error) => delivery_error(error),
        }
    }

    fn inspect_dead_letters(&self, request: &HttpRequest) -> HttpResponse {
        let Some((gateway, caller)) = self.authorized_caller(request) else {
            return HttpResponse::json(403, "{\"error\":\"forbidden\"}");
        };
        let principal = DlqPrincipal {
            project_id: &caller.project_id,
            permissions: &caller.dead_letter_permissions,
        };
        match gateway.store.inspect_dead_letters(principal) {
            Ok(ids) => match serde_json::to_vec(&ids) {
                Ok(body) => HttpResponse {
                    status: 200,
                    content_type: "application/json",
                    body,
                },
                Err(_) => HttpResponse::json(503, "{\"error\":\"queue_unavailable\"}"),
            },
            Err(error) => delivery_error(error),
        }
    }

    fn replay_dead_letter(&self, request: &HttpRequest, id: &str) -> HttpResponse {
        let Some((gateway, caller)) = self.authorized_caller(request) else {
            return HttpResponse::json(403, "{\"error\":\"forbidden\"}");
        };
        if !valid_wire_id(id) {
            return HttpResponse::json(400, "{\"error\":\"invalid_invocation\"}");
        }
        let principal = DlqPrincipal {
            project_id: &caller.project_id,
            permissions: &caller.dead_letter_permissions,
        };
        match gateway.store.replay_dead_letter(
            principal,
            &InvocationId(id.to_owned()),
            &caller.actor,
            epoch_millis(),
        ) {
            Ok(()) => HttpResponse::json(200, "{\"accepted\":true}"),
            Err(error) => delivery_error(error),
        }
    }

    fn purge_dead_letter(&self, request: &HttpRequest, id: &str) -> HttpResponse {
        let Some((gateway, caller)) = self.authorized_caller(request) else {
            return HttpResponse::json(403, "{\"error\":\"forbidden\"}");
        };
        if !valid_wire_id(id) {
            return HttpResponse::json(400, "{\"error\":\"invalid_invocation\"}");
        }
        let principal = DlqPrincipal {
            project_id: &caller.project_id,
            permissions: &caller.dead_letter_permissions,
        };
        match gateway.store.purge_dead_letter(
            principal,
            &InvocationId(id.to_owned()),
            &caller.actor,
        ) {
            Ok(()) => HttpResponse::json(200, "{\"purged\":true}"),
            Err(error) => delivery_error(error),
        }
    }

    fn authorized_caller<'a>(
        &'a self,
        request: &HttpRequest,
    ) -> Option<(&'a AsyncGateway, &'a GatewayCaller)> {
        let gateway = self.async_gateway.as_ref()?;
        self.caller(request).map(|caller| (gateway, caller))
    }

    fn caller(&self, request: &HttpRequest) -> Option<&GatewayCaller> {
        let digest = request.peer_certificate_sha256.as_ref()?;
        self.callers.get(digest)
    }
}

impl EndpointSnapshotConsumer for GatewayHttpHandler {
    fn apply_controller_snapshot(
        &self,
        snapshot: ControllerEndpointSnapshot,
    ) -> Result<(), EndpointError> {
        self.apply_controller(snapshot)
    }

    fn mark_controller_snapshot_current(&self, revision: u64) {
        if let Ok(mut state) = self.state.lock()
            && state.edge_initialized
            && state.edge_revision == revision
        {
            state.refreshed_at = Some((self.clock)());
            if let Some(catalog) = &self.revision_catalog {
                catalog.mark_current();
            }
        }
    }
}

fn rebuild_gateway_endpoints(state: &mut GatewayState) {
    let mut gateway = InvocationGateway::new(state.quotas.clone());
    for (function_id, revision) in &state.revisions {
        let target = service_function_target(&revision.handler);
        for endpoint in state.controller_endpoints.values().filter(|endpoint| {
            target.as_ref().map_or_else(
                || {
                    endpoint.service_id == function_id.0
                        && endpoint.revision_id == revision.metadata.id.0
                },
                |target| {
                    endpoint.service_id == target.service_id
                        && endpoint.revision_id == target.revision_id
                },
            )
        }) {
            gateway.upsert_endpoint(FunctionEndpoint {
                id: faultkeep_functions::model::FunctionEndpointId(format!(
                    "{}-{}",
                    function_id.0, endpoint.placement_id
                )),
                function_id: function_id.clone(),
                revision_id: faultkeep_functions::model::FunctionRevisionId(
                    revision.metadata.id.0.clone(),
                ),
                node_id: faultkeep_control::model::NodeId(endpoint.node_id.clone()),
                worker_generation: endpoint.placement_generation,
                controller_epoch: endpoint.controller_epoch,
                node_session_epoch: endpoint.node_session_epoch,
                protocol_major: revision.protocol_major,
                protocol_minor: revision.protocol_minor,
                active_reservations: 0,
                concurrency_limit: revision.max_concurrency,
                ready: true,
                resource_version: faultkeep_control::model::ResourceVersion(
                    endpoint.resource_version,
                ),
            });
        }
    }
    state.gateway = gateway;
}

fn endpoint_fence_regressed(previous: &ControllerEndpoint, candidate: &ControllerEndpoint) -> bool {
    candidate.controller_epoch < previous.controller_epoch
        || (candidate.controller_epoch == previous.controller_epoch
            && candidate.node_session_epoch < previous.node_session_epoch)
        || (candidate.controller_epoch == previous.controller_epoch
            && candidate.node_session_epoch == previous.node_session_epoch
            && candidate.placement_generation < previous.placement_generation)
        || (candidate.controller_epoch == previous.controller_epoch
            && candidate.node_session_epoch == previous.node_session_epoch
            && candidate.placement_generation == previous.placement_generation
            && candidate.resource_version < previous.resource_version)
}

fn stable_placement_id(value: &str) -> u64 {
    let digest = Sha256::digest(value.as_bytes());
    u64::from_be_bytes(digest[..8].try_into().expect("SHA-256 prefix length"))
}

impl RequestHandler for GatewayHttpHandler {
    fn handle(&self, request: HttpRequest) -> HttpResponse {
        match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/v1/invoke") => self.invoke(&request),
            ("POST", "/v1/async/invocations") => self.async_submit(&request),
            ("GET", "/v1/async/dead-letters") => self.inspect_dead_letters(&request),
            _ => {
                if request.method == "GET"
                    && let Some(id) = request.path.strip_prefix("/v1/async/invocations/")
                {
                    self.async_status(&request, id)
                } else if request.method == "POST"
                    && let Some(path) = request.path.strip_prefix("/v1/async/dead-letters/")
                    && let Some(id) = path.strip_suffix("/replay")
                {
                    self.replay_dead_letter(&request, id)
                } else if request.method == "DELETE"
                    && let Some(id) = request.path.strip_prefix("/v1/async/dead-letters/")
                {
                    self.purge_dead_letter(&request, id)
                } else {
                    HttpResponse::json(404, "{\"error\":\"not_found\"}")
                }
            }
        }
    }

    fn is_ready(&self) -> bool {
        self.state.lock().is_ok_and(|state| {
            state.version > 0
                && state.edge_initialized
                && state.refreshed_at.is_some_and(|updated| {
                    (self.clock)().saturating_sub(updated) <= self.stale_after
                })
                && state.catalog_refreshed_at.is_some_and(|updated| {
                    (self.clock)().saturating_sub(updated) <= self.stale_after
                })
        })
    }
}

fn valid_wire_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn delivery_error(error: DeliveryError) -> HttpResponse {
    match error {
        DeliveryError::Unauthorized => HttpResponse::json(403, "{\"error\":\"forbidden\"}"),
        DeliveryError::UnknownInvocation => {
            HttpResponse::json(404, "{\"error\":\"invocation_not_found\"}")
        }
        DeliveryError::Overloaded | DeliveryError::Backpressure => {
            HttpResponse::json(429, "{\"error\":\"queue_overloaded\"}")
        }
        DeliveryError::RateLimited => HttpResponse::json(429, "{\"error\":\"rate_limited\"}"),
        DeliveryError::PayloadTooLarge => {
            HttpResponse::json(413, "{\"error\":\"payload_too_large\"}")
        }
        DeliveryError::Expired => HttpResponse::json(400, "{\"error\":\"deadline\"}"),
        DeliveryError::NotDeadLetter | DeliveryError::Terminal | DeliveryError::LeaseLost => {
            HttpResponse::json(409, "{\"error\":\"state_conflict\"}")
        }
        DeliveryError::InvalidConfiguration
        | DeliveryError::InvalidPayload
        | DeliveryError::InvalidResult => {
            HttpResponse::json(400, "{\"error\":\"invalid_invocation\"}")
        }
        DeliveryError::Unavailable | DeliveryError::Exhausted | DeliveryError::Fenced => {
            HttpResponse::json(503, "{\"error\":\"queue_unavailable\"}")
        }
    }
}

fn gateway_error(error: GatewayError) -> HttpResponse {
    match error {
        GatewayError::Unauthorized => HttpResponse::json(401, "{\"error\":\"unauthorized\"}"),
        GatewayError::DuplicateInvocation | GatewayError::WrongRevision => {
            HttpResponse::json(409, "{\"error\":\"conflict\"}")
        }
        GatewayError::RequestTooLarge | GatewayError::ResponseTooLarge => {
            HttpResponse::json(413, "{\"error\":\"request_too_large\"}")
        }
        GatewayError::QuotaExceeded | GatewayError::Overloaded | GatewayError::NoCapacity => {
            HttpResponse::json(429, "{\"error\":\"overloaded\"}")
        }
        GatewayError::Deadline => HttpResponse::json(400, "{\"error\":\"deadline\"}"),
        GatewayError::UnknownInvocation | GatewayError::Protocol(_) => {
            HttpResponse::json(400, "{\"error\":\"invalid_invocation\"}")
        }
    }
}

fn epoch_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or(u64::MAX)
}

fn json_escape(value: &str) -> String {
    value
        .chars()
        .flat_map(char::escape_default)
        .collect::<String>()
}

#[derive(Debug)]
enum UpstreamExchangeError {
    Transport(std::io::Error),
    InvalidResponse,
}

fn exchange_upstream(
    stream: &mut (impl Read + Write),
    request: &HttpRequest,
    address: SocketAddr,
) -> Result<HttpResponse, UpstreamExchangeError> {
    let content_type = request
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("application/octet-stream");
    write!(
        stream,
        "{} {} HTTP/1.1\r\nhost: {}\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        request.method,
        request.path,
        address,
        content_type,
        request.body.len()
    )
    .and_then(|()| stream.write_all(&request.body))
    .and_then(|()| stream.flush())
    .map_err(UpstreamExchangeError::Transport)?;
    read_upstream_response(stream)
}

fn read_upstream_response(stream: &mut impl Read) -> Result<HttpResponse, UpstreamExchangeError> {
    let mut bytes = Vec::with_capacity(2048);
    let mut buffer = [0_u8; 4096];
    let header_end = loop {
        let read = stream
            .read(&mut buffer)
            .map_err(UpstreamExchangeError::Transport)?;
        if read == 0 {
            return Err(UpstreamExchangeError::InvalidResponse);
        }
        bytes.extend_from_slice(&buffer[..read]);
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        if bytes.len() > MAX_UPSTREAM_HEADER_BYTES {
            return Err(UpstreamExchangeError::InvalidResponse);
        }
    };
    if header_end > MAX_UPSTREAM_HEADER_BYTES {
        return Err(UpstreamExchangeError::InvalidResponse);
    }
    let header = std::str::from_utf8(&bytes[..header_end])
        .map_err(|_| UpstreamExchangeError::InvalidResponse)?;
    let mut lines = header.split("\r\n");
    let mut status_line = lines
        .next()
        .ok_or(UpstreamExchangeError::InvalidResponse)?
        .split_ascii_whitespace();
    if status_line.next() != Some("HTTP/1.1") {
        return Err(UpstreamExchangeError::InvalidResponse);
    }
    let status = status_line
        .next()
        .ok_or(UpstreamExchangeError::InvalidResponse)?
        .parse::<u16>()
        .map_err(|_| UpstreamExchangeError::InvalidResponse)?;
    if !(100..=599).contains(&status) || status_line.next().is_none() {
        return Err(UpstreamExchangeError::InvalidResponse);
    }
    let mut headers = BTreeMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or(UpstreamExchangeError::InvalidResponse)?;
        if headers
            .insert(name.to_ascii_lowercase(), value.trim().to_owned())
            .is_some()
        {
            return Err(UpstreamExchangeError::InvalidResponse);
        }
    }
    if headers.contains_key("transfer-encoding") {
        return Err(UpstreamExchangeError::InvalidResponse);
    }
    let content_length = headers
        .get("content-length")
        .ok_or(UpstreamExchangeError::InvalidResponse)?
        .parse::<usize>()
        .map_err(|_| UpstreamExchangeError::InvalidResponse)?;
    if content_length > MAX_UPSTREAM_BODY_BYTES
        || bytes.len().saturating_sub(header_end) > content_length
    {
        return Err(UpstreamExchangeError::InvalidResponse);
    }
    while bytes.len().saturating_sub(header_end) < content_length {
        let read = stream
            .read(&mut buffer)
            .map_err(UpstreamExchangeError::Transport)?;
        if read == 0 {
            return Err(UpstreamExchangeError::InvalidResponse);
        }
        bytes.extend_from_slice(&buffer[..read]);
        if bytes.len().saturating_sub(header_end) > content_length {
            return Err(UpstreamExchangeError::InvalidResponse);
        }
    }
    let content_type = match headers.get("content-type").map(String::as_str) {
        Some("application/json") => "application/json",
        Some("text/plain") => "text/plain",
        _ => "application/octet-stream",
    };
    Ok(HttpResponse {
        status,
        content_type,
        body: bytes[header_end..header_end + content_length].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor};

    struct MockUpstream {
        response: Cursor<Vec<u8>>,
        request: Vec<u8>,
    }

    impl Read for MockUpstream {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.response.read(buffer)
        }
    }

    impl Write for MockUpstream {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.request.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn upstream_exchange_forwards_the_admitted_body_exactly() {
        let mut stream = MockUpstream {
            response: Cursor::new(
                b"HTTP/1.1 201 Created\r\ncontent-type: text/plain\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"
                    .to_vec(),
            ),
            request: Vec::new(),
        };
        let request = HttpRequest {
            method: "POST".into(),
            path: "/objects".into(),
            headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
            body: br#"{"key":"value"}"#.to_vec(),
            peer: "127.0.0.1:1".parse().expect("peer"),
            peer_certificate_sha256: Some("aa".repeat(32)),
        };

        let response = exchange_upstream(
            &mut stream,
            &request,
            "127.0.0.1:18080".parse().expect("upstream"),
        )
        .expect("valid upstream response");

        assert_eq!(response.status, 201);
        assert_eq!(response.body, b"ok");
        assert!(stream.request.ends_with(&request.body));
        assert!(
            stream
                .request
                .windows(b"content-length: 15".len())
                .any(|window| window == b"content-length: 15")
        );
    }

    #[test]
    fn warm_capacity_tickets_are_stable_nonzero_and_controller_representable() {
        let first = activity_capacity_ticket(&InvocationId("invocation-a".into()));
        let replay = activity_capacity_ticket(&InvocationId("invocation-a".into()));
        let second = activity_capacity_ticket(&InvocationId("invocation-b".into()));
        assert_eq!(first, replay);
        assert_ne!(first, second);
        assert!(first > 0);
        assert!(i64::try_from(first).is_ok());
    }
}
