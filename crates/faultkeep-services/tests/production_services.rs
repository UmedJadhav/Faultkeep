//! Production listener configuration, admission, and shutdown tests.

use faultkeep_control::model::ProjectId;
use faultkeep_functions::model::{Function, FunctionRevision, ProjectQuota};
use faultkeep_services::{
    async_dispatch::CurrentRevisionCatalog,
    edge::{
        CapacityDemand, CapacityDemandSink, ControllerEndpoint, ControllerEndpointSnapshot,
        ControllerFunction, ControllerProjectQuota, EndpointSnapshotConsumer, GatewayCaller,
        GatewayHttpHandler, RouterHttpHandler, load_gateway_callers,
    },
    endpoints::EndpointError,
    production::{
        Authentication, GatewayProcessConfig, HttpRequest, ListenerPolicy, RequestHandler,
        RouterProcessConfig, serve,
    },
};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tempfile::tempdir;

#[derive(Clone, Default)]
struct FakeClock(Arc<AtomicU64>);

impl FakeClock {
    fn source(&self) -> Arc<dyn Fn() -> Duration + Send + Sync> {
        let now = Arc::clone(&self.0);
        Arc::new(move || Duration::from_millis(now.load(Ordering::Acquire)))
    }

    fn advance(&self, duration: Duration) {
        self.0.fetch_add(
            u64::try_from(duration.as_millis()).expect("fake duration fits"),
            Ordering::AcqRel,
        );
    }
}

fn controller_endpoint() -> ControllerEndpoint {
    ControllerEndpoint {
        placement_id: "placement-1".into(),
        service_id: "function-1".into(),
        revision_id: "revision-1".into(),
        node_id: "node-1".into(),
        address: "127.0.0.1".parse().expect("address"),
        ports: BTreeMap::from([("http".into(), 9000)]),
        controller_epoch: 4,
        node_session_epoch: 5,
        placement_generation: 6,
        resource_version: 1,
    }
}

fn controller_quota() -> ControllerProjectQuota {
    ControllerProjectQuota {
        project_id: ProjectId("project-1".into()),
        project_resource_version: 1,
        quota: ProjectQuota {
            invocations_per_window: 10,
            window_ms: 1_000,
            queued_limit: 10,
            in_flight_limit: 2,
        },
    }
}

fn controller_function(ready_instances: u32) -> ControllerFunction {
    let function = serde_json::from_value::<Function>(json!({
        "metadata": {"id":"function-1","resource_version":1,"generation":1,"name":"function-1"},
        "spec": {"project_id":"project-1","revision_id":"revision-1","min_instances":0,"max_instances":2,"max_concurrency_per_instance":1,"queue_limit":4,"in_flight_limit":2,"cold_start_timeout_ms":100,"idle_hysteresis_ms":500},
        "status": {"observed_generation":1,"desired_instances":ready_instances,"ready_instances":ready_instances,"condition":null}
    }))
    .expect("function");
    let revision = serde_json::from_value::<FunctionRevision>(json!({
        "metadata": {"id":"revision-1","resource_version":1,"generation":1,"name":"revision-1"},
        "function_id":"function-1","release_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","artifact_size_bytes":1024,"handler":"handler",
        "resources":{"cpu_millis":100,"memory_bytes":1000},"timeout_ms":100,"max_concurrency":1,
        "retry":{"max_attempts":2,"initial_backoff_ms":10,"maximum_backoff_ms":20,"jitter_ms":0},
        "configuration_refs":[],"secret_refs":[],"protocol_major":1,"protocol_minor":2,"minimum_protocol_minor":1,
        "max_request_bytes":8,"max_response_bytes":16,"maximum_age_ms":1000,"result_retention_ms":1000
    }))
    .expect("revision");
    ControllerFunction { function, revision }
}

fn gateway() -> GatewayHttpHandler {
    GatewayHttpHandler::new(Duration::from_secs(30))
        .with_callers(BTreeMap::from([(
            "aa".repeat(32),
            GatewayCaller {
                project_id: ProjectId("project-1".into()),
                actor: "caller-1".into(),
                dead_letter_permissions: BTreeSet::new(),
            },
        )]))
        .expect("caller authorization")
}

#[test]
fn packaged_configs_load_and_unknown_or_unsafe_values_fail_closed() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let router = RouterProcessConfig::load(&root.join("packaging/config/router.toml"))
        .expect("router config");
    let gateway = GatewayProcessConfig::load(&root.join("packaging/config/gateway.toml"))
        .expect("gateway config");
    assert!(router.tls.client_ca.is_absolute());
    assert!(router.endpoint_stale_after >= Duration::from_secs(600));
    assert!(
        router
            .tls
            .private_key
            .starts_with("/run/credentials/faultkeep-router.service")
    );
    assert!(gateway.tls.client_ca.is_absolute());
    assert!(gateway.endpoint_stale_after >= Duration::from_secs(600));
    assert!(gateway.database_ca_file.is_absolute());
    assert_eq!(gateway.database_reconnect_attempts, 3);
    assert!(!gateway.async_dispatch_enabled);
    assert_eq!(gateway.async_dispatch_max_batch.get(), 32);
    assert!(
        gateway
            .tls
            .private_key
            .starts_with("/run/credentials/faultkeep-gateway.service")
    );

    let temp = tempdir().expect("tempdir");
    let invalid = temp.path().join("router.toml");
    fs::write(
        &invalid,
        "schema_version=1\ncontroller='http://insecure'\nlisten='127.0.0.1:1'\nhealth_listen='0.0.0.0:2'\nendpoint_stale_after_seconds=0\nunexpected=true\n",
    )
    .expect("write");
    assert!(RouterProcessConfig::load(&invalid).is_err());

    let short_outage = temp.path().join("short-outage.toml");
    let packaged_router = fs::read_to_string(root.join("packaging/config/router.toml"))
        .expect("packaged router config");
    fs::write(
        &short_outage,
        packaged_router.replace(
            "endpoint_stale_after_seconds = 600",
            "endpoint_stale_after_seconds = 599",
        ),
    )
    .expect("write short outage config");
    assert!(RouterProcessConfig::load(&short_outage).is_err());

    let enabled_gateway = temp.path().join("gateway.toml");
    let packaged_gateway = fs::read_to_string(root.join("packaging/config/gateway.toml"))
        .expect("packaged gateway config");
    fs::write(
        &enabled_gateway,
        packaged_gateway.replace(
            "async_dispatch_enabled = false",
            "async_dispatch_enabled = true",
        ),
    )
    .expect("write enabled gateway config");
    assert!(
        GatewayProcessConfig::load(&enabled_gateway)
            .expect("enabled dispatcher config")
            .async_dispatch_enabled
    );
}

#[test]
fn gateway_catalog_arrives_atomically_from_authenticated_controller_state() {
    let catalog = Arc::new(CurrentRevisionCatalog::new(Duration::from_secs(30)).expect("catalog"));
    let handler = gateway().with_revision_catalog(Arc::clone(&catalog));
    handler
        .apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 1,
            controller_epoch: 4,
            quotas: vec![controller_quota()],
            functions: vec![controller_function(1)],
            endpoints: vec![controller_endpoint()],
        })
        .expect("authenticated snapshot");
    assert_eq!(
        handler
            .handle(request("PUT", "/internal/catalog", Vec::new()))
            .status,
        404
    );
    let current = catalog.current().expect("current revision catalog");
    assert_eq!(current.len(), 1);
    assert_eq!(
        current.values().next().expect("revision").metadata.id.0,
        "revision-1"
    );
}

#[test]
fn router_rejects_stale_snapshots_and_fences_stale_routes() {
    let handler = RouterHttpHandler::new(Duration::from_millis(10));
    let mut endpoint = controller_endpoint();
    endpoint.service_id = "checkout".into();
    endpoint.revision_id = "release-2".into();
    endpoint.resource_version = 2;
    let snapshot = ControllerEndpointSnapshot {
        revision: 2,
        controller_epoch: 4,
        quotas: Vec::new(),
        functions: Vec::new(),
        endpoints: vec![endpoint],
    };
    handler
        .apply_controller_snapshot(snapshot.clone())
        .expect("authenticated controller snapshot");
    assert!(handler.is_ready());
    assert_eq!(
        handler.apply_controller_snapshot(snapshot),
        Err(EndpointError::StaleConfig)
    );
    assert_eq!(
        handler
            .handle(request("PUT", "/internal/routes", Vec::new()))
            .status,
        404
    );
    std::thread::sleep(Duration::from_millis(15));
    assert!(!handler.is_ready());
    let mut resolve = request("GET", "/v1/route", Vec::new());
    resolve
        .headers
        .insert("x-faultkeep-service".into(), "checkout".into());
    assert_eq!(handler.handle(resolve).status, 503);
}

#[test]
fn gateway_caller_configuration_requires_explicit_purge_permission() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("callers.json");
    fs::write(
        &path,
        serde_json::to_vec(&json!({
            "schema_version": 1,
            "callers": [{
                "certificate_sha256": "aa".repeat(32),
                "project_id": "project-1",
                "actor": "beta-operator",
                "dead_letter_permissions": ["inspect", "replay", "purge"]
            }]
        }))
        .expect("encode callers"),
    )
    .expect("write callers");
    let callers = load_gateway_callers(&path).expect("load callers");
    let caller = callers.values().next().expect("caller");
    assert!(
        caller
            .dead_letter_permissions
            .contains(&faultkeep_functions::delivery::DlqPermission::Purge)
    );
}

#[test]
fn controller_snapshot_atomically_withdraws_routes_and_rejects_replay() {
    let handler = RouterHttpHandler::new(Duration::from_secs(1));
    let endpoint = ControllerEndpoint {
        placement_id: "placement-1".into(),
        service_id: "checkout".into(),
        revision_id: "revision-1".into(),
        node_id: "node-1".into(),
        address: "127.0.0.1".parse().expect("address"),
        ports: BTreeMap::from([("http".into(), 9000)]),
        controller_epoch: 4,
        node_session_epoch: 5,
        placement_generation: 6,
        resource_version: 1,
    };
    handler
        .apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 1,
            controller_epoch: 4,
            quotas: vec![controller_quota()],
            functions: Vec::new(),
            endpoints: vec![endpoint.clone()],
        })
        .expect("initial snapshot");
    let mut resolve = request("GET", "/v1/route", Vec::new());
    resolve
        .headers
        .insert("x-faultkeep-service".into(), "checkout".into());
    assert_eq!(handler.handle(resolve.clone()).status, 200);
    assert_eq!(
        handler.apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 2,
            controller_epoch: 5,
            quotas: vec![controller_quota()],
            functions: Vec::new(),
            endpoints: vec![endpoint.clone()],
        }),
        Err(EndpointError::InvalidConfig)
    );
    assert!(
        handler
            .apply_controller_snapshot(ControllerEndpointSnapshot {
                revision: 1,
                controller_epoch: 4,
                quotas: vec![controller_quota()],
                functions: Vec::new(),
                endpoints: vec![endpoint],
            })
            .is_err()
    );
    handler
        .apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 2,
            controller_epoch: 4,
            quotas: vec![controller_quota()],
            functions: Vec::new(),
            endpoints: Vec::new(),
        })
        .expect("withdrawal snapshot");
    assert_eq!(handler.handle(resolve).status, 404);
}

#[test]
fn router_preserves_lkg_for_ten_minutes_then_expires_and_recovers_by_relist() {
    let clock = FakeClock::default();
    let handler = RouterHttpHandler::with_clock(Duration::from_secs(600), clock.source());
    let endpoint = controller_endpoint();
    handler
        .apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 1,
            controller_epoch: 4,
            quotas: vec![controller_quota()],
            functions: Vec::new(),
            endpoints: vec![endpoint.clone()],
        })
        .expect("initial authenticated snapshot");
    let mut resolve = request("GET", "/v1/route", Vec::new());
    resolve
        .headers
        .insert("x-faultkeep-service".into(), "function-1".into());

    clock.advance(Duration::from_secs(600));
    assert!(handler.is_ready());
    assert_eq!(handler.handle(resolve.clone()).status, 200);

    clock.advance(Duration::from_millis(1));
    assert!(!handler.is_ready());
    assert_eq!(handler.handle(resolve.clone()).status, 503);

    let mut recovered = endpoint.clone();
    recovered.resource_version = 2;
    handler
        .apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 2,
            controller_epoch: 4,
            quotas: vec![controller_quota()],
            functions: Vec::new(),
            endpoints: vec![recovered.clone()],
        })
        .expect("complete recovery relist");
    assert!(handler.is_ready());
    assert_eq!(handler.handle(resolve.clone()).status, 200);

    let mut fenced = recovered;
    fenced.node_session_epoch -= 1;
    assert_eq!(
        handler.apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 3,
            controller_epoch: 4,
            quotas: vec![controller_quota()],
            functions: Vec::new(),
            endpoints: vec![fenced],
        }),
        Err(EndpointError::StaleConfig)
    );
    assert_eq!(handler.handle(resolve).status, 200);
}

#[test]
fn router_fails_closed_without_authenticated_upstream_tls() {
    let upstream = TcpListener::bind("127.0.0.1:0").expect("upstream");
    let upstream_address = upstream.local_addr().expect("upstream address");
    let handler = RouterHttpHandler::new(Duration::from_secs(1));
    let mut endpoint = controller_endpoint();
    endpoint.service_id = "checkout".into();
    endpoint.revision_id = "release-1".into();
    endpoint.address = upstream_address.ip();
    endpoint.ports = BTreeMap::from([("http".into(), upstream_address.port())]);
    handler
        .apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 1,
            controller_epoch: 4,
            quotas: Vec::new(),
            functions: Vec::new(),
            endpoints: vec![endpoint],
        })
        .expect("authenticated controller snapshot");
    let mut proxy = request("POST", "/checkout", b"hi".to_vec());
    proxy
        .headers
        .insert("x-faultkeep-service".into(), "checkout".into());
    let response = handler.handle(proxy);
    assert_eq!(response.status, 503);
    assert_eq!(response.body, br#"{"error":"upstream_tls_required"}"#);
    drop(upstream);
}

#[test]
fn gateway_applies_fenced_catalog_and_enforces_capacity() {
    let handler = gateway();
    handler
        .apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 1,
            controller_epoch: 4,
            quotas: vec![controller_quota()],
            functions: vec![controller_function(1)],
            endpoints: vec![controller_endpoint()],
        })
        .expect("controller snapshot");
    let deadline = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis()
        .saturating_add(10_000);
    let first = invocation("invocation-1", deadline);
    assert_eq!(
        handler.handle(request("POST", "/v1/invoke", first)).status,
        202
    );
    let second = invocation("invocation-2", deadline);
    assert_eq!(
        handler.handle(request("POST", "/v1/invoke", second)).status,
        429
    );
}

#[test]
fn gateway_maps_service_backed_functions_to_the_pinned_service_revision() {
    let handler = gateway();
    let mut function = controller_function(1);
    function.revision.handler = "service:checkout@release-2".into();
    let mut endpoint = controller_endpoint();
    endpoint.service_id = "checkout".into();
    endpoint.revision_id = "release-2".into();
    handler
        .apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 1,
            controller_epoch: 4,
            quotas: vec![controller_quota()],
            functions: vec![function],
            endpoints: vec![endpoint],
        })
        .expect("controller snapshot");
    let deadline = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis()
        .saturating_add(10_000);

    assert_eq!(
        handler
            .handle(request(
                "POST",
                "/v1/invoke",
                invocation("service-backed", deadline),
            ))
            .status,
        202
    );
}

#[test]
fn gateway_quota_snapshot_is_project_scoped_and_version_fenced() {
    let handler = gateway();
    let mut initial_quota = controller_quota();
    initial_quota.project_resource_version = 2;
    handler
        .apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 1,
            controller_epoch: 4,
            quotas: vec![initial_quota],
            functions: vec![controller_function(1)],
            endpoints: vec![controller_endpoint()],
        })
        .expect("initial quota snapshot");
    let deadline = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis()
        .saturating_add(10_000);
    assert_eq!(
        handler
            .handle(request(
                "POST",
                "/v1/invoke",
                invocation("owned-quota", deadline),
            ))
            .status,
        202
    );

    let mut other_quota = controller_quota();
    other_quota.project_id = ProjectId("project-2".into());
    let mut endpoint = controller_endpoint();
    endpoint.resource_version = 2;
    handler
        .apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 2,
            controller_epoch: 4,
            quotas: vec![other_quota],
            functions: Vec::new(),
            endpoints: vec![endpoint.clone()],
        })
        .expect("cross-project replacement");
    assert_eq!(
        handler
            .handle(request(
                "POST",
                "/v1/invoke",
                invocation("missing-owned-quota", deadline),
            ))
            .status,
        404
    );

    assert_eq!(
        handler.apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 3,
            controller_epoch: 4,
            quotas: vec![controller_quota()],
            functions: Vec::new(),
            endpoints: vec![endpoint],
        }),
        Err(EndpointError::StaleConfig)
    );
}

#[test]
fn gateway_preserves_lkg_for_ten_minutes_and_rejects_fenced_recovery() {
    let clock = FakeClock::default();
    let handler = GatewayHttpHandler::with_clock(Duration::from_secs(600), clock.source())
        .with_callers(BTreeMap::from([(
            "aa".repeat(32),
            GatewayCaller {
                project_id: ProjectId("project-1".into()),
                actor: "caller-1".into(),
                dead_letter_permissions: BTreeSet::new(),
            },
        )]))
        .expect("caller authorization");
    let endpoint = controller_endpoint();
    handler
        .apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 1,
            controller_epoch: 4,
            quotas: vec![controller_quota()],
            functions: vec![controller_function(1)],
            endpoints: vec![endpoint.clone()],
        })
        .expect("initial authenticated snapshot");

    clock.advance(Duration::from_secs(600));
    assert!(handler.is_ready());
    let deadline = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis()
        .saturating_add(10_000);
    assert_eq!(
        handler
            .handle(request(
                "POST",
                "/v1/invoke",
                invocation("outage-continuity", deadline),
            ))
            .status,
        202
    );

    clock.advance(Duration::from_millis(1));
    assert!(!handler.is_ready());

    let mut fenced = endpoint.clone();
    fenced.placement_generation -= 1;
    assert_eq!(
        handler.apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 2,
            controller_epoch: 4,
            quotas: vec![controller_quota()],
            functions: vec![controller_function(1)],
            endpoints: vec![fenced],
        }),
        Err(EndpointError::StaleConfig)
    );
    assert!(!handler.is_ready());

    let mut recovered = endpoint;
    recovered.resource_version = 2;
    recovered.placement_generation += 1;
    handler
        .apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 2,
            controller_epoch: 4,
            quotas: vec![controller_quota()],
            functions: vec![controller_function(1)],
            endpoints: vec![recovered],
        })
        .expect("complete recovery relist");
    assert!(handler.is_ready());
    assert_eq!(
        handler.apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 1,
            controller_epoch: 4,
            quotas: vec![controller_quota()],
            functions: Vec::new(),
            endpoints: Vec::new(),
        }),
        Err(EndpointError::StaleConfig)
    );
}

struct RecordingDemand(Mutex<Vec<CapacityDemand>>);

impl CapacityDemandSink for RecordingDemand {
    fn request_capacity(&self, demand: &CapacityDemand) -> Result<(), EndpointError> {
        self.0.lock().expect("demand lock").push(demand.clone());
        Ok(())
    }
}

#[test]
fn cold_start_requires_durable_demand_acceptance() {
    let without_control = gateway();
    without_control
        .apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 1,
            controller_epoch: 4,
            quotas: vec![controller_quota()],
            functions: vec![controller_function(0)],
            endpoints: Vec::new(),
        })
        .expect("controller policy");
    let deadline = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis()
        .saturating_add(10_000);
    assert_eq!(
        without_control
            .handle(request(
                "POST",
                "/v1/invoke",
                invocation("cold-1", deadline),
            ))
            .status,
        503
    );

    let demands = Arc::new(RecordingDemand(Mutex::new(Vec::new())));
    let handler = gateway().with_capacity_demand(demands.clone());
    handler
        .apply_controller_snapshot(ControllerEndpointSnapshot {
            revision: 1,
            controller_epoch: 4,
            quotas: vec![controller_quota()],
            functions: vec![controller_function(0)],
            endpoints: Vec::new(),
        })
        .expect("controller policy");
    assert_eq!(
        handler
            .handle(request(
                "POST",
                "/v1/invoke",
                invocation("cold-2", deadline),
            ))
            .status,
        202
    );
    let recorded = demands.0.lock().expect("demand lock");
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].function_id.0, "function-1");
    assert_eq!(recorded[0].revision_id.0, "revision-1");
}

#[test]
fn listener_authenticates_bounds_and_shuts_down() {
    let handler = Arc::new(RouterHttpHandler::new(Duration::from_secs(1)));
    let server = serve(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        SocketAddr::from(([127, 0, 0, 1], 0)),
        ListenerPolicy::new(64, 1, Duration::from_secs(1)).expect("policy"),
        Authentication::new(b"secret").expect("authentication"),
        None,
        handler,
    )
    .expect("server");
    let unauthorized = exchange(
        server.listen,
        b"GET /v1/route HTTP/1.1\r\ncontent-length: 0\r\n\r\n",
    );
    assert!(unauthorized.starts_with("HTTP/1.1 401"));
    let oversized = exchange(
        server.listen,
        b"POST /v1/invoke HTTP/1.1\r\nauthorization: Bearer secret\r\ncontent-length: 65\r\n\r\n",
    );
    assert!(oversized.starts_with("HTTP/1.1 413"));
    server.shutdown();
}

fn request(method: &str, path: &str, body: Vec<u8>) -> HttpRequest {
    HttpRequest {
        method: method.into(),
        path: path.into(),
        headers: BTreeMap::new(),
        body,
        peer: SocketAddr::from(([127, 0, 0, 1], 1)),
        peer_certificate_sha256: Some("aa".repeat(32)),
    }
}

fn invocation(id: &str, deadline: u128) -> Vec<u8> {
    json!({
        "function_id":"function-1",
        "invocation_id":id,
        "deadline_ms":deadline,
        "body":[111,107]
    })
    .to_string()
    .into_bytes()
}

fn exchange(address: SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(address).expect("connect");
    stream.write_all(request).expect("write");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read");
    response
}
