//! Endpoint watch and router consistency.

use faultkeep_services::endpoints::*;
use std::{
    net::{IpAddr, Ipv4Addr},
    num::{NonZeroU16, NonZeroUsize},
    time::Duration,
};
fn endpoint(id: u64, address: IpAddr) -> ServiceEndpoint {
    ServiceEndpoint {
        service: ServiceId("api".into()),
        placement: PlacementId(id),
        revision: RevisionId("r1".into()),
        address,
        port: NonZeroU16::new(8080).expect("port"),
        protocol: EndpointProtocol::Http1,
        resource_version: 0,
    }
}

#[test]
fn only_ready_inventoried_endpoints_publish_and_compaction_relists() {
    let address = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let inventory = NodeInventory::new([address]).expect("inventory");
    let mut registry = EndpointRegistry::new(NonZeroUsize::new(2).expect("capacity"));
    assert_eq!(
        registry.publish(endpoint(1, address), &inventory, false),
        Err(EndpointError::NotReady)
    );
    assert_eq!(
        registry.publish(
            endpoint(1, IpAddr::V4(Ipv4Addr::LOCALHOST)),
            &inventory,
            true
        ),
        Err(EndpointError::InvalidAddress)
    );
    registry
        .publish(endpoint(1, address), &inventory, true)
        .expect("publish");
    registry.withdraw(&PlacementId(1)).expect("withdraw");
    registry
        .publish(endpoint(2, address), &inventory, true)
        .expect("publish");
    assert!(matches!(
        registry.watch(0),
        WatchResult::Relist {
            resource_version: 3,
            ..
        }
    ));
    assert!(matches!(registry.watch(2),WatchResult::Events(events) if events.len()==1));
}

#[test]
fn router_keeps_last_known_good_on_invalid_or_stale_snapshot() {
    let address = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut router = AtomicRouter::default();
    let mut item = endpoint(1, address);
    item.resource_version = 1;
    router
        .apply(RouterConfig {
            resource_version: 1,
            endpoints: vec![item.clone()],
        })
        .expect("apply");
    let mut invalid = item.clone();
    invalid.address = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    assert_eq!(
        router.apply(RouterConfig {
            resource_version: 2,
            endpoints: vec![invalid]
        }),
        Err(EndpointError::InvalidConfig)
    );
    assert_eq!(router.current().expect("current").resource_version, 1);
    assert_eq!(
        router.apply(RouterConfig {
            resource_version: 1,
            endpoints: vec![item]
        }),
        Err(EndpointError::StaleConfig)
    );
}

#[test]
fn port_is_reserved_through_process_exit_and_drain_window() {
    let address = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let port = NonZeroU16::new(9000).expect("port");
    let mut reservations = PortReservations::default();
    reservations
        .reserve(address, port, PlacementId(1))
        .expect("reserve");
    assert_eq!(
        reservations.reserve(address, port, PlacementId(2)),
        Err(EndpointError::PortUnavailable)
    );
    reservations.process_exited(address, port, 100);
    assert_eq!(
        reservations.reserve(address, port, PlacementId(2)),
        Err(EndpointError::PortUnavailable)
    );
    reservations.advance(100);
    reservations
        .reserve(address, port, PlacementId(2))
        .expect("released");
}

#[test]
fn propagation_and_drain_are_part_of_rollout_timing() {
    let timing = RoutingTiming {
        request_timeout: Duration::from_secs(2),
        connection_drain: Duration::from_secs(5),
        propagation_delay: Duration::from_secs(1),
        dns_ttl: Duration::from_secs(30),
    };
    assert_eq!(timing.removal_window(), Duration::from_secs(38));
}

#[test]
fn router_consumption_path_distinguishes_http_and_tcp() {
    let address = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut http = endpoint(1, address);
    http.resource_version = 4;
    let mut tcp = endpoint(2, address);
    tcp.protocol = EndpointProtocol::Tcp;
    tcp.resource_version = 4;
    let mut router = AtomicRouter::default();
    router
        .apply(RouterConfig {
            resource_version: 4,
            endpoints: vec![http, tcp],
        })
        .expect("apply");
    assert_eq!(
        router
            .route(&ServiceId("api".into()), EndpointProtocol::Tcp)
            .expect("tcp")
            .placement,
        PlacementId(2)
    );
    assert_eq!(
        router.route(&ServiceId("missing".into()), EndpointProtocol::Http1),
        Err(EndpointError::NoRoute)
    );
}

#[test]
fn router_can_pin_function_delivery_to_one_immutable_revision() {
    let address = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut first = endpoint(1, address);
    first.resource_version = 5;
    let mut second = endpoint(2, address);
    second.revision = RevisionId("r2".into());
    second.resource_version = 5;
    let mut router = AtomicRouter::default();
    router
        .apply(RouterConfig {
            resource_version: 5,
            endpoints: vec![first, second],
        })
        .expect("apply");
    assert_eq!(
        router
            .route_revision(
                &ServiceId("api".into()),
                EndpointProtocol::Http1,
                Some(&RevisionId("r2".into())),
            )
            .expect("pinned route")
            .placement,
        PlacementId(2)
    );
    assert_eq!(
        router.route_revision(
            &ServiceId("api".into()),
            EndpointProtocol::Http1,
            Some(&RevisionId("missing".into())),
        ),
        Err(EndpointError::NoRoute)
    );
}

#[derive(Default)]
struct RecordingTransport {
    placements: Vec<PlacementId>,
    deadlines: Vec<ForwardDeadlines>,
}

impl FrontendTransport for RecordingTransport {
    fn forward(
        &mut self,
        endpoint: &ServiceEndpoint,
        _connection: &ConnectionMetadata,
        request: &FrontendRequest,
        deadlines: ForwardDeadlines,
    ) -> Result<ForwardResult, TransportFailure> {
        self.placements.push(endpoint.placement.clone());
        self.deadlines.push(deadlines);
        let forwarded_bytes = match request {
            FrontendRequest::Http { body_bytes, .. } => *body_bytes,
            FrontendRequest::Tcp { bytes } => *bytes,
        };
        Ok(ForwardResult { forwarded_bytes })
    }
}

fn frontend_config(version: u64, placements: &[u64]) -> RouterConfig {
    let address = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    RouterConfig {
        resource_version: version,
        endpoints: placements
            .iter()
            .map(|id| {
                let mut value = endpoint(*id, address);
                value.resource_version = version;
                value
            })
            .collect(),
    }
}

fn timing() -> RoutingTiming {
    RoutingTiming {
        request_timeout: Duration::from_secs(2),
        connection_drain: Duration::from_secs(5),
        propagation_delay: Duration::from_secs(1),
        dns_ttl: Duration::ZERO,
    }
}

#[test]
fn rolling_and_node_loss_admit_new_traffic_only_to_current_healthy_routes() {
    let mut router = AtomicRouter::default();
    router
        .apply(frontend_config(1, &[1]))
        .expect("initial route");
    let limits = FrontendLimits {
        max_connections: NonZeroUsize::new(16).expect("connection capacity"),
        max_forward_bytes: 1024,
        max_method_bytes: 16,
        max_path_bytes: 256,
        connect_timeout: Duration::from_millis(100),
    };
    let mut frontend =
        ProductionFrontend::new(router, RecordingTransport::default(), limits).expect("frontend");
    let old = ConnectionMetadata {
        id: ConnectionId(1),
        service: ServiceId("api".into()),
        protocol: EndpointProtocol::Http1,
    };
    let request = FrontendRequest::Http {
        method: "GET".into(),
        path: "/health".into(),
        body_bytes: 0,
    };
    frontend
        .forward(&old, &request, 1_000, &timing())
        .expect("old connection");

    // The rolling update/node-loss snapshot has withdrawn placement 1.
    frontend
        .apply_routes(frontend_config(2, &[2]))
        .expect("replacement route");
    frontend
        .drain_placement(&PlacementId(1), 1_100, &timing())
        .expect("drain");
    frontend
        .forward(&old, &request, 1_101, &timing())
        .expect("existing connection drains on its original endpoint");
    let replacement = ConnectionMetadata {
        id: ConnectionId(2),
        ..old.clone()
    };
    frontend
        .forward(&replacement, &request, 1_101, &timing())
        .expect("new connection uses replacement");
    assert_eq!(
        frontend.forward(&old, &request, 6_100, &timing()),
        Err(EndpointError::DrainExpired)
    );
    let transport = frontend.into_transport();
    assert_eq!(
        transport.placements,
        vec![PlacementId(1), PlacementId(1), PlacementId(2)]
    );
    assert_eq!(transport.deadlines[1].drain_by_millis, 6_100);
    assert!(transport.deadlines[1].request_by_millis <= 6_100);
}

#[test]
fn frontend_enforces_protocol_shape_size_and_deadlines() {
    let mut router = AtomicRouter::default();
    let mut config = frontend_config(1, &[1]);
    config.endpoints[0].protocol = EndpointProtocol::Tcp;
    router.apply(config).expect("route");
    let limits = FrontendLimits {
        max_connections: NonZeroUsize::new(16).expect("connection capacity"),
        max_forward_bytes: 4,
        max_method_bytes: 8,
        max_path_bytes: 16,
        connect_timeout: Duration::from_millis(50),
    };
    let mut frontend =
        ProductionFrontend::new(router, RecordingTransport::default(), limits).expect("frontend");
    let connection = ConnectionMetadata {
        id: ConnectionId(9),
        service: ServiceId("api".into()),
        protocol: EndpointProtocol::Tcp,
    };
    assert_eq!(
        frontend.forward(
            &connection,
            &FrontendRequest::Http {
                method: "GET".into(),
                path: "/".into(),
                body_bytes: 0,
            },
            0,
            &timing()
        ),
        Err(EndpointError::InvalidRequest)
    );
    assert_eq!(
        frontend.forward(
            &connection,
            &FrontendRequest::Tcp { bytes: 5 },
            0,
            &timing()
        ),
        Err(EndpointError::InvalidRequest)
    );
    frontend
        .forward(
            &connection,
            &FrontendRequest::Tcp { bytes: 4 },
            100,
            &timing(),
        )
        .expect("bounded tcp");
    let transport = frontend.into_transport();
    assert_eq!(transport.deadlines[0].connect_by_millis, 150);
    assert_eq!(transport.deadlines[0].request_by_millis, 2_100);
}

#[test]
fn connection_capacity_overload_preserves_existing_bindings_and_recovers_on_close_or_expiry() {
    let mut router = AtomicRouter::default();
    router.apply(frontend_config(1, &[1])).expect("route");
    let limits = FrontendLimits {
        max_connections: NonZeroUsize::new(1).expect("connection capacity"),
        max_forward_bytes: 4,
        max_method_bytes: 8,
        max_path_bytes: 16,
        connect_timeout: Duration::from_millis(50),
    };
    let mut frontend =
        ProductionFrontend::new(router, RecordingTransport::default(), limits).expect("frontend");
    let request = FrontendRequest::Http {
        method: "GET".into(),
        path: "/".into(),
        body_bytes: 0,
    };
    let first = ConnectionMetadata {
        id: ConnectionId(1),
        service: ServiceId("api".into()),
        protocol: EndpointProtocol::Http1,
    };
    let second = ConnectionMetadata {
        id: ConnectionId(2),
        ..first.clone()
    };
    frontend
        .forward(&first, &request, 0, &timing())
        .expect("first admitted");
    assert_eq!(
        frontend.forward(&second, &request, 1, &timing()),
        Err(EndpointError::Overloaded)
    );
    frontend
        .forward(&first, &request, 1, &timing())
        .expect("existing binding remains usable while full");
    assert!(frontend.close_connection(&first.id));
    frontend
        .forward(&second, &request, 2, &timing())
        .expect("close releases capacity");
    frontend
        .drain_placement(&PlacementId(1), 10, &timing())
        .expect("drain");
    assert_eq!(frontend.reap_expired(5_010), 1);
    frontend
        .forward(&first, &request, 5_011, &timing())
        .expect("expiry releases capacity");
}
