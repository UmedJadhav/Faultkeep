//! Stage tests: node enrollment, heartbeats, and health detection.

use faultkeep_control::{
    model::*,
    node_api::{
        AssignmentReportState, AssignmentWatchMode, AuthenticatedNodePeer, MAX_ASSIGNMENTS,
        MAX_REPORTS, NODE_MINIMUM_PROTOCOL_MINOR, NODE_PROTOCOL_MAJOR, NODE_PROTOCOL_MINOR,
        NodeEnrollRequest, NodeHeartbeatRequest, NodeRepository,
    },
    store::{ControlRepository, MemoryRepository, StoreBounds, StoreError},
};
use std::collections::{BTreeMap, BTreeSet};

fn repository() -> MemoryRepository {
    let mut repository = MemoryRepository::new(StoreBounds::new(2, 100, 2).expect("valid bounds"));
    repository
        .acquire_leader("controller-a", 0, 10_000)
        .expect("leader");
    repository
}

fn peer(byte: char) -> AuthenticatedNodePeer {
    AuthenticatedNodePeer {
        certificate_sha256: std::iter::repeat_n(byte, 64).collect(),
    }
}

fn capacity() -> Capacity {
    Capacity {
        cpu_millis: 4_000,
        memory_bytes: 8 * 1024 * 1024,
        tasks: 128,
    }
}

fn enroll(request_id: &str) -> NodeEnrollRequest {
    NodeEnrollRequest {
        schema_version: 1,
        request_id: request_id.into(),
        node_id: NodeId("node-a".into()),
        boot_id: "boot-a".into(),
        agent_incarnation: "agent-a".into(),
        advertise_address: "192.0.2.10".parse().expect("address"),
        agent_version: Some("0.0.0".into()),
        platform_version: Some("platform-v1".into()),
        protocol_major: 1,
        protocol_minor: 2,
        capacity: capacity(),
        allocatable: capacity(),
        labels: BTreeMap::from([("zone".into(), "test".into())]),
    }
}

fn heartbeat(request_id: &str, session_epoch: u64, controller_epoch: u64) -> NodeHeartbeatRequest {
    NodeHeartbeatRequest {
        schema_version: 1,
        request_id: request_id.into(),
        node_id: NodeId("node-a".into()),
        session_epoch,
        controller_epoch,
        cluster_incarnation: "memory-cluster-incarnation-1".into(),
        boot_id: "boot-a".into(),
        agent_incarnation: "agent-a".into(),
        advertise_address: "192.0.2.10".parse().expect("address"),
        agent_version: Some("0.0.0".into()),
        platform_version: Some("platform-v1".into()),
        observed_revision: 0,
        observed_assignments: BTreeMap::new(),
        capacity: capacity(),
        allocatable: capacity(),
        labels: BTreeMap::new(),
        conditions: BTreeSet::new(),
    }
}

#[test]
fn enrollment_is_certificate_bound_idempotent_and_reconnect_fenced() {
    let mut repository = repository();
    let first = repository
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-1"), 1)
        .expect("first enrollment");
    let replay = repository
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-1"), 2)
        .expect("idempotent replay");
    assert_eq!(first, replay);

    let mut changed = enroll("enroll-1");
    changed.boot_id = "boot-b".into();
    assert_eq!(
        repository.enroll_node("controller-a", &peer('a'), &changed, 2),
        Err(StoreError::IdempotencyMismatch)
    );
    assert_eq!(
        repository.enroll_node("controller-a", &peer('b'), &enroll("enroll-2"), 2),
        Err(StoreError::Unauthenticated)
    );

    let second = repository
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-2"), 2)
        .expect("new session");
    assert!(second.session_epoch > first.session_epoch);
    assert_eq!(
        repository.heartbeat_node(
            "controller-a",
            &peer('a'),
            &heartbeat("heartbeat-old", first.session_epoch, first.controller_epoch),
            3,
        ),
        Err(StoreError::Fenced)
    );
}

#[test]
fn heartbeat_requires_exact_identity_session_incarnation_and_leader_epoch() {
    let mut repository = repository();
    let session = repository
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-1"), 1)
        .expect("enrollment");
    let request = heartbeat(
        "heartbeat-1",
        session.session_epoch,
        session.controller_epoch,
    );
    let response = repository
        .heartbeat_node("controller-a", &peer('a'), &request, 10)
        .expect("heartbeat");
    assert_eq!(response.state, NodeState::Ready);
    assert_eq!(
        repository.heartbeat_node("controller-a", &peer('b'), &request, 11),
        Err(StoreError::Unauthenticated)
    );

    let mut stale = heartbeat(
        "heartbeat-2",
        session.session_epoch,
        session.controller_epoch,
    );
    stale.agent_incarnation = "agent-stale".into();
    assert_eq!(
        repository.heartbeat_node("controller-a", &peer('a'), &stale, 11),
        Err(StoreError::Fenced)
    );
    let next = repository
        .acquire_leader("controller-b", 10_000, 10_000)
        .expect("new leader");
    assert!(next.fencing_epoch > session.controller_epoch);
    assert_eq!(
        repository.heartbeat_node("controller-a", &peer('a'), &request, 10_001),
        Err(StoreError::Fenced)
    );
}

#[test]
fn health_loss_is_suspicion_before_not_ready_and_heartbeat_recovers() {
    let mut repository = repository();
    let session = repository
        .enroll_node("controller-a", &peer('a'), &enroll("enroll-1"), 10)
        .expect("enrollment");
    repository
        .detect_node_health("controller-a", 59, 50, 100)
        .expect("still ready");
    let suspect = repository
        .heartbeat_node(
            "controller-a",
            &peer('a'),
            &heartbeat(
                "heartbeat-1",
                session.session_epoch,
                session.controller_epoch,
            ),
            60,
        )
        .expect("heartbeat recovers");
    assert_eq!(suspect.state, NodeState::Ready);
    repository
        .detect_node_health("controller-a", 110, 50, 100)
        .expect("suspect");
    assert_eq!(
        repository.node_state(&NodeId("node-a".into())),
        Some(NodeState::Suspect)
    );
    repository
        .detect_node_health("controller-a", 160, 50, 100)
        .expect("not ready");
    assert_eq!(
        repository.node_state(&NodeId("node-a".into())),
        Some(NodeState::NotReady)
    );
    let recovered = repository
        .heartbeat_node(
            "controller-a",
            &peer('a'),
            &heartbeat(
                "heartbeat-2",
                session.session_epoch,
                session.controller_epoch,
            ),
            161,
        )
        .expect("recovered");
    assert_eq!(recovered.state, NodeState::Ready);
}

#[test]
fn wire_decoding_rejects_unknown_fields_and_semantically_oversized_input() {
    let malformed = serde_json::json!({
        "schema_version": 1,
        "request_id": "enroll-1",
        "node_id": "node-a",
        "boot_id": "boot-a",
        "agent_incarnation": "agent-a",
        "advertise_address": "192.0.2.10",
        "protocol_major": 1,
        "protocol_minor": 2,
        "capacity": {"cpu_millis":1,"memory_bytes":1,"tasks":1},
        "allocatable": {"cpu_millis":1,"memory_bytes":1,"tasks":1},
        "labels": {},
        "unexpected": true
    });
    assert!(serde_json::from_value::<NodeEnrollRequest>(malformed).is_err());

    let mut oversized = enroll("enroll-1");
    oversized.labels.insert("key".into(), "x".repeat(70 * 1024));
    let mut repository = repository();
    assert_eq!(
        repository.enroll_node("controller-a", &peer('a'), &oversized, 1),
        Err(StoreError::InvalidInput)
    );

    let mut unsafe_address = enroll("enroll-2");
    unsafe_address.advertise_address = "127.0.0.1".parse().expect("address");
    assert_eq!(
        repository.enroll_node("controller-a", &peer('a'), &unsafe_address, 1),
        Err(StoreError::InvalidInput)
    );
}

#[test]
fn protocol_constants_describe_one_compatible_window() {
    assert_eq!(NODE_PROTOCOL_MAJOR, 1);
    const { assert!(NODE_MINIMUM_PROTOCOL_MINOR <= NODE_PROTOCOL_MINOR) };
    assert_eq!(MAX_ASSIGNMENTS, 1_024);
    assert_eq!(MAX_REPORTS, 1_024);
    assert_eq!(
        serde_json::to_value(AssignmentWatchMode::Snapshot).expect("mode"),
        serde_json::json!("snapshot")
    );
    assert_eq!(
        serde_json::to_value(AssignmentReportState::Failed).expect("state"),
        serde_json::json!("failed")
    );
}
