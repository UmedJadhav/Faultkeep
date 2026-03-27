//! Stage tests: node wire bounds before the repository exists.

use faultkeep_control::{model::*, node_api::*};
use std::collections::BTreeMap;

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

#[test]
fn wire_decoding_rejects_unknown_fields() {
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
    let valid = serde_json::to_value(enroll("enroll-1")).expect("encode");
    assert_eq!(
        serde_json::from_value::<NodeEnrollRequest>(valid).expect("decode"),
        enroll("enroll-1")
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
