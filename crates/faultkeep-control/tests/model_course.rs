//! Stage tests: identifier, version and project schema tests.
//!
//! Provisional; superseded by `model_validation.rs` once services
//! and their validation exist.

use faultkeep_control::model::*;
use std::collections::BTreeSet;

#[test]
fn server_identifiers_and_versions_are_distinct_types() {
    assert!(ResourceId::parse("server-001").is_ok());
    assert!(NodeId::parse("bad identity").is_err());
    let precondition = MutationPrecondition {
        idempotency_key: "request-1".into(),
        expected_resource_version: ResourceVersion(9),
    };
    assert_eq!(precondition.expected_resource_version, ResourceVersion(9));
}

#[test]
fn project_round_trip_keeps_spec_and_status_separate() {
    let project = Project {
        api_version: API_VERSION,
        metadata: ObjectMeta {
            id: ResourceId("project-resource-1".into()),
            resource_version: ResourceVersion(3),
            generation: 2,
            name: "payments".into(),
        },
        spec: ProjectSpec {
            fleets: BTreeSet::from(["primary".into()]),
            default_execution_policy_ref: Some("policy/default".into()),
            service_quota: None,
            invocation_quota: None,
            artifact_quota: None,
        },
        status: ProjectStatus {
            observed_generation: 2,
            service_count: 4,
            node_count: 6,
        },
    };
    let encoded = serde_json::to_vec(&project).expect("serialize");
    assert_eq!(
        serde_json::from_slice::<Project>(&encoded).expect("decode"),
        project
    );
}
