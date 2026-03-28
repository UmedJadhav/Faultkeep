//! Function resource, payload, and protocol-fencing tests.

use faultkeep_control::model::{NodeId, ObjectMeta, ProjectId, ResourceId, ResourceVersion};
use faultkeep_functions::model::*;
use faultkeep_functions::protocol::*;
use sha2::{Digest, Sha256};

fn metadata(id: &str) -> ObjectMeta {
    ObjectMeta {
        id: ResourceId(id.into()),
        resource_version: ResourceVersion(1),
        generation: 1,
        name: id.into(),
    }
}

fn revision() -> FunctionRevision {
    FunctionRevision {
        metadata: metadata("revision-1"),
        function_id: FunctionId("function-1".into()),
        release_digest: "a".repeat(64),
        artifact_size_bytes: 1_024,
        handler: "handler".into(),
        resources: FunctionResources {
            cpu_millis: 100,
            memory_bytes: 1024,
        },
        timeout_ms: 1_000,
        max_concurrency: 4,
        retry: RetryPolicy {
            max_attempts: 3,
            initial_backoff_ms: 10,
            maximum_backoff_ms: 100,
            jitter_ms: 5,
        },
        configuration_refs: vec!["config/app".into()],
        secret_refs: vec!["secret/key".into()],
        protocol_major: 1,
        protocol_minor: 3,
        minimum_protocol_minor: 2,
        max_request_bytes: 1024,
        max_response_bytes: 2048,
        maximum_age_ms: 60_000,
        result_retention_ms: 120_000,
    }
}

fn endpoint(minor: u16) -> FunctionEndpoint {
    FunctionEndpoint {
        id: FunctionEndpointId("endpoint-1".into()),
        function_id: FunctionId("function-1".into()),
        revision_id: FunctionRevisionId("revision-1".into()),
        node_id: NodeId("node-1".into()),
        worker_generation: 7,
        controller_epoch: 8,
        node_session_epoch: 9,
        protocol_major: 1,
        protocol_minor: minor,
        active_reservations: 0,
        concurrency_limit: 4,
        ready: true,
        resource_version: ResourceVersion(1),
    }
}

#[test]
fn resources_round_trip_and_reject_unknown_fields() {
    let resource = revision();
    resource.validate().expect("valid");
    let encoded = serde_json::to_value(&resource).expect("serialize");
    assert_eq!(
        serde_json::from_value::<FunctionRevision>(encoded.clone()).expect("decode"),
        resource
    );
    let mut unknown = encoded;
    unknown
        .as_object_mut()
        .expect("object")
        .insert("container_image".into(), serde_json::json!("unsupported"));
    assert!(serde_json::from_value::<FunctionRevision>(unknown).is_err());
}

#[test]
fn control_catalog_and_function_facade_share_the_exact_wire_shape() {
    let resource = revision();
    let encoded = serde_json::to_value(&resource).expect("serialize facade revision");
    let control: faultkeep_control::function_model::FunctionRevision =
        serde_json::from_value(encoded.clone()).expect("decode control revision");
    assert_eq!(
        serde_json::to_value(control).expect("serialize control"),
        encoded
    );
    assert_eq!(encoded["function_id"], "function-1");
    assert_eq!(encoded["resources"]["cpu_millis"], 100);
    assert!(encoded.get("image").is_none());
}

#[test]
fn inline_payload_is_digest_bound_and_debug_redacted() {
    let bytes = b"private request".to_vec();
    let payload = PayloadReference::Inline {
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        bytes,
    };
    payload.validate().expect("digest");
    let debug = format!("{payload:?}");
    assert!(!debug.contains("private request"));
    let invalid = PayloadReference::Inline {
        sha256: "0".repeat(64),
        bytes: b"different".to_vec(),
    };
    assert_eq!(invalid.validate(), Err(ModelError::InvalidDigest));
}

#[test]
fn current_and_previous_minor_are_supported_but_older_is_rejected() {
    assert_eq!(negotiate_protocol(&revision(), &endpoint(3)), Ok((1, 3)));
    assert_eq!(negotiate_protocol(&revision(), &endpoint(2)), Ok((1, 2)));
    assert_eq!(
        negotiate_protocol(&revision(), &endpoint(1)),
        Err(ProtocolError::IncompatibleVersion)
    );
}

#[test]
fn stale_worker_controller_and_session_responses_are_rejected() {
    let invocation = WorkerInvocation {
        invocation_id: InvocationId("inv-1".into()),
        function_id: FunctionId("function-1".into()),
        revision_id: FunctionRevisionId("revision-1".into()),
        worker_generation: 7,
        controller_epoch: 8,
        node_session_epoch: 9,
        protocol_major: 1,
        protocol_minor: 3,
    };
    let mut response = WorkerResponse {
        invocation_id: invocation.invocation_id.clone(),
        worker_generation: 6,
        controller_epoch: 8,
        node_session_epoch: 9,
    };
    assert_eq!(
        validate_response(&invocation, &response),
        Err(ProtocolError::StaleWorker)
    );
    response.worker_generation = 7;
    response.controller_epoch = 7;
    assert_eq!(
        validate_response(&invocation, &response),
        Err(ProtocolError::StaleController)
    );
    response.controller_epoch = 8;
    response.node_session_epoch = 8;
    assert_eq!(
        validate_response(&invocation, &response),
        Err(ProtocolError::StaleSession)
    );
}

#[test]
fn scaling_and_project_quota_models_are_bounded() {
    let spec = FunctionSpec {
        project_id: ProjectId("project-1".into()),
        revision_id: FunctionRevisionId("revision-1".into()),
        min_instances: 0,
        max_instances: 4,
        max_concurrency_per_instance: 2,
        queue_limit: 8,
        in_flight_limit: 4,
        cold_start_timeout_ms: 1_000,
        idle_hysteresis_ms: 5_000,
    };
    spec.validate().expect("valid");
    let quota = ProjectQuota {
        invocations_per_window: 10,
        window_ms: 1_000,
        queued_limit: 20,
        in_flight_limit: 5,
    };
    assert_eq!(quota.in_flight_limit, 5);
}
