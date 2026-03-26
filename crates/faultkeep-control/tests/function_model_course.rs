//! Stage tests: function resource bounds and strict decoding.

use faultkeep_control::function_model::*;
use faultkeep_control::model::{ObjectMeta, ProjectId, ResourceId, ResourceVersion};

fn revision() -> FunctionRevision {
    FunctionRevision {
        metadata: ObjectMeta {
            id: ResourceId(String::new()),
            resource_version: ResourceVersion(0),
            generation: 1,
            name: "first".into(),
        },
        function_id: FunctionId("function-1".into()),
        release_digest: "ab".repeat(32),
        artifact_size_bytes: 1_024,
        handler: "handle".into(),
        resources: FunctionResources {
            cpu_millis: 100,
            memory_bytes: 64 * 1024 * 1024,
        },
        timeout_ms: 1_000,
        max_concurrency: 4,
        retry: RetryPolicy {
            max_attempts: 3,
            initial_backoff_ms: 100,
            maximum_backoff_ms: 1_000,
            jitter_ms: 25,
        },
        configuration_refs: vec!["config-1".into()],
        secret_refs: vec!["secret-1".into()],
        protocol_major: 1,
        protocol_minor: 1,
        minimum_protocol_minor: 0,
        max_request_bytes: 1_024,
        max_response_bytes: 2_048,
        maximum_age_ms: 60_000,
        result_retention_ms: 3_600_000,
    }
}

fn spec() -> FunctionSpec {
    FunctionSpec {
        project_id: ProjectId("project-1".into()),
        revision_id: FunctionRevisionId("revision-1".into()),
        min_instances: 0,
        max_instances: 4,
        max_concurrency_per_instance: 2,
        queue_limit: 16,
        in_flight_limit: 8,
        cold_start_timeout_ms: 5_000,
        idle_hysteresis_ms: 30_000,
    }
}

#[test]
fn revision_requires_canonical_digest_and_bounded_retries() {
    assert_eq!(revision().validate(), Ok(()));
    let mut upper = revision();
    upper.release_digest = "AB".repeat(32);
    assert_eq!(upper.validate(), Err(ModelError::InvalidRevision));
    let mut retry = revision();
    retry.retry.initial_backoff_ms = 2_000;
    assert_eq!(retry.validate(), Err(ModelError::InvalidRevision));
    let mut protocol = revision();
    protocol.minimum_protocol_minor = 2;
    assert_eq!(protocol.validate(), Err(ModelError::InvalidRevision));
}

#[test]
fn spec_rejects_inverted_scaling_and_zero_queues() {
    assert_eq!(spec().validate(), Ok(()));
    let mut inverted = spec();
    inverted.min_instances = 5;
    assert_eq!(inverted.validate(), Err(ModelError::InvalidFunction));
    let mut queue = spec();
    queue.queue_limit = 0;
    assert_eq!(queue.validate(), Err(ModelError::InvalidFunction));
}

#[test]
fn function_json_rejects_unknown_fields_and_defaults_status() {
    let mut value = serde_json::json!({
        "metadata": {"id": "f", "resource_version": 1, "name": "fn"},
        "spec": serde_json::to_value(spec()).expect("spec"),
    });
    let function: Function = serde_json::from_value(value.clone()).expect("decode");
    assert_eq!(function.status, FunctionStatus::default());
    assert_eq!(function.metadata.generation, 1);
    value["spec"]["surprise"] = serde_json::json!(true);
    assert!(serde_json::from_value::<Function>(value).is_err());
}
