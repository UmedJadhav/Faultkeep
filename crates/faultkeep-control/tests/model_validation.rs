//! Resource schema compatibility and semantic validation tests.

use faultkeep_control::model::*;
use std::collections::{BTreeMap, BTreeSet};

fn valid_service() -> Service {
    Service {
        api_version: API_VERSION,
        metadata: ObjectMeta {
            id: ResourceId("svc-1".into()),
            resource_version: ResourceVersion(7),
            generation: 2,
            name: "api".into(),
        },
        spec: ServiceSpec {
            project: ProjectId("project-1".into()),
            revision: RevisionId("revision-1".into()),
            replicas: 3,
            resources: ResourceRequirements {
                cpu_request_millis: 100,
                cpu_limit_millis: 500,
                memory_request_bytes: 1024,
                memory_limit_bytes: 4096,
                tasks_request: 2,
                tasks_limit: 8,
            },
            ports: vec![PortSpec {
                name: "http".into(),
                target_port: 8080,
                host_port: None,
                host_policy: HostPortPolicy::Dynamic,
                protocol: PortProtocol::Http,
            }],
            placement: PlacementPolicy {
                required_labels: BTreeMap::from([("region".into(), "west".into())]),
                preferred_labels: BTreeMap::new(),
                tolerated_taints: BTreeSet::new(),
                anti_affinity_key: Some("zone".into()),
            },
            execution_policy_ref: "policy/default".into(),
            health: HealthChecks {
                startup: None,
                readiness: Some(HealthCheck::Http {
                    port: "http".into(),
                    path: "/ready".into(),
                    timeout_seconds: 2,
                }),
                liveness: None,
            },
            restart: RestartPolicy::OnFailure,
            graceful_deadline_seconds: 30,
            rollout: RolloutStrategy::default(),
            config_refs: vec!["config/app".into()],
            secret_refs: vec!["secret/db".into()],
            local_data: Vec::new(),
            acknowledge_local_data_loss: false,
            exposure: Exposure::Fleet,
            router_metadata: BTreeMap::from([("route".into(), "api".into())]),
        },
        status: DeploymentStatus::default(),
    }
}

#[test]
fn complete_resource_round_trips_losslessly() {
    let service = valid_service();
    service.spec.validate().expect("fixture is valid");
    let encoded = serde_json::to_vec(&service).expect("serialize");
    let decoded: Service = serde_json::from_slice(&encoded).expect("deserialize");
    assert_eq!(decoded, service);
}

#[test]
fn unknown_fields_are_rejected() {
    let mut value = serde_json::to_value(valid_service()).expect("serialize");
    value
        .as_object_mut()
        .expect("object")
        .insert("containers".into(), serde_json::json!([]));
    assert!(serde_json::from_value::<Service>(value).is_err());
}

#[test]
fn previous_shape_defaults_new_optional_fields() {
    let mut value = serde_json::to_value(valid_service()).expect("serialize");
    let spec = value
        .get_mut("spec")
        .and_then(serde_json::Value::as_object_mut)
        .expect("spec");
    for field in [
        "ports",
        "placement",
        "health",
        "restart",
        "graceful_deadline_seconds",
        "rollout",
        "config_refs",
        "secret_refs",
        "local_data",
        "acknowledge_local_data_loss",
        "exposure",
        "router_metadata",
    ] {
        spec.remove(field);
    }
    value.as_object_mut().expect("object").remove("status");
    let decoded: Service = serde_json::from_value(value).expect("backward-compatible decode");
    assert_eq!(decoded.spec.graceful_deadline_seconds, 30);
    assert_eq!(decoded.spec.restart, RestartPolicy::OnFailure);
    assert_eq!(decoded.status, DeploymentStatus::default());
}

#[test]
fn semantic_cross_field_errors_are_rejected() {
    let mut service = valid_service();
    service.spec.resources.cpu_request_millis = 501;
    assert_eq!(
        service.spec.validate(),
        Err(ValidationError::InvalidResources)
    );

    let mut service = valid_service();
    service.spec.ports[0].host_policy = HostPortPolicy::Fixed;
    assert_eq!(service.spec.validate(), Err(ValidationError::InvalidPort));

    let mut service = valid_service();
    service.spec.health.readiness = Some(HealthCheck::Tcp {
        port: "missing".into(),
        timeout_seconds: 1,
    });
    assert_eq!(
        service.spec.validate(),
        Err(ValidationError::InvalidHealthCheck)
    );
}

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
