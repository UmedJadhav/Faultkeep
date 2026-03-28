//! Controller daemon configuration and lifecycle tests.

use faultkeep_control::daemon::{
    ControlAuthorizations, ControlDeadLetterAction, ControlOperation, ControlPrincipal,
    ControlRequestEnvelope, ControlResponseStatus, ControlRole, ControllerConfig,
    ControllerReadiness, ControllerState, EdgeAuthorizations, EdgePrincipal, EdgeRole,
    dispatch_control,
};
use faultkeep_control::model::ProjectId;
use std::collections::BTreeSet;

const PACKAGED_CONFIG: &str = include_str!("../../../packaging/config/controller.toml");

#[test]
fn packaged_configuration_is_strictly_compatible() {
    let config = ControllerConfig::from_toml(PACKAGED_CONFIG).expect("packaged configuration");
    assert!(config.database_ca_file.is_absolute());
    assert_eq!(config.database_reconnect_attempts, 3);
    assert_eq!(config.schema_version, 1);
    assert_eq!(config.listen.port(), 7443);
    assert!(config.operator_authorization_file.is_some());
    assert!(config.oidc_authorization_file.is_none());
    assert!(config.control_authorization_file.is_some());
    assert!(config.edge_authorization_file.is_some());
    assert!(config.controller_id.is_none());
    assert!(config.controller_id_file.is_some());
    assert!(!config.development_allow_unauthorized_loopback);
    assert!(config.store_bounds().is_ok());
}

#[test]
fn oidc_and_certificate_operator_modes_are_mutually_exclusive() {
    let mut oidc: toml::Value = toml::from_str(PACKAGED_CONFIG).expect("config fixture");
    let table = oidc.as_table_mut().expect("controller table");
    table.remove("operator_authorization_file");
    table.remove("control_authorization_file");
    table.insert(
        "oidc_authorization_file".into(),
        toml::Value::String("/run/credentials/controller/oidc-authorizations.json".into()),
    );
    let parsed = ControllerConfig::from_toml(&toml::to_string(&oidc).expect("OIDC config"))
        .expect("OIDC operator mode");
    assert!(parsed.oidc_authorization_file.is_some());

    let mut missing_client_ca = oidc.clone();
    missing_client_ca
        .as_table_mut()
        .expect("controller table")
        .remove("tls_client_ca");
    assert!(
        ControllerConfig::from_toml(
            &toml::to_string(&missing_client_ca).expect("missing client CA config")
        )
        .is_err()
    );

    oidc.as_table_mut().expect("controller table").insert(
        "operator_authorization_file".into(),
        toml::Value::String("/run/credentials/controller/operators.json".into()),
    );
    assert!(ControllerConfig::from_toml(&toml::to_string(&oidc).expect("mixed config")).is_err());
}

#[test]
fn unknown_fields_relative_secrets_and_unsafe_bounds_are_rejected() {
    let unknown = format!("{PACKAGED_CONFIG}\nunexpected = true\n");
    assert!(ControllerConfig::from_toml(&unknown).is_err());

    let mut relative: toml::Value = toml::from_str(PACKAGED_CONFIG).expect("config fixture");
    relative["database_url_file"] = toml::Value::String("database-url".into());
    assert!(ControllerConfig::from_toml(&toml::to_string(&relative).unwrap()).is_err());

    let mut relative_authorization: toml::Value =
        toml::from_str(PACKAGED_CONFIG).expect("config fixture");
    relative_authorization
        .as_table_mut()
        .expect("controller table")
        .insert(
            "operator_authorization_file".into(),
            toml::Value::String("operators.json".into()),
        );
    assert!(
        ControllerConfig::from_toml(&toml::to_string(&relative_authorization).unwrap()).is_err()
    );

    let mut missing_control: toml::Value = toml::from_str(PACKAGED_CONFIG).expect("config fixture");
    missing_control
        .as_table_mut()
        .expect("controller table")
        .remove("control_authorization_file");
    assert!(ControllerConfig::from_toml(&toml::to_string(&missing_control).unwrap()).is_err());

    let mut missing_identity: toml::Value =
        toml::from_str(PACKAGED_CONFIG).expect("config fixture");
    missing_identity
        .as_table_mut()
        .expect("controller table")
        .remove("controller_id_file");
    assert!(ControllerConfig::from_toml(&toml::to_string(&missing_identity).unwrap()).is_err());

    let mut shared_process_identity: toml::Value =
        toml::from_str(PACKAGED_CONFIG).expect("config fixture");
    let table = shared_process_identity
        .as_table_mut()
        .expect("controller table");
    table.remove("controller_id_file");
    table.insert(
        "controller_id".into(),
        toml::Value::String("controller-1234".into()),
    );
    assert!(
        ControllerConfig::from_toml(&toml::to_string(&shared_process_identity).unwrap()).is_err()
    );

    let mut unsafe_development: toml::Value =
        toml::from_str(PACKAGED_CONFIG).expect("config fixture");
    unsafe_development
        .as_table_mut()
        .expect("controller table")
        .insert(
            "development_allow_unauthorized_loopback".into(),
            toml::Value::Boolean(true),
        );
    assert!(ControllerConfig::from_toml(&toml::to_string(&unsafe_development).unwrap()).is_err());

    let invalid_renewal =
        format!("{PACKAGED_CONFIG}\nleader_lease_ms = 1000\nleader_renew_ms = 1000\n");
    assert!(ControllerConfig::from_toml(&invalid_renewal).is_err());
}

#[test]
fn edge_authorization_requires_an_exact_certificate_and_project_scope() {
    let authorized_digest = "ab".repeat(32);
    let authorizations = EdgeAuthorizations {
        schema_version: 1,
        principals: vec![EdgePrincipal {
            certificate_sha256: authorized_digest.clone(),
            actor: "edge-router-a".into(),
            role: EdgeRole::EndpointReader,
            projects: BTreeSet::from([ProjectId("project-a".into())]),
        }],
    };
    let principal = authorizations
        .authorize(&authorized_digest)
        .expect("configured edge certificate");
    assert_eq!(principal.actor, "edge-router-a");
    assert_eq!(
        principal.projects,
        BTreeSet::from([ProjectId("project-a".into())])
    );
    assert!(authorizations.authorize(&"cd".repeat(32)).is_none());
}

#[test]
fn readiness_fails_closed_during_start_degradation_and_shutdown() {
    let readiness = ControllerReadiness::starting();
    assert_eq!(readiness.state(), ControllerState::Starting);
    assert!(!readiness.is_ready());

    readiness.mark_ready();
    assert!(readiness.is_ready());
    readiness.mark_degraded();
    assert_eq!(readiness.state(), ControllerState::Degraded);
    assert!(!readiness.is_ready());

    readiness.mark_ready();
    readiness.begin_shutdown();
    assert_eq!(readiness.state(), ControllerState::Stopping);
    assert!(!readiness.is_ready());
    readiness.finish_shutdown();
    assert_eq!(readiness.state(), ControllerState::Stopped);
}

#[test]
fn control_schema_matches_flat_cli_vocabulary_and_rejects_unknown_fields() {
    let request: ControlRequestEnvelope = serde_json::from_str(
        r#"{"schema_version":1,"request_id":"request-1","operation":"status","wait_ready":false,"timeout_seconds":5}"#,
    )
    .expect("request");
    assert!(matches!(request.operation, ControlOperation::Status { .. }));
    let readiness = ControllerReadiness::starting();
    readiness.mark_ready();
    let (status, response) = dispatch_control(request, &readiness);
    assert_eq!(status, 200);
    assert_eq!(response.status, ControlResponseStatus::Completed);
    assert_eq!(response.result["ready"], true);

    assert!(serde_json::from_str::<ControlRequestEnvelope>(
        r#"{"schema_version":1,"request_id":"request-2","operation":"status","wait_ready":false,"timeout_seconds":5,"secret":"unexpected"}"#,
    )
    .is_err());
}

#[test]
fn operation_management_wire_is_strict() {
    let get: ControlRequestEnvelope = serde_json::from_str(
        r#"{"schema_version":1,"request_id":"lookup-1","operation":"operation_get","operation_id":"operation-1","project_id":"project-1"}"#,
    )
    .expect("operation get wire");
    assert!(matches!(
        get.operation,
        ControlOperation::OperationGet { operation_id, project_id }
            if operation_id == "operation-1" && project_id.as_deref() == Some("project-1")
    ));
    let cancel: ControlRequestEnvelope = serde_json::from_str(
        r#"{"schema_version":1,"request_id":"cancel-1","operation":"operation_cancel","operation_id":"operation-1","project_id":null}"#,
    )
    .expect("operation cancel wire");
    assert!(matches!(
        cancel.operation,
        ControlOperation::OperationCancel { operation_id, project_id }
            if operation_id == "operation-1" && project_id.is_none()
    ));
    assert!(
        serde_json::from_str::<ControlRequestEnvelope>(
            r#"{"schema_version":1,"request_id":"lookup-2","operation":"operation_get","operation_id":"operation-1","project_id":"project-2","actor":"spoofed"}"#,
        )
        .is_err()
    );
}

#[test]
fn mutation_without_durable_dispatcher_never_reports_success() {
    let request = ControlRequestEnvelope {
        schema_version: 1,
        request_id: "request-3".into(),
        operation: ControlOperation::Drain {
            node: "node-1".into(),
            force: false,
        },
    };
    let readiness = ControllerReadiness::starting();
    readiness.mark_ready();
    let (status, response) = dispatch_control(request, &readiness);
    assert_eq!(status, 501);
    assert_eq!(response.status, ControlResponseStatus::Rejected);
}

#[test]
fn function_control_vocabulary_is_bounded_and_never_accepts_purge() {
    let invoke: ControlRequestEnvelope = serde_json::from_str(&format!(
        "{{\"schema_version\":1,\"request_id\":\"invoke-1\",\"operation\":\"invoke\",\"function\":\"function-1\",\"payload_digest\":\"{}\",\"asynchronous\":true}}",
        "ab".repeat(32)
    ))
    .expect("invoke request");
    assert!(matches!(
        invoke.operation,
        ControlOperation::Invoke {
            asynchronous: true,
            ..
        }
    ));

    let replay: ControlRequestEnvelope = serde_json::from_str(
        r#"{"schema_version":1,"request_id":"dlq-1","operation":"dead_letter","action":"replay","invocation":"invocation-1"}"#,
    )
    .expect("replay request");
    assert_eq!(
        replay.operation,
        ControlOperation::DeadLetter {
            action: ControlDeadLetterAction::Replay,
            invocation: "invocation-1".into(),
        }
    );
    assert!(serde_json::from_str::<ControlRequestEnvelope>(
        r#"{"schema_version":1,"request_id":"dlq-2","operation":"dead_letter","action":"purge","invocation":"invocation-1"}"#,
    )
    .is_err());

    let demand: ControlRequestEnvelope = serde_json::from_str(
        r#"{"schema_version":1,"request_id":"demand-1","operation":"capacity_demand","project_id":"project-1","function_id":"function-1","revision_id":"revision-1","ticket":7,"wait_until_ms":1000}"#,
    )
    .expect("capacity demand");
    assert!(matches!(
        demand.operation,
        ControlOperation::CapacityDemand { ticket: 7, .. }
    ));
}

#[test]
fn certificate_roles_authorize_only_their_fixed_control_operations() {
    let capacity_digest = "ab".repeat(32);
    let operator_digest = "cd".repeat(32);
    let authorizations = ControlAuthorizations {
        schema_version: 1,
        principals: vec![
            ControlPrincipal {
                certificate_sha256: capacity_digest.clone(),
                actor: "gateway-capacity".into(),
                role: ControlRole::CapacityReporter,
            },
            ControlPrincipal {
                certificate_sha256: operator_digest.clone(),
                actor: "operator-1".into(),
                role: ControlRole::Operator,
            },
        ],
    };
    let demand = ControlOperation::CapacityDemand {
        project_id: "project-1".into(),
        function_id: "function-1".into(),
        revision_id: "revision-1".into(),
        ticket: 1,
        wait_until_ms: 1,
    };
    let drain = ControlOperation::Drain {
        node: "node-1".into(),
        force: false,
    };
    let rollout = ControlOperation::Rollout {
        service: "service-1".into(),
        revision: "revision-1".into(),
    };

    assert!(
        authorizations
            .authorize(&capacity_digest, &demand)
            .is_some()
    );
    assert!(
        authorizations
            .authorize(
                &capacity_digest,
                &ControlOperation::OperationGet {
                    operation_id: "operation-1".into(),
                    project_id: Some("project-1".into()),
                },
            )
            .is_some()
    );
    assert!(authorizations.authorize(&capacity_digest, &drain).is_none());
    assert!(
        authorizations
            .authorize(&capacity_digest, &rollout)
            .is_none()
    );
    assert!(authorizations.authorize(&operator_digest, &drain).is_some());
    assert!(
        authorizations
            .authorize(&operator_digest, &demand)
            .is_none()
    );
    assert!(authorizations.authorize(&"ef".repeat(32), &drain).is_none());
}
