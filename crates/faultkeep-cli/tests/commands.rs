//! Operator command contract tests.

use faultkeep_cli::{CliError, Command, DeadLetterAction, StatusSnapshot, execute, parse_command};
use std::collections::BTreeMap;
use std::fs;

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn mutation_commands_are_bounded_structured_requests() {
    let command = parse_command(&args(&[
        "rollout",
        "--service",
        "checkout",
        "--revision",
        "sha256:abcd",
    ]))
    .unwrap();
    assert_eq!(
        command,
        Command::Rollout {
            service: "checkout".to_owned(),
            revision: "sha256:abcd".to_owned(),
        }
    );
    assert_eq!(
        parse_command(&args(&[
            "apply",
            "--resource",
            "service",
            "--file",
            "/tmp/service.json",
            "--revision-file",
            "/tmp/revision.json",
            "--idempotency-key",
            "bootstrap-1",
        ]))
        .expect("atomic service bootstrap"),
        Command::Apply {
            file: "/tmp/service.json".into(),
            revision_file: Some("/tmp/revision.json".into()),
            idempotency_key: "bootstrap-1".into(),
            expected_resource_version: None,
        }
    );
    assert!(
        parse_command(&args(&[
            "apply",
            "--file",
            "/tmp/service.json",
            "--idempotency-key",
            "unsafe-create",
        ]))
        .is_err()
    );
    let output = execute(command).unwrap();
    assert_eq!(
        output,
        r#"{"operation":"rollout","service":"checkout","revision":"sha256:abcd"}"#
    );
}

#[test]
fn desired_state_commands_are_strict_and_bounded() {
    assert_eq!(
        parse_command(&args(&[
            "apply",
            "--file",
            "/tmp/service.json",
            "--idempotency-key",
            "apply-1",
            "--expected-resource-version",
            "7",
        ]))
        .expect("apply"),
        Command::Apply {
            file: "/tmp/service.json".into(),
            revision_file: None,
            idempotency_key: "apply-1".into(),
            expected_resource_version: Some(7),
        }
    );
    assert_eq!(
        parse_command(&args(&[
            "watch",
            "--project",
            "project-a",
            "--after-sequence",
            "42",
            "--limit",
            "1000",
        ]))
        .expect("watch"),
        Command::Watch {
            project: "project-a".into(),
            after_sequence: 42,
            limit: 1_000,
        }
    );
    assert!(
        parse_command(&args(&[
            "list",
            "--project",
            "project-a",
            "--limit",
            "1001",
        ]))
        .is_err()
    );
    assert!(
        parse_command(&args(&[
            "get",
            "--project",
            "project-a",
            "--service",
            "service-a",
            "--unexpected",
            "value",
        ]))
        .is_err()
    );
    assert_eq!(
        parse_command(&args(&[
            "apply",
            "--resource",
            "revision",
            "--project",
            "project-a",
            "--file",
            "/tmp/revision.json",
            "--idempotency-key",
            "revision-apply-1",
        ]))
        .expect("revision apply"),
        Command::ApplyRevision {
            project: "project-a".into(),
            file: "/tmp/revision.json".into(),
            idempotency_key: "revision-apply-1".into(),
        }
    );
    assert_eq!(
        parse_command(&args(&["list", "--resource", "project", "--limit", "25",]))
            .expect("project list"),
        Command::ListProjects {
            page_after: None,
            limit: 25,
        }
    );
    assert_eq!(
        parse_command(&args(&[
            "get",
            "--resource",
            "revision",
            "--project",
            "project-a",
            "--revision",
            "revision-a",
        ]))
        .expect("revision get"),
        Command::GetRevision {
            project: "project-a".into(),
            revision: "revision-a".into(),
        }
    );
}

#[test]
fn function_and_dead_letter_commands_validate_inputs() {
    let digest = "a".repeat(64);
    let invoke = parse_command(&args(&[
        "invoke",
        "--function",
        "resize",
        "--payload-digest",
        &digest,
        "--async",
    ]))
    .unwrap();
    assert!(execute(invoke).unwrap().contains("\"asynchronous\":true"));

    let dlq = parse_command(&args(&[
        "dlq",
        "--action",
        "replay",
        "--invocation",
        "inv-42",
    ]))
    .unwrap();
    assert_eq!(
        dlq,
        Command::DeadLetter {
            action: DeadLetterAction::Replay,
            invocation: "inv-42".to_owned(),
        }
    );
    assert!(matches!(
        parse_command(&args(&[
            "invoke",
            "--function",
            "resize",
            "--payload-digest",
            "not-a-digest",
        ])),
        Err(CliError::InvalidValue("payload digest"))
    ));
}

#[test]
fn status_fails_closed_on_unknown_schema_or_fields() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("status.json");
    fs::write(
        &state,
        r#"{"schema_version":2,"node_id":"node-a","session_epoch":1,"accepting_placements":true,"supervised_processes":3}"#,
    )
    .unwrap();
    let command = Command::Status {
        state: state.display().to_string(),
    };
    assert_eq!(execute(command), Err(CliError::InvalidStatus));

    fs::write(
        &state,
        r#"{"schema_version":1,"node_id":"node-a","session_epoch":1,"accepting_placements":true,"supervised_processes":3,"secret":"no"}"#,
    )
    .unwrap();
    assert_eq!(
        execute(Command::Status {
            state: state.display().to_string(),
        }),
        Err(CliError::InvalidStatus)
    );
}

#[test]
fn doctor_reports_each_local_precondition() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("status.json");
    let snapshot = StatusSnapshot {
        schema_version: 1,
        node_id: "node-a".to_owned(),
        session_epoch: 7,
        accepting_placements: false,
        supervised_processes: 2,
    };
    fs::write(&state, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let output = execute(Command::Doctor {
        state: state.display().to_string(),
        runtime_dir: directory.path().display().to_string(),
    })
    .unwrap();
    assert!(output.contains("\"healthy\":true"));
    assert!(!output.contains("secret"));
}

#[test]
fn operational_commands_validate_before_emitting_requests() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("controller.toml");
    fs::write(&config, "schema_version = 1\nlisten = '127.0.0.1:7443'\n").unwrap();
    let check = parse_command(&args(&["check", "--config", config.to_str().unwrap()])).unwrap();
    assert_eq!(execute(check).unwrap(), r#"{"valid":true}"#);

    let status = parse_command(&args(&["status", "--wait-ready", "--timeout", "60"])).unwrap();
    assert_eq!(
        execute(status).unwrap(),
        r#"{"operation":"status","wait_ready":true,"timeout_seconds":60}"#
    );
    let migration = parse_command(&args(&[
        "migrate",
        "--config",
        config.to_str().unwrap(),
        "--check",
    ]))
    .unwrap();
    assert!(execute(migration).unwrap().contains("\"check_only\":true"));

    let backup = directory.path().join("backup.enc");
    fs::write(&backup, "encrypted fixture").unwrap();
    let restore = parse_command(&args(&[
        "database",
        "restore",
        "--input",
        backup.to_str().unwrap(),
        "--verify",
    ]))
    .unwrap();
    assert!(execute(restore).unwrap().contains("database_restore"));
}

#[test]
fn operation_lookup_and_cancellation_use_strict_stable_ids() {
    let get = parse_command(&args(&["operation", "get", "--id", "operation-123"]))
        .expect("operation get");
    assert_eq!(
        get,
        Command::OperationGet {
            operation_id: "operation-123".into(),
            project_id: None,
        }
    );
    assert_eq!(
        execute(get).expect("serialize get"),
        r#"{"operation":"operation_get","operation_id":"operation-123","project_id":null}"#
    );

    let cancel = parse_command(&args(&[
        "operation",
        "cancel",
        "--id",
        "operation-123",
        "--project",
        "project-1",
    ]))
    .expect("operation cancel");
    assert_eq!(
        execute(cancel).expect("serialize cancel"),
        r#"{"operation":"operation_cancel","operation_id":"operation-123","project_id":"project-1"}"#
    );
    assert!(parse_command(&args(&["operation", "get"])).is_err());
    assert!(
        parse_command(&args(&[
            "operation",
            "cancel",
            "--id",
            "operation-123",
            "--force",
        ]))
        .is_err()
    );
}

#[test]
fn acceptance_command_is_strict_bounded_and_never_synthetic() {
    let command = parse_command(&args(&[
        "acceptance",
        "--name",
        "bootstrap",
        "--parameter",
        "controllers=3",
        "--parameter",
        "workers=3",
    ]))
    .expect("acceptance command");
    assert_eq!(
        command,
        Command::Acceptance {
            name: "bootstrap".into(),
            parameters: BTreeMap::from([
                ("controllers".into(), "3".into()),
                ("workers".into(), "3".into()),
            ]),
        }
    );
    assert!(
        parse_command(&args(&[
            "acceptance",
            "--name",
            "bootstrap",
            "--name",
            "duplicate",
        ]))
        .is_err()
    );
}

#[test]
fn function_catalog_commands_parse_strict_resource_forms() {
    assert_eq!(
        parse_command(&args(&[
            "apply",
            "--resource",
            "function",
            "--file",
            "function.json",
            "--revision-file",
            "revision.json",
            "--idempotency-key",
            "create-function",
        ]))
        .expect("function bootstrap"),
        Command::ApplyFunction {
            file: "function.json".into(),
            revision_file: Some("revision.json".into()),
            idempotency_key: "create-function".into(),
            expected_resource_version: None,
        }
    );
    assert_eq!(
        parse_command(&args(&[
            "list",
            "--resource",
            "function-revision",
            "--project",
            "project-1",
            "--function",
            "function-1",
            "--limit",
            "25",
        ]))
        .expect("function revision list"),
        Command::ListFunctionRevisions {
            project: "project-1".into(),
            function: Some("function-1".into()),
            page_after: None,
            limit: 25,
        }
    );
    assert!(
        parse_command(&args(&[
            "apply",
            "--resource",
            "function",
            "--file",
            "function.json",
            "--idempotency-key",
            "bad-function",
        ]))
        .is_err()
    );
}
