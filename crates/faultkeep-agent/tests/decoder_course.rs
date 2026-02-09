//! Intermediate decoder tests, retired when the manifest suite lands.

use faultkeep_agent::manifest::{ManifestFormat, RawEnvironmentValue, parse_json, parse_toml};
use serde_json::{Value, json};

fn manifest() -> Value {
    json!({
        "schema_version": 999, "id": "NOT-valid", "executable": "../missing",
        "integration": {"kind": "exec_only"},
        "identity": {"uid": 1000, "gid": 1000},
        "resources": {"memory_mib": 64, "tasks": 8,
            "cpu_quota_micros": 1000, "cpu_period_micros": 10000},
        "health": {"kind": "process", "timeout_ms": 500},
        "ipc": {"kind": "disabled"},
        "restart": {"max_attempts": 0, "window_ms": 1000,
            "initial_backoff_ms": 0, "maximum_backoff_ms": 0}
    })
}

#[test]
fn decoding_preserves_unvalidated_values_and_defaults() {
    let raw = parse_json(&manifest().to_string()).unwrap();
    assert_eq!(raw.schema_version, 999);
    assert_eq!(raw.id, "NOT-valid");
    assert_eq!(raw.executable, "../missing");
    assert!(raw.arguments.is_empty());
    assert!(raw.environment.is_empty());
    assert!(raw.identity.supplementary_groups.is_empty());
    assert!(!raw.identity.allow_root);
    let encoded = toml::to_string(&manifest()).unwrap();
    assert_eq!(parse_toml(&encoded).unwrap().id, raw.id);
}

#[test]
fn structural_rejections_have_redacted_format_errors() {
    let mut value = manifest();
    value["unexpected"] = json!("synthetic-private-marker");
    let error = parse_json(&value.to_string()).unwrap_err();
    assert_eq!(error.format(), ManifestFormat::Json);
    assert_eq!(error.to_string(), "invalid Json manifest");
    assert!(!format!("{error:?}").contains("synthetic-private-marker"));
    value.as_object_mut().unwrap().remove("unexpected");
    value["identity"]["unexpected"] = json!(true);
    assert!(parse_json(&value.to_string()).is_err());
    value["identity"]
        .as_object_mut()
        .unwrap()
        .remove("unexpected");
    value["integration"]["kind"] = json!("unknown");
    assert!(parse_json(&value.to_string()).is_err());
    assert_eq!(
        parse_toml("broken = [").unwrap_err().format(),
        ManifestFormat::Toml
    );
}

#[test]
fn secret_debug_is_redacted_but_public_literals_are_visible() {
    let mut value = manifest();
    value["environment"] = json!({
        "PUBLIC": "visible", "SECRET": {"secret_ref": "synthetic-private-marker"}
    });
    value["ipc"] = json!({"kind": "authenticated_uds", "socket": "agent.sock",
        "auth_secret_ref": "synthetic-private-marker"});
    let raw = parse_json(&value.to_string()).unwrap();
    assert!(matches!(
        raw.environment["PUBLIC"],
        RawEnvironmentValue::Literal(_)
    ));
    assert!(matches!(
        raw.environment["SECRET"],
        RawEnvironmentValue::Secret { .. }
    ));
    let debug = format!("{raw:?}");
    assert!(debug.contains("visible"));
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("synthetic-private-marker"));
}
