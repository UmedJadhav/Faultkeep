//! Black-box validation and redaction tests for plugin manifests.

use faultkeep_agent::manifest::{
    EnvironmentValue, IpcPolicy, MAX_ARGUMENT_BYTES, MAX_ARGUMENTS, MAX_ENVIRONMENT_ENTRIES,
    MAX_MEMORY_BYTES, ManifestFormat, PluginId, ProcessIntegration, RawEnvironmentValue,
    RawHealthPolicy, RawIpcPolicy, RawManifest, RawProcessIntegration, RawResourceLimits,
    RawRestartPolicy, RawRunIdentity, ValidatedManifest, ValidationKind, parse_json, parse_toml,
};
use proptest::prelude::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(1);

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let serial = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "faultkeep-manifest-{}-{serial}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("bin")).expect("fixture directory must be creatable");
        fs::write(root.join("bin/service"), b"executable fixture")
            .expect("fixture executable must be creatable");
        Self { root }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn manifest() -> RawManifest {
    RawManifest {
        schema_version: 1,
        id: "metrics-agent".to_owned(),
        executable: "bin/service".to_owned(),
        arguments: vec!["--listen=127.0.0.1:9000".to_owned()],
        environment: BTreeMap::from([
            (
                "LOG_LEVEL".to_owned(),
                RawEnvironmentValue::Literal("info".to_owned()),
            ),
            (
                "TOKEN".to_owned(),
                RawEnvironmentValue::Secret {
                    secret_ref: "vault://plugins/metrics/token".to_owned(),
                },
            ),
        ]),
        integration: RawProcessIntegration::ExecOnly,
        identity: RawRunIdentity {
            uid: 1_000,
            gid: 1_000,
            supplementary_groups: vec![1_001],
            allow_root: false,
        },
        resources: RawResourceLimits {
            memory_mib: 128,
            tasks: 64,
            cpu_quota_micros: 50_000,
            cpu_period_micros: 100_000,
        },
        health: RawHealthPolicy::Process { timeout_ms: 500 },
        ipc: RawIpcPolicy::Disabled,
        restart: RawRestartPolicy {
            max_attempts: 5,
            window_ms: 60_000,
            initial_backoff_ms: 100,
            maximum_backoff_ms: 5_000,
        },
    }
}

fn validate(raw: RawManifest, root: &Path) -> faultkeep_agent::manifest::ValidationError {
    ValidatedManifest::validate(raw, root).expect_err("manifest must be rejected")
}

#[test]
fn raw_json_and_toml_are_parsed_before_validation() {
    let json = r#"{
        "schema_version": 99,
        "id": "metrics-agent",
        "executable": "bin/service",
        "integration": {"kind":"exec_only"},
        "identity": {"uid":1000,"gid":1000},
        "resources": {"memory_mib":128,"tasks":32,"cpu_quota_micros":50000,"cpu_period_micros":100000},
        "health": {"kind":"process","timeout_ms":500},
        "ipc": {"kind":"disabled"},
        "restart": {"max_attempts":0,"window_ms":1000,"initial_backoff_ms":0,"maximum_backoff_ms":0}
    }"#;
    let raw = parse_json(json).expect("syntactically valid JSON must parse");
    assert_eq!(raw.schema_version, 99);
    let fixture = Fixture::new();
    let error = validate(raw, &fixture.root);
    assert_eq!(error.field(), "schema_version");
    assert_eq!(error.kind(), ValidationKind::UnsupportedSchema);

    let toml = r#"
schema_version = 1
id = "metrics-agent"
executable = "bin/service"
[integration]
kind = "exec_only"
[identity]
uid = 1000
gid = 1000
[resources]
memory_mib = 128
tasks = 32
cpu_quota_micros = 50000
cpu_period_micros = 100000
[health]
kind = "process"
timeout_ms = 500
[ipc]
kind = "disabled"
[restart]
max_attempts = 0
window_ms = 1000
initial_backoff_ms = 0
maximum_backoff_ms = 0
"#;
    assert_eq!(
        parse_toml(toml).expect("TOML must parse").id,
        "metrics-agent"
    );
}

#[test]
fn unknown_fields_and_malformed_input_are_rejected_without_echoing_input() {
    let secret = "do-not-repeat-this-secret";
    let json = format!(r#"{{"unknown":"{secret}"}}"#);
    let error = parse_json(&json).expect_err("unknown fields must fail");
    assert_eq!(error.format(), ManifestFormat::Json);
    assert!(!format!("{error:?} {error}").contains(secret));

    let toml = format!("unknown = \"{secret}\"");
    let error = parse_toml(&toml).expect_err("unknown fields must fail");
    assert!(!format!("{error:?} {error}").contains(secret));
}

#[test]
fn valid_manifest_produces_only_validated_domain_values() {
    let fixture = Fixture::new();
    let validated =
        ValidatedManifest::validate(manifest(), &fixture.root).expect("manifest must validate");
    assert_eq!(validated.id.as_str(), "metrics-agent");
    assert_eq!(validated.executable.as_path(), Path::new("bin/service"));
    assert!(matches!(
        validated.integration,
        ProcessIntegration::ExecOnly
    ));
    assert!(matches!(validated.ipc, IpcPolicy::Disabled));
    assert_eq!(validated.resources.memory_bytes, 128 * 1024 * 1024);
    validated
        .executable
        .open(&fixture.root)
        .expect("verified executable must reopen");
}

#[test]
fn identifier_grammar_accepts_numeric_edges_consistently() {
    assert_eq!(PluginId::new("7agent").unwrap().as_str(), "7agent");
    assert_eq!(PluginId::new("agent7").unwrap().as_str(), "agent7");
}

#[test]
fn absolute_parent_and_non_file_executables_are_rejected() {
    let fixture = Fixture::new();
    for path in ["/bin/sh", "../service", "bin/../../service"] {
        let mut raw = manifest();
        raw.executable = path.to_owned();
        assert_eq!(validate(raw, &fixture.root).field(), "executable");
    }
    let mut raw = manifest();
    raw.executable = "bin".to_owned();
    assert_eq!(
        validate(raw, &fixture.root).kind(),
        ValidationKind::NotRegularFile
    );
}

#[cfg(unix)]
#[test]
fn symlink_that_escapes_canonical_root_is_rejected() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    symlink("/bin/sh", fixture.root.join("bin/escape")).expect("fixture symlink must be creatable");
    let mut raw = manifest();
    raw.executable = "bin/escape".to_owned();
    assert_eq!(
        validate(raw, &fixture.root).kind(),
        ValidationKind::EscapingPath
    );
}

#[cfg(unix)]
#[test]
fn executable_is_revalidated_when_opened() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let validated = ValidatedManifest::validate(manifest(), &fixture.root).unwrap();
    fs::remove_file(fixture.root.join("bin/service")).unwrap();
    symlink("/bin/sh", fixture.root.join("bin/service")).unwrap();
    assert_eq!(
        validated
            .executable
            .open(&fixture.root)
            .expect_err("replacement symlink must be rejected")
            .kind(),
        ValidationKind::EscapingPath
    );
}

#[test]
fn argument_environment_identity_and_resource_bounds_are_enforced() {
    let fixture = Fixture::new();

    let mut raw = manifest();
    raw.arguments = vec![String::new(); MAX_ARGUMENTS + 1];
    assert_eq!(validate(raw, &fixture.root).field(), "arguments");

    let mut raw = manifest();
    raw.arguments = vec!["x".repeat(MAX_ARGUMENT_BYTES)];
    assert_eq!(validate(raw, &fixture.root).field(), "arguments");

    let mut raw = manifest();
    raw.environment = (0..=MAX_ENVIRONMENT_ENTRIES)
        .map(|index| {
            (
                format!("VALUE_{index}"),
                RawEnvironmentValue::Literal(String::new()),
            )
        })
        .collect();
    assert_eq!(validate(raw, &fixture.root).field(), "environment");

    let mut raw = manifest();
    raw.environment.insert(
        "BAD=NAME".to_owned(),
        RawEnvironmentValue::Literal("value".to_owned()),
    );
    assert_eq!(validate(raw, &fixture.root).field(), "environment.name");

    let mut raw = manifest();
    raw.environment.insert(
        "LARGE".to_owned(),
        RawEnvironmentValue::Literal("x".repeat(64 * 1024)),
    );
    assert_eq!(validate(raw, &fixture.root).field(), "environment");

    let mut raw = manifest();
    raw.identity.uid = 0;
    assert_eq!(validate(raw, &fixture.root).field(), "identity.allow_root");

    let mut raw = manifest();
    raw.identity.supplementary_groups = vec![1_001, 1_001];
    assert_eq!(
        validate(raw, &fixture.root).field(),
        "identity.supplementary_groups"
    );

    let mut raw = manifest();
    raw.resources.memory_mib = u64::MAX;
    assert_eq!(validate(raw, &fixture.root).field(), "resources.memory_mib");

    let mut raw = manifest();
    raw.resources.tasks = 0;
    assert_eq!(validate(raw, &fixture.root).field(), "resources.tasks");

    let mut raw = manifest();
    raw.resources.cpu_quota_micros = raw.resources.cpu_period_micros + 1;
    assert_eq!(
        validate(raw, &fixture.root).field(),
        "resources.cpu_quota_micros"
    );
}

#[test]
fn timeout_restart_and_integration_cross_fields_are_enforced() {
    let fixture = Fixture::new();

    let mut raw = manifest();
    raw.health = RawHealthPolicy::Http {
        url: "http://127.0.0.1/health".to_owned(),
        interval_ms: 100,
        timeout_ms: 101,
    };
    assert_eq!(validate(raw, &fixture.root).field(), "health.timeout_ms");

    let mut raw = manifest();
    raw.restart.initial_backoff_ms = raw.restart.maximum_backoff_ms + 1;
    assert_eq!(
        validate(raw, &fixture.root).field(),
        "restart.maximum_backoff_ms"
    );

    let mut raw = manifest();
    raw.health = RawHealthPolicy::Sdk { timeout_ms: 500 };
    assert_eq!(validate(raw, &fixture.root).field(), "health.kind");

    let mut raw = manifest();
    raw.ipc = RawIpcPolicy::AuthenticatedUds {
        socket: "agent.sock".to_owned(),
        auth_secret_ref: "vault://ipc/key".to_owned(),
    };
    assert_eq!(validate(raw, &fixture.root).field(), "ipc.kind");

    let mut raw = manifest();
    raw.integration = RawProcessIntegration::FaultkeepSdk {
        protocol_major: 1,
        minimum_minor: 0,
    };
    assert_eq!(validate(raw, &fixture.root).field(), "ipc.kind");
}

#[test]
fn sdk_integration_requires_authenticated_uds_and_accepts_sdk_health() {
    let fixture = Fixture::new();
    let mut raw = manifest();
    raw.integration = RawProcessIntegration::FaultkeepSdk {
        protocol_major: 1,
        minimum_minor: 2,
    };
    raw.health = RawHealthPolicy::Sdk { timeout_ms: 500 };
    raw.ipc = RawIpcPolicy::AuthenticatedUds {
        socket: "agent.sock".to_owned(),
        auth_secret_ref: "vault://ipc/key".to_owned(),
    };
    ValidatedManifest::validate(raw, &fixture.root).expect("SDK policy must validate");
}

#[test]
fn secret_references_are_redacted_from_debug_display_and_errors() {
    let fixture = Fixture::new();
    let secret = "vault://tenant/highly-sensitive-name";
    let mut raw = manifest();
    raw.environment.insert(
        "SECRET".to_owned(),
        RawEnvironmentValue::Secret {
            secret_ref: secret.to_owned(),
        },
    );
    assert!(!format!("{raw:?}").contains(secret));

    let validated =
        ValidatedManifest::validate(raw, &fixture.root).expect("manifest must validate");
    let value = validated
        .environment
        .get(std::ffi::OsStr::new("SECRET"))
        .expect("secret environment must exist");
    let EnvironmentValue::Secret(reference) = value else {
        panic!("environment value must be a secret reference");
    };
    assert_eq!(reference.expose_to_resolver(), secret);
    assert!(!format!("{reference:?} {reference}").contains(secret));
    assert!(!format!("{validated:?}").contains(secret));

    let raw_ipc = RawIpcPolicy::AuthenticatedUds {
        socket: "agent.sock".to_owned(),
        auth_secret_ref: secret.to_owned(),
    };
    assert!(!format!("{raw_ipc:?}").contains(secret));

    let mut invalid = manifest();
    invalid.environment.insert(
        "SECRET".to_owned(),
        RawEnvironmentValue::Secret {
            secret_ref: format!("{secret} invalid"),
        },
    );
    let error = validate(invalid, &fixture.root);
    let rendered = format!("{error:?} {error}");
    assert!(rendered.contains("environment.secret_ref"));
    assert!(!rendered.contains(secret));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn invalid_identifier_characters_never_construct(
        prefix in "[a-z][a-z0-9-]{0,20}",
        invalid in prop_oneof![Just('/'), Just('_'), Just('.'), Just('A'), Just(' ')],
        suffix in "[a-z0-9]{0,20}"
    ) {
        let candidate = format!("{prefix}{invalid}{suffix}");
        prop_assert!(PluginId::new(&candidate).is_err());
    }

    #[test]
    fn parent_paths_never_validate(parts in prop::collection::vec("[a-z]{1,8}", 0..8)) {
        let fixture = Fixture::new();
        let suffix = parts.join("/");
        let mut raw = manifest();
        raw.executable = if suffix.is_empty() {
            "..".to_owned()
        } else {
            format!("../{suffix}")
        };
        let error = ValidatedManifest::validate(raw, &fixture.root)
            .expect_err("parent path must not validate");
        prop_assert_eq!(error.kind(), ValidationKind::InvalidPath);
    }

    #[test]
    fn zero_or_overflowing_limits_never_validate(
        memory_mib in prop_oneof![Just(0_u64), Just(u64::MAX), ((MAX_MEMORY_BYTES / (1024 * 1024)) + 1)..=u64::MAX],
        tasks in prop_oneof![Just(0_u32), 1_048_577_u32..=u32::MAX]
    ) {
        let fixture = Fixture::new();
        let mut raw = manifest();
        raw.resources.memory_mib = memory_mib;
        raw.resources.tasks = tasks;
        let error = ValidatedManifest::validate(raw, &fixture.root)
            .expect_err("invalid resources must not validate");
        prop_assert!(error.field().starts_with("resources."));
    }
}
