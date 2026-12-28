//! Lab provider and evidence integrity tests.

use faultkeep_lab::{
    evidence::{LabToolError, ProbeResult, merge, observe, probe_expired_assignment},
    services::{ObjectProvider, ObservabilitySink, SecretProvider},
    transport::{Handler, Request},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

fn create_private_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .expect("private dir");
    }
    #[cfg(not(unix))]
    fs::create_dir(path).expect("private dir");
}

fn root(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "faultkeep-lab-{name}-{}-{nonce}",
        std::process::id()
    ));
    create_private_dir(&path);
    path
}

fn request(method: &str, path: &str, body: Vec<u8>) -> Request {
    Request {
        method: method.into(),
        path: path.into(),
        headers: BTreeMap::new(),
        body,
        peer_certificate_sha256: "b".repeat(64),
    }
}

#[test]
fn objects_are_content_addressed_immutable_and_idempotent() {
    let root = root("objects");
    let provider = ObjectProvider::new(root.clone()).expect("provider");
    let body = b"immutable".to_vec();
    let digest = format!("{:x}", Sha256::digest(&body));
    let path = format!("/v1/objects/{digest}");
    assert_eq!(
        provider
            .handle(request("PUT", &path, body.clone()))
            .status(),
        201
    );
    assert_eq!(
        provider
            .handle(request("PUT", &path, body.clone()))
            .status(),
        204
    );
    let response = provider.handle(request("GET", &path, Vec::new()));
    assert_eq!(response.status(), 200);
    assert_eq!(response.body(), body);
    assert_eq!(
        provider
            .handle(request("PUT", &path, b"changed".to_vec()))
            .status(),
        409
    );
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn assignment_artifacts_and_raw_signatures_are_immutable() {
    let root = root("artifacts");
    let provider = ObjectProvider::new(root.clone()).expect("provider");
    let body = b"signed archive".to_vec();
    let digest = format!("{:x}", Sha256::digest(&body));
    let artifact = format!("/v1/artifacts/{digest}");
    let signature_path = format!("{artifact}.sig");
    let signature = vec![7_u8; 64];

    assert_eq!(
        provider
            .handle(request("PUT", &artifact, body.clone()))
            .status(),
        201
    );
    assert_eq!(
        provider
            .handle(request("PUT", &signature_path, signature.clone()))
            .status(),
        201
    );
    assert_eq!(
        provider
            .handle(request("GET", &artifact, Vec::new()))
            .body(),
        body
    );
    assert_eq!(
        provider
            .handle(request("GET", &signature_path, Vec::new()))
            .body(),
        signature
    );
    assert_eq!(
        provider
            .handle(request("PUT", &signature_path, vec![8_u8; 64]))
            .status(),
        409
    );
    assert_eq!(
        provider
            .handle(request("PUT", &signature_path, vec![8_u8; 63]))
            .status(),
        409
    );
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn object_and_secret_symlinks_do_not_escape_roots() {
    let root = root("symlink");
    let outside = root.with_extension("outside");
    fs::write(&outside, "secret").expect("outside");
    let digest = "a".repeat(64);
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, root.join(&digest)).expect("symlink");
    let objects = ObjectProvider::new(root.clone()).expect("objects");
    #[cfg(unix)]
    assert_ne!(
        objects
            .handle(request("GET", &format!("/v1/objects/{digest}"), Vec::new()))
            .status(),
        200
    );
    let secret_root = root.join("secrets");
    create_private_dir(&secret_root);
    let secrets = SecretProvider::new(secret_root).expect("secrets");
    let response = secrets.handle(request("GET", "/v1/secrets/team/name/v1", Vec::new()));
    assert_eq!(response.status(), 403);
    fs::remove_dir_all(&root).expect("cleanup");
    fs::remove_file(outside).expect("outside cleanup");
}

#[test]
fn secret_scope_and_exact_version_are_required() {
    let root = root("secrets");
    fs::create_dir_all(root.join("team/token")).expect("tree");
    fs::write(root.join("team/token/v2"), "plaintext-only-at-provider").expect("secret");
    fs::write(
        root.join("authorizations.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "identities": {"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": ["team"]}
        }))
        .expect("authorization json"),
    )
    .expect("authorizations");
    let provider = SecretProvider::new(root.clone()).expect("provider");
    let mut allowed = request("GET", "/v1/secrets/team/token/v2", Vec::new());
    allowed
        .headers
        .insert("x-faultkeep-scope".into(), "team".into());
    assert_eq!(provider.handle(allowed).status(), 200);
    let mut wrong = request("GET", "/v1/secrets/team/token/v1", Vec::new());
    wrong.peer_certificate_sha256 = "c".repeat(64);
    wrong
        .headers
        .insert("x-faultkeep-scope".into(), "team".into());
    assert_eq!(provider.handle(wrong).status(), 403);
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn observability_rejects_unbounded_labels_and_accepts_structured_records() {
    let root = root("observations");
    let sink = ObservabilitySink::new(root.clone()).expect("sink");
    let valid = serde_json::json!({"schema_version":1,"kind":"metric","source":"worker-1","timestamp_epoch":1,"labels":{"state":"ready"},"value":1});
    assert_eq!(
        sink.handle(request(
            "POST",
            "/v1/records",
            serde_json::to_vec(&valid).expect("json")
        ))
        .status(),
        201
    );
    let labels = (0..17)
        .map(|index| (format!("key{index}"), "value".to_owned()))
        .collect::<BTreeMap<_, _>>();
    let invalid = serde_json::json!({"schema_version":1,"kind":"metric","source":"worker-1","timestamp_epoch":1,"labels":labels,"value":1});
    assert_eq!(
        sink.handle(request(
            "POST",
            "/v1/records",
            serde_json::to_vec(&invalid).expect("json")
        ))
        .status(),
        400
    );
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn observation_requires_explicit_measured_probe_and_authenticates_it() {
    let root = root("evidence");
    let key = root.join("key");
    let probe = root.join("probe.json");
    fs::write(&key, format!("{}\n", "07".repeat(32))).expect("key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).expect("key mode");
    }
    let measured = ProbeResult {
        schema_version: 1,
        passed: true,
        elapsed_millis: 42,
        rpo_millis: None,
        rto_millis: None,
        endpoint_withdrawal_millis: None,
        artifact_digest: "ab".repeat(32),
    };
    fs::write(&probe, serde_json::to_vec(&measured).expect("json")).expect("probe");
    let item = observe(
        "run-1",
        "criterion-01",
        "load-balancer",
        "load-balancer-key",
        &key,
        &probe,
    )
    .expect("observation");
    assert_eq!(item.elapsed_millis, 42);
    assert!(item.passed);
    assert_eq!(item.authentication.len(), 64);
    fs::write(&probe, b"{}").expect("invalid probe");
    assert!(matches!(
        observe(
            "run-1",
            "criterion-01",
            "load-balancer",
            "load-balancer-key",
            &key,
            &probe
        ),
        Err(LabToolError::InvalidInput)
    ));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn merge_rejects_missing_case_files_before_certification() {
    let root = root("merge");
    let inputs = root.join("inputs");
    fs::create_dir(&inputs).expect("inputs");
    let topology = root.join("topology.json");
    let trust = root.join("trust.json");
    let output = root.join("bundle.json");
    fs::write(&topology, include_bytes!("../../../lab/topology.json")).expect("topology");
    fs::write(&trust, b"{\"keys\":[]}").expect("trust");
    assert!(matches!(
        merge("run-1".into(), 1, 2, &topology, &inputs, &trust, &output),
        Err(LabToolError::IncompleteEvidence)
    ));
    assert!(!output.exists());
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn expired_assignment_probe_rejects_and_consumes_authorization() {
    let report = probe_expired_assignment().expect("expired assignment must be rejected");
    assert!(report.expired_rejected);
    assert!(report.replay_rejected);
}
