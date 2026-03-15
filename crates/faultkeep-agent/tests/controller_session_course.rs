//! Incremental test coverage for the fenced controller session.
//!
//! The full `controller_session.rs` suite replaces this file once
//! status reporting and generation secrets land.

use faultkeep_agent::controller_client::{
    ControllerError, ControllerIdentity, ControllerSession, ControllerTransport,
    MtlsControllerTransport, NodeCapacity,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Instant,
};

#[derive(Clone)]
struct FakeTransport {
    calls: Arc<Mutex<Vec<String>>>,
    wrong_fence: bool,
    wrong_cluster: bool,
}

impl ControllerTransport for FakeTransport {
    fn post(&self, path: &str, body: &[u8]) -> Result<Vec<u8>, ControllerError> {
        let request: Value = serde_json::from_slice(body).map_err(|_| ControllerError::Protocol)?;
        self.calls.lock().expect("calls lock").push(path.to_owned());
        if path == "/v1/node/enroll" {
            assert_eq!(request["advertise_address"], "192.0.2.10");
            assert_eq!(request["agent_version"], env!("CARGO_PKG_VERSION"));
            assert_eq!(request["platform_version"], env!("CARGO_PKG_VERSION"));
        }
        let request_id = request["request_id"].as_str().expect("request id");
        let node_id = request["node_id"].as_str().expect("node id");
        let response = match path {
            "/v1/node/enroll" => json!({
                "schema_version": 1,
                "request_id": request_id,
                "node_id": node_id,
                "session_epoch": 7,
                "controller_epoch": 11,
                "cluster_incarnation": "cluster-restored-1",
                "heartbeat_interval_ms": 1_000,
                "assignment_revision": 4
            }),
            "/v1/node/assignments/watch" if request["after_revision"] == 4 => json!({
                "schema_version": 1,
                "request_id": request_id,
                "node_id": node_id,
                "session_epoch": 7,
                "controller_epoch": 11,
                "cluster_incarnation": if self.wrong_cluster { "cluster-old-1" } else { "cluster-restored-1" },
                "mode": "unchanged",
                "revision": 4,
                "assignments": []
            }),
            "/v1/node/assignments/watch" => json!({
                "schema_version": 1,
                "request_id": request_id,
                "node_id": node_id,
                "session_epoch": 7,
                "controller_epoch": 11,
                "cluster_incarnation": if self.wrong_cluster { "cluster-old-1" } else { "cluster-restored-1" },
                "mode": "snapshot",
                "revision": 4,
                "assignments": [{
                    "placement": {
                        "id": "placement-1",
                        "service_id": "service-1",
                        "replica_ordinal": 0,
                        "node_id": node_id,
                        "revision_id": "revision-1",
                        "ports": {"http": 8080},
                        "controller_epoch": 11,
                        "node_session_epoch": if self.wrong_fence { 8 } else { 7 },
                        "placement_generation": 2
                    },
                    "service_generation": 3,
                    "service_spec": {
                        "project": "project-1",
                        "revision": "revision-1",
                        "replicas": 1,
                        "resources": {},
                        "ports": [],
                        "placement": {},
                        "execution_policy_ref": "default",
                        "health": {},
                        "restart": "on_failure",
                        "graceful_deadline_seconds": 10,
                        "rollout": {"max_surge": 1, "max_unavailable": 0},
                        "config_refs": [],
                        "secret_refs": ["secret/service-1"],
                        "local_data": [],
                        "acknowledge_local_data_loss": false,
                        "exposure": "node",
                        "router_metadata": {}
                    },
                    "revision": {
                        "metadata": {
                            "id": "revision-1",
                            "resource_version": 9,
                            "generation": 1,
                            "name": "revision-1"
                        },
                        "service_id": "service-1",
                        "artifact_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "artifact_size_bytes": 1024,
                        "config_schema": "v1",
                        "protocol_major": 1,
                        "minimum_protocol_minor": 0
                    },
                    "artifact_url": "https://objects.internal/artifacts/aa",
                    "artifact_signature": {
                        "algorithm": "ed25519",
                        "signature_encoding": "raw-64",
                        "signed_payload": "sha256-bytes",
                        "key_id": "platform-artifacts-v1",
                        "signature_url": "https://objects.internal/artifacts/aa.sig",
                        "signed_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    },
                    "secret_provider": "https://secrets.internal"
                }]
            }),
            _ => return Err(ControllerError::Protocol),
        };
        serde_json::to_vec(&response).map_err(|_| ControllerError::Protocol)
    }

    fn prepare_artifact(
        &self,
        _request: faultkeep_agent::controller_client::ArtifactPreparation<'_>,
    ) -> Result<(), ControllerError> {
        self.calls
            .lock()
            .expect("calls lock")
            .push("artifact".to_owned());
        Ok(())
    }
}

fn state_path(label: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "faultkeep-controller-{label}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    root.join("assignments.json")
}

fn session(transport: FakeTransport, state_path: PathBuf) -> ControllerSession<FakeTransport> {
    ControllerSession::new(
        transport,
        ControllerIdentity {
            node_id: "node-1".to_owned(),
            boot_id: "boot-1".to_owned(),
            agent_incarnation: "agent-1".to_owned(),
            advertise_address: "192.0.2.10".parse().expect("address"),
            tls_ca: "/ca".into(),
            tls_certificate: "/cert".into(),
            tls_private_key: "/key".into(),
            artifact_trust_root: "/trust".into(),
        },
        NodeCapacity {
            cpu_millis: 1_000,
            memory_bytes: 1 << 30,
            tasks: 128,
        },
        state_path,
    )
    .expect("valid session")
}

#[test]
fn enrollment_prepares_artifacts_and_hands_off_desired_state() {
    let path = state_path("snapshot");
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut session = session(
        FakeTransport {
            calls: Arc::clone(&calls),
            wrong_fence: false,
            wrong_cluster: false,
        },
        path.clone(),
    );

    let progress = session.reconcile(Instant::now()).expect("reconcile");

    assert_eq!(progress.revision, 4);
    assert_eq!(progress.unresolved_assignments, 1);
    assert!(path.is_file());
    let desired_path = path
        .parent()
        .and_then(std::path::Path::parent)
        .expect("state root")
        .join("handoff/desired-state.json");
    let desired = fs::read_to_string(desired_path).expect("desired state");
    assert!(desired.contains("https://objects.internal/artifacts/aa"));
    assert!(desired.contains("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    assert!(!desired.contains("secret/service-1"));
    assert_eq!(
        *calls.lock().expect("calls lock"),
        ["/v1/node/enroll", "/v1/node/assignments/watch", "artifact"]
    );
    let cached = fs::read_to_string(path).expect("cached snapshot");
    assert!(cached.contains("revision-1"));
    assert!(!cached.contains("missing_artifact_contract"));
}

#[test]
fn authenticated_unchanged_watch_refreshes_desired_state_before_expiry() {
    let path = state_path("desired-refresh");
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut session = session(
        FakeTransport {
            calls,
            wrong_fence: false,
            wrong_cluster: false,
        },
        path.clone(),
    );
    session.reconcile(Instant::now()).expect("initial snapshot");
    let desired_path = path
        .parent()
        .and_then(std::path::Path::parent)
        .expect("state root")
        .join("handoff/desired-state.json");
    let mut desired: Value =
        serde_json::from_slice(&fs::read(&desired_path).expect("desired state"))
            .expect("desired JSON");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_secs();
    desired["issued_at_unix_seconds"] = (now - 121).into();
    fs::write(
        &desired_path,
        serde_json::to_vec(&desired).expect("desired JSON"),
    )
    .expect("age desired state");

    session
        .reconcile(Instant::now())
        .expect("authenticated unchanged watch");

    let refreshed: Value =
        serde_json::from_slice(&fs::read(desired_path).expect("refreshed desired state"))
            .expect("refreshed JSON");
    assert!(refreshed["issued_at_unix_seconds"].as_u64().unwrap() >= now);
}

#[test]
fn wrong_session_epoch_is_rejected_before_cache_or_report() {
    let path = state_path("fenced");
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut session = session(
        FakeTransport {
            calls: Arc::clone(&calls),
            wrong_fence: true,
            wrong_cluster: false,
        },
        path.clone(),
    );

    assert!(matches!(
        session.reconcile(Instant::now()),
        Err(ControllerError::Fenced)
    ));
    assert!(!path.exists());
    assert_eq!(calls.lock().expect("calls lock").len(), 2);
}

#[test]
fn response_from_another_cluster_incarnation_is_fenced() {
    let path = state_path("cluster-fenced");
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut session = session(
        FakeTransport {
            calls: Arc::clone(&calls),
            wrong_fence: false,
            wrong_cluster: true,
        },
        path.clone(),
    );

    assert!(matches!(
        session.reconcile(Instant::now()),
        Err(ControllerError::Fenced)
    ));
    assert!(!path.exists());
    assert_eq!(calls.lock().expect("calls lock").len(), 2);
}

fn identity_with_ca(ca: PathBuf) -> ControllerIdentity {
    ControllerIdentity {
        node_id: "node-1".to_owned(),
        boot_id: "boot-1".to_owned(),
        agent_incarnation: "agent-1".to_owned(),
        advertise_address: "192.0.2.10".parse().expect("address"),
        tls_ca: ca,
        tls_certificate: "/missing/cert".into(),
        tls_private_key: "/missing/key".into(),
        artifact_trust_root: "/trust".into(),
    }
}

#[test]
fn mtls_transport_rejects_non_https_endpoints_before_loading_trust() {
    let identity = identity_with_ca("/missing/ca".into());
    for endpoint in [
        "http://controller.internal",
        "https://",
        "https://controller.internal/path",
        "https://user@controller.internal",
    ] {
        assert!(matches!(
            MtlsControllerTransport::new(endpoint, &identity),
            Err(ControllerError::InvalidConfig)
        ));
    }
}

#[test]
fn mtls_transport_requires_readable_trust_material() {
    let identity = identity_with_ca("/missing/ca".into());
    assert!(matches!(
        MtlsControllerTransport::new("https://controller.internal:8443", &identity),
        Err(ControllerError::Tls)
    ));
}
