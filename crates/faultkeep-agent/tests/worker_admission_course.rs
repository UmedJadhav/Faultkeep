//! Incremental test coverage for invocation admission and the SDK bridge.
//!
//! The full `worker_runtime.rs` suite replaces this file once the
//! mTLS gateway listener lands.

#[cfg(target_os = "linux")]
use faultkeep_agent::worker_runtime::InvocationResponse;
use faultkeep_agent::worker_runtime::{
    GatewayAllowList, GenerationSecret, GenerationSecretFile, InvocationFence, InvocationRequest,
    MAX_INVOCATION_FRAME_BYTES, SdkRegistrationListener, WorkerRuntimeError, admit_invocation,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const GATEWAY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn fixture() -> (
    GatewayAllowList,
    InvocationFence,
    GenerationSecret,
    InvocationRequest,
) {
    let allowed = GatewayAllowList::new(BTreeSet::from([GATEWAY.to_owned()])).expect("allow-list");
    let fence = InvocationFence {
        placement_id: "placement-1".to_owned(),
        revision_id: "revision-1".to_owned(),
        placement_generation: 4,
        controller_epoch: 7,
        node_session_epoch: 9,
    };
    let secret = GenerationSecret::new(b"exact-generation-secret".to_vec()).expect("secret");
    let payload = b"payload".to_vec();
    let mut request = InvocationRequest {
        schema_version: 1,
        request_id: "request-1".to_owned(),
        invocation_id: "invocation-1".to_owned(),
        placement_id: fence.placement_id.clone(),
        function_id: "function-1".to_owned(),
        revision_id: fence.revision_id.clone(),
        placement_generation: fence.placement_generation,
        controller_epoch: fence.controller_epoch,
        node_session_epoch: fence.node_session_epoch,
        deadline_unix_ms: 2_000,
        payload_sha256: format!("{:x}", Sha256::digest(&payload)),
        payload,
        proof: String::new(),
    };
    request.sign(&secret).expect("proof");
    (allowed, fence, secret, request)
}

#[test]
fn exact_gateway_fence_digest_deadline_and_proof_are_admitted() {
    let (allowed, fence, secret, request) = fixture();
    let frame = request.encode_frame().expect("frame");
    let admitted =
        admit_invocation(&frame, GATEWAY, &allowed, &fence, &secret, 1_000).expect("admitted");
    assert_eq!(admitted.request.invocation_id, "invocation-1");
}

#[test]
fn unauthorized_fleet_certificate_is_rejected_before_payload() {
    let (allowed, fence, secret, request) = fixture();
    let frame = request.encode_frame().expect("frame");
    assert!(matches!(
        admit_invocation(&frame, OTHER, &allowed, &fence, &secret, 1_000),
        Err(WorkerRuntimeError::Unauthorized)
    ));
}

#[test]
fn stale_fence_and_expired_deadline_fail_closed() {
    let (allowed, fence, secret, mut request) = fixture();
    request.placement_generation += 1;
    request.sign(&secret).expect("proof");
    assert!(matches!(
        admit_invocation(
            &request.encode_frame().expect("frame"),
            GATEWAY,
            &allowed,
            &fence,
            &secret,
            1_000
        ),
        Err(WorkerRuntimeError::StaleFence)
    ));

    let (_, _, _, request) = fixture();
    assert!(matches!(
        admit_invocation(
            &request.encode_frame().expect("frame"),
            GATEWAY,
            &allowed,
            &fence,
            &secret,
            2_000
        ),
        Err(WorkerRuntimeError::DeadlineExpired)
    ));
}

#[test]
fn malformed_and_oversized_frames_are_rejected_before_allocation() {
    let (allowed, fence, secret, _) = fixture();
    assert!(matches!(
        admit_invocation(&[0, 0, 0, 9, b'{'], GATEWAY, &allowed, &fence, &secret, 0),
        Err(WorkerRuntimeError::MalformedFrame)
    ));
    let oversized = vec![0_u8; MAX_INVOCATION_FRAME_BYTES + 5];
    assert!(matches!(
        admit_invocation(&oversized, GATEWAY, &allowed, &fence, &secret, 0),
        Err(WorkerRuntimeError::MalformedFrame)
    ));
}

#[test]
fn secret_diagnostics_never_disclose_plaintext() {
    let secret = GenerationSecret::new(b"never-log-this".to_vec()).expect("secret");
    let diagnostic = format!("{secret:?}");
    assert!(!diagnostic.contains("never-log-this"));
    assert!(diagnostic.contains("redacted"));
}

#[cfg(unix)]
#[test]
fn exact_mode_secret_file_is_removed_with_generation_owner() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!(
        "faultkeep-generation-secret-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir(&root).expect("runtime directory");
    let secret = GenerationSecret::new(b"delivery-secret".to_vec()).expect("secret");
    let delivered = GenerationSecretFile::create(
        &root,
        "generation.secret",
        &secret,
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    )
    .expect("secret delivery");
    let path = delivered.path().to_owned();
    assert_eq!(
        std::fs::metadata(&path)
            .expect("secret metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    drop(delivered);
    assert!(!path.exists());
    std::fs::remove_dir(root).expect("runtime cleanup");
}

#[cfg(unix)]
#[test]
fn sdk_listener_owns_and_removes_exact_socket_tree() {
    let directory =
        std::env::temp_dir().join(format!("faultkeep-sdk-listener-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let listener = SdkRegistrationListener::bind(
        directory.clone(),
        "plugin.sock",
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    )
    .expect("listener");
    let socket = listener.path().to_owned();
    assert!(socket.exists());
    drop(listener);
    assert!(!socket.exists());
    assert!(!directory.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn authenticated_sdk_stream_bridges_the_typed_operation_contract() {
    use faultkeep_agent::{
        admission::{AdmissionRegistry, Generation, LaunchExpectation, ProcessIdentity},
        manifest::PluginId,
        protocol::{
            Envelope, FrameDecoder, FrameEncoder, MessageKind, ProtocolCompatibility,
            ProtocolLimits,
        },
    };
    use ring::hmac;
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    let directory = std::env::temp_dir().join(format!(
        "faultkeep-sdk-bridge-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test clock")
            .as_nanos()
    ));
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let listener =
        SdkRegistrationListener::bind(directory, "plugin.sock", uid, gid).expect("SDK listener");
    let socket = listener.path().to_owned();
    let plugin = PluginId::new("placement-1").expect("plugin");
    let generation = Generation::new(4).expect("generation");
    let registry = AdmissionRegistry::new();
    registry
        .install(LaunchExpectation {
            plugin: plugin.clone(),
            generation,
            process: ProcessIdentity::new(std::process::id(), 1).expect("process"),
            uid,
            gid,
            expires_at: Instant::now() + Duration::from_secs(2),
        })
        .expect("expectation");
    let secret_bytes = b"exact-generation-secret".to_vec();
    let secret = GenerationSecret::new(secret_bytes.clone()).expect("secret");
    let peer = std::thread::spawn(move || {
        let mut stream = UnixStream::connect(socket).expect("connect SDK socket");
        let limits = ProtocolLimits {
            max_frame_bytes: MAX_INVOCATION_FRAME_BYTES,
            max_message_bytes: MAX_INVOCATION_FRAME_BYTES,
            max_payload_bytes: MAX_INVOCATION_FRAME_BYTES,
            max_identifier_bytes: 128,
            max_trace_parent_bytes: 256,
        };
        let encoder = FrameEncoder::new(ProtocolCompatibility::default(), limits).expect("encoder");
        let mut registration = Envelope::current();
        registration.plugin_id = "placement-1".to_owned();
        registration.generation = 4;
        registration.message_kind = MessageKind::Registration as i32;
        registration.payload_type = "faultkeep.registration.hmac-sha256".to_owned();
        registration.payload_bytes = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, &secret_bytes),
            b"placement-1\04",
        )
        .as_ref()
        .to_vec();
        stream
            .write_all(&encoder.encode(&registration).expect("registration frame"))
            .expect("registration write");

        let mut decoder =
            FrameDecoder::new(ProtocolCompatibility::default(), limits).expect("decoder");
        let health_envelope = loop {
            let mut chunk = [0_u8; 4096];
            let count = stream.read(&mut chunk).expect("health read");
            assert_ne!(count, 0, "SDK stream closed before health probe");
            let mut frames = decoder.feed(&chunk[..count]).expect("health frame");
            if let Some(frame) = frames.pop() {
                break frame;
            }
        };
        assert_eq!(
            health_envelope.kind(),
            faultkeep_agent::protocol::DecodedMessageKind::Known(MessageKind::Keepalive)
        );
        assert_eq!(health_envelope.payload_type, "faultkeep.health.v1");
        let mut health_response = Envelope::current();
        health_response.plugin_id = health_envelope.plugin_id;
        health_response.generation = health_envelope.generation;
        health_response.request_id = health_envelope.request_id;
        health_response.message_kind = MessageKind::Keepalive as i32;
        health_response.payload_type = health_envelope.payload_type;
        stream
            .write_all(
                &encoder
                    .encode(&health_response)
                    .expect("health response frame"),
            )
            .expect("health response write");
        let request_envelope = loop {
            let mut chunk = [0_u8; 4096];
            let count = stream.read(&mut chunk).expect("invocation read");
            assert_ne!(count, 0, "SDK stream closed before invocation");
            let mut frames = decoder.feed(&chunk[..count]).expect("invocation frame");
            if let Some(frame) = frames.pop() {
                break frame;
            }
        };
        assert_eq!(request_envelope.payload_type, "faultkeep.invocation.v1");
        let request: InvocationRequest =
            serde_json::from_slice(&request_envelope.payload_bytes).expect("invocation request");
        let response = InvocationResponse {
            schema_version: 1,
            request_id: request.request_id,
            invocation_id: request.invocation_id,
            placement_id: request.placement_id,
            placement_generation: request.placement_generation,
            controller_epoch: request.controller_epoch,
            node_session_epoch: request.node_session_epoch,
            status_code: 200,
            body: b"sdk-response".to_vec(),
        };
        let mut response_envelope = Envelope::current();
        response_envelope.plugin_id = request_envelope.plugin_id;
        response_envelope.generation = request_envelope.generation;
        response_envelope.request_id = request_envelope.request_id;
        response_envelope.message_kind = MessageKind::Response as i32;
        // TypedSession uses its operation type for both request and response.
        response_envelope.payload_type = request_envelope.payload_type;
        response_envelope.payload_bytes = serde_json::to_vec(&response).expect("response JSON");
        stream
            .write_all(&encoder.encode(&response_envelope).expect("response frame"))
            .expect("response write");
    });

    let stream = listener
        .admit_once(&registry, &secret, Instant::now() + Duration::from_secs(2))
        .expect("authenticated SDK stream");
    stream
        .probe_health(Duration::from_secs(2))
        .expect("authenticated SDK health acknowledgement");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("test clock")
        .as_millis() as u64;
    let payload = b"sdk-request".to_vec();
    let mut request = InvocationRequest {
        schema_version: 1,
        request_id: "request-bridge".to_owned(),
        invocation_id: "invocation-bridge".to_owned(),
        placement_id: "placement-1".to_owned(),
        function_id: "function-1".to_owned(),
        revision_id: "revision-1".to_owned(),
        placement_generation: 4,
        controller_epoch: 7,
        node_session_epoch: 9,
        deadline_unix_ms: now + 2_000,
        payload_sha256: format!("{:x}", Sha256::digest(&payload)),
        payload,
        proof: String::new(),
    };
    request.sign(&secret).expect("request proof");
    let response = stream.invoke(&request, now).expect("SDK invocation");
    assert_eq!(response.body, b"sdk-response");
    peer.join().expect("SDK peer");
}
