//! Incremental test coverage for worker invocation admission.
//!
//! The full `worker_runtime.rs` suite replaces this file once the SDK
//! bridge and mTLS listener land.

use faultkeep_agent::worker_runtime::{
    GatewayAllowList, GenerationSecret, GenerationSecretFile, InvocationFence, InvocationRequest,
    MAX_INVOCATION_FRAME_BYTES, WorkerRuntimeError, admit_invocation,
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
