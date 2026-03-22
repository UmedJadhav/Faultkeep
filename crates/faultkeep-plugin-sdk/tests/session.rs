//! Typed session, fencing, health, and shutdown tests.

use faultkeep_agent::{
    admission::Generation,
    manifest::PluginId,
    protocol::{Envelope, MessageKind, ProtocolLimits},
};
use faultkeep_plugin_sdk::{
    FailureHealth, OperationError, OperationHandler, PluginOperation, PluginShutdown,
    PluginShutdownStage, SessionError, SessionIdentity, SessionLimits, TypedSession,
};
use std::{num::NonZeroUsize, time::Duration};

struct Echo;

impl PluginOperation for Echo {
    type Request = Vec<u8>;
    type Response = Vec<u8>;
    const TYPE_URL: &'static str = "type.faultkeep.dev/example.echo.v1";

    fn decode_request(payload: &[u8]) -> Result<Self::Request, OperationError> {
        Ok(payload.to_vec())
    }

    fn encode_response(
        response: &Self::Response,
        maximum_bytes: usize,
    ) -> Result<Vec<u8>, OperationError> {
        if response.len() > maximum_bytes {
            return Err(OperationError::ResponseTooLarge);
        }
        Ok(response.clone())
    }
}

struct EchoHandler;

impl OperationHandler<Echo> for EchoHandler {
    fn handle(&mut self, request: Vec<u8>) -> Result<Vec<u8>, OperationError> {
        Ok(request)
    }
}

fn session() -> TypedSession<Echo, EchoHandler> {
    TypedSession::new(
        SessionIdentity {
            plugin: PluginId::new("example").expect("valid plugin identifier"),
            generation: Generation::new(7).expect("non-zero generation"),
        },
        SessionLimits {
            protocol: ProtocolLimits::default(),
            maximum_response_bytes: 1024,
            stream_timeout: Duration::from_secs(1),
        },
        EchoHandler,
    )
    .expect("valid test session")
}

fn request(generation: u64) -> Envelope {
    let mut request = Envelope::current();
    request.plugin_id = "example".to_owned();
    request.generation = generation;
    request.request_id = 19;
    request.message_kind = MessageKind::Request as i32;
    request.payload_type = Echo::TYPE_URL.to_owned();
    request.payload_bytes = b"hello".to_vec();
    request
}

#[test]
fn typed_adapter_never_exposes_runtime_identity() {
    let response = session()
        .handle_envelope(request(7))
        .expect("typed request succeeds");
    assert_eq!(response.payload_bytes, b"hello");
    assert_eq!(response.request_id, 19);
    assert_eq!(response.generation, 7);
}

#[test]
fn stale_process_response_cannot_cross_generation() {
    assert!(matches!(
        session().handle_envelope(request(6)),
        Err(SessionError::StaleGeneration)
    ));
}

#[test]
fn repeated_worker_failure_deliberately_fails_health() {
    let mut health = FailureHealth::new(NonZeroUsize::new(3).expect("non-zero"));
    assert!(health.record_failure());
    assert!(health.record_failure());
    assert!(!health.record_failure());
    health.record_success();
    assert!(health.is_healthy());
}

#[test]
fn runtime_shutdown_must_finish_before_session_closes() {
    let mut shutdown = PluginShutdown::default();
    assert!(
        shutdown
            .advance(PluginShutdownStage::SessionClosed)
            .is_err()
    );
    for stage in [
        PluginShutdownStage::AdmissionStopped,
        PluginShutdownStage::TopologyStopped,
        PluginShutdownStage::IoDrained,
        PluginShutdownStage::SessionClosed,
    ] {
        shutdown.advance(stage).expect("ordered stage");
    }
    assert_eq!(shutdown.stage(), PluginShutdownStage::SessionClosed);
}

#[cfg(unix)]
#[test]
fn framed_unix_session_maps_wire_request_to_typed_result() {
    use faultkeep_agent::protocol::{FrameDecoder, FrameEncoder, ProtocolCompatibility};
    use std::io::{Read, Write};

    let (mut client, mut server) = std::os::unix::net::UnixStream::pair().expect("socket pair");
    let server_thread = std::thread::spawn(move || session().serve_one(&mut server));
    let encoder = FrameEncoder::new(ProtocolCompatibility::default(), ProtocolLimits::default())
        .expect("encoder");
    client
        .write_all(&encoder.encode(&request(7)).expect("request frame"))
        .expect("write request");
    let mut header = [0_u8; 4];
    client
        .read_exact(&mut header)
        .expect("read response header");
    let length = u32::from_be_bytes(header) as usize;
    let mut frame = vec![0_u8; length];
    client.read_exact(&mut frame).expect("read response body");
    let mut wire = header.to_vec();
    wire.extend_from_slice(&frame);
    let mut decoder =
        FrameDecoder::new(ProtocolCompatibility::default(), ProtocolLimits::default())
            .expect("decoder");
    let responses = decoder.feed(&wire).expect("decode response");
    assert_eq!(responses[0].payload_bytes, b"hello");
    server_thread
        .join()
        .expect("session thread")
        .expect("serve request");
}
