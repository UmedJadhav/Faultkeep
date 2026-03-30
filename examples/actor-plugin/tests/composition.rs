//! Process-versus-actor supervision composition tests.

use faultkeep_actor_plugin::{
    ActorPlugin, ArithmeticOperation, ArithmeticRequest, encode_add, encode_panic,
};
use faultkeep_agent::{
    admission::Generation,
    manifest::PluginId,
    protocol::{
        Envelope, FrameDecoder, FrameEncoder, MessageKind, ProtocolCompatibility, ProtocolLimits,
    },
};
use faultkeep_plugin_sdk::{
    PluginOperation, PluginShutdownStage, SessionError, SessionIdentity, SessionLimits,
    TypedSession,
};
use std::{
    io::{Read, Write},
    num::NonZeroUsize,
    os::unix::net::UnixStream,
    time::Duration,
};

fn envelope(generation: u64, request_id: u64, payload: Vec<u8>) -> Envelope {
    let mut request = Envelope::current();
    request.plugin_id = "actor-example".to_owned();
    request.generation = generation;
    request.request_id = request_id;
    request.message_kind = MessageKind::Request as i32;
    request.payload_type = ArithmeticOperation::TYPE_URL.to_owned();
    request.payload_bytes = payload;
    request
}

fn session(threshold: usize) -> TypedSession<ArithmeticOperation, ActorPlugin> {
    TypedSession::new(
        SessionIdentity {
            plugin: PluginId::new("actor-example").expect("valid plugin identifier"),
            generation: Generation::new(9).expect("non-zero generation"),
        },
        SessionLimits {
            protocol: ProtocolLimits::default(),
            maximum_response_bytes: 64,
            stream_timeout: Duration::from_secs(1),
        },
        ActorPlugin::start(9, NonZeroUsize::new(threshold).expect("non-zero threshold"))
            .expect("actor plugin starts"),
    )
    .expect("typed session starts")
}

#[test]
fn actor_panic_is_contained_without_changing_process_generation() {
    let mut session = session(3);
    assert!(matches!(
        session.handle_envelope(envelope(9, 1, encode_panic())),
        Err(SessionError::Operation(_))
    ));
    let response = session
        .handle_envelope(envelope(9, 2, encode_add(20, 22)))
        .expect("replacement actor handles next request");
    assert_eq!(
        i64::from_be_bytes(response.payload_bytes.try_into().expect("eight bytes")),
        42
    );
    assert_eq!(response.generation, 9);
}

#[test]
fn actor_panic_does_not_close_the_authenticated_unix_connection() {
    let limits = ProtocolLimits::default();
    let compatibility = ProtocolCompatibility::default();
    let encoder = FrameEncoder::new(compatibility, limits).expect("encoder is valid");
    let mut decoder = FrameDecoder::new(compatibility, limits).expect("decoder is valid");
    let (mut client, mut server) = UnixStream::pair().expect("unix pair");
    let mut session = session(3);

    client
        .write_all(
            &encoder
                .encode(&envelope(9, 1, encode_panic()))
                .expect("panic request encodes"),
        )
        .expect("panic request writes");
    assert!(matches!(
        session.serve_one(&mut server),
        Err(SessionError::Operation(_))
    ));

    client
        .write_all(
            &encoder
                .encode(&envelope(9, 2, encode_add(19, 23)))
                .expect("addition request encodes"),
        )
        .expect("addition request writes on the same connection");
    session
        .serve_one(&mut server)
        .expect("replacement actor serves the existing connection");

    let mut response_bytes = [0_u8; 8 * 1024];
    let length = client.read(&mut response_bytes).expect("response reads");
    let responses = decoder
        .feed(&response_bytes[..length])
        .expect("response frame decodes");
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].request_id, 2);
    assert_eq!(
        i64::from_be_bytes(
            responses[0]
                .payload_bytes
                .as_slice()
                .try_into()
                .expect("eight bytes")
        ),
        42
    );
}

#[test]
fn stale_old_process_request_cannot_reach_replacement() {
    assert!(matches!(
        session(2).handle_envelope(envelope(8, 1, encode_add(1, 2))),
        Err(SessionError::StaleGeneration)
    ));
}

#[test]
fn repeated_actor_panics_fail_plugin_health_for_process_replacement() {
    let mut plugin =
        ActorPlugin::start(9, NonZeroUsize::new(3).expect("non-zero")).expect("plugin starts");
    for _ in 0..3 {
        assert!(
            plugin
                .handle_request(ArithmeticRequest::PanicWorker)
                .is_err()
        );
    }
    assert!(!plugin.is_healthy());
    assert_eq!(plugin.process_generation(), 9);
}

#[test]
fn orderly_plugin_shutdown_closes_session_last() {
    let plugin =
        ActorPlugin::start(11, NonZeroUsize::new(2).expect("non-zero")).expect("plugin starts");
    assert_eq!(
        plugin.shutdown().expect("ordered shutdown"),
        PluginShutdownStage::SessionClosed
    );
}
