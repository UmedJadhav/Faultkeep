//! Black-box wire compatibility and framing tests.

use faultkeep_agent::protocol::{
    DecodedMessageKind, Envelope, FrameDecoder, FrameEncoder, MINIMUM_PROTOCOL_MINOR, MessageKind,
    PROTOCOL_MAJOR, PROTOCOL_MINOR, ProtocolCompatibility, ProtocolError, ProtocolLimits,
    StreamPolicy,
};
use proptest::prelude::*;
use prost::Message;

fn envelope() -> Envelope {
    Envelope {
        protocol_major: PROTOCOL_MAJOR,
        protocol_minor: PROTOCOL_MINOR,
        plugin_id: "example-plugin".to_owned(),
        generation: 42,
        request_id: 7,
        message_kind: MessageKind::Request as i32,
        deadline_unix_ms: 1_700_000_000_123,
        payload_type: "faultkeep.example.v1.Run".to_owned(),
        payload_bytes: b"payload".to_vec(),
        trace_parent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_owned(),
    }
}

fn encoder() -> FrameEncoder {
    FrameEncoder::new(ProtocolCompatibility::default(), ProtocolLimits::default())
        .expect("default encoder configuration must be valid")
}

fn decoder() -> FrameDecoder {
    FrameDecoder::new(ProtocolCompatibility::default(), ProtocolLimits::default())
        .expect("default decoder configuration must be valid")
}

#[test]
fn golden_frame_is_stable() {
    let frame = encoder()
        .encode(&envelope())
        .expect("golden envelope must encode");
    let expected = [
        0, 0, 0, 125, 8, 1, 16, 1, 26, 14, 101, 120, 97, 109, 112, 108, 101, 45, 112, 108, 117,
        103, 105, 110, 32, 42, 40, 7, 48, 2, 56, 251, 208, 149, 255, 188, 49, 66, 24, 102, 97, 117,
        108, 116, 107, 101, 101, 112, 46, 101, 120, 97, 109, 112, 108, 101, 46, 118, 49, 46, 82,
        117, 110, 74, 7, 112, 97, 121, 108, 111, 97, 100, 82, 55, 48, 48, 45, 52, 98, 102, 57, 50,
        102, 51, 53, 55, 55, 98, 51, 52, 100, 97, 54, 97, 51, 99, 101, 57, 50, 57, 100, 48, 101,
        48, 101, 52, 55, 51, 54, 45, 48, 48, 102, 48, 54, 55, 97, 97, 48, 98, 97, 57, 48, 50, 98,
        55, 45, 48, 49,
    ];
    assert_eq!(frame, expected);
}

#[test]
fn every_single_fragment_boundary_preserves_the_envelope() {
    let expected = envelope();
    let frame = encoder().encode(&expected).expect("envelope must encode");

    for split in 0..=frame.len() {
        let mut decoder = decoder();
        let mut decoded = decoder
            .feed(&frame[..split])
            .expect("prefix must decode safely");
        decoded.extend(
            decoder
                .feed(&frame[split..])
                .expect("suffix must complete the frame"),
        );
        assert_eq!(decoded.as_slice(), std::slice::from_ref(&expected));
        assert!(decoder.finish().is_ok());
    }
}

#[test]
fn one_read_can_produce_multiple_frames() {
    let first = envelope();
    let mut second = envelope();
    second.request_id = 8;
    second.message_kind = MessageKind::Response as i32;
    let mut bytes = encoder()
        .encode(&first)
        .expect("first envelope must encode");
    bytes.extend(
        encoder()
            .encode(&second)
            .expect("second envelope must encode"),
    );

    assert_eq!(
        decoder().feed(&bytes).expect("frames must decode"),
        [first, second]
    );
}

#[test]
fn eof_inside_header_or_payload_is_rejected() {
    let frame = encoder().encode(&envelope()).expect("envelope must encode");

    for split in 1..frame.len() {
        let mut decoder = decoder();
        decoder
            .feed(&frame[..split])
            .expect("partial frame must remain buffered");
        assert!(matches!(
            decoder.finish(),
            Err(ProtocolError::UnexpectedEof { .. })
        ));
    }
}

#[test]
fn oversized_length_is_rejected_before_allocation() {
    let limits = ProtocolLimits {
        max_frame_bytes: 32,
        max_message_bytes: 32,
        max_payload_bytes: 16,
        max_identifier_bytes: 64,
        max_trace_parent_bytes: 16,
    };
    let mut decoder = FrameDecoder::new(ProtocolCompatibility::default(), limits)
        .expect("test limits must be valid");

    let error = decoder
        .feed(&33_u32.to_be_bytes())
        .expect_err("oversized frame must fail");
    assert!(matches!(
        error,
        ProtocolError::FrameTooLarge {
            actual: 33,
            maximum: 32
        }
    ));
    assert!(matches!(
        decoder.feed(&[]),
        Err(ProtocolError::DecoderPoisoned)
    ));
}

#[test]
fn current_and_previous_minor_revisions_are_compatible() {
    for minor in [MINIMUM_PROTOCOL_MINOR, PROTOCOL_MINOR] {
        let mut message = envelope();
        message.protocol_minor = minor;
        let bytes = encoder()
            .encode(&message)
            .expect("supported minor must encode");
        assert_eq!(
            decoder().feed(&bytes).expect("supported minor must decode"),
            [message]
        );
    }

    let mut wrong_major = envelope();
    wrong_major.protocol_major += 1;
    assert!(matches!(
        encoder().encode(&wrong_major),
        Err(ProtocolError::IncompatibleVersion { .. })
    ));
}

#[test]
fn future_fields_types_and_kinds_are_tolerated() {
    let mut message = envelope();
    message.protocol_minor += 1;
    message.payload_type = "vendor.future.v9.Custom".to_owned();
    message.message_kind = 99;
    let mut protobuf = message.encode_to_vec();
    protobuf.extend([0x98, 0x06, 0x2a]); // unknown field 99, varint value 42
    let mut frame = Vec::with_capacity(4 + protobuf.len());
    frame.extend_from_slice(
        &u32::try_from(protobuf.len())
            .expect("test frame length must fit u32")
            .to_be_bytes(),
    );
    frame.extend(protobuf);

    let decoded = decoder()
        .feed(&frame)
        .expect("compatible extensions must decode");
    assert_eq!(decoded[0].payload_type, message.payload_type);
    assert_eq!(decoded[0].kind(), DecodedMessageKind::Unknown(99));
}

#[test]
fn field_and_message_limits_are_enforced() {
    let limits = ProtocolLimits {
        max_frame_bytes: 128,
        max_message_bytes: 128,
        max_payload_bytes: 4,
        max_identifier_bytes: 64,
        max_trace_parent_bytes: 64,
    };
    let encoder = FrameEncoder::new(ProtocolCompatibility::default(), limits)
        .expect("test limits must be valid");
    let mut message = envelope();
    message.payload_bytes = vec![0; 5];

    assert!(matches!(
        encoder.encode(&message),
        Err(ProtocolError::FieldTooLarge {
            field: "payload_bytes",
            ..
        })
    ));
}

#[test]
fn default_stream_policy_is_bounded_and_has_a_keepalive_deadline() {
    let policy = StreamPolicy::default();
    assert!(policy.validate().is_ok());
    assert!(policy.queue_capacity.get() > 0);
    assert!(policy.keepalive_timeout < policy.keepalive_interval);
    assert!(policy.limits.max_payload_bytes <= policy.limits.max_message_bytes);
}

proptest! {
    #[test]
    fn arbitrary_fragmentation_round_trips(
        payload in proptest::collection::vec(any::<u8>(), 0..4096),
        chunk_sizes in proptest::collection::vec(1_usize..128, 0..64),
    ) {
        let mut expected = envelope();
        expected.payload_bytes = payload;
        let frame = encoder().encode(&expected).expect("generated envelope must encode");
        let mut decoder = decoder();
        let mut decoded = Vec::new();
        let mut offset = 0;

        for size in chunk_sizes {
            if offset == frame.len() {
                break;
            }
            let end = offset.saturating_add(size).min(frame.len());
            decoded.extend(decoder.feed(&frame[offset..end]).expect("fragment must decode safely"));
            offset = end;
        }
        decoded.extend(decoder.feed(&frame[offset..]).expect("tail must decode"));

        prop_assert_eq!(decoded, vec![expected]);
        prop_assert!(decoder.finish().is_ok());
    }

    #[test]
    fn arbitrary_announced_lengths_never_bypass_the_limit(length in any::<u32>()) {
        let limits = ProtocolLimits {
            max_frame_bytes: 1024,
            max_message_bytes: 1024,
            max_payload_bytes: 512,
            max_identifier_bytes: 64,
            max_trace_parent_bytes: 128,
        };
        let mut decoder = FrameDecoder::new(ProtocolCompatibility::default(), limits)
            .expect("test limits must be valid");
        let result = decoder.feed(&length.to_be_bytes());

        if length == 0 {
            prop_assert!(matches!(result, Err(ProtocolError::EmptyFrame)));
        } else if length > 1024 {
            let oversized = matches!(result, Err(ProtocolError::FrameTooLarge { .. }));
            prop_assert!(oversized);
        } else {
            prop_assert!(result.is_ok());
        }
    }
}
