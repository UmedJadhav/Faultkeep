//! Configuration boundaries before introducing protobuf and framing.

use faultkeep_agent::protocol::FrameDecoder;
use faultkeep_agent::protocol::FrameEncoder;

fn decoder(limits: ProtocolLimits) -> FrameDecoder {
    FrameDecoder::new(ProtocolCompatibility::default(), limits).expect("valid limits")
}

#[test]
fn decoder_retains_every_partial_boundary_and_reports_exact_eof_counts() {
    let limits = ProtocolLimits::default();
    let message = valid_message();
    let frame = FrameEncoder::new(ProtocolCompatibility::default(), limits)
        .expect("valid limits")
        .encode(&message)
        .expect("valid message");
    for split in 0..=frame.len() {
        let mut decoder = decoder(limits);
        let mut output = decoder.feed(&frame[..split]).expect("partial input");
        if split > 0 && split < frame.len() {
            let expected = if split < 4 { 4 } else { frame.len() };
            assert!(
                matches!(decoder.finish(), Err(ProtocolError::UnexpectedEof { buffered, expected: actual }) if buffered == split && actual == expected)
            );
        } else {
            assert!(decoder.finish().is_ok());
        }
        output.extend(decoder.feed(&frame[split..]).expect("remaining input"));
        assert_eq!(output.as_slice(), std::slice::from_ref(&message));
        assert!(decoder.finish().is_ok());
    }
}

#[test]
fn decoder_rejects_announced_lengths_and_remains_poisoned() {
    let limits = ProtocolLimits {
        max_frame_bytes: 32,
        max_message_bytes: 16,
        max_payload_bytes: 8,
        ..ProtocolLimits::default()
    };
    for length in [0_u32, 17, 33, u32::MAX] {
        let mut decoder = decoder(limits);
        let error = decoder
            .feed(&length.to_be_bytes())
            .expect_err("rejected header");
        match length {
            0 => assert!(matches!(error, ProtocolError::EmptyFrame)),
            17 => assert!(matches!(
                error,
                ProtocolError::MessageTooLarge {
                    actual: 17,
                    maximum: 16
                }
            )),
            _ => assert!(matches!(
                error,
                ProtocolError::FrameTooLarge { maximum: 32, .. }
            )),
        }
        assert!(matches!(
            decoder.feed(&[]),
            Err(ProtocolError::DecoderPoisoned)
        ));
        assert!(matches!(
            decoder.finish(),
            Err(ProtocolError::DecoderPoisoned)
        ));
    }
}

#[test]
fn malformed_protobuf_and_invalid_envelopes_poison_the_stream() {
    for protobuf in [vec![0xff], Envelope::current().encode_to_vec()] {
        let mut bytes = u32::try_from(protobuf.len())
            .expect("tiny body")
            .to_be_bytes()
            .to_vec();
        bytes.extend(&protobuf);
        let mut decoder = decoder(ProtocolLimits::default());
        let error = decoder.feed(&bytes).expect_err("invalid body");
        if protobuf == [0xff] {
            assert!(matches!(error, ProtocolError::Decode(_)));
            assert!(std::error::Error::source(&error).is_some());
        } else {
            assert!(matches!(error, ProtocolError::MissingField("plugin_id")));
        }
        assert!(matches!(
            decoder.feed(&[]),
            Err(ProtocolError::DecoderPoisoned)
        ));
    }
}

#[test]
fn decoder_returns_multiple_complete_frames_and_keeps_a_partial_tail() {
    let limits = ProtocolLimits::default();
    let message = valid_message();
    let frame = FrameEncoder::new(ProtocolCompatibility::default(), limits)
        .expect("valid limits")
        .encode(&message)
        .expect("valid message");
    let mut input = frame.clone();
    input.extend(&frame);
    input.extend(&frame[..2]);
    let mut decoder = decoder(limits);
    assert_eq!(
        decoder.feed(&input).expect("complete frames"),
        [message.clone(), message.clone()]
    );
    assert!(matches!(
        decoder.finish(),
        Err(ProtocolError::UnexpectedEof {
            buffered: 2,
            expected: 4
        })
    ));
    assert_eq!(decoder.feed(&frame[2..]).expect("complete tail"), [message]);
    assert!(decoder.finish().is_ok());
}
use faultkeep_agent::protocol::{
    DecodedMessageKind, Envelope, MessageKind, PROTOCOL_MAJOR, PROTOCOL_MINOR,
};
use faultkeep_agent::protocol::{
    ProtocolCompatibility, ProtocolError, ProtocolLimits, StreamPolicy,
};
use prost::Message;

#[test]
fn encoder_prefix_counts_only_the_protobuf_and_body_round_trips() {
    let message = valid_message();
    let encoder = FrameEncoder::new(ProtocolCompatibility::default(), ProtocolLimits::default())
        .expect("default limits are valid");
    let frame = encoder.encode(&message).expect("valid envelope encodes");
    assert_eq!(
        &frame[..4],
        &u32::try_from(message.encoded_len())
            .expect("tiny message")
            .to_be_bytes()
    );
    assert_eq!(&frame[4..], message.encode_to_vec());
    assert_eq!(
        Envelope::decode(&frame[4..]).expect("valid protobuf"),
        message
    );
}

#[test]
fn encoder_validates_configuration_and_envelope_before_emitting_bytes() {
    let compatibility = ProtocolCompatibility::default();
    assert!(matches!(
        FrameEncoder::new(
            compatibility,
            ProtocolLimits {
                max_frame_bytes: 0,
                ..ProtocolLimits::default()
            }
        ),
        Err(ProtocolError::InvalidConfiguration)
    ));
    let encoder =
        FrameEncoder::new(compatibility, ProtocolLimits::default()).expect("valid limits");
    assert!(matches!(
        encoder.encode(&Envelope::current()),
        Err(ProtocolError::MissingField("plugin_id"))
    ));
    let message = Envelope {
        protocol_major: PROTOCOL_MAJOR + 1,
        ..valid_message()
    };
    assert!(matches!(
        encoder.encode(&message),
        Err(ProtocolError::IncompatibleVersion { .. })
    ));
}

#[test]
fn encoder_accepts_exact_message_limit_and_reports_total_overhead() {
    let message = valid_message();
    let length = message.encoded_len();
    let limits = ProtocolLimits {
        max_frame_bytes: length,
        max_message_bytes: length,
        max_payload_bytes: 1,
        ..ProtocolLimits::default()
    };
    let encoder =
        FrameEncoder::new(ProtocolCompatibility::default(), limits).expect("valid limits");
    assert_eq!(
        encoder.encode(&message).expect("exact limit").len(),
        length + 4
    );
    let bigger = Envelope {
        payload_bytes: vec![0],
        ..message
    };
    assert!(matches!(
        encoder.encode(&bigger),
        Err(ProtocolError::MessageTooLarge { .. })
    ));
}

fn valid_message() -> Envelope {
    Envelope {
        plugin_id: "p".into(),
        message_kind: MessageKind::Request as i32,
        ..Envelope::current()
    }
}

#[test]
fn validation_requires_plugin_and_kind_but_not_lifecycle_or_payload_semantics() {
    let compatibility = ProtocolCompatibility::default();
    let limits = ProtocolLimits::default();
    let mut message = Envelope::current();
    assert!(matches!(
        message.validate(compatibility, limits),
        Err(ProtocolError::MissingField("plugin_id"))
    ));
    message.plugin_id = "not/a/manifest/id".into();
    assert!(matches!(
        message.validate(compatibility, limits),
        Err(ProtocolError::MissingField("message_kind"))
    ));
    message.message_kind = -1;
    message.deadline_unix_ms = 1;
    message.trace_parent = "not a trace parent".into();
    assert!(message.validate(compatibility, limits).is_ok());
    assert_eq!(message.generation, 0);
    assert_eq!(message.request_id, 0);
}

#[test]
fn every_field_limit_accepts_exact_bytes_and_rejects_one_more() {
    let compatibility = ProtocolCompatibility::default();
    let limits = ProtocolLimits {
        max_frame_bytes: 128,
        max_message_bytes: 128,
        max_payload_bytes: 4,
        max_identifier_bytes: 4,
        max_trace_parent_bytes: 4,
    };
    for field in ["plugin_id", "payload_type", "trace_parent", "payload_bytes"] {
        for size in [4, 5] {
            let mut message = valid_message();
            match field {
                "plugin_id" => message.plugin_id = "x".repeat(size),
                "payload_type" => message.payload_type = "x".repeat(size),
                "trace_parent" => message.trace_parent = "x".repeat(size),
                _ => message.payload_bytes = vec![0; size],
            }
            let result = message.validate(compatibility, limits);
            if size == 4 {
                assert!(result.is_ok());
            } else {
                assert!(
                    matches!(result, Err(ProtocolError::FieldTooLarge { field: actual_field, actual: 5, maximum: 4 }) if actual_field == field)
                );
            }
        }
    }
    let message = Envelope {
        plugin_id: "ééé".into(),
        ..valid_message()
    };
    assert!(matches!(
        message.validate(compatibility, limits),
        Err(ProtocolError::FieldTooLarge {
            field: "plugin_id",
            actual: 6,
            ..
        })
    ));
}

#[test]
fn encoded_message_limit_includes_schema_overhead() {
    let message = valid_message();
    let encoded = message.encoded_len();
    let mut limits = ProtocolLimits {
        max_frame_bytes: 128,
        max_message_bytes: encoded,
        max_payload_bytes: 1,
        ..ProtocolLimits::default()
    };
    assert!(
        message
            .validate(ProtocolCompatibility::default(), limits)
            .is_ok()
    );
    limits.max_message_bytes -= 1;
    assert!(
        matches!(message.validate(ProtocolCompatibility::default(), limits), Err(ProtocolError::MessageTooLarge { actual, maximum }) if actual == encoded && maximum == encoded - 1)
    );
}

#[test]
fn validation_checks_version_then_configuration_then_required_fields() {
    let mut message = Envelope::current();
    message.protocol_major += 1;
    let limits = ProtocolLimits {
        max_frame_bytes: 0,
        ..ProtocolLimits::default()
    };
    assert!(matches!(
        message.validate(ProtocolCompatibility::default(), limits),
        Err(ProtocolError::IncompatibleVersion { .. })
    ));
    message.protocol_major = PROTOCOL_MAJOR;
    assert!(matches!(
        message.validate(ProtocolCompatibility::default(), limits),
        Err(ProtocolError::InvalidConfiguration)
    ));
}
use std::time::Duration;

#[test]
fn current_envelope_is_an_unpopulated_versioned_template() {
    let envelope = Envelope::current();
    assert_eq!(envelope.protocol_major, PROTOCOL_MAJOR);
    assert_eq!(envelope.protocol_minor, PROTOCOL_MINOR);
    assert_eq!(
        envelope.kind(),
        DecodedMessageKind::Known(MessageKind::Unspecified)
    );
    assert!(envelope.plugin_id.is_empty());
    assert_eq!(envelope.generation, 0);
    assert_eq!(envelope.request_id, 0);
    assert_eq!(envelope.deadline_unix_ms, 0);
    assert!(envelope.payload_type.is_empty());
    assert!(envelope.payload_bytes.is_empty());
    assert!(envelope.trace_parent.is_empty());
}

#[test]
fn stable_tags_and_unknown_kinds_survive_protobuf_round_trip() {
    let message = Envelope {
        protocol_major: 1,
        protocol_minor: 1,
        plugin_id: "p".into(),
        generation: 2,
        request_id: 3,
        message_kind: 99,
        deadline_unix_ms: 4,
        payload_type: "t".into(),
        payload_bytes: vec![5],
        trace_parent: "x".into(),
    };
    let mut bytes = message.encode_to_vec();
    assert_eq!(
        bytes,
        [
            8, 1, 16, 1, 26, 1, b'p', 32, 2, 40, 3, 48, 99, 56, 4, 66, 1, b't', 74, 1, 5, 82, 1,
            b'x'
        ]
    );
    bytes.extend([0x98, 0x06, 0x2a]);
    let decoded = Envelope::decode(bytes.as_slice()).expect("unknown fields are accepted");
    assert_eq!(decoded, message);
    assert_eq!(decoded.kind(), DecodedMessageKind::Unknown(99));
}

#[test]
fn every_known_kind_retains_its_numeric_wire_value() {
    for kind in [
        MessageKind::Unspecified,
        MessageKind::Registration,
        MessageKind::Request,
        MessageKind::Response,
        MessageKind::Event,
        MessageKind::Keepalive,
    ] {
        let message = Envelope {
            message_kind: kind as i32,
            ..Envelope::current()
        };
        assert_eq!(message.kind(), DecodedMessageKind::Known(kind));
    }
    for number in [-1, i32::MIN, i32::MAX] {
        let message = Envelope {
            message_kind: number,
            ..Envelope::current()
        };
        assert_eq!(message.kind(), DecodedMessageKind::Unknown(number));
    }
}

#[test]
fn compatibility_accepts_future_minor_but_rejects_old_minor_and_other_major() {
    let compatibility = ProtocolCompatibility {
        major: 1,
        minimum_minor: 1,
    };
    for minor in [1, 2, u32::MAX] {
        assert!(compatibility.check(1, minor).is_ok());
    }
    for (major, minor) in [(1, 0), (2, 1), (0, 1)] {
        assert!(matches!(
            compatibility.check(major, minor),
            Err(ProtocolError::IncompatibleVersion { .. })
        ));
    }
}

#[test]
fn every_zero_limit_and_invalid_size_relationship_is_rejected() {
    let defaults = ProtocolLimits::default();
    assert!(defaults.validate().is_ok());
    let invalid = [
        ProtocolLimits {
            max_frame_bytes: 0,
            ..defaults
        },
        ProtocolLimits {
            max_message_bytes: 0,
            ..defaults
        },
        ProtocolLimits {
            max_payload_bytes: 0,
            ..defaults
        },
        ProtocolLimits {
            max_identifier_bytes: 0,
            ..defaults
        },
        ProtocolLimits {
            max_trace_parent_bytes: 0,
            ..defaults
        },
        ProtocolLimits {
            max_message_bytes: defaults.max_frame_bytes + 1,
            ..defaults
        },
        ProtocolLimits {
            max_payload_bytes: defaults.max_message_bytes + 1,
            ..defaults
        },
    ];
    for limits in invalid {
        assert!(matches!(
            limits.validate(),
            Err(ProtocolError::InvalidConfiguration)
        ));
    }
}

#[test]
fn equal_size_limits_and_independent_identifier_limit_are_valid() {
    let limits = ProtocolLimits {
        max_frame_bytes: 8,
        max_message_bytes: 8,
        max_payload_bytes: 8,
        max_identifier_bytes: 32,
        max_trace_parent_bytes: 32,
    };
    assert!(limits.validate().is_ok());
}

#[test]
fn stream_policy_rejects_zero_and_nonshorter_keepalive_timeout() {
    let defaults = StreamPolicy::default();
    assert!(defaults.validate().is_ok());
    assert_eq!(defaults.queue_capacity.get(), 64);
    let invalid = [
        StreamPolicy {
            keepalive_interval: Duration::ZERO,
            ..defaults
        },
        StreamPolicy {
            keepalive_timeout: Duration::ZERO,
            ..defaults
        },
        StreamPolicy {
            keepalive_timeout: defaults.keepalive_interval,
            ..defaults
        },
        StreamPolicy {
            keepalive_timeout: defaults.keepalive_interval + Duration::from_secs(1),
            ..defaults
        },
        StreamPolicy {
            limits: ProtocolLimits {
                max_frame_bytes: 0,
                ..defaults.limits
            },
            ..defaults
        },
    ];
    for policy in invalid {
        assert!(matches!(
            policy.validate(),
            Err(ProtocolError::InvalidConfiguration)
        ));
    }
}
