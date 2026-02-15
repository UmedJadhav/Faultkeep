//! Configuration boundaries before introducing protobuf and framing.

use faultkeep_agent::protocol::{
    DecodedMessageKind, Envelope, MessageKind, PROTOCOL_MAJOR, PROTOCOL_MINOR,
};
use faultkeep_agent::protocol::{
    ProtocolCompatibility, ProtocolError, ProtocolLimits, StreamPolicy,
};
use prost::Message;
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
