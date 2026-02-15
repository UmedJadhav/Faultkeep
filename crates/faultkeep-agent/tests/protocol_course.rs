//! Configuration boundaries before introducing protobuf and framing.

use faultkeep_agent::protocol::{
    ProtocolCompatibility, ProtocolError, ProtocolLimits, StreamPolicy,
};
use std::time::Duration;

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
