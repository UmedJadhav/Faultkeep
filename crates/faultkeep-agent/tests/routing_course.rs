//! Portable routing identity and limit contracts.

use faultkeep_agent::admission::Generation;
use faultkeep_agent::manifest::PluginId;
use faultkeep_agent::routing::{AdmissionError, ConnectError, ResponseError};
use faultkeep_agent::routing::{
    OutboundMessage, RequestId, Resolution, RouteOutcome, RouteRequest, RouterLimits,
};
use std::error::Error;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

#[test]
fn accepting_response_and_connection_rejections_are_distinct() {
    let admission = [
        AdmissionError::DuplicateRequest,
        AdmissionError::Disconnected,
        AdmissionError::StaleGeneration,
        AdmissionError::GlobalOverloaded,
        AdmissionError::PluginOverloaded,
        AdmissionError::WriterOverloaded,
        AdmissionError::InvalidDeadline,
    ];
    for error in admission {
        assert!(!error.to_string().is_empty());
        assert!(error.source().is_none());
    }
    let responses = [
        ResponseError::DuplicateResponse,
        ResponseError::UnknownRequest,
        ResponseError::WrongPlugin,
        ResponseError::WrongGeneration,
    ];
    for error in responses {
        assert!(!error.to_string().is_empty());
        assert!(error.source().is_none());
    }
    assert_ne!(ConnectError::DuplicateStream, ConnectError::StaleGeneration);
    assert_ne!(
        AdmissionError::GlobalOverloaded,
        AdmissionError::PluginOverloaded
    );
    assert_ne!(
        ResponseError::UnknownRequest,
        ResponseError::DuplicateResponse
    );
}

#[test]
fn request_ids_forbid_zero_but_do_not_enforce_reuse_by_themselves() {
    assert_eq!(RequestId::new(0), None);
    let id = RequestId::new(u64::MAX).expect("nonzero");
    assert_eq!(id.get(), u64::MAX);
    assert_eq!(RequestId::new(1), RequestId::new(1));
}

#[test]
fn router_limits_are_nonzero_and_separate_data_from_control() {
    let limits = RouterLimits::default();
    assert_eq!(limits.global_in_flight.get(), 1024);
    assert_eq!(limits.per_plugin_in_flight.get(), 64);
    assert_eq!(limits.writer_queue_capacity.get(), 64);
    assert_eq!(limits.control_queue_capacity.get(), 16);
    assert_eq!(NonZeroUsize::new(0), None);
}

#[test]
fn request_preserves_absolute_deadline_and_correlation_fields() {
    let id = RequestId::new(1).expect("nonzero");
    let deadline = Instant::now() + Duration::from_secs(1);
    let request = RouteRequest {
        id,
        plugin: PluginId::new("worker").expect("valid"),
        generation: Generation::new(1).expect("nonzero"),
        operation: "run".to_owned(),
        payload_type: "types/Run".to_owned(),
        payload: vec![1, 2],
        deadline,
    };
    let outbound = OutboundMessage::Request {
        id: request.id,
        deadline: request.deadline,
        operation: request.operation,
        payload_type: request.payload_type,
        payload: request.payload,
    };
    assert!(
        matches!(outbound, OutboundMessage::Request { id: queued, deadline: fixed, .. } if queued == id && fixed == deadline)
    );
    assert!(
        matches!(OutboundMessage::Cancel { id }, OutboundMessage::Cancel { id: cancelled } if cancelled == id)
    );
    let resolution = Resolution {
        id,
        outcome: RouteOutcome::Timeout,
    };
    assert_eq!(resolution.id, id);
    assert_eq!(resolution.outcome, RouteOutcome::Timeout);
}
