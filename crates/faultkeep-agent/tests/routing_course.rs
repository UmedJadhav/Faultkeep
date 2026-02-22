//! Portable routing identity and limit contracts.

use faultkeep_agent::admission::Generation;
use faultkeep_agent::manifest::PluginId;
use faultkeep_agent::routing::RequestRouter;

#[test]
fn cancellation_removes_undelivered_work_and_prioritizes_bounded_control() {
    let now = Instant::now();
    let plugin = PluginId::new("worker").expect("valid");
    let mut router = RequestRouter::new(RouterLimits {
        control_queue_capacity: one(),
        ..RouterLimits::default()
    });
    router
        .connect(plugin.clone(), Generation::new(1).expect("nonzero"))
        .expect("connect");
    let id = |value| RequestId::new(value).expect("nonzero");
    router
        .admit(now, routed(now, 1, &plugin, 1))
        .expect("admit");
    assert_eq!(
        router.cancel(id(1)).expect("cancel").outcome,
        RouteOutcome::Cancelled
    );
    assert_eq!(router.next_write(&plugin), None);
    assert_eq!(router.cancel(id(1)), None);
    for value in [2, 3] {
        router
            .admit(now, routed(now, value, &plugin, 1))
            .expect("admit");
        assert!(router.next_write(&plugin).is_some());
    }
    router
        .admit(now, routed(now, 4, &plugin, 1))
        .expect("queued data");
    for value in [2, 3] {
        assert_eq!(
            router
                .cancel(id(value))
                .expect("terminal cancellation even when control full")
                .outcome,
            RouteOutcome::Cancelled
        );
    }
    assert_eq!(
        router.next_write(&plugin),
        Some(OutboundMessage::Cancel { id: id(2) })
    );
    assert!(
        matches!(router.next_write(&plugin), Some(OutboundMessage::Request { id: queued, .. }) if queued == id(4))
    );
    assert_eq!(router.next_write(&plugin), None);
    assert_eq!(router.pending_len(), 1);
}

#[test]
fn expiry_and_disconnect_resolve_only_owned_pending_generations() {
    let now = Instant::now();
    let first = PluginId::new("first").expect("valid");
    let second = PluginId::new("second").expect("valid");
    let old = Generation::new(1).expect("nonzero");
    let next = Generation::new(2).expect("nonzero");
    let mut router = RequestRouter::new(RouterLimits::default());
    for plugin in [&first, &second] {
        router.connect(plugin.clone(), old).expect("connect");
    }
    router.admit(now, routed(now, 1, &first, 1)).expect("admit");
    router
        .admit(now, routed(now, 2, &second, 1))
        .expect("admit");
    assert_eq!(router.expire(now), vec![]);
    let replaced = router.connect(first.clone(), next).expect("replace");
    assert_eq!(replaced.len(), 1);
    router
        .admit(now, routed(now, 3, &first, 2))
        .expect("admit replacement");
    assert_eq!(router.disconnect(&first, old), vec![]);
    assert_eq!(router.generation(&first), Some(next));
    let disconnected = router.disconnect(&second, old);
    assert_eq!(
        disconnected,
        vec![Resolution {
            id: RequestId::new(2).expect("nonzero"),
            outcome: RouteOutcome::Disconnected
        }]
    );
    assert_eq!(router.generation(&second), None);
    assert_eq!(router.pending_len(), 1);
    let expired = router.expire(now + Duration::from_secs(1));
    assert_eq!(
        expired,
        vec![Resolution {
            id: RequestId::new(3).expect("nonzero"),
            outcome: RouteOutcome::Timeout
        }]
    );
    assert_eq!(router.expire(now + Duration::from_secs(2)), vec![]);
    assert_eq!(router.next_write(&first), None);
    assert_eq!(router.pending_len(), 0);
}
use faultkeep_agent::routing::{AdmissionError, ConnectError, ResponseError};
use faultkeep_agent::routing::{
    OutboundMessage, RequestId, Resolution, RouteOutcome, RouteRequest, RouterLimits,
};
use std::error::Error;

fn routed(now: Instant, id: u64, plugin: &PluginId, generation: u64) -> RouteRequest {
    RouteRequest {
        id: RequestId::new(id).expect("nonzero"),
        plugin: plugin.clone(),
        generation: Generation::new(generation).expect("nonzero"),
        operation: "run".to_owned(),
        payload_type: "types/Run".to_owned(),
        payload: vec![1],
        deadline: now + Duration::from_secs(1),
    }
}

fn one() -> NonZeroUsize {
    NonZeroUsize::new(1).expect("constant")
}

#[test]
fn writer_handoff_preserves_deadline_and_only_frees_queue_capacity() {
    let now = Instant::now();
    let plugin = PluginId::new("worker").expect("valid");
    let mut router = RequestRouter::new(RouterLimits {
        writer_queue_capacity: one(),
        ..RouterLimits::default()
    });
    router
        .connect(plugin.clone(), Generation::new(1).expect("nonzero"))
        .expect("connect");
    let request = routed(now, 1, &plugin, 1);
    let deadline = request.deadline;
    router.admit(now, request).expect("admit");
    assert_eq!(
        router.admit(now, routed(now, 2, &plugin, 1)),
        Err(AdmissionError::WriterOverloaded)
    );
    assert!(
        matches!(router.next_write(&plugin), Some(OutboundMessage::Request { id, deadline: fixed, operation, payload_type, payload }) if id.get() == 1 && fixed == deadline && operation == "run" && payload_type == "types/Run" && payload == vec![1])
    );
    assert_eq!(router.pending_len(), 1);
    assert_eq!(router.next_write(&plugin), None);
    router
        .admit(now, routed(now, 2, &plugin, 1))
        .expect("queue capacity released");
    assert_eq!(router.pending_len(), 2);
}

#[test]
fn wrong_responses_leave_waiter_and_exact_response_resolves_once() {
    let now = Instant::now();
    let plugin = PluginId::new("worker").expect("valid");
    let wrong = PluginId::new("other").expect("valid");
    let generation = Generation::new(1).expect("nonzero");
    let id = RequestId::new(1).expect("nonzero");
    let mut router = RequestRouter::new(RouterLimits::default());
    router.connect(plugin.clone(), generation).expect("connect");
    assert_eq!(
        router.respond(now, &plugin, generation, id, vec![]),
        Err(ResponseError::UnknownRequest)
    );
    router
        .admit(now, routed(now, 1, &plugin, 1))
        .expect("admit");
    assert_eq!(
        router.respond(now, &wrong, generation, id, vec![]),
        Err(ResponseError::WrongPlugin)
    );
    assert_eq!(
        router.respond(
            now,
            &plugin,
            Generation::new(2).expect("nonzero"),
            id,
            vec![]
        ),
        Err(ResponseError::WrongGeneration)
    );
    assert_eq!(router.pending_len(), 1);
    let resolved = router
        .respond(now, &plugin, generation, id, vec![2])
        .expect("resolve");
    assert_eq!(
        resolved,
        Resolution {
            id,
            outcome: RouteOutcome::Response(vec![2])
        }
    );
    assert_eq!(router.pending_len(), 0);
    assert_eq!(router.next_write(&plugin), None);
    assert_eq!(
        router.respond(now, &plugin, generation, id, vec![]),
        Err(ResponseError::DuplicateResponse)
    );
}

#[test]
fn response_at_absolute_deadline_is_timeout_and_sparse_old_ids_are_duplicates() {
    let now = Instant::now();
    let plugin = PluginId::new("worker").expect("valid");
    let generation = Generation::new(1).expect("nonzero");
    let mut router = RequestRouter::new(RouterLimits::default());
    router.connect(plugin.clone(), generation).expect("connect");
    let request = routed(now, 5, &plugin, 1);
    let deadline = request.deadline;
    router.admit(now, request).expect("admit");
    assert_eq!(
        router.respond(
            now,
            &plugin,
            generation,
            RequestId::new(3).expect("nonzero"),
            vec![]
        ),
        Err(ResponseError::DuplicateResponse)
    );
    let result = router
        .respond(
            deadline,
            &plugin,
            generation,
            RequestId::new(5).expect("nonzero"),
            vec![],
        )
        .expect("timeout");
    assert_eq!(result.outcome, RouteOutcome::Timeout);
    assert_eq!(router.pending_len(), 0);
    assert_eq!(router.next_write(&plugin), None);
}

#[test]
fn admission_rejections_do_not_create_pending_state_or_consume_ids() {
    let now = Instant::now();
    let plugin = PluginId::new("worker").expect("valid");
    let mut router = RequestRouter::new(RouterLimits::default());
    assert_eq!(
        router.admit(now, routed(now, 1, &plugin, 1)),
        Err(AdmissionError::Disconnected)
    );
    router
        .connect(plugin.clone(), Generation::new(2).expect("nonzero"))
        .expect("connect");
    assert_eq!(
        router.admit(now, routed(now, 1, &plugin, 1)),
        Err(AdmissionError::StaleGeneration)
    );
    let mut expired = routed(now, 1, &plugin, 2);
    expired.deadline = now;
    assert_eq!(
        router.admit(now, expired),
        Err(AdmissionError::InvalidDeadline)
    );
    assert_eq!(router.pending_len(), 0);
    let accepted = routed(now, 1, &plugin, 2);
    assert_eq!(router.admit(now, accepted.clone()), Ok(accepted.deadline));
    assert_eq!(
        router.admit(now, accepted),
        Err(AdmissionError::DuplicateRequest)
    );
    assert_eq!(router.pending_len(), 1);
}

#[test]
fn each_capacity_rejects_before_pending_mutation() {
    let now = Instant::now();
    let first = PluginId::new("first").expect("valid");
    let second = PluginId::new("second").expect("valid");
    for (limits, destination, error) in [
        (
            RouterLimits {
                global_in_flight: one(),
                ..RouterLimits::default()
            },
            &second,
            AdmissionError::GlobalOverloaded,
        ),
        (
            RouterLimits {
                per_plugin_in_flight: one(),
                ..RouterLimits::default()
            },
            &first,
            AdmissionError::PluginOverloaded,
        ),
        (
            RouterLimits {
                writer_queue_capacity: one(),
                ..RouterLimits::default()
            },
            &first,
            AdmissionError::WriterOverloaded,
        ),
    ] {
        let mut router = RequestRouter::new(limits);
        for plugin in [&first, &second] {
            router
                .connect(plugin.clone(), Generation::new(1).expect("nonzero"))
                .expect("connect");
        }
        router.admit(now, routed(now, 1, &first, 1)).expect("admit");
        assert_eq!(
            router.admit(now, routed(now, 2, destination, 1)),
            Err(error)
        );
        assert_eq!(router.pending_len(), 1);
    }
}

#[test]
fn newer_stream_resolves_old_pending_and_preserves_request_high_water() {
    let now = Instant::now();
    let plugin = PluginId::new("worker").expect("valid");
    let mut router = RequestRouter::new(RouterLimits::default());
    let old = Generation::new(2).expect("nonzero");
    router.connect(plugin.clone(), old).expect("connect");
    router
        .admit(now, routed(now, 5, &plugin, 2))
        .expect("admit");
    assert_eq!(
        router.connect(plugin.clone(), old),
        Err(ConnectError::DuplicateStream)
    );
    assert_eq!(
        router.connect(plugin.clone(), Generation::new(1).expect("nonzero")),
        Err(ConnectError::StaleGeneration)
    );
    let next = Generation::new(3).expect("nonzero");
    let resolutions = router.connect(plugin.clone(), next).expect("replace");
    assert_eq!(
        resolutions,
        vec![Resolution {
            id: RequestId::new(5).expect("nonzero"),
            outcome: RouteOutcome::StaleGeneration
        }]
    );
    assert_eq!(router.pending_len(), 0);
    assert_eq!(router.generation(&plugin), Some(next));
    assert_eq!(
        router.admit(now, routed(now, 4, &plugin, 3)),
        Err(AdmissionError::DuplicateRequest)
    );
    router
        .admit(now, routed(now, 6, &plugin, 3))
        .expect("capacity freed");
}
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
