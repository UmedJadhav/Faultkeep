//! State-machine coverage for generation-fenced routing.

use faultkeep_agent::admission::Generation;
use faultkeep_agent::manifest::PluginId;
use faultkeep_agent::routing::{
    AdmissionError, OutboundMessage, RequestId, RequestRouter, ResponseError, RouteOutcome,
    RouteRequest, RouterLimits,
};
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

fn plugin(name: &str) -> PluginId {
    PluginId::new(name).expect("test plugin identifier must be valid")
}

fn generation(value: u64) -> Generation {
    Generation::new(value).expect("test generation must be non-zero")
}

fn request(now: Instant, id: u64, plugin: PluginId, generation: Generation) -> RouteRequest {
    RouteRequest {
        id: RequestId::new(id).expect("test request identifier must be non-zero"),
        plugin,
        generation,
        operation: "run".to_owned(),
        payload_type: "types.example/RunRequest".to_owned(),
        payload: vec![1, 2, 3],
        deadline: now + Duration::from_secs(5),
    }
}

fn limits(global: usize, per_plugin: usize, writer: usize) -> RouterLimits {
    RouterLimits {
        global_in_flight: NonZeroUsize::new(global).expect("test limit must be non-zero"),
        per_plugin_in_flight: NonZeroUsize::new(per_plugin).expect("test limit must be non-zero"),
        writer_queue_capacity: NonZeroUsize::new(writer).expect("test limit must be non-zero"),
        control_queue_capacity: NonZeroUsize::new(2).expect("test limit must be non-zero"),
    }
}

#[test]
fn admission_fixes_deadline_before_writer_queueing() {
    let now = Instant::now();
    let plugin = plugin("worker-a");
    let mut router = RequestRouter::new(RouterLimits::default());
    router
        .connect(plugin.clone(), generation(1))
        .expect("first stream must connect");

    let deadline = router
        .admit(now, request(now, 1, plugin.clone(), generation(1)))
        .expect("request must be admitted");
    assert_eq!(deadline, now + Duration::from_secs(5));
    assert!(matches!(
        router.next_write(&plugin),
        Some(OutboundMessage::Request {
            id,
            deadline: queued_deadline,
            ..
        }) if id == RequestId::new(1).expect("constant is non-zero") && queued_deadline == deadline
    ));
}

#[test]
fn wrong_identity_and_duplicate_response_never_complete_another_waiter() {
    let now = Instant::now();
    let first = plugin("worker-a");
    let second = plugin("worker-b");
    let mut router = RequestRouter::new(RouterLimits::default());
    router
        .connect(first.clone(), generation(4))
        .expect("stream must connect");
    router
        .connect(second.clone(), generation(9))
        .expect("stream must connect");
    router
        .admit(now, request(now, 1, first.clone(), generation(4)))
        .expect("request must be admitted");

    assert_eq!(
        router.respond(
            now,
            &second,
            generation(9),
            RequestId::new(1).expect("non-zero"),
            vec![]
        ),
        Err(ResponseError::WrongPlugin)
    );
    assert_eq!(
        router.respond(
            now,
            &first,
            generation(5),
            RequestId::new(1).expect("non-zero"),
            vec![]
        ),
        Err(ResponseError::WrongGeneration)
    );
    assert_eq!(router.pending_len(), 1);

    let resolution = router
        .respond(
            now,
            &first,
            generation(4),
            RequestId::new(1).expect("non-zero"),
            b"ok".to_vec(),
        )
        .expect("exact stream response must resolve");
    assert_eq!(resolution.outcome, RouteOutcome::Response(b"ok".to_vec()));
    assert_eq!(router.pending_len(), 0);
    assert_eq!(
        router.respond(
            now,
            &first,
            generation(4),
            RequestId::new(1).expect("non-zero"),
            vec![]
        ),
        Err(ResponseError::DuplicateResponse)
    );
}

#[test]
fn response_processed_after_deadline_resolves_as_timeout() {
    let now = Instant::now();
    let plugin = plugin("worker-a");
    let mut router = RequestRouter::new(RouterLimits::default());
    router
        .connect(plugin.clone(), generation(1))
        .expect("stream must connect");
    router
        .admit(now, request(now, 1, plugin.clone(), generation(1)))
        .expect("request must be admitted");

    let resolution = router
        .respond(
            now + Duration::from_secs(5),
            &plugin,
            generation(1),
            RequestId::new(1).expect("constant is non-zero"),
            b"too-late".to_vec(),
        )
        .expect("late response must produce the terminal timeout");
    assert_eq!(resolution.outcome, RouteOutcome::Timeout);
    assert_eq!(router.pending_len(), 0);
}

#[test]
fn disconnect_is_exact_and_replacement_fences_old_generation() {
    let now = Instant::now();
    let first = plugin("worker-a");
    let second = plugin("worker-b");
    let mut router = RequestRouter::new(RouterLimits::default());
    router
        .connect(first.clone(), generation(1))
        .expect("stream must connect");
    router
        .connect(second.clone(), generation(1))
        .expect("stream must connect");
    router
        .admit(now, request(now, 1, first.clone(), generation(1)))
        .expect("request must be admitted");
    router
        .admit(now, request(now, 2, second.clone(), generation(1)))
        .expect("request must be admitted");

    let disconnected = router.disconnect(&first, generation(1));
    assert_eq!(disconnected.len(), 1);
    assert_eq!(disconnected[0].outcome, RouteOutcome::Disconnected);
    assert_eq!(router.pending_len(), 1);

    let replaced = router
        .connect(second.clone(), generation(2))
        .expect("new generation must replace old stream");
    assert_eq!(replaced.len(), 1);
    assert_eq!(replaced[0].outcome, RouteOutcome::StaleGeneration);
    assert_eq!(router.pending_len(), 0);
}

#[test]
fn queue_and_in_flight_limits_are_independent_and_bounded() {
    let now = Instant::now();
    let first = plugin("worker-a");
    let second = plugin("worker-b");
    let mut router = RequestRouter::new(limits(3, 2, 1));
    router
        .connect(first.clone(), generation(1))
        .expect("stream must connect");
    router
        .connect(second.clone(), generation(1))
        .expect("stream must connect");

    router
        .admit(now, request(now, 1, first.clone(), generation(1)))
        .expect("first request must fit");
    assert_eq!(
        router.admit(now, request(now, 2, first.clone(), generation(1))),
        Err(AdmissionError::WriterOverloaded)
    );
    router
        .admit(now, request(now, 2, second.clone(), generation(1)))
        .expect("another plugin has an independent writer queue");
    assert!(router.next_write(&first).is_some());
    router
        .admit(now, request(now, 3, first.clone(), generation(1)))
        .expect("drained writer has capacity");
    assert!(matches!(
        router.admit(now, request(now, 4, first, generation(1))),
        Err(AdmissionError::GlobalOverloaded | AdmissionError::PluginOverloaded)
    ));
}

#[test]
fn delivered_cancellation_uses_prioritized_control_queue() {
    let now = Instant::now();
    let plugin = plugin("worker-a");
    let mut router = RequestRouter::new(RouterLimits::default());
    router
        .connect(plugin.clone(), generation(1))
        .expect("stream must connect");
    router
        .admit(now, request(now, 1, plugin.clone(), generation(1)))
        .expect("request must be admitted");
    assert!(matches!(
        router.next_write(&plugin),
        Some(OutboundMessage::Request { .. })
    ));
    assert_eq!(
        router.cancel(RequestId::new(1).expect("non-zero")),
        Some(faultkeep_agent::routing::Resolution {
            id: RequestId::new(1).expect("non-zero"),
            outcome: RouteOutcome::Cancelled,
        })
    );
    assert_eq!(
        router.next_write(&plugin),
        Some(OutboundMessage::Cancel {
            id: RequestId::new(1).expect("non-zero")
        })
    );
    assert_eq!(router.pending_len(), 0);
}
