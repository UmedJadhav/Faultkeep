//! Protocol and delivery-semantics tests for typed actors.

use faultkeep_runtime_kernel::actor::ActorId;
use faultkeep_runtime_kernel::async_actor::{AsyncActorConfig, Incarnation};
use faultkeep_runtime_kernel::executor::{Executor, ExecutorConfig};
use faultkeep_runtime_kernel::messaging::{
    ActorAddress, AskWaitError, BroadcastGroup, DeadLetterReason, DynamicEnvelope, Envelope,
    EnvelopeKind, MessageId, MessagingActor, MessagingContext, RespondError, TellError,
    TraceContext, spawn_messaging_actor,
};
use std::convert::Infallible;
use std::future::{Future, pending};
use std::pin::Pin;
use std::sync::mpsc;
use std::time::{Duration, Instant};

type ActorFuture = Pin<Box<dyn Future<Output = Result<(), Infallible>> + Send>>;

struct Responder {
    duplicate_result: mpsc::SyncSender<bool>,
    response: &'static str,
}
impl MessagingActor for Responder {
    type Message = u64;
    type Error = Infallible;
    type Run = ActorFuture;
    fn run(self, mut context: MessagingContext<u64>) -> Self::Run {
        Box::pin(async move {
            if let Some(envelope) = context.recv().await
                && let EnvelopeKind::Ask(correlation) = envelope.kind
            {
                context
                    .respond(correlation, self.response.to_owned())
                    .unwrap();
                let duplicate = matches!(
                    context.respond(correlation, "second".to_owned()),
                    Err(RespondError::NotPending)
                );
                self.duplicate_result.send(duplicate).ok();
            }
            Ok(())
        })
    }
}

#[test]
fn response_can_arrive_before_waiter_and_duplicate_is_rejected() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 2 }).unwrap();
    let (duplicate_tx, duplicate_rx) = mpsc::sync_channel(1);
    let (actor_ref, join) = spawn_messaging_actor(
        &executor,
        ActorId::new(1).unwrap(),
        Incarnation::new(1).unwrap(),
        AsyncActorConfig::new(4).unwrap(),
        move || Responder {
            duplicate_result: duplicate_tx.clone(),
            response: "first",
        },
    )
    .unwrap();
    let response = actor_ref
        .ask::<String>(7, Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert!(duplicate_rx.recv_timeout(Duration::from_secs(1)).unwrap());
    assert_eq!(response.wait().unwrap(), "first");
    join.join().unwrap();
}

struct WrongType;
impl MessagingActor for WrongType {
    type Message = ();
    type Error = Infallible;
    type Run = ActorFuture;
    fn run(self, mut context: MessagingContext<()>) -> Self::Run {
        Box::pin(async move {
            if let Some(envelope) = context.recv().await
                && let EnvelopeKind::Ask(correlation) = envelope.kind
            {
                context
                    .respond(correlation, "not a number".to_owned())
                    .unwrap();
            }
            Ok(())
        })
    }
}

#[test]
fn response_type_mismatch_is_explicit() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 1 }).unwrap();
    let (actor_ref, join) = spawn_messaging_actor(
        &executor,
        ActorId::new(1).unwrap(),
        Incarnation::new(1).unwrap(),
        AsyncActorConfig::new(2).unwrap(),
        || WrongType,
    )
    .unwrap();
    let response = actor_ref
        .ask::<u64>((), Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert_eq!(response.wait().unwrap_err(), AskWaitError::TypeMismatch);
    join.join().unwrap();
}

struct Delayed {
    release: mpsc::Receiver<()>,
    result: mpsc::SyncSender<bool>,
}
impl MessagingActor for Delayed {
    type Message = ();
    type Error = Infallible;
    type Run = ActorFuture;
    fn run(self, mut context: MessagingContext<()>) -> Self::Run {
        Box::pin(async move {
            if let Some(envelope) = context.recv().await
                && let EnvelopeKind::Ask(correlation) = envelope.kind
            {
                self.release.recv().ok();
                self.result
                    .send(matches!(
                        context.respond(correlation, 1_u64),
                        Err(RespondError::NotPending | RespondError::Expired)
                    ))
                    .ok();
            }
            Ok(())
        })
    }
}

#[test]
fn timeout_removes_pending_request_and_late_response_fails() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 1 }).unwrap();
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let mut release = Some(release_rx);
    let (actor_ref, join) = spawn_messaging_actor(
        &executor,
        ActorId::new(1).unwrap(),
        Incarnation::new(1).unwrap(),
        AsyncActorConfig::new(2).unwrap(),
        move || Delayed {
            release: release.take().unwrap(),
            result: result_tx.clone(),
        },
    )
    .unwrap();
    let response = actor_ref
        .ask::<u64>((), Instant::now() + Duration::from_millis(10))
        .unwrap();
    assert_eq!(response.wait().unwrap_err(), AskWaitError::Timeout);
    release_tx.send(()).unwrap();
    assert!(result_rx.recv_timeout(Duration::from_secs(1)).unwrap());
    join.join().unwrap();
}

struct ExpiryProbe {
    release: mpsc::Receiver<()>,
    result: mpsc::SyncSender<bool>,
}
impl MessagingActor for ExpiryProbe {
    type Message = ();
    type Error = Infallible;
    type Run = ActorFuture;
    fn run(self, mut context: MessagingContext<()>) -> Self::Run {
        Box::pin(async move {
            self.release.recv().ok();
            self.result
                .send(matches!(
                    context.try_recv(),
                    Err(faultkeep_runtime_kernel::async_actor::TryReceiveError::Empty)
                ))
                .ok();
            Ok(())
        })
    }
}

#[test]
fn deadline_is_checked_again_before_dequeue() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 1 }).unwrap();
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let mut release = Some(release_rx);
    let (actor_ref, join) = spawn_messaging_actor(
        &executor,
        ActorId::new(1).unwrap(),
        Incarnation::new(1).unwrap(),
        AsyncActorConfig::new(2).unwrap(),
        move || ExpiryProbe {
            release: release.take().unwrap(),
            result: result_tx.clone(),
        },
    )
    .unwrap();
    let envelope = Envelope {
        message_id: MessageId::new(7).unwrap(),
        sender: None,
        target: actor_ref.address(),
        deadline: Some(Instant::now() + Duration::from_millis(10)),
        payload: (),
        trace: TraceContext::default(),
        kind: EnvelopeKind::Tell,
    };
    actor_ref.tell_envelope(envelope).unwrap();
    let (_hold_tx, hold_rx) = mpsc::sync_channel::<()>(1);
    assert!(hold_rx.recv_timeout(Duration::from_millis(20)).is_err());
    release_tx.send(()).unwrap();
    assert!(result_rx.recv_timeout(Duration::from_secs(1)).unwrap());
    assert_eq!(
        actor_ref.dead_letters().snapshot()[0].reason,
        DeadLetterReason::ExpiredBeforeDequeue
    );
    join.join().unwrap();
}

struct FinishImmediately;
impl MessagingActor for FinishImmediately {
    type Message = ();
    type Error = Infallible;
    type Run = ActorFuture;
    fn run(self, _context: MessagingContext<()>) -> Self::Run {
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn actor_completion_drops_pending_responders() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 2 }).unwrap();
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let blocker = executor
        .spawn(async move {
            release_rx.recv().ok();
        })
        .unwrap();
    let (actor_ref, join) = spawn_messaging_actor(
        &executor,
        ActorId::new(1).unwrap(),
        Incarnation::new(1).unwrap(),
        AsyncActorConfig::new(2).unwrap(),
        || FinishImmediately,
    )
    .unwrap();
    let response = actor_ref
        .ask::<u64>((), Instant::now() + Duration::from_secs(1))
        .unwrap();
    release_tx.send(()).unwrap();
    blocker.join().unwrap();
    join.join().unwrap();
    assert_eq!(response.wait().unwrap_err(), AskWaitError::ResponderDropped);
}

struct Idle;
impl MessagingActor for Idle {
    type Message = u8;
    type Error = Infallible;
    type Run = ActorFuture;
    fn run(self, _context: MessagingContext<u8>) -> Self::Run {
        Box::pin(async move {
            pending::<()>().await;
            Ok(())
        })
    }
}

#[test]
fn stale_incarnation_and_lagging_broadcast_are_reported() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 2 }).unwrap();
    let (first, first_join) = spawn_messaging_actor(
        &executor,
        ActorId::new(1).unwrap(),
        Incarnation::new(2).unwrap(),
        AsyncActorConfig::new(1).unwrap(),
        || Idle,
    )
    .unwrap();
    let (second, second_join) = spawn_messaging_actor(
        &executor,
        ActorId::new(2).unwrap(),
        Incarnation::new(1).unwrap(),
        AsyncActorConfig::new(1).unwrap(),
        || Idle,
    )
    .unwrap();
    let stale = Envelope {
        message_id: MessageId::new(99).unwrap(),
        sender: None,
        target: ActorAddress {
            id: ActorId::new(1).unwrap(),
            incarnation: Incarnation::new(1).unwrap(),
        },
        deadline: None,
        payload: 3,
        trace: TraceContext::default(),
        kind: EnvelopeKind::Tell,
    };
    assert!(matches!(
        first.tell_envelope(stale),
        Err(TellError::StaleIncarnation(3))
    ));
    assert_eq!(
        first.dead_letters().snapshot()[0].reason,
        DeadLetterReason::StaleIncarnation
    );
    first.tell(1).unwrap();
    let report = BroadcastGroup::new(vec![first.clone(), second.clone()]).broadcast(2);
    assert_eq!(report.enqueued, 1);
    assert_eq!(report.lagging, 1);
    first_join.cancel();
    second_join.cancel();
}

#[test]
fn dynamic_envelope_downcast_failure_preserves_envelope() {
    let envelope = DynamicEnvelope::new("payload".to_owned());
    let envelope = envelope.downcast::<u64>().err().unwrap();
    let Ok(payload) = envelope.downcast::<String>() else {
        panic!("string payload should survive a failed downcast");
    };
    assert_eq!(payload, "payload");
}
