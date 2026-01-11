//! Protocol and delivery-semantics tests for typed actors.

use faultkeep_runtime_kernel::actor::ActorId;
use faultkeep_runtime_kernel::async_actor::{AsyncActorConfig, Incarnation};
use faultkeep_runtime_kernel::executor::{Executor, ExecutorConfig};
use faultkeep_runtime_kernel::messaging::{
    EnvelopeKind, MessagingActor, MessagingContext, RespondError, spawn_messaging_actor,
};
use std::convert::Infallible;
use std::future::Future;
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
