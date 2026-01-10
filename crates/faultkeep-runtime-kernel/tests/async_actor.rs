//! Behavioral tests for asynchronous typed actors.

use faultkeep_runtime_kernel::actor::ActorId;
use faultkeep_runtime_kernel::async_actor::{
    Actor, ActorContext, AsyncActorConfig, AsyncActorExit, AsyncSendError, Incarnation,
    spawn_async_actor,
};
use faultkeep_runtime_kernel::executor::{Executor, ExecutorConfig};
use std::convert::Infallible;
use std::future::{Future, pending};
use std::pin::Pin;
use std::sync::mpsc;

type ActorFuture<E = Infallible> = Pin<Box<dyn Future<Output = Result<(), E>> + Send>>;

struct Collector {
    output: mpsc::SyncSender<u64>,
}
impl Actor for Collector {
    type Message = u64;
    type Error = Infallible;
    type Run = ActorFuture;
    fn run(self, mut context: ActorContext<u64>) -> Self::Run {
        Box::pin(async move {
            while let Some(value) = context.recv().await {
                self.output.send(value).ok();
            }
            Ok(())
        })
    }
}

#[test]
fn data_flood_cannot_block_control() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 2 }).unwrap();
    let (tx, _rx) = mpsc::sync_channel(1);
    let (actor_ref, join) = spawn_async_actor(
        &executor,
        ActorId::new(1).unwrap(),
        Incarnation::new(1).unwrap(),
        AsyncActorConfig::new(2).unwrap(),
        move || Collector { output: tx.clone() },
    )
    .unwrap();
    assert!(actor_ref.try_send(1).is_ok());
    assert!(actor_ref.try_send(2).is_ok());
    assert!(matches!(
        actor_ref.try_send(3),
        Err(AsyncSendError::Full(3))
    ));
    actor_ref.stop().unwrap();
    assert!(matches!(join.join().unwrap(), AsyncActorExit::Cancelled(_)));
}

struct WaitForever;
impl Actor for WaitForever {
    type Message = ();
    type Error = Infallible;
    type Run = ActorFuture;
    fn run(self, _context: ActorContext<()>) -> Self::Run {
        Box::pin(async move {
            pending::<()>().await;
            Ok(())
        })
    }
}

#[test]
fn cancellation_interrupts_non_mailbox_await() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 1 }).unwrap();
    let (actor_ref, join) = spawn_async_actor(
        &executor,
        ActorId::new(1).unwrap(),
        Incarnation::new(1).unwrap(),
        AsyncActorConfig::new(1).unwrap(),
        || WaitForever,
    )
    .unwrap();
    actor_ref.stop().unwrap();
    assert!(matches!(join.join().unwrap(), AsyncActorExit::Cancelled(_)));
}

struct Complete;
impl Actor for Complete {
    type Message = u8;
    type Error = Infallible;
    type Run = ActorFuture;
    fn run(self, _context: ActorContext<u8>) -> Self::Run {
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn actor_completion_closes_all_senders() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 2 }).unwrap();
    let (actor_ref, join) = spawn_async_actor(
        &executor,
        ActorId::new(1).unwrap(),
        Incarnation::new(1).unwrap(),
        AsyncActorConfig::new(1).unwrap(),
        || Complete,
    )
    .unwrap();
    assert!(matches!(join.join().unwrap(), AsyncActorExit::Completed));
    assert!(matches!(
        actor_ref.try_send(7),
        Err(AsyncSendError::Closed(7))
    ));
}

// Course boundary test; frozen integration tests replace this scaffolding.
#[test]
fn spawn_rechecks_public_config_and_preserves_application_failure() {
    use faultkeep_runtime_kernel::async_actor::{AsyncActorConfigError, AsyncActorSpawnError};
    let executor = Executor::new(ExecutorConfig { max_tasks: 1 }).unwrap();
    assert!(matches!(
        spawn_async_actor(
            &executor,
            ActorId::new(1).unwrap(),
            Incarnation::new(1).unwrap(),
            AsyncActorConfig {
                mailbox_capacity: 0
            },
            || Complete,
        ),
        Err(AsyncActorSpawnError::InvalidConfig(
            AsyncActorConfigError::ZeroMailboxCapacity
        ))
    ));
    struct Fail;
    impl Actor for Fail {
        type Message = ();
        type Error = std::io::Error;
        type Run = ActorFuture<Self::Error>;
        fn run(self, _: ActorContext<()>) -> Self::Run {
            Box::pin(async { Err(std::io::Error::other("application failure")) })
        }
    }
    let (sender, join) = spawn_async_actor(
        &executor,
        ActorId::new(1).unwrap(),
        Incarnation::new(1).unwrap(),
        AsyncActorConfig::new(1).unwrap(),
        || Fail,
    )
    .unwrap();
    assert!(matches!(
        join.join().unwrap(),
        AsyncActorExit::Failed(error) if error.to_string() == "application failure"
    ));
    assert!(matches!(
        sender.try_send(()),
        Err(AsyncSendError::Closed(()))
    ));
}
