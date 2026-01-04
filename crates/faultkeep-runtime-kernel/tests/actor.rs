//! Behavioral tests for the bounded synchronous actor.

use faultkeep_runtime_kernel::actor::{
    ActorConfigError, ActorExit, ActorId, ActorSendError, Handler, MailboxConfig, StopMode,
    spawn_actor,
};
use std::{
    convert::Infallible,
    error::Error,
    io,
    sync::{Arc, Barrier, Mutex},
};

#[test]
fn actor_configuration_rejects_missing_identity_or_control_capacity() {
    assert_eq!(ActorId::new(0), Err(ActorConfigError::ZeroActorId));
    assert_eq!(ActorId::new(7).unwrap().get(), 7);
    assert_eq!(
        MailboxConfig::new(1, 0),
        Err(ActorConfigError::ZeroControlCapacity)
    );
    assert_eq!(MailboxConfig::new(0, 1).unwrap().user_capacity, 0);
}

#[test]
fn admission_errors_return_owned_messages() {
    assert_eq!(
        ActorSendError::Full(String::from("full")).into_inner(),
        "full"
    );
    assert_eq!(
        ActorSendError::Closed(String::from("closed")).into_inner(),
        "closed"
    );
    assert_eq!(
        ActorSendError::Expired(String::from("expired")).into_inner(),
        "expired"
    );
}

struct BlockingHandler {
    entered: Arc<Barrier>,
    release: Arc<Barrier>,
    values: Arc<Mutex<Vec<u64>>>,
}

impl Handler<u64> for BlockingHandler {
    type Error = Infallible;

    fn handle(&mut self, message: u64) -> Result<(), Self::Error> {
        if message == 1 {
            self.entered.wait();
            self.release.wait();
        }
        if let Ok(mut values) = self.values.lock() {
            values.push(message);
        }
        Ok(())
    }
}

#[test]
fn full_mailbox_and_control_reservation_are_observable() -> Result<(), Box<dyn Error>> {
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let values = Arc::new(Mutex::new(Vec::new()));
    let (actor, join) = spawn_actor(
        ActorId::new(2)?,
        MailboxConfig::new(1, 1)?,
        BlockingHandler {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            values: Arc::clone(&values),
        },
    )?;
    actor.try_send(1)?;
    entered.wait();
    actor.try_send(2)?;
    assert!(matches!(actor.try_send(3), Err(ActorSendError::Full(3))));
    actor.try_stop(StopMode::Discard)?;
    release.wait();
    assert!(matches!(
        join.join()?,
        ActorExit::Stopped(StopMode::Discard)
    ));
    assert_eq!(
        *values.lock().map_err(|_| io::Error::other("poisoned"))?,
        vec![1]
    );
    Ok(())
}
