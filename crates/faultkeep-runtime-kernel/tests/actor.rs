//! Behavioral tests for the bounded synchronous actor.

use faultkeep_runtime_kernel::actor::{
    ActorExit, ActorId, ActorSendError, Handler, MailboxConfig, StopMode, spawn_actor,
};
use std::{
    collections::BTreeSet,
    convert::Infallible,
    error::Error,
    io,
    sync::{Arc, Barrier, Mutex},
    thread,
    time::{Duration, Instant},
};

struct RecordingHandler {
    values: Arc<Mutex<Vec<u64>>>,
}

impl Handler<u64> for RecordingHandler {
    type Error = Infallible;

    fn handle(&mut self, message: u64) -> Result<(), Self::Error> {
        if let Ok(mut values) = self.values.lock() {
            values.push(message);
        }
        Ok(())
    }
}

#[test]
fn zero_capacity_is_a_rendezvous() -> Result<(), Box<dyn Error>> {
    let values = Arc::new(Mutex::new(Vec::new()));
    let (actor, join) = spawn_actor(
        ActorId::new(1)?,
        MailboxConfig::new(0, 1)?,
        RecordingHandler {
            values: Arc::clone(&values),
        },
    )?;
    let deadline = Instant::now() + Duration::from_secs(1);
    actor.send_deadline(7, deadline)?;
    actor.try_stop(StopMode::Drain)?;
    assert!(matches!(join.join()?, ActorExit::Stopped(StopMode::Drain)));
    assert_eq!(
        *values.lock().map_err(|_| io::Error::other("poisoned"))?,
        vec![7]
    );
    Ok(())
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
    actor.send_deadline(1, Instant::now() + Duration::from_secs(1))?;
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

#[test]
fn deadline_and_receiver_drop_are_typed() -> Result<(), Box<dyn Error>> {
    let values = Arc::new(Mutex::new(Vec::new()));
    let (actor, join) = spawn_actor(
        ActorId::new(3)?,
        MailboxConfig::new(1, 1)?,
        RecordingHandler { values },
    )?;
    assert!(matches!(
        actor.send_deadline(1, Instant::now()),
        Err(ActorSendError::Expired(1))
    ));
    actor.try_stop(StopMode::Discard)?;
    let _ = join.join()?;
    assert!(matches!(actor.try_send(2), Err(ActorSendError::Closed(2))));
    Ok(())
}

#[test]
fn multiple_producers_are_handled_exactly_once() -> Result<(), Box<dyn Error>> {
    let values = Arc::new(Mutex::new(Vec::new()));
    let (actor, join) = spawn_actor(
        ActorId::new(4)?,
        MailboxConfig::new(32, 1)?,
        RecordingHandler {
            values: Arc::clone(&values),
        },
    )?;
    let mut producers = Vec::new();
    for producer in 0..4_u64 {
        let actor = actor.clone();
        producers.push(thread::spawn(move || {
            for offset in 0..100_u64 {
                actor
                    .send_deadline(
                        producer * 100 + offset,
                        Instant::now() + Duration::from_secs(5),
                    )
                    .map_err(|error| io::Error::other(error.to_string()))?;
            }
            Ok::<_, io::Error>(())
        }));
    }
    for producer in producers {
        producer
            .join()
            .map_err(|_| io::Error::other("producer panicked"))??;
    }
    actor.try_stop(StopMode::Drain)?;
    assert!(matches!(join.join()?, ActorExit::Stopped(StopMode::Drain)));

    let handled = values.lock().map_err(|_| io::Error::other("poisoned"))?;
    let unique = handled.iter().copied().collect::<BTreeSet<_>>();
    assert_eq!(handled.len(), 400);
    assert_eq!(unique.len(), 400);
    assert_eq!(actor.metrics().enqueued, 400);
    assert_eq!(actor.metrics().handled, 400);
    Ok(())
}

#[test]
fn drain_handles_messages_accepted_before_stop() -> Result<(), Box<dyn Error>> {
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let values = Arc::new(Mutex::new(Vec::new()));
    let (actor, join) = spawn_actor(
        ActorId::new(5)?,
        MailboxConfig::new(4, 1)?,
        BlockingHandler {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            values: Arc::clone(&values),
        },
    )?;
    actor.send_deadline(1, Instant::now() + Duration::from_secs(1))?;
    entered.wait();
    for message in 2..=4 {
        actor.try_send(message)?;
    }
    actor.try_stop(StopMode::Drain)?;
    assert!(matches!(actor.try_send(5), Err(ActorSendError::Closed(5))));
    release.wait();
    assert!(matches!(join.join()?, ActorExit::Stopped(StopMode::Drain)));
    assert_eq!(
        *values.lock().map_err(|_| io::Error::other("poisoned"))?,
        vec![1, 2, 3, 4]
    );
    Ok(())
}
