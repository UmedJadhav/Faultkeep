//! Runs a bounded synchronous counter actor.

use faultkeep_runtime_kernel::actor::{ActorId, Handler, MailboxConfig, StopMode, spawn_actor};
use std::{
    convert::Infallible,
    error::Error,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

struct Counter(Arc<Mutex<u64>>);

impl Handler<u64> for Counter {
    type Error = Infallible;

    fn handle(&mut self, message: u64) -> Result<(), Self::Error> {
        if let Ok(mut value) = self.0.lock() {
            *value = value.saturating_add(message);
        }
        Ok(())
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let value = Arc::new(Mutex::new(0));
    let (actor, join) = spawn_actor(
        ActorId::new(1)?,
        MailboxConfig::new(8, 1)?,
        Counter(Arc::clone(&value)),
    )?;
    for amount in [1, 2, 3, 4] {
        actor.send_deadline(amount, Instant::now() + Duration::from_secs(1))?;
    }
    actor.try_stop(StopMode::Drain)?;
    let _ = join.join()?;
    let total = value
        .lock()
        .map_err(|_| std::io::Error::other("counter state was poisoned"))?;
    println!("count={total}");
    Ok(())
}
