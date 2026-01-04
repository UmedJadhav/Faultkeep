//! Serializes deposits and withdrawals through a bounded actor mailbox.

use faultkeep_runtime_kernel::actor::{ActorId, Handler, MailboxConfig, StopMode, spawn_actor};
use std::{
    error::Error,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Debug)]
enum Transaction {
    Deposit(u64),
    Withdraw(u64),
}

#[derive(Debug)]
struct InsufficientFunds;

impl fmt::Display for InsufficientFunds {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("insufficient funds")
    }
}

impl Error for InsufficientFunds {}

struct Account(Arc<Mutex<u64>>);

impl Handler<Transaction> for Account {
    type Error = InsufficientFunds;

    fn handle(&mut self, transaction: Transaction) -> Result<(), Self::Error> {
        let Ok(mut balance) = self.0.lock() else {
            return Err(InsufficientFunds);
        };
        match transaction {
            Transaction::Deposit(amount) => *balance = balance.saturating_add(amount),
            Transaction::Withdraw(amount) if *balance >= amount => *balance -= amount,
            Transaction::Withdraw(_) => return Err(InsufficientFunds),
        }
        Ok(())
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let balance = Arc::new(Mutex::new(100));
    let (actor, join) = spawn_actor(
        ActorId::new(2)?,
        MailboxConfig::new(8, 1)?,
        Account(Arc::clone(&balance)),
    )?;
    let deadline = || Instant::now() + Duration::from_secs(1);
    actor.send_deadline(Transaction::Deposit(50), deadline())?;
    actor.send_deadline(Transaction::Withdraw(80), deadline())?;
    actor.try_stop(StopMode::Drain)?;
    let _ = join.join()?;
    let total = balance
        .lock()
        .map_err(|_| std::io::Error::other("account state was poisoned"))?;
    println!("balance={total}");
    Ok(())
}
