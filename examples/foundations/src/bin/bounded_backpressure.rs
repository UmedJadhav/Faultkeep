//! Demonstrates visible producer backpressure with a bounded channel.

use std::{
    io,
    sync::{Arc, Barrier, mpsc},
    thread,
    time::{Duration, Instant},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (sender, receiver) = mpsc::sync_channel::<u8>(1);
    let second_send_started = Arc::new(Barrier::new(2));
    let producer_barrier = Arc::clone(&second_send_started);

    let producer = thread::spawn(move || -> Result<Duration, mpsc::SendError<u8>> {
        sender.send(1)?;
        producer_barrier.wait();

        let blocked_at = Instant::now();
        sender.send(2)?;
        Ok(blocked_at.elapsed())
    });

    second_send_started.wait();
    thread::sleep(Duration::from_millis(200));

    let first = receiver.recv()?;
    let blocked_for = producer
        .join()
        .map_err(|_| io::Error::other("producer thread panicked"))??;
    let second = receiver.recv()?;

    println!(
        "capacity=1 received=[{first}, {second}] second_send_blocked_ms={}",
        blocked_for.as_millis()
    );
    Ok(())
}
