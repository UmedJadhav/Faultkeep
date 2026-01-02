//! Moves a non-copy value into a worker thread.

use std::{io, thread};

#[derive(Debug)]
struct WorkBatch {
    name: String,
    values: Vec<u64>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let batch = WorkBatch {
        name: String::from("primary"),
        values: vec![2, 3, 5, 7, 11],
    };

    let worker = thread::spawn(move || {
        let sum = batch.values.iter().sum::<u64>();
        (batch.name, sum)
    });

    let (name, sum) = worker
        .join()
        .map_err(|_| io::Error::other("ownership worker panicked"))?;
    println!("batch={name} sum={sum}");
    Ok(())
}
