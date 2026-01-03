//! Behavioral tests for deterministic test support.

use faultkeep_testkit::sequence::SequenceAllocator;
use std::{collections::BTreeSet, error::Error, io, sync::Arc, thread};

#[test]
fn concurrent_sequences_are_unique_and_monotonic() -> Result<(), Box<dyn Error>> {
    let allocator = Arc::new(SequenceAllocator::new());
    let mut workers = Vec::new();
    for _ in 0..8 {
        let allocator = Arc::clone(&allocator);
        workers.push(thread::spawn(move || {
            (0..1_000)
                .map(|_| allocator.allocate().map(|sequence| sequence.get()))
                .collect::<Result<Vec<_>, _>>()
        }));
    }

    let mut sequences = BTreeSet::new();
    for worker in workers {
        let allocated = worker
            .join()
            .map_err(|_| io::Error::other("sequence worker panicked"))??;
        sequences.extend(allocated);
    }

    assert_eq!(sequences.len(), 8_000);
    assert_eq!(sequences.first().copied(), Some(1));
    assert_eq!(sequences.last().copied(), Some(8_000));
    Ok(())
}
