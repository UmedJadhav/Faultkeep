//! Behavioral tests for deterministic test support.

use faultkeep_testkit::{
    clock::{Clock, Deadline, ManualClock},
    eventually::wait_for,
    filesystem::TempLayout,
    journal::{EventJournal, EventKind, JournalNotice, OverflowPolicy},
    process::{ChildAction, ScriptedChild},
    sequence::SequenceAllocator,
    trace::{Redacted, TraceCapture},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    io::{self, Write},
    num::NonZeroUsize,
    sync::Arc,
    thread,
    time::{Duration, Instant, SystemTime},
};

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

#[test]
fn concurrent_event_producers_receive_unique_sequences() -> Result<(), Box<dyn Error>> {
    let clock = Arc::new(ManualClock::new(Instant::now(), SystemTime::UNIX_EPOCH));
    let capacity =
        NonZeroUsize::new(8_000).ok_or_else(|| io::Error::other("invalid journal capacity"))?;
    let journal = Arc::new(EventJournal::new(
        capacity,
        OverflowPolicy::DropNewest,
        clock,
    ));
    let mut workers = Vec::new();
    for _ in 0..8 {
        let journal = Arc::clone(&journal);
        workers.push(thread::spawn(move || {
            (0..1_000)
                .map(|_| {
                    let notice = journal.record(EventKind::new("concurrent")?, BTreeMap::new())?;
                    match notice {
                        JournalNotice::Recorded(record) => Ok(record.sequence.get()),
                        _ => Err(io::Error::other("event was not retained").into()),
                    }
                })
                .collect::<Result<Vec<_>, Box<dyn Error + Send + Sync>>>()
        }));
    }

    let mut sequences = BTreeSet::new();
    for worker in workers {
        let allocated = worker
            .join()
            .map_err(|_| io::Error::other("journal producer panicked"))?
            .map_err(|error| io::Error::other(error.to_string()))?;
        sequences.extend(allocated);
    }
    assert_eq!(sequences.len(), 8_000);
    assert_eq!(journal.stats()?.retained, 8_000);
    Ok(())
}

#[test]
fn wall_clock_changes_do_not_change_deadlines() -> Result<(), Box<dyn Error>> {
    let monotonic = Instant::now();
    let clock = ManualClock::new(monotonic, SystemTime::UNIX_EPOCH);
    let deadline = Deadline::after(&clock, Duration::from_secs(10))?;

    clock.set_wall_time(SystemTime::UNIX_EPOCH + Duration::from_secs(86_400))?;
    assert!(!deadline.is_elapsed(&clock));
    assert_eq!(clock.now(), monotonic);

    clock.advance(Duration::from_secs(10))?;
    assert!(deadline.is_elapsed(&clock));
    Ok(())
}

#[test]
fn bounded_journal_reports_drop_and_coalesce() -> Result<(), Box<dyn Error>> {
    let clock = Arc::new(ManualClock::new(Instant::now(), SystemTime::UNIX_EPOCH));
    let capacity = NonZeroUsize::new(1).ok_or_else(|| io::Error::other("invalid capacity"))?;
    let dropping = EventJournal::new(capacity, OverflowPolicy::DropNewest, Arc::clone(&clock));
    dropping.record(EventKind::new("ready")?, BTreeMap::new())?;
    assert_eq!(
        dropping.record(EventKind::new("busy")?, BTreeMap::new())?,
        JournalNotice::Dropped { total: 1 }
    );

    let coalescing = EventJournal::new(
        capacity,
        OverflowPolicy::CoalesceSameKind,
        Arc::clone(&clock),
    );
    let first = coalescing.record(EventKind::new("progress")?, BTreeMap::new())?;
    clock.advance(Duration::from_secs(1))?;
    let second = coalescing.record(EventKind::new("progress")?, BTreeMap::new())?;

    let first_sequence = match first {
        JournalNotice::Recorded(record) => record.sequence,
        _ => return Err(io::Error::other("first event was not recorded").into()),
    };
    let replacement = match second {
        JournalNotice::Coalesced { record, total: 1 } => record,
        _ => return Err(io::Error::other("second event was not coalesced").into()),
    };
    assert!(replacement.sequence > first_sequence);
    assert_eq!(coalescing.stats()?.coalesced, 1);
    assert_eq!(coalescing.snapshot()?.len(), 1);
    Ok(())
}

#[test]
fn eventual_wait_reacts_to_journal_notification() -> Result<(), Box<dyn Error>> {
    let clock = Arc::new(ManualClock::new(Instant::now(), SystemTime::UNIX_EPOCH));
    let capacity = NonZeroUsize::new(2).ok_or_else(|| io::Error::other("invalid capacity"))?;
    let journal = Arc::new(EventJournal::new(
        capacity,
        OverflowPolicy::DropNewest,
        clock,
    ));
    let receiver = journal.subscribe()?;
    let producer = Arc::clone(&journal);
    let worker =
        thread::spawn(move || producer.record(EventKind::new("completed")?, BTreeMap::new()));

    let notice = wait_for(&receiver, Duration::from_secs(1), |notice| {
        matches!(
            notice,
            JournalNotice::Recorded(record) if record.kind.as_str() == "completed"
        )
    })?;
    assert!(matches!(notice, JournalNotice::Recorded(_)));
    worker
        .join()
        .map_err(|_| io::Error::other("journal worker panicked"))??;
    Ok(())
}

#[test]
fn secrets_and_configuration_are_redacted_from_traces() -> Result<(), Box<dyn Error>> {
    let capture = TraceCapture::new();
    let secret = Redacted::new("token-value");
    let configuration = Redacted::new("database-password");
    capture.with_default(|| {
        tracing::info!(secret = %secret, configuration = ?configuration, visible = "ready");
    });

    let rendered = format!("{:?}", capture.events()?);
    assert!(!rendered.contains(secret.expose()));
    assert!(!rendered.contains(configuration.expose()));
    assert!(rendered.contains("[REDACTED]"));
    assert!(rendered.contains("ready"));
    Ok(())
}

#[test]
fn temporary_layout_is_created_and_removed() -> Result<(), Box<dyn Error>> {
    let root;
    {
        let layout = TempLayout::new("cleanup")?;
        root = layout.root().to_path_buf();
        let file = layout.write("state/nested/value", b"durable")?;
        assert_eq!(std::fs::read(file)?, b"durable");
        assert!(layout.config().is_dir());
        assert!(layout.runtime().is_dir());
        assert!(layout.releases().is_dir());
        assert!(layout.write("../escape", b"rejected").is_err());
    }
    assert!(!root.exists());
    Ok(())
}

#[test]
fn scripted_child_controls_streams_and_exit() -> Result<(), Box<dyn Error>> {
    let mut child = ScriptedChild::new(env!("CARGO_BIN_EXE_faultkeep_test_child"))
        .action(ChildAction::Stdout(String::from("started")))
        .action(ChildAction::ReadLine)
        .action(ChildAction::Stderr(String::from("diagnostic")))
        .action(ChildAction::Exit(7))
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("scripted child stdin was not piped"))?;
    writeln!(stdin, "continue")?;
    drop(stdin);

    let output = child.wait_with_output()?;
    assert_eq!(output.status.code(), Some(7));
    assert!(String::from_utf8(output.stdout)?.contains("stdin:continue"));
    assert!(String::from_utf8(output.stderr)?.contains("diagnostic"));
    Ok(())
}
