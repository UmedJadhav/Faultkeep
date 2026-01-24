//! Real-kernel completion ring conformance.

#![cfg(target_os = "linux")]

use std::fs::File;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use faultkeep_io_uring::{
    CompletionResult, KernelReleaseRange, RingConfig, RingDriver, Submission, SubmitErrorKind,
    probe,
};

fn driver(entries: u32, maximum_operations: usize) -> Option<RingDriver> {
    RingDriver::new(RingConfig {
        entries,
        maximum_operations,
    })
    .ok()
}

#[test]
fn real_probe_reports_setup_truthfully() {
    let report = probe(
        2,
        KernelReleaseRange {
            minimum: (1, 0),
            maximum: (u32::MAX, u32::MAX),
        },
    );
    if report.is_supported() {
        assert!(report.ring_available);
        assert!(report.missing_opcodes.is_empty());
        assert!(report.missing_features.is_empty());
    } else {
        assert!(
            !report.ring_available
                || !report.missing_opcodes.is_empty()
                || !report.missing_features.is_empty()
                || report.failure.is_some()
        );
    }
}

#[test]
fn tiny_ring_enforces_operation_backpressure_and_completes_nop() {
    let Some(mut driver) = driver(2, 1) else {
        return;
    };
    let id = driver.submit(Submission::Nop).unwrap();
    let rejected = driver.submit(Submission::Nop).unwrap_err();
    assert_eq!(rejected.kind(), SubmitErrorKind::Full);
    assert!(matches!(rejected.into_submission(), Submission::Nop));
    driver.wait().unwrap();
    driver.drain_completions();
    let completion = driver.pop_completion().unwrap();
    assert_eq!(completion.id, id);
    assert_eq!(completion.result, CompletionResult::Completed(0));
}

#[test]
fn owned_read_and_write_buffers_survive_until_terminal_cqe() {
    let Some(mut driver) = driver(4, 2) else {
        return;
    };
    let path = std::env::temp_dir().join(format!("faultkeep-ring-{}", std::process::id()));
    std::fs::write(&path, b"abcdef").unwrap();
    let write_fd = OwnedFd::from(File::options().write(true).open(&path).unwrap());
    let write = driver
        .submit(Submission::Write {
            descriptor: write_fd,
            buffer: b"XYZ".to_vec(),
            offset: 1,
        })
        .unwrap();
    driver.wait().unwrap();
    driver.drain_completions();
    let completion = driver.pop_completion().unwrap();
    assert_eq!(completion.id, write);
    assert_eq!(completion.result, CompletionResult::Completed(3));

    let read_fd = OwnedFd::from(File::open(&path).unwrap());
    let read = driver
        .submit(Submission::Read {
            descriptor: read_fd,
            buffer: vec![0; 6],
            offset: 0,
        })
        .unwrap();
    driver.wait().unwrap();
    driver.drain_completions();
    let completion = driver.pop_completion().unwrap();
    assert_eq!(completion.id, read);
    assert_eq!(completion.result, CompletionResult::Completed(6));
    let Some(Submission::Read { buffer, .. }) = completion.submission else {
        panic!("read completion must return its owned buffer");
    };
    assert_eq!(&buffer, b"aXYZef");
    std::fs::remove_file(path).unwrap();
}

#[test]
fn timeout_cancellation_waits_for_target_terminal_cqe() {
    let Some(mut driver) = driver(4, 1) else {
        return;
    };
    let id = driver
        .submit(Submission::Timeout {
            duration: Duration::from_secs(30),
        })
        .unwrap();
    driver.flush().unwrap();
    driver.cancel(id).unwrap();
    while driver.active() != 0 {
        driver.wait().unwrap();
        driver.drain_completions();
    }
    let completion = driver.pop_completion().unwrap();
    assert_eq!(completion.id, id);
    assert_eq!(completion.result, CompletionResult::Cancelled);
}

#[test]
fn shutdown_drains_submitted_timeout() {
    let Some(mut driver) = driver(4, 1) else {
        return;
    };
    driver
        .submit(Submission::Timeout {
            duration: Duration::from_secs(30),
        })
        .unwrap();
    let report = driver.shutdown(Instant::now() + Duration::from_secs(2));
    assert!(report.drained, "unfinished: {:?}", report.unfinished);
}
