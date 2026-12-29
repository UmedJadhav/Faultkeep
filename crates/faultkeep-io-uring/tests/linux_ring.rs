//! Real-kernel completion ring conformance.

#![cfg(target_os = "linux")]

use std::fs::File;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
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

#[test]
fn accept_returns_one_owned_descriptor_that_closes_on_drop() {
    let Some(mut driver) = driver(4, 1) else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let id = driver
        .submit(Submission::Accept {
            descriptor: OwnedFd::from(listener),
            multishot: false,
        })
        .unwrap();
    driver.flush().unwrap();
    let mut client = TcpStream::connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    driver.wait().unwrap();
    driver.drain_completions();
    let completion = driver.pop_completion().unwrap();
    assert_eq!(completion.id, id);
    assert!(!completion.more);
    let accepted = completion.accepted_descriptor.unwrap();
    let accepted_raw = accepted.as_raw_fd();
    let accepted_fd_path = format!("/proc/self/fd/{accepted_raw}");
    let accepted_target = std::fs::read_link(&accepted_fd_path).unwrap();
    client.set_nonblocking(true).unwrap();
    assert_eq!(
        client.read(&mut [0_u8; 1]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    client.set_nonblocking(false).unwrap();
    drop(accepted);
    assert_ne!(
        std::fs::read_link(&accepted_fd_path).ok().as_ref(),
        Some(&accepted_target)
    );
    let mut eof = [0_u8; 1];
    assert_eq!(client.read(&mut eof).unwrap(), 0);
    drop(client);
}

#[test]
fn connect_retains_socket_and_address_until_terminal_cqe() {
    let Some(mut driver) = driver(4, 1) else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let socket = rustix::net::socket(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::STREAM,
        None,
    )
    .unwrap();
    let id = driver
        .submit(Submission::Connect {
            descriptor: socket,
            address,
        })
        .unwrap();
    driver.wait().unwrap();
    driver.drain_completions();
    let completion = driver.pop_completion().unwrap();
    assert_eq!(completion.id, id);
    assert_eq!(completion.result, CompletionResult::Completed(0));
    assert!(matches!(
        completion.submission,
        Some(Submission::Connect { .. })
    ));
    let _accepted = listener.accept().unwrap();
}

#[test]
fn multishot_accept_keeps_listener_until_terminal_cqe() {
    // maximum_operations is shared across the 1 active multishot accept and the 2 concurrently
    // queued nonterminal accept CQEs before pop_completion drains them.
    let Some(mut driver) = driver(8, 4) else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let id = driver
        .submit(Submission::Accept {
            descriptor: OwnedFd::from(listener),
            multishot: true,
        })
        .unwrap();
    driver.flush().unwrap();
    let clients = [
        TcpStream::connect(address).unwrap(),
        TcpStream::connect(address).unwrap(),
    ];
    let mut accepted = Vec::new();
    while accepted.len() < 2 {
        driver.wait().unwrap();
        driver.drain_completions();
        while let Some(completion) = driver.pop_completion() {
            assert_eq!(completion.id, id);
            assert!(completion.more);
            accepted.push(completion.accepted_descriptor.unwrap());
        }
    }
    assert_eq!(driver.active(), 1);
    driver.cancel(id).unwrap();
    while driver.active() != 0 {
        driver.wait().unwrap();
        driver.drain_completions();
    }
    let terminal = driver.pop_completion().unwrap();
    assert!(!terminal.more);
    assert_eq!(terminal.result, CompletionResult::Cancelled);
    drop(accepted);
    drop(clients);
}

#[test]
fn refused_connect_surfaces_negative_errno() {
    let Some(mut driver) = driver(4, 1) else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let socket = rustix::net::socket(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::STREAM,
        None,
    )
    .unwrap();
    driver
        .submit(Submission::Connect {
            descriptor: socket,
            address,
        })
        .unwrap();
    driver.wait().unwrap();
    driver.drain_completions();
    assert!(matches!(
        driver.pop_completion().unwrap().result,
        CompletionResult::Failed(error) if error < 0
    ));
}

#[test]
fn tiny_cq_preserves_every_completion_during_overflow_pressure() {
    let Some(mut driver) = driver(2, 16) else {
        return;
    };
    let mut submitted = 0;
    while submitted < 16 {
        match driver.submit(Submission::Nop) {
            Ok(_) => submitted += 1,
            Err(error) if error.kind() == SubmitErrorKind::Full => {
                driver.flush().unwrap();
            }
            Err(error) => panic!("unexpected submission error: {error}"),
        }
        if submitted % 2 == 0 {
            driver.flush().unwrap();
        }
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut completed = 0;
    while completed < submitted && Instant::now() < deadline {
        driver.flush().unwrap();
        driver.drain_completions();
        while driver.pop_completion().is_some() {
            completed += 1;
        }
        std::thread::yield_now();
    }
    assert_eq!(completed, submitted);
}

#[test]
fn multishot_completion_saturation_cancels_and_backpressures_submission() {
    let Some(mut driver) = driver(8, 2) else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let id = driver
        .submit(Submission::Accept {
            descriptor: OwnedFd::from(listener),
            multishot: true,
        })
        .unwrap();
    driver.flush().unwrap();

    let first_client = TcpStream::connect(address).unwrap();
    driver.wait().unwrap();
    driver.drain_completions();
    assert_eq!(driver.queued_completions(), 1);
    assert_eq!(driver.completion_capacity(), 2);

    let second_client = TcpStream::connect(address).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while driver.active() != 0 && Instant::now() < deadline {
        driver.flush().unwrap();
        driver.wait().unwrap();
        driver.drain_completions();
        assert!(driver.queued_completions() <= driver.completion_capacity());
    }
    assert_eq!(driver.active(), 0);
    assert_eq!(driver.queued_completions(), 2);
    assert_eq!(
        driver.submit(Submission::Nop).unwrap_err().kind(),
        SubmitErrorKind::Full
    );

    let completions = [
        driver.pop_completion().unwrap(),
        driver.pop_completion().unwrap(),
    ];
    assert_eq!(
        completions
            .iter()
            .filter(|completion| completion.id == id && completion.more)
            .count(),
        1
    );
    assert_eq!(
        completions
            .iter()
            .filter(|completion| {
                completion.id == id
                    && !completion.more
                    && completion.result == CompletionResult::Overflow
            })
            .count(),
        1
    );
    assert_eq!(
        completions
            .iter()
            .filter(|completion| completion.accepted_descriptor.is_some())
            .count(),
        1
    );
    drop(first_client);
    drop(second_client);
}

#[test]
fn shutdown_preserves_the_bounded_completion_budget() {
    let Some(mut driver) = driver(8, 2) else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    driver
        .submit(Submission::Accept {
            descriptor: OwnedFd::from(listener),
            multishot: true,
        })
        .unwrap();
    driver.flush().unwrap();
    let client = TcpStream::connect(address).unwrap();
    driver.wait().unwrap();
    driver.drain_completions();
    assert_eq!(driver.queued_completions(), 1);

    let report = driver.shutdown(Instant::now() + Duration::from_secs(2));
    assert!(report.drained, "unfinished: {:?}", report.unfinished);
    assert!(driver.queued_completions() <= driver.completion_capacity());
    let completions = std::iter::from_fn(|| driver.pop_completion()).collect::<Vec<_>>();
    assert_eq!(completions.len(), 2);
    assert_eq!(
        completions
            .iter()
            .filter(|completion| !completion.more)
            .count(),
        1
    );
    drop(client);
}
