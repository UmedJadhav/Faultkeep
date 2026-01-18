//! Linux descriptor conformance tests.
#![cfg(target_os = "linux")]

use std::sync::{Arc, Barrier};
use std::thread;

use faultkeep_runtime_kernel::linux_fd::{
    EventNotifier, NonblockingFd, NotifyOutcome, ReadAttempt, RetryReason, WriteAttempt, read_once,
    retry_reason, write_once,
};
use rustix::io::Errno;
use rustix::net::sockopt::{set_socket_recv_buffer_size, set_socket_send_buffer_size};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

#[test]
fn retry_conditions_remain_distinct() {
    assert_eq!(retry_reason(Errno::INTR), Some(RetryReason::Interrupted));
    assert_eq!(retry_reason(Errno::AGAIN), Some(RetryReason::WouldBlock));
    assert_eq!(retry_reason(Errno::BADF), None);
}

#[test]
fn wrapper_applies_nonblocking_and_close_on_exec() {
    let (left, _right) = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::empty(),
        None,
    )
    .expect("create socket pair");
    let fd = NonblockingFd::new(left).expect("wrap descriptor");
    assert!(fd.has_required_flags().expect("read descriptor flags"));
    assert!(
        fd.try_clone()
            .expect("duplicate descriptor")
            .has_required_flags()
            .unwrap()
    );
}

#[test]
fn tiny_socket_buffers_expose_partial_io_and_readiness() {
    let (left, right) = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .expect("create socket pair");
    set_socket_send_buffer_size(&left, 1_024).expect("limit send buffer");
    set_socket_recv_buffer_size(&right, 1_024).expect("limit receive buffer");
    let left = NonblockingFd::new(left).expect("wrap writer");
    let right = NonblockingFd::new(right).expect("wrap reader");

    let payload = vec![0x5a; 1 << 20];
    let first = write_once(&left, &payload).expect("first write");
    let WriteAttempt::Progress(first_bytes) = first else {
        panic!("first write should make progress: {first:?}");
    };
    assert!(
        first_bytes < payload.len(),
        "one write must not be assumed to fill"
    );

    loop {
        match write_once(&left, &payload).expect("fill socket") {
            WriteAttempt::Progress(_) => {}
            WriteAttempt::Retry(RetryReason::WouldBlock) => break,
            result => panic!("unexpected write result: {result:?}"),
        }
    }

    let mut small = [0_u8; 17];
    assert_eq!(
        read_once(&right, &mut small).expect("read small chunk"),
        ReadAttempt::Progress(small.len())
    );
}

#[test]
fn concurrent_notifications_coalesce_without_losing_work_state() {
    let notifier = Arc::new(EventNotifier::new().expect("create notifier"));
    let start = Arc::new(Barrier::new(9));
    let mut producers = Vec::new();
    for _ in 0..8 {
        let notifier = Arc::clone(&notifier);
        let start = Arc::clone(&start);
        producers.push(thread::spawn(move || {
            start.wait();
            for _ in 0..1_000 {
                notifier.notify_work().expect("publish work");
            }
        }));
    }
    start.wait();
    for producer in producers {
        producer.join().expect("producer panicked");
    }

    assert!(notifier.has_pending_work());
    assert!(notifier.take_work().expect("take work").observed);
    assert!(!notifier.has_pending_work());
    assert_eq!(notifier.notify_work().unwrap(), NotifyOutcome::Signalled);
    assert_eq!(notifier.notify_work().unwrap(), NotifyOutcome::Coalesced);
}
