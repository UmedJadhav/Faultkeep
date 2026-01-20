//! Linux epoll reactor readiness and lifecycle tests.
#![cfg(target_os = "linux")]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use faultkeep_runtime_kernel::epoll_reactor::{EpollConfig, EpollReactor, Interest};
use rustix::io::{Errno, read, write};
use rustix::net::{AddressFamily, Shutdown, SocketFlags, SocketType, shutdown, socketpair};
use rustix::pipe::{PipeFlags, pipe_with};

fn config(maximum_registrations: usize) -> EpollConfig {
    EpollConfig {
        command_capacity: maximum_registrations,
        maximum_registrations,
        events_per_wait: 8,
    }
}

fn wait_ready<F: Future>(future: F) -> F::Output {
    struct ThreadWake(std::thread::Thread);
    impl Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = pin!(future);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
        assert!(Instant::now() < deadline, "future did not become ready");
        std::thread::park_timeout(Duration::from_millis(10));
    }
}

#[test]
fn pipe_readiness_is_permission_to_retry() {
    let reactor = EpollReactor::new(config(4)).expect("start reactor");
    let (reader, writer) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
    let readiness = reactor
        .handle()
        .register(&reader, Interest::Readable)
        .unwrap();
    write(&writer, b"x").unwrap();
    let event = wait_ready(readiness).unwrap();
    assert!(event.readable);
    let mut byte = [0_u8; 1];
    assert_eq!(read(&reader, &mut byte).unwrap(), 1);
    assert_eq!(read(&reader, &mut byte).unwrap_err(), Errno::AGAIN);
    assert!(
        reactor
            .shutdown(Instant::now() + Duration::from_secs(1))
            .driver_joined
    );
}

#[test]
fn half_close_and_simultaneous_directions_are_reported() {
    let reactor = EpollReactor::new(config(4)).unwrap();
    let (left, right) = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    write(&right, b"data").unwrap();
    shutdown(&right, Shutdown::Write).unwrap();
    let readiness = reactor
        .handle()
        .register(&left, Interest::ReadWrite)
        .unwrap();
    let event = wait_ready(readiness).unwrap();
    assert!(event.readable || event.read_closed);
    assert!(event.writable);
}

#[test]
fn pipe_hangup_is_delivered_as_retry_permission() {
    let reactor = EpollReactor::new(config(2)).unwrap();
    let (reader, writer) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
    drop(writer);
    let event = wait_ready(
        reactor
            .handle()
            .register(&reader, Interest::Readable)
            .unwrap(),
    )
    .unwrap();
    assert!(event.hung_up);
    let mut byte = [0_u8; 1];
    assert_eq!(read(&reader, &mut byte).unwrap(), 0);
}

#[test]
fn cancellation_releases_capacity_without_stale_delivery() {
    let reactor = EpollReactor::new(config(1)).unwrap();
    let (reader, writer) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
    let first = reactor
        .handle()
        .register(&reader, Interest::Readable)
        .unwrap();
    let old_key = first.key();
    drop(first);

    let deadline = Instant::now() + Duration::from_secs(2);
    let second = loop {
        match reactor.handle().register(&reader, Interest::Readable) {
            Ok(readiness) => break readiness,
            Err(_) if Instant::now() < deadline => std::thread::yield_now(),
            Err(error) => panic!("capacity not released: {error}"),
        }
    };
    assert_eq!(second.key().slot(), old_key.slot());
    assert_ne!(second.key().generation(), old_key.generation());
    write(&writer, b"x").unwrap();
    assert!(wait_ready(second).unwrap().readable);
    assert!(reactor.metrics().cancelled >= 1);
}

#[test]
fn shutdown_wakes_pending_waiters_and_joins_driver() {
    let reactor = EpollReactor::new(config(2)).unwrap();
    let (reader, _writer) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
    let readiness = reactor
        .handle()
        .register(&reader, Interest::Readable)
        .unwrap();
    let report = reactor.shutdown(Instant::now() + Duration::from_secs(1));
    assert!(report.driver_joined);
    assert_eq!(report.unfinished_registrations, 0);
    assert!(wait_ready(readiness).is_err());
}

#[test]
fn shutdown_serializes_with_concurrent_admission() {
    let reactor = Arc::new(EpollReactor::new(config(64)).unwrap());
    let (reader, _writer) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
    let reader = Arc::new(reader);
    let barrier = Arc::new(Barrier::new(65));
    let registrants = (0..64)
        .map(|_| {
            let handle = reactor.handle();
            let reader = Arc::clone(&reader);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                handle.register(&*reader, Interest::Readable)
            })
        })
        .collect::<Vec<_>>();

    barrier.wait();
    let report = reactor.shutdown(Instant::now() + Duration::from_secs(2));
    assert!(report.driver_joined);
    assert_eq!(report.unfinished_registrations, 0);
    for registrant in registrants {
        if let Ok(readiness) = registrant.join().unwrap() {
            assert!(wait_ready(readiness).is_err());
        }
    }
}

#[test]
fn generation_reuse_never_wakes_the_cancelled_waiter() {
    struct CountWake(AtomicUsize);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let reactor = EpollReactor::new(config(1)).unwrap();
    let (reader, writer) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
    let old_wake = Arc::new(CountWake(AtomicUsize::new(0)));
    let old_waker = Waker::from(Arc::clone(&old_wake));
    let mut old_context = Context::from_waker(&old_waker);
    let mut first = Box::pin(
        reactor
            .handle()
            .register(&reader, Interest::Readable)
            .unwrap(),
    );
    assert!(first.as_mut().poll(&mut old_context).is_pending());
    let old_key = first.key();
    drop(first);

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut second = loop {
        match reactor.handle().register(&reader, Interest::Readable) {
            Ok(readiness) => break Box::pin(readiness),
            Err(_) if Instant::now() < deadline => std::thread::yield_now(),
            Err(error) => panic!("capacity not released: {error}"),
        }
    };
    assert_eq!(second.key().slot(), old_key.slot());
    assert_ne!(second.key().generation(), old_key.generation());

    let new_wake = Arc::new(CountWake(AtomicUsize::new(0)));
    let new_waker = Waker::from(Arc::clone(&new_wake));
    let mut new_context = Context::from_waker(&new_waker);
    assert!(second.as_mut().poll(&mut new_context).is_pending());
    write(&writer, b"x").unwrap();
    while new_wake.0.load(Ordering::Acquire) == 0 && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert_eq!(old_wake.0.load(Ordering::Relaxed), 0);
    assert!(second.as_mut().poll(&mut new_context).is_ready());
}

#[test]
fn cancellation_racing_dispatch_has_one_terminal_winner() {
    let reactor = EpollReactor::new(config(1)).unwrap();
    for _ in 0..256 {
        let (reader, writer) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let readiness = loop {
            match reactor.handle().register(&reader, Interest::Readable) {
                Ok(readiness) => break readiness,
                Err(_) if Instant::now() < deadline => std::thread::yield_now(),
                Err(error) => panic!("capacity not released: {error}"),
            }
        };
        let barrier = Arc::new(Barrier::new(2));
        let thread_barrier = Arc::clone(&barrier);
        let producer = std::thread::spawn(move || {
            thread_barrier.wait();
            write(&writer, b"x")
        });
        barrier.wait();
        drop(readiness);
        producer.join().unwrap().unwrap();
    }
    let report = reactor.shutdown(Instant::now() + Duration::from_secs(2));
    assert!(report.driver_joined);
    assert_eq!(report.unfinished_registrations, 0);
}

#[test]
fn tcp_echo_round_trip_uses_retry_readiness() {
    let reactor = EpollReactor::new(config(4)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let client = std::thread::spawn(move || {
        let mut stream = TcpStream::connect(address).unwrap();
        stream.write_all(b"echo").unwrap();
        let mut response = [0_u8; 4];
        stream.read_exact(&mut response).unwrap();
        response
    });
    let (mut stream, _) = loop {
        match listener.accept() {
            Ok(accepted) => break accepted,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                let event = wait_ready(
                    reactor
                        .handle()
                        .register(&listener, Interest::Readable)
                        .unwrap(),
                )
                .unwrap();
                assert!(event.readable);
            }
            Err(error) => panic!("accept failed: {error}"),
        }
    };
    stream.set_nonblocking(true).unwrap();
    let mut request = [0_u8; 4];
    let mut read_offset = 0;
    while read_offset < request.len() {
        match stream.read(&mut request[read_offset..]) {
            Ok(0) => panic!("client closed before request completed"),
            Ok(bytes) => read_offset += bytes,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                wait_ready(
                    reactor
                        .handle()
                        .register(&stream, Interest::Readable)
                        .unwrap(),
                )
                .unwrap();
            }
            Err(error) => panic!("read failed: {error}"),
        }
    }
    let mut write_offset = 0;
    while write_offset < request.len() {
        match stream.write(&request[write_offset..]) {
            Ok(0) => panic!("write made no progress"),
            Ok(bytes) => write_offset += bytes,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                wait_ready(
                    reactor
                        .handle()
                        .register(&stream, Interest::Writable)
                        .unwrap(),
                )
                .unwrap();
            }
            Err(error) => panic!("write failed: {error}"),
        }
    }
    assert_eq!(client.join().unwrap(), *b"echo");
}
