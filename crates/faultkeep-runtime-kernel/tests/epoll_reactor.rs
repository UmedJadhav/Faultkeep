//! Linux epoll reactor readiness and lifecycle tests.
#![cfg(target_os = "linux")]

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use faultkeep_runtime_kernel::epoll_reactor::{EpollConfig, EpollReactor, Interest};
use rustix::io::{Errno, read, write};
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
