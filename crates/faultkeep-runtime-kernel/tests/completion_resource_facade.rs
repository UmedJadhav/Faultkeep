//! Linux completion-backend activation and shared resource conformance.
#![cfg(target_os = "linux")]

use faultkeep_runtime_kernel::async_resource::{
    File, ResourceContext, ResourceError, TcpListener, TcpStream,
};
use faultkeep_runtime_kernel::completion_backend::CapabilityProbe;
use faultkeep_runtime_kernel::completion_io::CompletionIoDriver;
use faultkeep_runtime_kernel::epoll_reactor::{EpollConfig, EpollReactor};
use faultkeep_runtime_kernel::io_driver::{
    BlockingIoConfig, BlockingIoDriver, FileOpenOptions, IoDriver,
};
use faultkeep_runtime_kernel::io_uring_driver::{
    CompletionResult, KernelReleaseRange, LinuxIoUringProbe, RingConfig, Submission,
};
use faultkeep_runtime_kernel::timer::TimerDriver;
use faultkeep_testkit::filesystem::TempLayout;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

fn completion_driver() -> Option<CompletionIoDriver> {
    let probe = LinuxIoUringProbe::new(
        8,
        KernelReleaseRange {
            minimum: (3, 0),
            maximum: (99, 99),
        },
    )
    .expect("probe configuration");
    if !probe.probe().is_supported() {
        return None;
    }
    Some(
        CompletionIoDriver::new(RingConfig {
            entries: 8,
            maximum_operations: 32,
        })
        .expect("supported probe must permit ring activation"),
    )
}

fn block_on<F: Future>(future: F) -> F::Output {
    struct ThreadWake(std::thread::Thread);
    impl Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = pin!(future);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
        assert!(Instant::now() < deadline, "future did not become ready");
        std::thread::park_timeout(Duration::from_millis(5));
    }
}

#[test]
fn ring_owner_completes_and_cancels_exactly_once() {
    let Some(driver) = completion_driver() else {
        return;
    };
    let completion =
        block_on(driver.handle().submit(Submission::Nop).expect("submit")).expect("completion");
    assert_eq!(completion.result, CompletionResult::Completed(0));

    let timeout = driver
        .handle()
        .submit(Submission::Timeout {
            duration: Duration::from_secs(30),
        })
        .expect("timeout submission");
    drop(timeout);
    let report = driver.shutdown(Instant::now() + Duration::from_secs(2));
    assert!(report.driver_joined, "{report:?}");
    assert_eq!(report.unfinished_operations, 0, "{report:?}");
}

#[test]
fn completion_admission_is_bounded_and_returns_rejected_ownership() {
    let Some(probed) = completion_driver() else {
        return;
    };
    assert!(
        probed
            .shutdown(Instant::now() + Duration::from_secs(2))
            .driver_joined
    );
    let driver = CompletionIoDriver::new(RingConfig {
        entries: 2,
        maximum_operations: 1,
    })
    .expect("bounded driver");
    let handle = driver.handle();
    let active = handle
        .submit(Submission::Timeout {
            duration: Duration::from_secs(30),
        })
        .expect("first admission");
    assert!(matches!(
        handle.submit(Submission::Nop),
        Err(faultkeep_runtime_kernel::completion_io::CompletionIoError::Full(Submission::Nop))
    ));
    drop(active);
    let report = driver.shutdown(Instant::now() + Duration::from_secs(2));
    assert!(report.driver_joined, "{report:?}");
    assert!(matches!(
        handle.submit(Submission::Nop),
        Err(faultkeep_runtime_kernel::completion_io::CompletionIoError::Closed(Submission::Nop))
    ));
}

#[test]
fn completion_resources_match_tcp_and_positioned_file_contracts() {
    let Some(completion) = completion_driver() else {
        return;
    };
    let reactor = EpollReactor::new(EpollConfig {
        command_capacity: 32,
        maximum_registrations: 32,
        events_per_wait: 16,
    })
    .expect("reactor");
    let timer = TimerDriver::new(32).expect("timer");
    let blocking = Arc::new(
        BlockingIoDriver::new(BlockingIoConfig {
            workers: 1,
            queue_capacity: 16,
            maximum_operations: 32,
        })
        .expect("blocking driver"),
    );
    let context = ResourceContext::with_completion(
        reactor.handle(),
        timer.handle(),
        Arc::clone(&blocking) as Arc<dyn IoDriver>,
        completion.handle(),
    );
    assert!(context.uses_completion_backend());

    let directory = TempLayout::new("completion-resources").expect("temporary directory");
    let path = directory
        .write("completion-file", b"000000")
        .expect("seed file");
    let file = block_on(File::open(
        &path,
        FileOpenOptions::read_write(),
        context.clone(),
    ))
    .expect("open file");
    assert_eq!(
        block_on(file.write_at(b"ring".to_vec(), 1)).expect("write"),
        4
    );
    let read = block_on(file.read_at(vec![0; 4], 1)).expect("read");
    assert_eq!(read.initialized(), b"ring");

    let listener = TcpListener::bind("127.0.0.1:0".parse().expect("address"), context.clone())
        .expect("listener");
    let address = listener.local_addr().expect("local address");
    let peer = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(address).expect("connect");
        stream.write_all(b"ping").expect("send");
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).expect("reply");
        reply
    });
    let (stream, _) =
        block_on(listener.accept(Some(Instant::now() + Duration::from_secs(2)))).expect("accept");
    let mut request = [0; 4];
    assert_eq!(block_on(stream.read(&mut request, None)).expect("read"), 4);
    assert_eq!(&request, b"ping");
    assert_eq!(block_on(stream.write(b"pong", None)).expect("write"), 4);
    assert_eq!(peer.join().expect("peer"), *b"pong");

    let standard_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("standard listener");
    let standard_address = standard_listener.local_addr().expect("standard address");
    let standard_peer = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut stream, _) = standard_listener.accept().expect("standard accept");
        let mut request = [0; 4];
        stream.read_exact(&mut request).expect("standard read");
        stream.write_all(b"back").expect("standard write");
        request
    });
    let outbound = block_on(TcpStream::connect(
        standard_address,
        context.clone(),
        Some(Instant::now() + Duration::from_secs(2)),
    ))
    .expect("completion connect");
    assert_eq!(
        block_on(outbound.write(b"call", None)).expect("outbound write"),
        4
    );
    let mut response = [0; 4];
    assert_eq!(
        block_on(outbound.read(&mut response, None)).expect("outbound read"),
        4
    );
    assert_eq!(&response, b"back");
    assert_eq!(standard_peer.join().expect("standard peer"), *b"call");

    let idle_listener = TcpListener::bind(
        "127.0.0.1:0".parse().expect("idle address"),
        context.clone(),
    )
    .expect("idle listener");
    assert!(matches!(
        block_on(idle_listener.accept(Some(Instant::now() + Duration::from_millis(20)))),
        Err(ResourceError::TimedOut)
    ));

    context.begin_shutdown();
    let deadline = Instant::now() + Duration::from_secs(2);
    assert!(completion.shutdown(deadline).driver_joined);
    assert!(blocking.shutdown(deadline).workers_joined);
    assert!(reactor.shutdown(deadline).driver_joined);
    timer.shutdown().expect("timer shutdown");
}
