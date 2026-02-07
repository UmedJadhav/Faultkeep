//! Black-box conformance checks for asynchronous resource wrappers.
#![cfg(target_os = "linux")]

use std::future::Future;
use std::net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::pin::pin;
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use faultkeep_runtime_kernel::async_resource::{
    File, ResourceContext, ResourceError, TcpListener, TcpStream, UdpSocket, UnixListener,
    UnixStream,
};
use faultkeep_runtime_kernel::epoll_reactor::{EpollConfig, EpollReactor};
use faultkeep_runtime_kernel::io_driver::{
    BlockingIoConfig, BlockingIoDriver, FileOpenOptions, FileSeek, IoDriver, Operation,
    OperationError, OperationExecutor, OperationOutput, SubmitErrorKind,
};
use faultkeep_runtime_kernel::timer::TimerDriver;

struct Drivers {
    reactor: EpollReactor,
    timer: Option<TimerDriver>,
    blocking: Arc<BlockingIoDriver>,
    context: ResourceContext,
}

impl Drivers {
    fn new() -> Self {
        let reactor = EpollReactor::new(EpollConfig {
            command_capacity: 32,
            maximum_registrations: 32,
            events_per_wait: 16,
        })
        .unwrap();
        let timer = TimerDriver::new(32).unwrap();
        let blocking = Arc::new(
            BlockingIoDriver::new(BlockingIoConfig {
                workers: 2,
                queue_capacity: 16,
                maximum_operations: 32,
            })
            .unwrap(),
        );
        let context = ResourceContext::new(
            reactor.handle(),
            timer.handle(),
            Arc::clone(&blocking) as Arc<dyn IoDriver>,
        );
        Self {
            reactor,
            timer: Some(timer),
            blocking,
            context,
        }
    }
}

impl Drop for Drivers {
    fn drop(&mut self) {
        self.context.begin_shutdown();
        let deadline = Instant::now() + Duration::from_secs(2);
        assert!(self.blocking.shutdown(deadline).workers_joined);
        assert!(self.reactor.shutdown(deadline).driver_joined);
        self.timer.take().unwrap().shutdown().unwrap();
    }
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

#[derive(Default)]
struct OperationGate {
    state: Mutex<(bool, bool)>,
    changed: Condvar,
}

impl OperationGate {
    fn wait_until_started(&self) {
        let mut state = self.state.lock().unwrap();
        while !state.0 {
            state = self.changed.wait(state).unwrap();
        }
    }

    fn release(&self) {
        let mut state = self.state.lock().unwrap();
        state.1 = true;
        self.changed.notify_all();
    }
}

struct GatedExecutor(Arc<OperationGate>);

impl OperationExecutor for GatedExecutor {
    fn execute(&self, _operation: Operation) -> Result<OperationOutput, OperationError> {
        let mut state = self.0.state.lock().unwrap();
        state.0 = true;
        self.0.changed.notify_all();
        while !state.1 {
            state = self.0.changed.wait(state).unwrap();
        }
        Ok(OperationOutput::Bytes(Vec::new()))
    }
}

#[test]
fn bounded_operation_facade_times_out_without_releasing_driver_owned_work() {
    let reactor = EpollReactor::new(EpollConfig {
        command_capacity: 4,
        maximum_registrations: 4,
        events_per_wait: 4,
    })
    .unwrap();
    let timer = TimerDriver::new(4).unwrap();
    let gate = Arc::new(OperationGate::default());
    let driver = Arc::new(
        BlockingIoDriver::with_executor(
            BlockingIoConfig {
                workers: 1,
                queue_capacity: 1,
                maximum_operations: 1,
            },
            Arc::new(GatedExecutor(Arc::clone(&gate))),
        )
        .unwrap(),
    );
    let context = ResourceContext::new(
        reactor.handle(),
        timer.handle(),
        Arc::clone(&driver) as Arc<dyn IoDriver>,
    );

    let mut operation = Box::pin(context.execute_before(
        Operation::ReadFile {
            path: "/not-opened-by-test".into(),
        },
        Instant::now() + Duration::from_millis(100),
    ));
    let mut task = Context::from_waker(Waker::noop());
    assert!(operation.as_mut().poll(&mut task).is_pending());
    gate.wait_until_started();
    let result = block_on(operation);
    assert!(matches!(result, Err(ResourceError::TimedOut)));

    let rejected = block_on(context.execute(Operation::ReadFile {
        path: "/still-owned".into(),
    }))
    .unwrap_err();
    assert!(matches!(
        &rejected,
        ResourceError::Submission {
            kind: SubmitErrorKind::Full,
            ..
        }
    ));
    assert!(matches!(
        rejected.into_rejected_operation(),
        Some(Operation::ReadFile { path }) if path.to_string_lossy() == "/still-owned"
    ));

    gate.release();
    context.begin_shutdown();
    let deadline = Instant::now() + Duration::from_secs(2);
    assert!(driver.shutdown(deadline).workers_joined);
    assert!(reactor.shutdown(deadline).driver_joined);
    timer.shutdown().unwrap();
}

#[test]
fn tcp_accept_split_and_partial_reads_round_trip() {
    let drivers = Drivers::new();
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let listener = TcpListener::from_std(listener, drivers.context.clone()).unwrap();
    let peer = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let mut socket = StdTcpStream::connect(address).unwrap();
        socket.write_all(b"hello").unwrap();
        let mut reply = [0; 2];
        socket.read_exact(&mut reply).unwrap();
        reply
    });

    let (stream, _) =
        block_on(listener.accept(Some(Instant::now() + Duration::from_secs(2)))).unwrap();
    let (reader, writer) = stream.into_split();
    let mut first = [0; 2];
    assert_eq!(block_on(reader.read(&mut first, None)).unwrap(), 2);
    assert_eq!(&first, b"he");
    assert_eq!(block_on(writer.write(b"ok", None)).unwrap(), 2);
    assert_eq!(peer.join().unwrap(), *b"ok");
}

#[test]
fn nonblocking_connect_completes_and_surfaces_socket_errors() {
    let drivers = Drivers::new();
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        use std::io::Read;
        let (mut socket, _) = listener.accept().unwrap();
        let mut byte = [0; 1];
        socket.read_exact(&mut byte).unwrap();
        byte
    });
    let stream = block_on(TcpStream::connect(
        address,
        drivers.context.clone(),
        Some(Instant::now() + Duration::from_secs(2)),
    ))
    .unwrap();
    assert_eq!(block_on(stream.write(b"x", None)).unwrap(), 1);
    assert_eq!(peer.join().unwrap(), *b"x");

    let refused_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let refused_address = refused_listener.local_addr().unwrap();
    drop(refused_listener);
    let refused = block_on(TcpStream::connect(
        refused_address,
        drivers.context.clone(),
        Some(Instant::now() + Duration::from_secs(2)),
    ));
    assert!(matches!(refused, Err(ResourceError::Io(_))));
}

#[test]
fn cancelled_accept_releases_registration_and_timeout_uses_common_timer() {
    let drivers = Drivers::new();
    let listener = TcpListener::from_std(
        StdTcpListener::bind("127.0.0.1:0").unwrap(),
        drivers.context.clone(),
    )
    .unwrap();

    let result = block_on(listener.accept(Some(Instant::now() + Duration::from_millis(20))));
    assert!(matches!(result, Err(ResourceError::TimedOut)));

    let mut pending = Box::pin(listener.accept(None));
    assert!(matches!(
        pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Pending
    ));
    assert!(matches!(
        block_on(listener.accept(None)),
        Err(ResourceError::ConcurrentOperation)
    ));
    drop(pending);
}

#[test]
fn unix_split_and_udp_datagrams_preserve_message_boundaries() {
    let drivers = Drivers::new();
    let (left, mut right) = std::os::unix::net::UnixStream::pair().unwrap();
    let stream = UnixStream::from_std(left, drivers.context.clone()).unwrap();
    let peer = std::thread::spawn(move || {
        use std::io::{Read, Write};
        right.write_all(b"unix").unwrap();
        let mut reply = [0; 1];
        right.read_exact(&mut reply).unwrap();
        assert_eq!(reply, *b"!");
    });
    let (reader, writer) = stream.into_split();
    let mut buffer = [0; 4];
    assert_eq!(block_on(reader.read(&mut buffer, None)).unwrap(), 4);
    assert_eq!(&buffer, b"unix");
    assert_eq!(block_on(writer.write(b"!", None)).unwrap(), 1);
    peer.join().unwrap();

    let first = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let second = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let target = second.local_addr().unwrap();
    let sender = UdpSocket::from_std(first, drivers.context.clone()).unwrap();
    let receiver = UdpSocket::from_std(second, drivers.context.clone()).unwrap();
    assert_eq!(
        block_on(sender.send_to(b"packet", target, None)).unwrap(),
        6
    );
    let mut datagram = [0; 3];
    let (length, _) = block_on(receiver.recv_from(&mut datagram, None)).unwrap();
    assert_eq!(length, 3);
    assert_eq!(&datagram, b"pac");
}

#[test]
fn positioned_vectored_and_sequential_file_operations_are_owned() {
    let drivers = Drivers::new();
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "faultkeep-resource-{}-{unique}.bin",
        std::process::id()
    ));
    let file = block_on(File::open(
        &path,
        FileOpenOptions {
            read: true,
            write: true,
            append: false,
            truncate: true,
            create: true,
            create_new: false,
        },
        drivers.context.clone(),
    ))
    .unwrap();

    assert_eq!(
        block_on(
            file.write_vectored_at(vec![b"abc".to_vec(), b"def".to_vec(), b"ghi".to_vec()], 0)
        )
        .unwrap(),
        9
    );
    let read = block_on(file.read_vectored_at(vec![vec![0; 2], vec![0; 4]], 2)).unwrap();
    assert_eq!(read.initialized, 6);
    assert_eq!(read.initialized_in(0), Some(2));
    assert_eq!(read.initialized_in(1), Some(4));
    assert_eq!(&read.buffers[0], b"cd");
    assert_eq!(&read.buffers[1], b"efgh");

    assert_eq!(block_on(file.seek(FileSeek::Start(0))).unwrap(), 0);
    let sequential = block_on(file.read(vec![0; 3])).unwrap();
    assert_eq!(sequential.initialized(), b"abc");
    assert_eq!(block_on(file.metadata()).unwrap().len(), 9);
    block_on(file.sync(true)).unwrap();
    std::fs::remove_file(path).unwrap();
}

#[test]
fn shutdown_rejects_operations_before_driver_teardown() {
    let drivers = Drivers::new();
    drivers.context.begin_shutdown();
    let result = block_on(drivers.context.resolve("localhost".to_owned(), 80));
    assert!(matches!(result, Err(ResourceError::ShuttingDown)));
}

#[test]
fn bind_constructors_and_unix_path_cleanup_are_owned() {
    let drivers = Drivers::new();
    let tcp = TcpListener::bind("127.0.0.1:0".parse().unwrap(), drivers.context.clone()).unwrap();
    assert!(tcp.local_addr().unwrap().port() != 0);
    let udp = UdpSocket::bind("127.0.0.1:0".parse().unwrap(), drivers.context.clone()).unwrap();
    assert!(udp.local_addr().unwrap().port() != 0);

    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "faultkeep-unix-{}-{unique}.sock",
        std::process::id()
    ));
    let listener = UnixListener::bind(&path, drivers.context.clone()).unwrap();
    assert!(path.exists());
    let peer_path = path.clone();
    let peer = std::thread::spawn(move || {
        use std::io::Write;
        let mut stream = std::os::unix::net::UnixStream::connect(peer_path).unwrap();
        stream.write_all(b"u").unwrap();
    });
    let stream = block_on(listener.accept(Some(Instant::now() + Duration::from_secs(2)))).unwrap();
    let mut byte = [0_u8; 1];
    assert_eq!(block_on(stream.read(&mut byte, None)).unwrap(), 1);
    assert_eq!(byte, *b"u");
    peer.join().unwrap();
    drop(listener);
    assert!(!path.exists());
}
