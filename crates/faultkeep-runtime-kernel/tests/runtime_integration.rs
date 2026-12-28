//! Integrated runtime fairness, I/O supervision, and shutdown tests.
#![cfg(target_os = "linux")]

use faultkeep_runtime_kernel::actor::ActorId;
use faultkeep_runtime_kernel::async_actor::{Actor, ActorContext, AsyncActorConfig};
use faultkeep_runtime_kernel::async_resource::{File, ResourceContext, TcpListener, TcpStream};
use faultkeep_runtime_kernel::epoll_reactor::Interest;
use faultkeep_runtime_kernel::io_driver::FileOpenOptions;
use faultkeep_runtime_kernel::runtime::{
    FairnessBudgets, Runtime, RuntimeConfig, ShutdownStage, WorkClass,
};
use faultkeep_runtime_kernel::supervision::{
    Jitter, RestartPolicy, SupervisedExit, SystemRestartRuntime,
};
use std::error::Error;
use std::fmt;
use std::future::{Future, poll_fn};
use std::net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::Poll;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

type ActorFuture = Pin<Box<dyn Future<Output = Result<(), TestError>> + Send>>;
type Progress = Arc<(Mutex<(usize, usize, usize)>, Condvar)>;

#[derive(Debug)]
struct TestError;

impl fmt::Display for TestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("injected actor failure")
    }
}

impl Error for TestError {}

fn runtime() -> Runtime {
    Runtime::new(RuntimeConfig {
        fairness: FairnessBudgets {
            mailboxes: 1,
            timers: 1,
            completions: 1,
        },
        notification_capacity: 256,
        ..RuntimeConfig::default()
    })
    .expect("runtime starts")
}

fn restart_policy() -> RestartPolicy {
    RestartPolicy {
        maximum: 2,
        within: Duration::from_secs(5),
        minimum_backoff: Duration::ZERO,
        maximum_backoff: Duration::ZERO,
        stable_reset: None,
        jitter: Jitter::None,
    }
}

fn temporary_path(label: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("system time follows epoch")
        .as_nanos();
    std::env::temp_dir().join(format!("faultkeep-{label}-{}-{unique}", std::process::id()))
}

struct RestartingIoActor {
    attempt: usize,
    resources: ResourceContext,
    listener: Arc<TcpListener>,
    path: PathBuf,
}

impl Actor for RestartingIoActor {
    type Message = ();
    type Error = TestError;
    type Run = ActorFuture;

    fn run(self, _context: ActorContext<Self::Message>) -> Self::Run {
        Box::pin(async move {
            if self.attempt == 0 {
                {
                    let mut accept = pin!(self.listener.accept(None));
                    poll_fn(|context| {
                        assert!(accept.as_mut().poll(context).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                }

                let file = File::open(
                    &self.path,
                    FileOpenOptions {
                        read: true,
                        write: true,
                        append: false,
                        truncate: true,
                        create: true,
                        create_new: false,
                    },
                    self.resources,
                )
                .await
                .map_err(|_| TestError)?;
                file.write(b"first incarnation".to_vec())
                    .await
                    .map_err(|_| TestError)?;
                return Err(TestError);
            }

            let (stream, _) = self
                .listener
                .accept(Some(Instant::now() + Duration::from_secs(2)))
                .await
                .map_err(|_| TestError)?;
            let mut bytes = [0_u8; 4];
            let read = stream.read(&mut bytes, None).await.map_err(|_| TestError)?;
            if read == 4 && bytes == *b"ping" {
                Ok(())
            } else {
                Err(TestError)
            }
        })
    }
}

#[test]
fn actor_file_and_tcp_io_remain_supervisable_across_restart() {
    let runtime = runtime();
    let resources = runtime.resources();
    let listener = Arc::new(
        TcpListener::from_std(
            StdTcpListener::bind("127.0.0.1:0").expect("bind loopback"),
            resources.clone(),
        )
        .expect("nonblocking listener"),
    );
    let address = listener.local_addr().expect("listener address");
    let path = temporary_path("runtime-restart");
    let attempts = Arc::new(AtomicUsize::new(0));
    let actor_attempts = Arc::clone(&attempts);
    let actor_resources = resources.clone();
    let actor_listener = Arc::clone(&listener);
    let actor_path = path.clone();
    let supervisor = runtime
        .supervise(
            ActorId::new(1).expect("actor id"),
            AsyncActorConfig::new(8).expect("actor config"),
            restart_policy(),
            Arc::new(SystemRestartRuntime::default()),
            move || RestartingIoActor {
                attempt: actor_attempts.fetch_add(1, Ordering::AcqRel),
                resources: actor_resources.clone(),
                listener: Arc::clone(&actor_listener),
                path: actor_path.clone(),
            },
        )
        .expect("supervisor starts");

    let peer_attempts = Arc::clone(&attempts);
    let peer = thread::spawn(move || {
        while peer_attempts.load(Ordering::Acquire) < 2 {
            thread::yield_now();
        }
        use std::io::Write;
        StdTcpStream::connect(address)
            .expect("connect replacement incarnation")
            .write_all(b"ping")
            .expect("send request");
    });
    assert!(matches!(
        supervisor.join().expect("supervisor joins"),
        SupervisedExit::Terminal(_)
    ));
    peer.join().expect("peer joins");
    assert_eq!(attempts.load(Ordering::Acquire), 2);
    assert_eq!(
        std::fs::read(&path).expect("read actor file"),
        b"first incarnation"
    );

    let report = runtime.shutdown(Instant::now() + Duration::from_secs(3));
    assert!(report.is_clean(), "{report:?}");
    std::fs::remove_file(path).expect("remove test file");
}

#[test]
fn completion_storm_preserves_mailbox_and_timer_progress() {
    let runtime = runtime();
    let dispatcher = runtime.dispatcher();
    let progress = Arc::new((Mutex::new((0_usize, 0_usize, 0_usize)), Condvar::new()));
    let completion_count_at_progress = Arc::new(AtomicUsize::new(usize::MAX));
    let actor_progress = Arc::clone(&progress);
    let actor_observed = Arc::clone(&completion_count_at_progress);
    let supervisor = runtime
        .supervise(
            ActorId::new(5).expect("actor id"),
            AsyncActorConfig::new(2).expect("actor config"),
            restart_policy(),
            Arc::new(SystemRestartRuntime::default()),
            move || ProgressActor {
                progress: Arc::clone(&actor_progress),
                observed: Arc::clone(&actor_observed),
            },
        )
        .expect("progress actor starts");
    let actor = loop {
        if let Some(actor) = supervisor.current() {
            break actor;
        }
        thread::yield_now();
    };
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let first_gate = Arc::clone(&gate);
    let first_progress = Arc::clone(&progress);
    dispatcher
        .dispatch(WorkClass::Completion, move || {
            let mut state = first_gate.0.lock().expect("gate lock");
            state.0 = true;
            first_gate.1.notify_all();
            while !state.1 {
                state = first_gate.1.wait(state).expect("gate wait");
            }
            drop(state);
            let mut counts = first_progress.0.lock().expect("progress lock");
            counts.2 += 1;
            first_progress.1.notify_all();
        })
        .expect("first completion admission");
    let mut gate_state = gate.0.lock().expect("gate lock");
    while !gate_state.0 {
        gate_state = gate.1.wait(gate_state).expect("gate wait");
    }
    drop(gate_state);

    for _ in 1..200 {
        let progress = Arc::clone(&progress);
        dispatcher
            .dispatch(WorkClass::Completion, move || {
                let mut counts = progress.0.lock().expect("progress lock");
                counts.2 += 1;
                progress.1.notify_all();
            })
            .expect("completion admission");
    }
    runtime
        .dispatch_message(actor, ())
        .expect("budgeted actor message");
    let timer_progress = Arc::clone(&progress);
    let timer_observed = Arc::clone(&completion_count_at_progress);
    runtime
        .dispatch_after(Duration::ZERO, move || {
            let mut counts = timer_progress.0.lock().expect("progress lock");
            timer_observed.fetch_min(counts.2, Ordering::AcqRel);
            counts.1 += 1;
            timer_progress.1.notify_all();
        })
        .expect("budgeted timer adapter");
    let (readable, mut writer) = StdUnixStream::pair().expect("readiness pair");
    let readiness_seen = Arc::new(AtomicUsize::new(0));
    let callback_seen = Arc::clone(&readiness_seen);
    runtime
        .dispatch_readiness(&readable, Interest::Readable, move || {
            callback_seen.store(1, Ordering::Release);
        })
        .expect("budgeted readiness adapter");
    use std::io::Write;
    writer.write_all(b"ready").expect("make descriptor ready");
    let deadline = Instant::now() + Duration::from_secs(2);
    while dispatcher.metrics().pending < 202 {
        assert!(
            Instant::now() < deadline,
            "timer or readiness adapter did not enter fair dispatcher before deadline"
        );
        thread::yield_now();
    }
    let mut gate_state = gate.0.lock().expect("gate lock");
    gate_state.1 = true;
    gate.1.notify_all();
    drop(gate_state);

    let mut counts = progress.0.lock().expect("progress lock");
    while (counts.0, counts.1) != (1, 1) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "mailbox or timer was starved");
        counts = progress
            .1
            .wait_timeout(counts, remaining)
            .expect("progress wait")
            .0;
    }
    assert!(
        completion_count_at_progress.load(Ordering::Acquire) <= 1,
        "storm consumed more than one completion before another lane progressed"
    );
    drop(counts);
    let metrics = loop {
        let metrics = dispatcher.metrics();
        if metrics.mailboxes == 1 && metrics.timers == 1 {
            break metrics;
        }
        assert!(
            Instant::now() < deadline,
            "dispatcher metrics did not record mailbox and timer progress: {metrics:?}"
        );
        thread::yield_now();
    };
    assert_eq!(metrics.mailboxes, 1);
    assert_eq!(metrics.timers, 1);
    assert!(metrics.completions < 200 || metrics.pending == 0);
    while readiness_seen.load(Ordering::Acquire) == 0 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(readiness_seen.load(Ordering::Acquire), 1);
    let report = runtime.shutdown(Instant::now() + Duration::from_secs(3));
    assert!(report.is_clean(), "{report:?}");
}

struct PendingAccept {
    listener: Arc<TcpListener>,
}

struct ProgressActor {
    progress: Progress,
    observed: Arc<AtomicUsize>,
}

impl Actor for ProgressActor {
    type Message = ();
    type Error = TestError;
    type Run = ActorFuture;

    fn run(self, mut context: ActorContext<Self::Message>) -> Self::Run {
        Box::pin(async move {
            let Some(()) = context.recv().await else {
                return Ok(());
            };
            let mut counts = self.progress.0.lock().expect("progress lock");
            self.observed.fetch_min(counts.2, Ordering::AcqRel);
            counts.0 += 1;
            self.progress.1.notify_all();
            Ok(())
        })
    }
}

impl Actor for PendingAccept {
    type Message = ();
    type Error = TestError;
    type Run = ActorFuture;

    fn run(self, _context: ActorContext<Self::Message>) -> Self::Run {
        Box::pin(async move {
            self.listener.accept(None).await.map_err(|_| TestError)?;
            Ok(())
        })
    }
}

struct PendingRead {
    stream: Arc<TcpStream>,
}

impl Actor for PendingRead {
    type Message = ();
    type Error = TestError;
    type Run = ActorFuture;

    fn run(self, _context: ActorContext<Self::Message>) -> Self::Run {
        Box::pin(async move {
            let mut byte = [0_u8; 1];
            self.stream
                .read(&mut byte, None)
                .await
                .map_err(|_| TestError)?;
            Ok(())
        })
    }
}

struct PendingWrite {
    stream: Arc<TcpStream>,
}

impl Actor for PendingWrite {
    type Message = ();
    type Error = TestError;
    type Run = ActorFuture;

    fn run(self, _context: ActorContext<Self::Message>) -> Self::Run {
        Box::pin(async move {
            let bytes = vec![0_u8; 64 * 1_024];
            loop {
                self.stream
                    .write(&bytes, None)
                    .await
                    .map_err(|_| TestError)?;
            }
        })
    }
}

#[test]
fn shutdown_cancels_inflight_socket_operations_by_deadline() {
    let runtime = runtime();
    let resources = runtime.resources();
    let listener = Arc::new(
        TcpListener::from_std(
            StdTcpListener::bind("127.0.0.1:0").expect("bind loopback"),
            resources.clone(),
        )
        .expect("listener setup"),
    );
    let peer_listener = StdTcpListener::bind("127.0.0.1:0").expect("bind peer listener");
    let peer_address = peer_listener.local_addr().expect("peer address");
    let peer = thread::spawn(move || peer_listener.accept().expect("accept pair").0);
    let stream = StdTcpStream::connect(peer_address).expect("connect pair");
    let held_peer = peer.join().expect("peer joins");
    let stream = Arc::new(TcpStream::from_std(stream, resources).expect("stream setup"));
    let write_listener = StdTcpListener::bind("127.0.0.1:0").expect("bind write listener");
    let write_address = write_listener.local_addr().expect("write address");
    let write_peer = thread::spawn(move || write_listener.accept().expect("accept write pair").0);
    let write_stream = StdTcpStream::connect(write_address).expect("connect write pair");
    let held_write_peer = write_peer.join().expect("write peer joins");
    let write_stream = Arc::new(
        TcpStream::from_std(write_stream, runtime.resources()).expect("write stream setup"),
    );

    let accept_listener = Arc::clone(&listener);
    let _accept = runtime
        .supervise(
            ActorId::new(2).expect("actor id"),
            AsyncActorConfig::new(2).expect("actor config"),
            restart_policy(),
            Arc::new(SystemRestartRuntime::default()),
            move || PendingAccept {
                listener: Arc::clone(&accept_listener),
            },
        )
        .expect("accept actor starts");
    let read_stream = Arc::clone(&stream);
    let _read = runtime
        .supervise(
            ActorId::new(3).expect("actor id"),
            AsyncActorConfig::new(2).expect("actor config"),
            restart_policy(),
            Arc::new(SystemRestartRuntime::default()),
            move || PendingRead {
                stream: Arc::clone(&read_stream),
            },
        )
        .expect("read actor starts");
    let actor_write_stream = Arc::clone(&write_stream);
    let _write = runtime
        .supervise(
            ActorId::new(4).expect("actor id"),
            AsyncActorConfig::new(2).expect("actor config"),
            restart_policy(),
            Arc::new(SystemRestartRuntime::default()),
            move || PendingWrite {
                stream: Arc::clone(&actor_write_stream),
            },
        )
        .expect("write actor starts");

    thread::sleep(Duration::from_millis(20));
    let started = Instant::now();
    let deadline = started + Duration::from_secs(2);
    let report = runtime.shutdown(deadline);
    drop(held_peer);
    drop(held_write_peer);
    assert!(Instant::now() <= deadline);
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(
        report.stages,
        [
            ShutdownStage::RejectNewSpawns,
            ShutdownStage::CancelTopology,
            ShutdownStage::DrainActorDeadlines,
            ShutdownStage::RejectNewIo,
            ShutdownStage::SettleOperations,
            ShutdownStage::StopDrivers,
            ShutdownStage::JoinWorkers,
        ]
    );
}

#[test]
fn runtime_drop_releases_driver_threads_and_registrations() {
    let before = thread_count();
    {
        let runtime = runtime();
        let dispatcher = runtime.dispatcher();
        dispatcher
            .dispatch(WorkClass::Completion, || {})
            .expect("completion admission");
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while thread_count() > before && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(thread_count() <= before);
}

struct SlowDropActor;

struct SlowDropFuture;

impl Future for SlowDropFuture {
    type Output = Result<(), TestError>;

    fn poll(self: Pin<&mut Self>, _context: &mut std::task::Context<'_>) -> Poll<Self::Output> {
        Poll::Pending
    }
}

impl Drop for SlowDropFuture {
    fn drop(&mut self) {
        thread::sleep(Duration::from_millis(200));
    }
}

impl Actor for SlowDropActor {
    type Message = ();
    type Error = TestError;
    type Run = SlowDropFuture;

    fn run(self, _context: ActorContext<Self::Message>) -> Self::Run {
        SlowDropFuture
    }
}

#[test]
fn supervisor_drain_reports_a_missed_deadline_without_blocking_shutdown() {
    let runtime = runtime();
    let supervisor = runtime
        .supervise(
            ActorId::new(6).expect("actor id"),
            AsyncActorConfig::new(2).expect("actor config"),
            restart_policy(),
            Arc::new(SystemRestartRuntime::default()),
            || SlowDropActor,
        )
        .expect("slow actor starts");
    while supervisor.current().is_none() {
        thread::yield_now();
    }
    let started = Instant::now();
    let report = runtime.shutdown(started + Duration::from_millis(20));
    assert!(started.elapsed() < Duration::from_millis(150));
    assert!(!report.supervisors_joined);
    assert!(report.deadline_expired);
    thread::sleep(Duration::from_millis(250));
}

fn thread_count() -> usize {
    std::fs::read_dir("/proc/self/task")
        .expect("Linux task directory")
        .count()
}
