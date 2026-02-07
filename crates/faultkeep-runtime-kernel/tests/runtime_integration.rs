//! Integrated runtime fairness, I/O supervision, and shutdown tests.
#![cfg(target_os = "linux")]

use faultkeep_runtime_kernel::actor::ActorId;
use faultkeep_runtime_kernel::async_actor::{Actor, ActorContext, AsyncActorConfig};
use faultkeep_runtime_kernel::async_resource::{File, ResourceContext, TcpListener};
use faultkeep_runtime_kernel::io_driver::FileOpenOptions;
use faultkeep_runtime_kernel::runtime::{FairnessBudgets, Runtime, RuntimeConfig};
use faultkeep_runtime_kernel::supervision::{
    Jitter, RestartPolicy, SupervisedExit, SystemRestartRuntime,
};
use std::error::Error;
use std::fmt;
use std::future::{Future, poll_fn};
use std::net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

type ActorFuture = Pin<Box<dyn Future<Output = Result<(), TestError>> + Send>>;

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
