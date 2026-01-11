//! Restart-supervision integration tests.

use faultkeep_runtime_kernel::actor::ActorId;
use faultkeep_runtime_kernel::async_actor::{
    Actor, ActorContext, AsyncActorConfig, AsyncActorExit, AsyncSendError,
};
use faultkeep_runtime_kernel::executor::{Executor, ExecutorConfig};
use faultkeep_runtime_kernel::supervision::{
    Jitter, RestartPolicy, RestartRuntime, SupervisedExit, supervise,
};
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct TestError;
impl fmt::Display for TestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("test failure")
    }
}
impl Error for TestError {}

type ActorFuture = Pin<Box<dyn Future<Output = Result<(), TestError>> + Send>>;

#[derive(Clone, Copy, Debug)]
enum Command {
    Fail,
}

struct Controlled;
impl Actor for Controlled {
    type Message = Command;
    type Error = TestError;
    type Run = ActorFuture;

    fn run(self, mut context: ActorContext<Command>) -> Self::Run {
        Box::pin(async move {
            match context.recv().await {
                Some(Command::Fail) => Err(TestError),
                None => Ok(()),
            }
        })
    }
}

struct DeterministicRuntime {
    now_nanos: AtomicU64,
    waits: Mutex<Vec<Duration>>,
    jitter: Duration,
}

impl DeterministicRuntime {
    fn new(jitter: Duration) -> Self {
        Self {
            now_nanos: AtomicU64::new(0),
            waits: Mutex::new(Vec::new()),
            jitter,
        }
    }
}

impl RestartRuntime for DeterministicRuntime {
    fn elapsed(&self) -> Duration {
        Duration::from_nanos(self.now_nanos.load(Ordering::Acquire))
    }

    fn wait(&self, delay: Duration, stopping: &std::sync::atomic::AtomicBool) -> bool {
        self.waits.lock().unwrap().push(delay);
        self.now_nanos.fetch_add(
            u64::try_from(delay.as_nanos()).unwrap_or(u64::MAX),
            Ordering::AcqRel,
        );
        !stopping.load(Ordering::Acquire)
    }

    fn jitter(&self, upper: Duration) -> Duration {
        self.jitter.min(upper)
    }
}

fn policy(maximum: usize) -> RestartPolicy {
    RestartPolicy {
        maximum,
        within: Duration::from_secs(60),
        minimum_backoff: Duration::from_millis(2),
        maximum_backoff: Duration::from_millis(8),
        stable_reset: None,
        jitter: Jitter::Full,
    }
}

#[test]
fn rapid_failure_storm_is_bounded_with_deterministic_backoff() {
    let executor = Arc::new(Executor::new(ExecutorConfig { max_tasks: 4 }).unwrap());
    let runtime = Arc::new(DeterministicRuntime::new(Duration::from_millis(1)));
    let attempts = Arc::new(AtomicUsize::new(0));
    let supervisor = supervise::<Controlled, _>(
        Arc::clone(&executor),
        ActorId::new(1).unwrap(),
        AsyncActorConfig::new(1).unwrap(),
        policy(2),
        runtime.clone(),
        {
            let attempts = Arc::clone(&attempts);
            move || {
                attempts.fetch_add(1, Ordering::AcqRel);
                panic!("startup poison")
            }
        },
    )
    .unwrap();
    assert!(matches!(
        supervisor.join().unwrap(),
        SupervisedExit::Exhausted(AsyncActorExit::Panicked(_))
    ));
    assert_eq!(attempts.load(Ordering::Acquire), 3);
    assert_eq!(
        *runtime.waits.lock().unwrap(),
        [Duration::from_millis(3), Duration::from_millis(5)]
    );
    Arc::try_unwrap(executor).ok().unwrap().shutdown().unwrap();
}

#[test]
fn restart_replaces_mailbox_and_fences_stale_references() {
    let executor = Arc::new(Executor::new(ExecutorConfig { max_tasks: 4 }).unwrap());
    let runtime = Arc::new(DeterministicRuntime::new(Duration::ZERO));
    let supervisor = supervise(
        Arc::clone(&executor),
        ActorId::new(1).unwrap(),
        AsyncActorConfig::new(2).unwrap(),
        policy(3),
        runtime,
        || Controlled,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    let first = loop {
        if let Some(actor_ref) = supervisor.current() {
            break actor_ref;
        }
        assert!(Instant::now() < deadline);
        thread::yield_now();
    };
    first.try_send(Command::Fail).unwrap();
    let second = loop {
        if let Some(actor_ref) = supervisor.current()
            && actor_ref.incarnation() != first.incarnation()
        {
            break actor_ref;
        }
        assert!(Instant::now() < deadline);
        thread::yield_now();
    };
    assert_eq!(second.incarnation().get(), first.incarnation().get() + 1);
    assert!(matches!(
        first.try_send(Command::Fail),
        Err(AsyncSendError::Closed(Command::Fail))
    ));
    supervisor.stop();
    assert!(matches!(
        supervisor.join().unwrap(),
        SupervisedExit::Terminal(AsyncActorExit::Cancelled(_) | AsyncActorExit::Completed)
    ));
    Arc::try_unwrap(executor).ok().unwrap().shutdown().unwrap();
}

struct StableThenFail {
    runtime: Arc<DeterministicRuntime>,
    stable: bool,
}
impl Actor for StableThenFail {
    type Message = ();
    type Error = TestError;
    type Run = ActorFuture;
    fn run(self, _context: ActorContext<()>) -> Self::Run {
        Box::pin(async move {
            if self.stable {
                self.runtime
                    .now_nanos
                    .fetch_add(10_000_000, Ordering::AcqRel);
            }
            Err(TestError)
        })
    }
}

#[test]
fn stable_runtime_explicitly_resets_intensity_history() {
    let executor = Arc::new(Executor::new(ExecutorConfig { max_tasks: 4 }).unwrap());
    let runtime = Arc::new(DeterministicRuntime::new(Duration::ZERO));
    let attempts = Arc::new(AtomicUsize::new(0));
    let supervisor = supervise(
        Arc::clone(&executor),
        ActorId::new(1).unwrap(),
        AsyncActorConfig::new(1).unwrap(),
        RestartPolicy {
            maximum: 2,
            stable_reset: Some(Duration::from_millis(5)),
            ..policy(2)
        },
        runtime.clone(),
        {
            let runtime = runtime.clone();
            let attempts = attempts.clone();
            move || {
                let count = attempts.fetch_add(1, Ordering::AcqRel);
                StableThenFail {
                    runtime: runtime.clone(),
                    stable: count == 1,
                }
            }
        },
    )
    .unwrap();
    assert!(matches!(
        supervisor.join().unwrap(),
        SupervisedExit::Exhausted(AsyncActorExit::Failed(_))
    ));
    assert_eq!(attempts.load(Ordering::Acquire), 4);
    Arc::try_unwrap(executor).ok().unwrap().shutdown().unwrap();
}
