//! Temporary owned-supervisor integration before runtime construction.
use faultkeep_runtime_kernel::actor::ActorId;
use faultkeep_runtime_kernel::async_actor::{Actor, ActorContext, AsyncActorConfig};
use faultkeep_runtime_kernel::executor::{Executor, ExecutorConfig};
use faultkeep_runtime_kernel::runtime::{RuntimeSupervisor, RuntimeSupervisorError};
use faultkeep_runtime_kernel::supervision::{
    Jitter, RestartPolicy, SystemRestartRuntime, supervise,
};
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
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

struct Waiting;
impl Actor for Waiting {
    type Message = ();
    type Error = TestError;
    type Run = Pin<Box<dyn Future<Output = Result<(), TestError>> + Send>>;
    fn run(self, mut context: ActorContext<()>) -> Self::Run {
        Box::pin(async move {
            let _ = context.recv().await;
            Ok(())
        })
    }
}

#[test]
fn owner_drain_consumes_join_once_and_empty_drain_is_idempotent() {
    let executor = Arc::new(Executor::new(ExecutorConfig::default()).unwrap());
    let supervisor = supervise(
        Arc::clone(&executor),
        ActorId::new(1).unwrap(),
        AsyncActorConfig::new(1).unwrap(),
        RestartPolicy {
            maximum: 2,
            within: Duration::from_secs(60),
            minimum_backoff: Duration::from_millis(1),
            maximum_backoff: Duration::from_millis(2),
            stable_reset: None,
            jitter: Jitter::None,
        },
        Arc::new(SystemRestartRuntime::default()),
        || Waiting,
    )
    .unwrap();
    let managed = RuntimeSupervisor::course_manage(supervisor);
    let deadline = Instant::now() + Duration::from_secs(2);
    while managed.current().is_none() {
        assert!(Instant::now() < deadline, "actor startup");
        thread::yield_now();
    }
    assert!(managed.course_stop_and_drain(deadline));
    assert!(managed.current().is_none());
    assert!(managed.course_stop_and_drain(deadline));
    assert!(matches!(
        managed.join(),
        Err(RuntimeSupervisorError::AlreadyJoined)
    ));
    Arc::try_unwrap(executor).ok().unwrap().shutdown().unwrap();
}
