//! Restart supervision with bounded intensity and deterministic timing hooks.

use crate::actor::ActorId;
use crate::async_actor::{
    Actor, ActorFactory, AsyncActorConfig, AsyncActorExit, AsyncActorRef, Incarnation,
    spawn_async_actor, spawn_async_actor_work_stealing,
};
use crate::executor::Executor;
use crate::work_stealing::WorkStealingExecutor;
use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Backoff jitter selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Jitter {
    /// Use the computed delay unchanged.
    None,
    /// Add an injected random duration from zero through the computed delay.
    Full,
}

/// Validated restart limits and delay behavior.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestartPolicy {
    /// Maximum restarts admitted inside `within`.
    pub maximum: usize,
    /// Sliding window used for restart intensity.
    pub within: Duration,
    /// First restart delay.
    pub minimum_backoff: Duration,
    /// Maximum restart delay.
    pub maximum_backoff: Duration,
    /// Optional healthy runtime after which prior failures are forgotten.
    pub stable_reset: Option<Duration>,
    /// Backoff jitter behavior.
    pub jitter: Jitter,
}

impl RestartPolicy {
    /// Validates restart policy invariants.
    pub fn validate(self) -> Result<Self, SupervisionError> {
        if self.maximum == 0 || self.within.is_zero() {
            return Err(SupervisionError::InvalidPolicy);
        }
        if self.minimum_backoff > self.maximum_backoff {
            return Err(SupervisionError::InvalidPolicy);
        }
        Ok(self)
    }
}

/// Injectable monotonic clock, wait primitive, and jitter source.
pub trait RestartRuntime: Send + Sync + 'static {
    /// Returns monotonic elapsed time from an implementation-defined origin.
    fn elapsed(&self) -> Duration;
    /// Waits for a restart delay, returning false when shutdown wins.
    fn wait(&self, delay: Duration, stopping: &AtomicBool) -> bool;
    /// Selects a deterministic-or-random jitter not greater than `upper`.
    fn jitter(&self, upper: Duration) -> Duration;
}

/// Production restart runtime using monotonic time and a private pseudo-random stream.
pub struct SystemRestartRuntime {
    origin: Instant,
    random: AtomicU64,
}

impl Default for SystemRestartRuntime {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            random: AtomicU64::new(0x9e37_79b9_7f4a_7c15),
        }
    }
}

impl RestartRuntime for SystemRestartRuntime {
    fn elapsed(&self) -> Duration {
        self.origin.elapsed()
    }

    fn wait(&self, delay: Duration, stopping: &AtomicBool) -> bool {
        let deadline = Instant::now()
            .checked_add(delay)
            .unwrap_or_else(Instant::now);
        while !stopping.load(Ordering::Acquire) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return true;
            }
            thread::park_timeout(remaining);
        }
        false
    }

    fn jitter(&self, upper: Duration) -> Duration {
        let mut current = self.random.load(Ordering::Relaxed);
        loop {
            let mut next = current;
            next ^= next << 13;
            next ^= next >> 7;
            next ^= next << 17;
            match self.random.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    let ceiling = u64::try_from(upper.as_nanos()).unwrap_or(u64::MAX);
                    return Duration::from_nanos(next % ceiling.saturating_add(1));
                }
                Err(observed) => current = observed,
            }
        }
    }
}

/// Terminal result of a supervised actor.
#[derive(Debug)]
pub enum SupervisedExit<E> {
    /// The actor reached a non-restartable terminal outcome.
    Terminal(AsyncActorExit<E>),
    /// Restart intensity was exhausted; contains the last actor outcome.
    Exhausted(AsyncActorExit<E>),
    /// The executor could not create or join an incarnation.
    Runtime(String),
}

/// Control and observation handle for one supervised stable identity.
pub struct SupervisorHandle<M, E> {
    current: Arc<Mutex<Option<AsyncActorRef<M>>>>,
    stopping: Arc<AtomicBool>,
    worker: Option<JoinHandle<SupervisedExit<E>>>,
}

impl<M, E> SupervisorHandle<M, E> {
    /// Returns a reference to the current incarnation, if one is running.
    pub fn current(&self) -> Option<AsyncActorRef<M>> {
        lock(&self.current).clone()
    }

    /// Stops the current process and prevents every future restart.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(actor_ref) = lock(&self.current).as_ref() {
            let _ = actor_ref.stop();
        }
        if let Some(worker) = &self.worker {
            worker.thread().unpark();
        }
    }

    /// Waits for the supervisor loop to terminate.
    pub fn join(mut self) -> Result<SupervisedExit<E>, SupervisionError> {
        let worker = self.worker.take().ok_or(SupervisionError::AlreadyJoined)?;
        worker.join().map_err(|_| SupervisionError::WorkerPanicked)
    }
}

impl<M, E> Drop for SupervisorHandle<M, E> {
    fn drop(&mut self) {
        self.stop();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Starts a serialized restart loop around freshly-created actor state.
pub fn supervise<A, F>(
    executor: Arc<Executor>,
    id: ActorId,
    actor_config: AsyncActorConfig,
    policy: RestartPolicy,
    runtime: Arc<dyn RestartRuntime>,
    factory: F,
) -> Result<SupervisorHandle<A::Message, A::Error>, SupervisionError>
where
    A: Actor,
    F: ActorFactory<A>,
{
    supervise_on(
        SupervisorExecutor::SingleThread(executor),
        id,
        actor_config,
        policy,
        runtime,
        factory,
    )
}

pub(crate) enum SupervisorExecutor {
    SingleThread(Arc<Executor>),
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    WorkStealing(Arc<WorkStealingExecutor>),
}

pub(crate) fn supervise_on<A, F>(
    executor: SupervisorExecutor,
    id: ActorId,
    actor_config: AsyncActorConfig,
    policy: RestartPolicy,
    runtime: Arc<dyn RestartRuntime>,
    factory: F,
) -> Result<SupervisorHandle<A::Message, A::Error>, SupervisionError>
where
    A: Actor,
    F: ActorFactory<A>,
{
    let policy = policy.validate()?;
    let current = Arc::new(Mutex::new(None));
    let stopping = Arc::new(AtomicBool::new(false));
    let worker_current = Arc::clone(&current);
    let worker_stopping = Arc::clone(&stopping);
    let factory = Arc::new(Mutex::new(factory));
    let worker = thread::Builder::new()
        .name("faultkeep-supervisor".into())
        .spawn(move || {
            let mut incarnation = 1_u64;
            let mut failures = VecDeque::new();
            let mut backoff = policy.minimum_backoff;
            loop {
                if worker_stopping.load(Ordering::Acquire) {
                    return SupervisedExit::Runtime("stopped before start".into());
                }
                let started = runtime.elapsed();
                let shared_factory = Arc::clone(&factory);
                let actor_incarnation =
                    Incarnation::new(incarnation).expect("incarnation is non-zero");
                let spawned = match &executor {
                    SupervisorExecutor::SingleThread(executor) => spawn_async_actor(
                        executor,
                        id,
                        actor_incarnation,
                        actor_config,
                        move || lock(&shared_factory).create(),
                    ),
                    SupervisorExecutor::WorkStealing(executor) => spawn_async_actor_work_stealing(
                        executor,
                        id,
                        actor_incarnation,
                        actor_config,
                        move || lock(&shared_factory).create(),
                    ),
                };
                let (actor_ref, join) = match spawned {
                    Ok(pair) => pair,
                    Err(error) => return SupervisedExit::Runtime(error.to_string()),
                };
                {
                    let mut current = lock(&worker_current);
                    if worker_stopping.load(Ordering::Acquire) {
                        let _ = actor_ref.stop();
                    } else {
                        *current = Some(actor_ref);
                    }
                }
                let exit = match join.join() {
                    Ok(exit) => exit,
                    Err(error) => return SupervisedExit::Runtime(error.to_string()),
                };
                *lock(&worker_current) = None;
                if worker_stopping.load(Ordering::Acquire) {
                    return SupervisedExit::Terminal(exit);
                }
                if !matches!(
                    exit,
                    AsyncActorExit::Failed(_) | AsyncActorExit::Panicked(_)
                ) {
                    return SupervisedExit::Terminal(exit);
                }
                let now = runtime.elapsed();
                if policy
                    .stable_reset
                    .is_some_and(|stable| now.saturating_sub(started) >= stable)
                {
                    failures.clear();
                    backoff = policy.minimum_backoff;
                }
                while failures
                    .front()
                    .is_some_and(|failure| now.saturating_sub(*failure) >= policy.within)
                {
                    failures.pop_front();
                }
                if failures.len() >= policy.maximum {
                    return SupervisedExit::Exhausted(exit);
                }
                failures.push_back(now);
                let delay = match policy.jitter {
                    Jitter::None => backoff,
                    Jitter::Full => backoff.saturating_add(runtime.jitter(backoff)),
                };
                if !runtime.wait(delay, &worker_stopping) {
                    return SupervisedExit::Terminal(exit);
                }
                backoff = backoff.saturating_mul(2).min(policy.maximum_backoff);
                incarnation = match incarnation.checked_add(1) {
                    Some(next) => next,
                    None => return SupervisedExit::Runtime("incarnation exhausted".into()),
                };
            }
        })
        .map_err(SupervisionError::Thread)?;
    Ok(SupervisorHandle {
        current,
        stopping,
        worker: Some(worker),
    })
}

/// Supervisor construction or ownership error.
#[derive(Debug)]
pub enum SupervisionError {
    /// Restart limits or delays are inconsistent.
    InvalidPolicy,
    /// The supervisor thread could not be started.
    Thread(std::io::Error),
    /// The supervisor thread unwound.
    WorkerPanicked,
    /// The handle was already joined.
    AlreadyJoined,
}

impl fmt::Display for SupervisionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for SupervisionError {}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// Course adapter test; runtime integration replaces this scaffolding.
#[cfg(test)]
mod backend_tests {
    use super::*;
    use crate::async_actor::ActorContext;
    use crate::work_stealing::{InjectionPriority, LocalOrder, WorkStealingConfig};
    use std::convert::Infallible;
    use std::future::{Ready, ready};

    struct Complete;
    impl Actor for Complete {
        type Message = ();
        type Error = Infallible;
        type Run = Ready<Result<(), Infallible>>;
        fn run(self, _: ActorContext<()>) -> Self::Run {
            ready(Ok(()))
        }
    }

    #[test]
    fn work_stealing_supervisor_joins_typed_actor_completion() {
        let executor = Arc::new(
            WorkStealingExecutor::new(WorkStealingConfig {
                workers: 2,
                maximum_backlog: 4,
                local_order: LocalOrder::Lifo,
                steal_batch_size: 1,
                fairness_budget: 4,
                injection_priority: InjectionPriority::LocalFirst,
            })
            .unwrap(),
        );
        let supervisor = supervise_on(
            SupervisorExecutor::WorkStealing(executor.clone()),
            ActorId::new(1).unwrap(),
            AsyncActorConfig::new(1).unwrap(),
            RestartPolicy {
                maximum: 1,
                within: Duration::from_secs(1),
                minimum_backoff: Duration::ZERO,
                maximum_backoff: Duration::ZERO,
                stable_reset: None,
                jitter: Jitter::None,
            },
            Arc::new(SystemRestartRuntime::default()),
            || Complete,
        )
        .unwrap();
        assert!(matches!(
            supervisor.join().unwrap(),
            SupervisedExit::Terminal(AsyncActorExit::Completed)
        ));
        Arc::try_unwrap(executor).ok().unwrap().shutdown().unwrap();
    }
}
