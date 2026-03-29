//! Durable asynchronous dispatcher with lease and terminal-result fencing.

use faultkeep_functions::{
    delivery::{DeliveryError, DeliveryLease},
    model::{FunctionId, FunctionRevision, Invocation, PayloadReference},
    postgres_store::PostgresInvocationStore,
};
use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Durable operations required by the bounded dispatcher.
pub trait DurableQueue: Send + Sync + 'static {
    /// Leases one eligible item.
    fn lease(
        &self,
        owner: &str,
        owner_epoch: u64,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<Option<DeliveryLease>, DeliveryError>;
    /// Reads only the item still owned by the supplied lease.
    fn leased_invocation(
        &self,
        lease: &DeliveryLease,
        now_ms: u64,
    ) -> Result<Invocation, DeliveryError>;
    /// Commits one terminal success before acknowledgment.
    fn succeed(
        &self,
        lease: &DeliveryLease,
        result: &PayloadReference,
        revision: &FunctionRevision,
        now_ms: u64,
    ) -> Result<(), DeliveryError>;
    /// Schedules a retry or transitions to the dead-letter state.
    fn fail(
        &self,
        lease: &DeliveryLease,
        revision: &FunctionRevision,
        reason: &str,
        now_ms: u64,
    ) -> Result<(), DeliveryError>;
}

impl DurableQueue for PostgresInvocationStore {
    fn lease(
        &self,
        owner: &str,
        owner_epoch: u64,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<Option<DeliveryLease>, DeliveryError> {
        Self::lease(self, owner, owner_epoch, now_ms, lease_ms)
    }

    fn leased_invocation(
        &self,
        lease: &DeliveryLease,
        now_ms: u64,
    ) -> Result<Invocation, DeliveryError> {
        Self::leased_invocation(self, lease, now_ms)
    }

    fn succeed(
        &self,
        lease: &DeliveryLease,
        result: &PayloadReference,
        revision: &FunctionRevision,
        now_ms: u64,
    ) -> Result<(), DeliveryError> {
        Self::succeed(self, lease, result, revision, now_ms)
    }

    fn fail(
        &self,
        lease: &DeliveryLease,
        revision: &FunctionRevision,
        reason: &str,
        now_ms: u64,
    ) -> Result<(), DeliveryError> {
        Self::fail(self, lease, revision, reason, now_ms)
    }
}

/// Authorization-gated worker transport used only after durable leasing.
pub trait AuthorizedAsyncDelivery: Send + Sync + 'static {
    /// Delivers one leased invocation and returns a digest-bound result.
    fn deliver(
        &self,
        invocation: &Invocation,
        revision: &FunctionRevision,
    ) -> Result<PayloadReference, AsyncDeliveryFailure>;
}

/// Bounded worker delivery failure safe to persist in a retry record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncDeliveryFailure {
    /// Authenticated endpoint is temporarily unavailable.
    Unavailable,
    /// Worker rejected the current generation or control fence.
    Fenced,
    /// Request exceeded its absolute deadline.
    Deadline,
    /// Worker response failed framing, digest, or size validation.
    InvalidResponse,
}

impl AsyncDeliveryFailure {
    const fn reason(self) -> &'static str {
        match self {
            Self::Unavailable => "worker_unavailable",
            Self::Fenced => "worker_fenced",
            Self::Deadline => "worker_deadline",
            Self::InvalidResponse => "invalid_worker_response",
        }
    }
}

/// One dispatcher iteration result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DispatchOutcome {
    /// No eligible durable item exists.
    Idle,
    /// A result was committed before the worker acknowledgment boundary.
    Succeeded(DeliveryLease),
    /// Failure was durably scheduled for retry or dead-lettering.
    Failed(DeliveryLease, AsyncDeliveryFailure),
    /// A leased item referenced a catalog revision not currently available.
    CatalogMissing(DeliveryLease),
}

/// Atomic, freshness-bounded view of the controller-selected function revisions.
pub struct CurrentRevisionCatalog {
    state: RwLock<RevisionCatalogState>,
    stale_after: Duration,
}

struct RevisionCatalogState {
    revisions: BTreeMap<FunctionId, FunctionRevision>,
    refreshed_at: Option<Instant>,
}

impl CurrentRevisionCatalog {
    /// Creates an empty catalog that is not current until the first snapshot arrives.
    ///
    /// # Errors
    /// Rejects a zero or excessive freshness window.
    pub fn new(stale_after: Duration) -> Result<Self, DeliveryError> {
        if stale_after.is_zero() || stale_after > Duration::from_secs(86_400) {
            return Err(DeliveryError::InvalidConfiguration);
        }
        Ok(Self {
            state: RwLock::new(RevisionCatalogState {
                revisions: BTreeMap::new(),
                refreshed_at: None,
            }),
            stale_after,
        })
    }

    /// Atomically replaces the current revision view after validating its keys.
    ///
    /// # Errors
    /// Rejects a malformed revision or a key that does not match the revision.
    pub fn replace(
        &self,
        revisions: BTreeMap<FunctionId, FunctionRevision>,
    ) -> Result<(), DeliveryError> {
        if revisions.iter().any(|(function_id, revision)| {
            function_id != &revision.function_id || revision.validate().is_err()
        }) {
            return Err(DeliveryError::InvalidConfiguration);
        }
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.revisions = revisions;
        state.refreshed_at = Some(Instant::now());
        Ok(())
    }

    /// Returns one coherent current snapshot, or `None` when absent or stale.
    pub fn current(&self) -> Option<BTreeMap<FunctionId, FunctionRevision>> {
        let state = self.state.read().ok()?;
        state
            .refreshed_at
            .is_some_and(|refreshed| refreshed.elapsed() <= self.stale_after)
            .then(|| state.revisions.clone())
    }

    /// Marks an unchanged authenticated snapshot as freshly observed.
    pub fn mark_current(&self) {
        if let Ok(mut state) = self.state.write()
            && state.refreshed_at.is_some()
        {
            state.refreshed_at = Some(Instant::now());
        }
    }

    /// Reports whether a snapshot exists and remains within its freshness bound.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.current().is_some()
    }
}

/// Result of one bounded dispatcher service tick.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DispatcherTick {
    /// Delivery is intentionally disabled; no durable queue operation occurred.
    Disabled,
    /// No current revision catalog exists; no durable queue operation occurred.
    CatalogUnavailable,
    /// Outcomes from at most the configured batch bound.
    Dispatched(Vec<DispatchOutcome>),
}

/// Fail-closed service wrapper around [`AsyncDispatcher`].
pub struct AsyncDispatcherService {
    dispatcher: Option<Arc<AsyncDispatcher>>,
    catalog: Arc<CurrentRevisionCatalog>,
    maximum_batch: NonZeroUsize,
}

/// Running bounded durable-dispatch loop.
pub struct AsyncDispatcherHandle {
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl AsyncDispatcherHandle {
    /// Stops the dispatcher and joins its worker thread.
    pub fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Starts a bounded dispatcher loop which never leases without a current catalog.
///
/// # Errors
/// Rejects zero or excessive polling intervals.
pub fn spawn_async_dispatcher(
    service: AsyncDispatcherService,
    poll_interval: Duration,
) -> Result<AsyncDispatcherHandle, DeliveryError> {
    if poll_interval.is_zero() || poll_interval > Duration::from_secs(60) {
        return Err(DeliveryError::InvalidConfiguration);
    }
    let shutdown = Arc::new(AtomicBool::new(false));
    let worker_shutdown = Arc::clone(&shutdown);
    let thread = thread::spawn(move || {
        while !worker_shutdown.load(Ordering::Acquire) {
            match service.run_once(epoch_millis()) {
                Ok(DispatcherTick::Dispatched(outcomes)) => {
                    for outcome in outcomes {
                        match outcome {
                            DispatchOutcome::Succeeded(lease) => tracing::info!(
                                invocation_id = %lease.invocation_id.0,
                                attempt = lease.attempt,
                                "asynchronous invocation completed"
                            ),
                            DispatchOutcome::Failed(lease, failure) => tracing::warn!(
                                invocation_id = %lease.invocation_id.0,
                                attempt = lease.attempt,
                                failure = ?failure,
                                "asynchronous invocation delivery failed"
                            ),
                            DispatchOutcome::CatalogMissing(lease) => tracing::warn!(
                                invocation_id = %lease.invocation_id.0,
                                "asynchronous invocation catalog entry unavailable"
                            ),
                            DispatchOutcome::Idle => {}
                        }
                    }
                }
                Ok(DispatcherTick::Disabled | DispatcherTick::CatalogUnavailable) => {}
                Err(error) => tracing::warn!(%error, "asynchronous dispatcher tick failed"),
            }
            thread::sleep(poll_interval);
        }
    });
    Ok(AsyncDispatcherHandle {
        shutdown,
        thread: Some(thread),
    })
}

fn epoch_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or(u64::MAX)
}

impl AsyncDispatcherService {
    /// Creates a packaged disabled dispatcher that can never lease queue work.
    #[must_use]
    pub fn disabled(catalog: Arc<CurrentRevisionCatalog>, maximum_batch: NonZeroUsize) -> Self {
        Self {
            dispatcher: None,
            catalog,
            maximum_batch,
        }
    }

    /// Creates a dispatcher backed by an explicitly authorized delivery transport.
    #[must_use]
    pub fn enabled(
        dispatcher: Arc<AsyncDispatcher>,
        catalog: Arc<CurrentRevisionCatalog>,
        maximum_batch: NonZeroUsize,
    ) -> Self {
        Self {
            dispatcher: Some(dispatcher),
            catalog,
            maximum_batch,
        }
    }

    /// Runs a bounded batch without leasing when disabled or when the catalog is stale.
    ///
    /// # Errors
    /// Returns a durable queue error from an enabled dispatcher.
    pub fn run_once(&self, now_ms: u64) -> Result<DispatcherTick, DeliveryError> {
        let Some(dispatcher) = &self.dispatcher else {
            return Ok(DispatcherTick::Disabled);
        };
        let Some(revisions) = self.catalog.current() else {
            return Ok(DispatcherTick::CatalogUnavailable);
        };
        let mut outcomes = Vec::with_capacity(self.maximum_batch.get());
        for _ in 0..self.maximum_batch.get() {
            let outcome = dispatcher.run_once(&revisions, now_ms)?;
            let idle = matches!(outcome, DispatchOutcome::Idle);
            outcomes.push(outcome);
            if idle {
                break;
            }
        }
        Ok(DispatcherTick::Dispatched(outcomes))
    }

    /// Readiness requires both an authorized delivery transport and a current catalog.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.dispatcher.is_some() && self.catalog.is_current()
    }
}

/// Single-iteration durable dispatcher safe to drive from a bounded loop.
pub struct AsyncDispatcher {
    queue: Arc<dyn DurableQueue>,
    delivery: Arc<dyn AuthorizedAsyncDelivery>,
    owner: String,
    owner_epoch: u64,
    lease_ms: u64,
}

impl AsyncDispatcher {
    /// Creates a fenced dispatcher incarnation.
    ///
    /// # Errors
    /// Rejects malformed ownership or lease bounds.
    pub fn new(
        queue: Arc<dyn DurableQueue>,
        delivery: Arc<dyn AuthorizedAsyncDelivery>,
        owner: String,
        owner_epoch: u64,
        lease_ms: u64,
    ) -> Result<Self, DeliveryError> {
        if owner.is_empty()
            || owner.len() > 128
            || !owner
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            || owner_epoch == 0
            || !(100..=300_000).contains(&lease_ms)
        {
            return Err(DeliveryError::InvalidConfiguration);
        }
        Ok(Self {
            queue,
            delivery,
            owner,
            owner_epoch,
            lease_ms,
        })
    }

    /// Leases and resolves at most one invocation.
    ///
    /// A successful result is committed before this method returns. A delivery
    /// error is persisted through the store's retry/dead-letter transition.
    pub fn run_once(
        &self,
        revisions: &BTreeMap<FunctionId, FunctionRevision>,
        now_ms: u64,
    ) -> Result<DispatchOutcome, DeliveryError> {
        let Some(lease) = self
            .queue
            .lease(&self.owner, self.owner_epoch, now_ms, self.lease_ms)?
        else {
            return Ok(DispatchOutcome::Idle);
        };
        let invocation = self.queue.leased_invocation(&lease, now_ms)?;
        let Some(revision) = revisions
            .get(&invocation.function_id)
            .filter(|revision| revision.metadata.id.0 == invocation.revision_id.0)
        else {
            // The lease expires back to queued; no unrelated revision policy is applied.
            return Ok(DispatchOutcome::CatalogMissing(lease));
        };
        match self.delivery.deliver(&invocation, revision) {
            Ok(result) => {
                self.queue.succeed(&lease, &result, revision, now_ms)?;
                Ok(DispatchOutcome::Succeeded(lease))
            }
            Err(error) => {
                self.queue.fail(&lease, revision, error.reason(), now_ms)?;
                Ok(DispatchOutcome::Failed(lease, error))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use faultkeep_control::model::{ObjectMeta, ProjectId, ResourceId, ResourceVersion};
    use faultkeep_functions::model::{
        FunctionResources, FunctionRevisionId, InvocationId, InvocationState, RetryPolicy,
    };
    use sha2::{Digest, Sha256};
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    struct FakeQueue {
        invocation: Invocation,
        terminal: Mutex<Option<&'static str>>,
    }

    impl DurableQueue for FakeQueue {
        fn lease(
            &self,
            _owner: &str,
            _owner_epoch: u64,
            _now_ms: u64,
            _lease_ms: u64,
        ) -> Result<Option<DeliveryLease>, DeliveryError> {
            if self.terminal.lock().unwrap().is_some() {
                return Ok(None);
            }
            Ok(Some(DeliveryLease {
                invocation_id: self.invocation.id.clone(),
                owner: "dispatcher-1".into(),
                owner_epoch: 1,
                lease_token: 1,
                lease_until_ms: 2_000,
                attempt: 1,
            }))
        }

        fn leased_invocation(
            &self,
            _lease: &DeliveryLease,
            _now_ms: u64,
        ) -> Result<Invocation, DeliveryError> {
            Ok(self.invocation.clone())
        }

        fn succeed(
            &self,
            _lease: &DeliveryLease,
            _result: &PayloadReference,
            _revision: &FunctionRevision,
            _now_ms: u64,
        ) -> Result<(), DeliveryError> {
            let mut terminal = self.terminal.lock().unwrap();
            if terminal.replace("succeeded").is_some() {
                return Err(DeliveryError::Terminal);
            }
            Ok(())
        }

        fn fail(
            &self,
            _lease: &DeliveryLease,
            _revision: &FunctionRevision,
            _reason: &str,
            _now_ms: u64,
        ) -> Result<(), DeliveryError> {
            let mut terminal = self.terminal.lock().unwrap();
            if terminal.replace("failed").is_some() {
                return Err(DeliveryError::Terminal);
            }
            Ok(())
        }
    }

    struct Delivery(Result<PayloadReference, AsyncDeliveryFailure>);

    impl AuthorizedAsyncDelivery for Delivery {
        fn deliver(
            &self,
            _invocation: &Invocation,
            _revision: &FunctionRevision,
        ) -> Result<PayloadReference, AsyncDeliveryFailure> {
            self.0.clone()
        }
    }

    struct CountingQueue(AtomicUsize);

    impl DurableQueue for CountingQueue {
        fn lease(
            &self,
            _owner: &str,
            _owner_epoch: u64,
            _now_ms: u64,
            _lease_ms: u64,
        ) -> Result<Option<DeliveryLease>, DeliveryError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(None)
        }

        fn leased_invocation(
            &self,
            _lease: &DeliveryLease,
            _now_ms: u64,
        ) -> Result<Invocation, DeliveryError> {
            Err(DeliveryError::Unavailable)
        }

        fn succeed(
            &self,
            _lease: &DeliveryLease,
            _result: &PayloadReference,
            _revision: &FunctionRevision,
            _now_ms: u64,
        ) -> Result<(), DeliveryError> {
            Err(DeliveryError::Unavailable)
        }

        fn fail(
            &self,
            _lease: &DeliveryLease,
            _revision: &FunctionRevision,
            _reason: &str,
            _now_ms: u64,
        ) -> Result<(), DeliveryError> {
            Err(DeliveryError::Unavailable)
        }
    }

    fn revision() -> FunctionRevision {
        FunctionRevision {
            metadata: ObjectMeta {
                id: ResourceId("revision-1".into()),
                resource_version: ResourceVersion(1),
                generation: 1,
                name: "revision-1".into(),
            },
            function_id: FunctionId("function-1".into()),
            release_digest: "aa".repeat(32),
            artifact_size_bytes: 1_024,
            handler: "handler".into(),
            resources: FunctionResources {
                cpu_millis: 100,
                memory_bytes: 1_024,
            },
            timeout_ms: 1_000,
            max_concurrency: 1,
            retry: RetryPolicy {
                max_attempts: 2,
                initial_backoff_ms: 10,
                maximum_backoff_ms: 100,
                jitter_ms: 0,
            },
            configuration_refs: Vec::new(),
            secret_refs: Vec::new(),
            protocol_major: 1,
            protocol_minor: 0,
            minimum_protocol_minor: 0,
            max_request_bytes: 1_024,
            max_response_bytes: 1_024,
            maximum_age_ms: 10_000,
            result_retention_ms: 10_000,
        }
    }

    fn invocation() -> Invocation {
        let bytes = b"request".to_vec();
        Invocation {
            id: InvocationId("invocation-1".into()),
            project_id: ProjectId("project-1".into()),
            function_id: FunctionId("function-1".into()),
            revision_id: FunctionRevisionId("revision-1".into()),
            payload: PayloadReference::Inline {
                sha256: format!("{:x}", Sha256::digest(&bytes)),
                bytes,
            },
            created_at_ms: 1,
            deadline_ms: 10_000,
            state: InvocationState::Queued {
                available_at_ms: 1,
                attempt: 1,
            },
        }
    }

    #[test]
    fn commits_success_once_before_becoming_idle() {
        let bytes = b"result".to_vec();
        let queue = Arc::new(FakeQueue {
            invocation: invocation(),
            terminal: Mutex::new(None),
        });
        let dispatcher = AsyncDispatcher::new(
            queue,
            Arc::new(Delivery(Ok(PayloadReference::Inline {
                sha256: format!("{:x}", Sha256::digest(&bytes)),
                bytes,
            }))),
            "dispatcher-1".into(),
            1,
            1_000,
        )
        .unwrap();
        let revisions = BTreeMap::from([(FunctionId("function-1".into()), revision())]);
        assert!(matches!(
            dispatcher.run_once(&revisions, 10).unwrap(),
            DispatchOutcome::Succeeded(_)
        ));
        assert_eq!(
            dispatcher.run_once(&revisions, 11).unwrap(),
            DispatchOutcome::Idle
        );
    }

    #[test]
    fn persists_delivery_failure_before_returning() {
        let queue = Arc::new(FakeQueue {
            invocation: invocation(),
            terminal: Mutex::new(None),
        });
        let dispatcher = AsyncDispatcher::new(
            queue,
            Arc::new(Delivery(Err(AsyncDeliveryFailure::Unavailable))),
            "dispatcher-1".into(),
            1,
            1_000,
        )
        .unwrap();
        let revisions = BTreeMap::from([(FunctionId("function-1".into()), revision())]);
        assert!(matches!(
            dispatcher.run_once(&revisions, 10).unwrap(),
            DispatchOutcome::Failed(_, AsyncDeliveryFailure::Unavailable)
        ));
    }

    #[test]
    fn disabled_service_never_leases_and_never_becomes_ready() {
        let queue = Arc::new(CountingQueue(AtomicUsize::new(0)));
        let dispatcher = Arc::new(
            AsyncDispatcher::new(
                queue.clone(),
                Arc::new(Delivery(Err(AsyncDeliveryFailure::Unavailable))),
                "dispatcher-1".into(),
                1,
                1_000,
            )
            .unwrap(),
        );
        let catalog = Arc::new(CurrentRevisionCatalog::new(Duration::from_secs(30)).unwrap());
        catalog
            .replace(BTreeMap::from([(
                FunctionId("function-1".into()),
                revision(),
            )]))
            .unwrap();
        let service = AsyncDispatcherService::disabled(catalog, NonZeroUsize::new(16).unwrap());

        assert_eq!(service.run_once(10).unwrap(), DispatcherTick::Disabled);
        assert!(!service.is_ready());
        assert_eq!(queue.0.load(Ordering::Relaxed), 0);
        drop(dispatcher);
    }

    #[test]
    fn enabled_service_does_not_lease_without_a_current_catalog() {
        let queue = Arc::new(CountingQueue(AtomicUsize::new(0)));
        let dispatcher = Arc::new(
            AsyncDispatcher::new(
                queue.clone(),
                Arc::new(Delivery(Err(AsyncDeliveryFailure::Unavailable))),
                "dispatcher-1".into(),
                1,
                1_000,
            )
            .unwrap(),
        );
        let catalog = Arc::new(CurrentRevisionCatalog::new(Duration::from_secs(30)).unwrap());
        let service =
            AsyncDispatcherService::enabled(dispatcher, catalog, NonZeroUsize::new(16).unwrap());

        assert_eq!(
            service.run_once(10).unwrap(),
            DispatcherTick::CatalogUnavailable
        );
        assert!(!service.is_ready());
        assert_eq!(queue.0.load(Ordering::Relaxed), 0);
    }
}
