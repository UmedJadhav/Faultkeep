//! Durable asynchronous delivery semantics and dead-letter administration.

use crate::model::{
    FunctionId, FunctionRevision, FunctionRevisionId, Invocation, InvocationId, InvocationState,
    PayloadReference, ProjectQuota,
};
use faultkeep_control::model::ProjectId;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

/// PostgreSQL schema contract for a driver adapter.
pub const POSTGRES_INVOCATION_MIGRATION: &str = "CREATE SEQUENCE IF NOT EXISTS function_invocation_id_seq; CREATE SEQUENCE IF NOT EXISTS function_dispatch_fairness_seq; CREATE TABLE IF NOT EXISTS function_invocations (invocation_id text PRIMARY KEY, project_id text NOT NULL, function_id text NOT NULL, revision_id text NOT NULL, payload jsonb NOT NULL, created_at_ms bigint NOT NULL, deadline_ms bigint NOT NULL, state text NOT NULL, available_at_ms bigint, attempt integer NOT NULL, lease_owner text, lease_owner_epoch bigint, lease_until_ms bigint, terminal jsonb, CHECK (attempt > 0), CHECK ((state IN ('succeeded','failed','dead_lettered')) = (terminal IS NOT NULL))); CREATE INDEX IF NOT EXISTS function_invocations_dispatch_idx ON function_invocations(state,available_at_ms,invocation_id); CREATE TABLE IF NOT EXISTS function_results (invocation_id text PRIMARY KEY REFERENCES function_invocations(invocation_id), terminal_kind text NOT NULL, result jsonb NOT NULL, completed_at_ms bigint NOT NULL); CREATE TABLE IF NOT EXISTS function_dispatcher_epochs (owner text PRIMARY KEY, owner_epoch bigint NOT NULL CHECK(owner_epoch > 0)); CREATE TABLE IF NOT EXISTS function_dispatch_fairness (project_id text PRIMARY KEY, last_leased_sequence bigint NOT NULL CHECK(last_leased_sequence >= 0)); CREATE TABLE IF NOT EXISTS function_invocation_rate_windows (project_id text PRIMARY KEY, starts_at_ms bigint NOT NULL CHECK(starts_at_ms >= 0), admitted bigint NOT NULL CHECK(admitted > 0)); CREATE TABLE IF NOT EXISTS function_invocation_limits (function_id text PRIMARY KEY, project_id text NOT NULL, project_in_flight_limit bigint NOT NULL CHECK(project_in_flight_limit > 0), function_in_flight_limit bigint NOT NULL CHECK(function_in_flight_limit > 0)); CREATE INDEX IF NOT EXISTS function_invocation_limits_project_idx ON function_invocation_limits(project_id);";

/// Additive durable policy metadata and an audit trail for bounded retention.
/// Existing rows remain ineligible until their policy is explicitly known.
pub const POSTGRES_RETENTION_MIGRATION: &str = "ALTER TABLE function_invocations ADD COLUMN IF NOT EXISTS payload_retention_ms bigint CHECK(payload_retention_ms > 0); ALTER TABLE function_invocations ADD COLUMN IF NOT EXISTS result_retention_ms bigint CHECK(result_retention_ms > 0); CREATE TABLE IF NOT EXISTS function_retention_audit (sequence bigserial PRIMARY KEY, project_id text NOT NULL, invocation_id text NOT NULL, disposition text NOT NULL CHECK(disposition IN ('payload_expired','result_expired','dead_letter_expired')), actor text NOT NULL, policy_ms bigint NOT NULL CHECK(policy_ms > 0), happened_at_ms bigint NOT NULL CHECK(happened_at_ms >= 0)); CREATE INDEX IF NOT EXISTS function_retention_audit_project_idx ON function_retention_audit(project_id,happened_at_ms,sequence);";

/// Dispatcher lease with owner fencing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveryLease {
    /// Stable invocation ID.
    pub invocation_id: InvocationId,
    /// Dispatcher owner.
    pub owner: String,
    /// Monotonic owner epoch.
    pub owner_epoch: u64,
    /// Unique issuance fence; never reused within this store lifetime.
    pub lease_token: u64,
    /// Lease deadline.
    pub lease_until_ms: u64,
    /// Current delivery attempt.
    pub attempt: u32,
}

/// Authorized dead-letter operation.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DlqPermission {
    /// View dead-lettered invocation identities.
    Inspect,
    /// Requeue a dead-lettered invocation.
    Replay,
    /// Permanently remove a dead-lettered invocation's request body.
    Purge,
}

/// Authenticated dead-letter principal.
pub struct DlqPrincipal<'a> {
    /// Project boundary.
    pub project_id: &'a ProjectId,
    /// Explicit permissions.
    pub permissions: &'a BTreeSet<DlqPermission>,
}

/// Permission required by the internal retention reconciler.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RetentionPermission {
    /// Expire queued payloads and ordinary terminal results under stored policy.
    ExpirePayloadsAndResults,
    /// Expire dead letters only after the declared dead-letter policy elapses.
    ExpireDeadLetters,
}

/// Explicitly authorized identity for policy-driven retention.
pub struct RetentionPrincipal<'a> {
    /// Bounded identity recorded in the immutable retention audit.
    pub actor: &'a str,
    /// Explicit retention permissions.
    pub permissions: &'a BTreeSet<RetentionPermission>,
}

/// Validated bounds for one retention transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionPolicy {
    dead_letter_retention_ms: u64,
    maximum_batch: u16,
}

impl RetentionPolicy {
    /// Creates a non-zero retention policy with a bounded transaction size.
    pub fn new(dead_letter_retention_ms: u64, maximum_batch: u16) -> Result<Self, DeliveryError> {
        if dead_letter_retention_ms == 0 || maximum_batch == 0 || maximum_batch > 1_024 {
            return Err(DeliveryError::InvalidConfiguration);
        }
        Ok(Self {
            dead_letter_retention_ms,
            maximum_batch,
        })
    }

    /// Dead-letter retention interval in milliseconds.
    #[must_use]
    pub const fn dead_letter_retention_ms(self) -> u64 {
        self.dead_letter_retention_ms
    }

    /// Maximum rows changed by one transaction.
    #[must_use]
    pub const fn maximum_batch(self) -> u16 {
        self.maximum_batch
    }
}

/// Counts durable records expired by one bounded reconciliation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RetentionReport {
    /// Queued payload records that were no longer deliverable.
    pub expired_payloads: u16,
    /// Successful or failed terminal results past revision policy.
    pub expired_results: u16,
    /// Dead letters past the separately authorized policy.
    pub expired_dead_letters: u16,
}

impl RetentionReport {
    /// Total records removed by this transaction.
    #[must_use]
    pub const fn total(self) -> u16 {
        self.expired_payloads
            .saturating_add(self.expired_results)
            .saturating_add(self.expired_dead_letters)
    }
}

/// Bounded durable in-memory conformance model for the PostgreSQL adapter.
pub struct AsyncInvocationStore {
    rows: BTreeMap<InvocationId, Invocation>,
    quotas: BTreeMap<ProjectId, ProjectQuota>,
    pool_limit: u32,
    pool_in_use: u32,
    available: bool,
    next_id: u64,
    next_lease_token: u64,
    latest_owner_epoch: BTreeMap<String, u64>,
    function_limits: BTreeMap<FunctionId, (u64, u64)>,
    rate_windows: BTreeMap<ProjectId, (u64, u64)>,
    project_fairness: BTreeMap<ProjectId, u64>,
    next_fairness_sequence: u64,
}

impl AsyncInvocationStore {
    /// Creates an isolated, bounded queue pool.
    pub fn new(
        quotas: BTreeMap<ProjectId, ProjectQuota>,
        function_limits: BTreeMap<FunctionId, (u64, u64)>,
        pool_limit: u32,
    ) -> Result<Self, DeliveryError> {
        if pool_limit == 0
            || quotas.values().any(|quota| {
                quota.invocations_per_window == 0
                    || quota.window_ms == 0
                    || quota.queued_limit == 0
                    || quota.in_flight_limit == 0
            })
        {
            return Err(DeliveryError::InvalidConfiguration);
        }
        Ok(Self {
            rows: BTreeMap::new(),
            quotas,
            pool_limit,
            pool_in_use: 0,
            available: true,
            next_id: 1,
            next_lease_token: 1,
            latest_owner_epoch: BTreeMap::new(),
            function_limits,
            rate_windows: BTreeMap::new(),
            project_fairness: BTreeMap::new(),
            next_fairness_sequence: 1,
        })
    }

    /// Models database failover without losing durable rows.
    pub fn set_available(&mut self, available: bool) {
        self.available = available;
    }

    /// Records slots consumed by the isolated adapter pool outside this owner.
    pub fn set_external_pool_usage(&mut self, used: u32) -> Result<(), DeliveryError> {
        if used > self.pool_limit {
            return Err(DeliveryError::InvalidConfiguration);
        }
        self.pool_in_use = used;
        Ok(())
    }

    /// Durably accepts an asynchronous request before returning its ID.
    pub fn enqueue(
        &mut self,
        project_id: ProjectId,
        function_id: FunctionId,
        revision: &FunctionRevision,
        payload: PayloadReference,
        now_ms: u64,
        deadline_ms: u64,
    ) -> Result<InvocationId, DeliveryError> {
        self.begin()?;
        let result = (|| {
            payload
                .validate()
                .map_err(|_| DeliveryError::InvalidPayload)?;
            if payload.size_bytes() > revision.max_request_bytes {
                return Err(DeliveryError::PayloadTooLarge);
            }
            if deadline_ms <= now_ms {
                return Err(DeliveryError::Expired);
            }
            let quota = self
                .quotas
                .get(&project_id)
                .ok_or(DeliveryError::Unauthorized)?;
            let project_queued = self
                .rows
                .values()
                .filter(|item| {
                    item.project_id == project_id
                        && matches!(item.state, InvocationState::Queued { .. })
                })
                .count() as u64;
            let function_queued = self
                .rows
                .values()
                .filter(|item| {
                    item.function_id == function_id
                        && matches!(item.state, InvocationState::Queued { .. })
                })
                .count() as u64;
            let (function_queue_limit, _) = self
                .function_limits
                .get(&function_id)
                .copied()
                .ok_or(DeliveryError::Unauthorized)?;
            if project_queued >= quota.queued_limit || function_queued >= function_queue_limit {
                return Err(DeliveryError::Overloaded);
            }
            let window = self
                .rate_windows
                .entry(project_id.clone())
                .or_insert((now_ms, 0));
            if now_ms.saturating_sub(window.0) >= quota.window_ms {
                *window = (now_ms, 0);
            }
            if window.1 >= quota.invocations_per_window {
                return Err(DeliveryError::RateLimited);
            }
            window.1 = window.1.checked_add(1).ok_or(DeliveryError::Exhausted)?;
            let id = InvocationId(format!("invocation-{:016x}", self.next_id));
            self.next_id = self
                .next_id
                .checked_add(1)
                .ok_or(DeliveryError::Exhausted)?;
            let invocation = Invocation {
                id: id.clone(),
                project_id,
                function_id,
                revision_id: FunctionRevisionId(revision.metadata.id.0.clone()),
                payload,
                created_at_ms: now_ms,
                deadline_ms,
                state: InvocationState::Queued {
                    available_at_ms: now_ms,
                    attempt: 1,
                },
            };
            self.rows.insert(id.clone(), invocation);
            Ok(id)
        })();
        self.end();
        result
    }

    /// Leases the oldest eligible item with a monotonically fenced owner epoch.
    pub fn lease(
        &mut self,
        owner: &str,
        owner_epoch: u64,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<Option<DeliveryLease>, DeliveryError> {
        self.begin()?;
        let result = (|| {
            if owner.is_empty() || owner_epoch == 0 || lease_ms == 0 {
                return Err(DeliveryError::InvalidConfiguration);
            }
            let latest = self
                .latest_owner_epoch
                .entry(owner.to_owned())
                .or_insert(owner_epoch);
            if owner_epoch < *latest {
                return Err(DeliveryError::Fenced);
            }
            *latest = owner_epoch;
            self.expire_leases(now_ms);
            let selected = self
                .rows
                .iter()
                .filter_map(|(id, item)| match item.state {
                    InvocationState::Queued {
                        available_at_ms,
                        attempt,
                    } if available_at_ms <= now_ms
                        && item.deadline_ms > now_ms
                        && self.within_in_flight_limits(item) =>
                    {
                        Some((
                            self.project_fairness
                                .get(&item.project_id)
                                .copied()
                                .unwrap_or(0),
                            available_at_ms,
                            id,
                            &item.project_id,
                            attempt,
                        ))
                    }
                    _ => None,
                })
                .min_by_key(|(last_leased, available_at, id, _, _)| {
                    (*last_leased, *available_at, (*id).clone())
                })
                .map(|(_, _, id, project, attempt)| (id.clone(), project.clone(), attempt));
            let Some((id, project, attempt)) = selected else {
                return Ok(None);
            };
            let lease_until_ms = now_ms
                .checked_add(lease_ms)
                .ok_or(DeliveryError::Exhausted)?;
            let lease_token = self.next_lease_token;
            let next_lease_token = lease_token.checked_add(1).ok_or(DeliveryError::Exhausted)?;
            let fairness_sequence = self.next_fairness_sequence;
            let next_fairness_sequence = fairness_sequence
                .checked_add(1)
                .ok_or(DeliveryError::Exhausted)?;
            let item = self
                .rows
                .get_mut(&id)
                .ok_or(DeliveryError::UnknownInvocation)?;
            item.state = InvocationState::Leased {
                owner: owner.to_owned(),
                owner_epoch,
                lease_token,
                lease_until_ms,
                attempt,
            };
            self.next_lease_token = next_lease_token;
            self.next_fairness_sequence = next_fairness_sequence;
            self.project_fairness.insert(project, fairness_sequence);
            Ok(Some(DeliveryLease {
                invocation_id: id,
                owner: owner.to_owned(),
                owner_epoch,
                lease_token,
                lease_until_ms,
                attempt,
            }))
        })();
        self.end();
        result
    }

    /// Atomically records the only successful terminal result.
    pub fn succeed(
        &mut self,
        lease: &DeliveryLease,
        result: PayloadReference,
        revision: &FunctionRevision,
        now_ms: u64,
    ) -> Result<(), DeliveryError> {
        self.begin()?;
        let outcome = (|| {
            result
                .validate()
                .map_err(|_| DeliveryError::InvalidPayload)?;
            if result.size_bytes() > revision.max_response_bytes {
                return Err(DeliveryError::PayloadTooLarge);
            }
            let item = self.current_lease_mut(lease, now_ms)?;
            item.state = InvocationState::Succeeded {
                result,
                completed_at_ms: now_ms,
            };
            Ok(())
        })();
        self.end();
        outcome
    }

    /// Records a retry or one terminal dead-letter outcome.
    pub fn fail(
        &mut self,
        lease: &DeliveryLease,
        revision: &FunctionRevision,
        reason: &str,
        now_ms: u64,
    ) -> Result<(), DeliveryError> {
        self.begin()?;
        let outcome = (|| {
            if reason.is_empty() || reason.len() > 512 {
                return Err(DeliveryError::InvalidResult);
            }
            let item = self.current_lease_mut(lease, now_ms)?;
            if lease.attempt >= revision.retry.max_attempts
                || now_ms >= item.deadline_ms
                || now_ms.saturating_sub(item.created_at_ms) >= revision.maximum_age_ms
            {
                item.state = InvocationState::DeadLettered {
                    reason: reason.to_owned(),
                    completed_at_ms: now_ms,
                    attempts: lease.attempt,
                };
            } else {
                let available_at_ms = retry_at(&item.id, lease.attempt, &revision.retry, now_ms)?;
                item.state = InvocationState::Queued {
                    available_at_ms,
                    attempt: lease
                        .attempt
                        .checked_add(1)
                        .ok_or(DeliveryError::Exhausted)?,
                };
            }
            Ok(())
        })();
        self.end();
        outcome
    }

    /// Reads one invocation without exposing another project.
    pub fn invocation(
        &self,
        project: &ProjectId,
        id: &InvocationId,
    ) -> Result<&Invocation, DeliveryError> {
        let item = self.rows.get(id).ok_or(DeliveryError::UnknownInvocation)?;
        if &item.project_id != project {
            return Err(DeliveryError::Unauthorized);
        }
        Ok(item)
    }

    /// Lists project-scoped dead letters after authorization.
    pub fn inspect_dead_letters(
        &self,
        principal: DlqPrincipal<'_>,
    ) -> Result<Vec<&Invocation>, DeliveryError> {
        authorize(&principal, DlqPermission::Inspect)?;
        Ok(self
            .rows
            .values()
            .filter(|item| {
                &item.project_id == principal.project_id
                    && matches!(item.state, InvocationState::DeadLettered { .. })
            })
            .collect())
    }

    /// Replays a dead letter with the same stable invocation ID.
    pub fn replay_dead_letter(
        &mut self,
        principal: DlqPrincipal<'_>,
        id: &InvocationId,
        now_ms: u64,
    ) -> Result<(), DeliveryError> {
        authorize(&principal, DlqPermission::Replay)?;
        let item = self
            .rows
            .get_mut(id)
            .ok_or(DeliveryError::UnknownInvocation)?;
        if &item.project_id != principal.project_id {
            return Err(DeliveryError::Unauthorized);
        }
        if !matches!(item.state, InvocationState::DeadLettered { .. }) {
            return Err(DeliveryError::NotDeadLetter);
        }
        if matches!(item.payload, PayloadReference::Retained { .. }) {
            return Err(DeliveryError::NotDeadLetter);
        }
        item.created_at_ms = now_ms;
        item.state = InvocationState::Queued {
            available_at_ms: now_ms,
            attempt: 1,
        };
        Ok(())
    }

    /// Permanently removes a dead letter's request body while retaining its tombstone.
    pub fn purge_dead_letter(
        &mut self,
        principal: DlqPrincipal<'_>,
        id: &InvocationId,
    ) -> Result<(), DeliveryError> {
        authorize(&principal, DlqPermission::Purge)?;
        let item = self
            .rows
            .get_mut(id)
            .ok_or(DeliveryError::UnknownInvocation)?;
        if &item.project_id != principal.project_id {
            return Err(DeliveryError::Unauthorized);
        }
        if !matches!(item.state, InvocationState::DeadLettered { .. })
            || matches!(item.payload, PayloadReference::Retained { .. })
        {
            return Err(DeliveryError::NotDeadLetter);
        }
        item.payload = PayloadReference::Retained {
            sha256: item.payload.digest().to_owned(),
            size_bytes: item.payload.size_bytes(),
        };
        Ok(())
    }

    /// Removes terminal results after their retention deadline and expires aged queued work.
    pub fn cleanup(
        &mut self,
        revisions: &BTreeMap<FunctionRevisionId, FunctionRevision>,
        now_ms: u64,
    ) -> usize {
        let before = self.rows.len();
        self.rows.retain(|_, item| {
            let Some(revision) = revisions.get(&item.revision_id) else {
                return false;
            };
            match item.state {
                InvocationState::Succeeded {
                    completed_at_ms, ..
                }
                | InvocationState::Failed {
                    completed_at_ms, ..
                }
                | InvocationState::DeadLettered {
                    completed_at_ms, ..
                } => now_ms.saturating_sub(completed_at_ms) < revision.result_retention_ms,
                _ => now_ms.saturating_sub(item.created_at_ms) < revision.maximum_age_ms,
            }
        });
        before.saturating_sub(self.rows.len())
    }

    fn current_lease_mut(
        &mut self,
        lease: &DeliveryLease,
        now_ms: u64,
    ) -> Result<&mut Invocation, DeliveryError> {
        let latest = self
            .latest_owner_epoch
            .get(&lease.owner)
            .copied()
            .unwrap_or(0);
        if lease.owner_epoch < latest {
            return Err(DeliveryError::Fenced);
        }
        let item = self
            .rows
            .get_mut(&lease.invocation_id)
            .ok_or(DeliveryError::UnknownInvocation)?;
        match &item.state {
            InvocationState::Leased {
                owner,
                owner_epoch,
                lease_token,
                lease_until_ms,
                attempt,
            } if owner == &lease.owner
                && *owner_epoch == lease.owner_epoch
                && *lease_token == lease.lease_token
                && *attempt == lease.attempt
                && *lease_until_ms > now_ms =>
            {
                Ok(item)
            }
            InvocationState::Succeeded { .. }
            | InvocationState::Failed { .. }
            | InvocationState::DeadLettered { .. } => Err(DeliveryError::Terminal),
            _ => Err(DeliveryError::LeaseLost),
        }
    }

    fn expire_leases(&mut self, now_ms: u64) {
        for item in self.rows.values_mut() {
            if let InvocationState::Leased {
                lease_until_ms,
                attempt,
                ..
            } = item.state
                && lease_until_ms <= now_ms
            {
                item.state = InvocationState::Queued {
                    available_at_ms: now_ms,
                    attempt,
                };
            }
        }
    }

    fn within_in_flight_limits(&self, candidate: &Invocation) -> bool {
        let project_limit = self
            .quotas
            .get(&candidate.project_id)
            .map_or(0, |quota| quota.in_flight_limit);
        let function_limit = self
            .function_limits
            .get(&candidate.function_id)
            .map_or(0, |limits| limits.1);
        let project_active = self
            .rows
            .values()
            .filter(|item| {
                item.project_id == candidate.project_id
                    && matches!(item.state, InvocationState::Leased { .. })
            })
            .count() as u64;
        let function_active = self
            .rows
            .values()
            .filter(|item| {
                item.function_id == candidate.function_id
                    && matches!(item.state, InvocationState::Leased { .. })
            })
            .count() as u64;
        project_active < project_limit && function_active < function_limit
    }

    fn begin(&mut self) -> Result<(), DeliveryError> {
        if !self.available {
            return Err(DeliveryError::Unavailable);
        }
        if self.pool_in_use >= self.pool_limit {
            return Err(DeliveryError::Backpressure);
        }
        self.pool_in_use += 1;
        Ok(())
    }
    fn end(&mut self) {
        self.pool_in_use = self.pool_in_use.saturating_sub(1);
    }
}

fn retry_at(
    id: &InvocationId,
    attempt: u32,
    retry: &crate::model::RetryPolicy,
    now_ms: u64,
) -> Result<u64, DeliveryError> {
    let shift = attempt.saturating_sub(1).min(63);
    let backoff = retry
        .initial_backoff_ms
        .saturating_mul(1_u64 << shift)
        .min(retry.maximum_backoff_ms);
    let jitter = if retry.jitter_ms == 0 {
        0
    } else {
        id.0.bytes().fold(0_u64, |state, byte| {
            state.wrapping_mul(131).wrapping_add(u64::from(byte))
        }) % retry.jitter_ms.saturating_add(1)
    };
    now_ms
        .checked_add(backoff)
        .and_then(|value| value.checked_add(jitter))
        .ok_or(DeliveryError::Exhausted)
}

fn authorize(principal: &DlqPrincipal<'_>, permission: DlqPermission) -> Result<(), DeliveryError> {
    if principal.permissions.contains(&permission) {
        Ok(())
    } else {
        Err(DeliveryError::Unauthorized)
    }
}

/// Durable delivery failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryError {
    /// Repository bounds or inputs are inconsistent.
    InvalidConfiguration,
    /// The caller is not authorized for the project operation.
    Unauthorized,
    /// Payload metadata or digest is invalid.
    InvalidPayload,
    /// A request or result exceeds its byte bound.
    PayloadTooLarge,
    /// The invocation deadline or maximum age elapsed.
    Expired,
    /// A project or function queue/in-flight limit was reached.
    Overloaded,
    /// The project fixed-window admission rate was reached.
    RateLimited,
    /// The isolated repository pool has no immediately available slot.
    Backpressure,
    /// The durable repository is unavailable.
    Unavailable,
    /// Checked integer state cannot represent the result.
    Exhausted,
    /// A lease owner or controller epoch is stale.
    Fenced,
    /// The invocation identity does not exist in scope.
    UnknownInvocation,
    /// The supplied lease no longer owns the invocation.
    LeaseLost,
    /// A terminal result already exists.
    Terminal,
    /// A result or failure reason is invalid.
    InvalidResult,
    /// The requested item is not currently dead-lettered.
    NotDeadLetter,
}
impl fmt::Display for DeliveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "asynchronous delivery error: {self:?}")
    }
}
impl Error for DeliveryError {}

/// Additive upgrade for unique lease issuance. Old active leases are requeued;
/// mixed-version dispatchers must be stopped before this migration is applied.
pub const POSTGRES_LEASE_TOKEN_MIGRATION: &str = "CREATE SEQUENCE IF NOT EXISTS function_lease_token_seq; ALTER TABLE function_invocations ADD COLUMN IF NOT EXISTS lease_token bigint; UPDATE function_invocations SET state='queued', available_at_ms=lease_until_ms, lease_owner=NULL, lease_owner_epoch=NULL, lease_until_ms=NULL WHERE state='leased' AND lease_token IS NULL;";
