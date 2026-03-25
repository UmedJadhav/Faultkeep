//! Durable, deterministic rolling deployment reconciliation.

use crate::model::{PlacementId, RevisionId, ServiceSpec};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

/// Policy applied to one rolling deployment.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RolloutPolicy {
    /// Desired steady-state replica count.
    pub replicas: u32,
    /// Maximum replicas above the desired count.
    pub max_surge: u32,
    /// Maximum desired replicas that may be unavailable.
    pub max_unavailable: u32,
    /// Required continuous authenticated readiness interval.
    pub minimum_readiness_ms: u64,
    /// Maximum interval without measurable progress.
    pub progress_deadline_ms: u64,
    /// Whether a missed deadline returns to the last stable revision.
    pub automatic_rollback: bool,
}

impl RolloutPolicy {
    /// Creates controller policy from a validated service specification.
    ///
    /// # Errors
    ///
    /// Returns [`RolloutError::InvalidPolicy`] when rollout bounds cannot be
    /// enforced or [`RolloutError::Arithmetic`] when seconds cannot be
    /// represented in milliseconds.
    pub fn from_service(spec: &ServiceSpec) -> Result<Self, RolloutError> {
        let policy = Self {
            replicas: spec.replicas,
            max_surge: spec.rollout.max_surge,
            max_unavailable: spec.rollout.max_unavailable,
            minimum_readiness_ms: u64::from(spec.rollout.minimum_readiness_seconds)
                .checked_mul(1_000)
                .ok_or(RolloutError::Arithmetic)?,
            progress_deadline_ms: u64::from(spec.rollout.progress_deadline_seconds)
                .checked_mul(1_000)
                .ok_or(RolloutError::Arithmetic)?,
            automatic_rollback: spec.rollout.automatic_rollback,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validates safety and arithmetic constraints.
    ///
    /// # Errors
    ///
    /// Rejects invalid disruption bounds, an update unable to make progress,
    /// a zero deadline, or replica arithmetic overflow.
    pub fn validate(self) -> Result<(), RolloutError> {
        if self.max_unavailable > self.replicas
            || self.progress_deadline_ms == 0
            || (self.replicas > 0 && self.max_surge == 0 && self.max_unavailable == 0)
        {
            return Err(RolloutError::InvalidPolicy);
        }
        self.replicas
            .checked_add(self.max_surge)
            .ok_or(RolloutError::Arithmetic)?;
        Ok(())
    }
}

/// Controller-visible lifecycle of one placement.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaLifecycle {
    /// Assignment has not reached the running state.
    Pending,
    /// Process is running but is not currently ready.
    Running,
    /// Process is running and supplied readiness evidence.
    Ready,
    /// Process has terminated and does not consume rollout capacity.
    Terminal,
}

/// Certificate-session-bound readiness proof reported by an enrolled node.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatedReadiness {
    /// Placement for which readiness was observed.
    pub placement_id: PlacementId,
    /// Node session that authenticated the report.
    pub node_session_epoch: u64,
    /// Beginning of the current uninterrupted ready interval.
    pub ready_since_ms: u64,
    /// Controller time after which this observation is stale.
    pub valid_until_ms: u64,
}

/// Current controller observation for one placement.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaObservation {
    /// Placement identity.
    pub placement_id: PlacementId,
    /// Stable scheduling slot.
    pub replica_ordinal: u32,
    /// Monotonic assignment generation for this slot.
    pub placement_generation: u64,
    /// Revision actually reported by the node.
    pub revision_id: RevisionId,
    /// Session fence from the assignment.
    pub node_session_epoch: u64,
    /// Current lifecycle.
    pub lifecycle: ReplicaLifecycle,
    /// Authenticated readiness evidence, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readiness: Option<AuthenticatedReadiness>,
    /// Whether the placement is being withdrawn or drained.
    #[serde(default)]
    pub draining: bool,
}

/// Counts for one immutable revision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionAvailability {
    /// Immutable revision.
    pub revision_id: RevisionId,
    /// Non-terminal placement count.
    pub replicas: u32,
    /// Continuously ready, authenticated, non-draining count.
    pub available: u32,
}

/// Revision-partitioned availability derived from one observation snapshot.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AvailabilitySnapshot {
    /// Total non-terminal placements.
    pub total_replicas: u32,
    /// Total available placements.
    pub total_available: u32,
    /// Deterministically ordered per-revision counts.
    pub revisions: Vec<RevisionAvailability>,
}

impl AvailabilitySnapshot {
    /// Returns `(replicas, available)` for a revision.
    #[must_use]
    pub fn counts(&self, revision: &RevisionId) -> (u32, u32) {
        self.revisions
            .iter()
            .find(|item| &item.revision_id == revision)
            .map_or((0, 0), |item| (item.replicas, item.available))
    }
}

/// Machine-readable, non-secret reason retained for audit and recovery.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutFailureCode {
    /// No availability or replacement progress occurred before the deadline.
    ProgressDeadlineExceeded,
    /// A rollback also failed to make progress before its deadline.
    RollbackDeadlineExceeded,
    /// An operator explicitly paused reconciliation.
    OperatorPaused,
}

/// Bounded failure evidence safe to retain in control-plane status.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RolloutEvidence {
    /// Stable failure classification.
    pub code: RolloutFailureCode,
    /// Revision that failed to become stable.
    pub failed_revision: RevisionId,
    /// Controller timestamp of the decision.
    pub observed_at_ms: u64,
    /// Milliseconds since the last durable progress checkpoint.
    pub stalled_for_ms: u64,
    /// Available replicas of the active target at the decision point.
    pub target_available: u32,
    /// Desired replica count at the decision point.
    pub desired_replicas: u32,
}

/// Durable rollout state persisted inside controller-owned service status.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum RolloutState {
    /// All desired placements are converged to one revision.
    Stable {
        /// Current stable revision.
        revision: RevisionId,
    },
    /// A replacement revision is being introduced.
    Updating {
        /// Last stable revision retained for rollback.
        stable_revision: RevisionId,
        /// Desired replacement revision.
        target_revision: RevisionId,
    },
    /// The controller is restoring the last stable revision.
    RollingBack {
        /// Revision that missed its deadline.
        failed_revision: RevisionId,
        /// Known stable revision being restored.
        target_revision: RevisionId,
        /// Original deadline evidence.
        evidence: RolloutEvidence,
    },
    /// Automated mutation is stopped pending an explicit update.
    Paused {
        /// Last known stable revision.
        stable_revision: RevisionId,
        /// Revision that failed.
        failed_revision: RevisionId,
        /// Structured non-secret evidence.
        evidence: RolloutEvidence,
    },
}

/// Complete persisted checkpoint sufficient to recover after restart.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableRollout {
    /// Service specification generation that owns this state.
    pub spec_generation: u64,
    /// Current transition state.
    pub state: RolloutState,
    /// Controller time at the most recent measurable progress.
    pub last_progress_ms: u64,
    /// Highest available target count durably observed.
    pub target_available_high_watermark: u32,
    /// Lowest retiring replica count durably observed.
    pub retiring_replicas_low_watermark: u32,
}

impl DurableRollout {
    /// Creates a stable durable checkpoint.
    #[must_use]
    pub const fn stable(revision: RevisionId, spec_generation: u64, now_ms: u64) -> Self {
        Self {
            spec_generation,
            state: RolloutState::Stable { revision },
            last_progress_ms: now_ms,
            target_available_high_watermark: 0,
            retiring_replicas_low_watermark: 0,
        }
    }
}

/// Required behavior when a new target overlaps an existing transition.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateMode {
    /// Reject the update while another transition is active.
    Conflict,
    /// Explicitly replace the active target while retaining the stable base.
    Supersede,
}

/// Stable action kind used in idempotency keys.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutActionKind {
    /// Create a placement.
    Start,
    /// Fence and terminate a placement.
    Stop,
    /// Retain an automatic rollback audit record.
    RecordRollback,
}

/// Deterministic action identity; safe to replay after controller failover.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RolloutActionKey {
    /// Owning service specification generation.
    pub spec_generation: u64,
    /// Mutation kind.
    pub kind: RolloutActionKind,
    /// Stable slot or placement subject.
    pub subject: String,
}

/// One idempotent scheduler or audit mutation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum RolloutAction {
    /// Create a target placement in a free scheduling slot.
    Start {
        /// Deterministic idempotency key.
        key: RolloutActionKey,
        /// Revision to start.
        revision_id: RevisionId,
        /// Scheduling slot, including bounded temporary surge slots.
        replica_ordinal: u32,
        /// Expected monotonic assignment generation for idempotent replay.
        placement_generation: u64,
    },
    /// Remove a particular observed placement.
    Stop {
        /// Deterministic idempotency key.
        key: RolloutActionKey,
        /// Placement to fence and stop.
        placement_id: PlacementId,
    },
    /// Append structured rollback evidence to the audit stream.
    RecordRollback {
        /// Deterministic idempotency key.
        key: RolloutActionKey,
        /// Evidence already stored in durable rollout state.
        evidence: RolloutEvidence,
    },
}

/// Pure controller rollout state machine.
pub struct RolloutController;

struct DeadlineContext {
    target_revision: RevisionId,
    retiring_revision: RevisionId,
    target_available: u32,
    rollback: bool,
    now_ms: u64,
    stalled_for_ms: u64,
}

impl RolloutController {
    /// Starts a revision transition with compare-and-swap and explicit overlap behavior.
    ///
    /// # Errors
    ///
    /// Returns a version conflict for a stale generation, or a transition
    /// conflict when `mode` does not permit replacing active work.
    pub fn update(
        durable: &mut DurableRollout,
        expected_generation: u64,
        target_revision: RevisionId,
        mode: UpdateMode,
        now_ms: u64,
    ) -> Result<(), RolloutError> {
        if durable.spec_generation != expected_generation {
            return Err(RolloutError::VersionConflict);
        }
        let stable_revision = match &durable.state {
            RolloutState::Stable { revision } => {
                if revision == &target_revision {
                    durable.spec_generation = durable
                        .spec_generation
                        .checked_add(1)
                        .ok_or(RolloutError::Arithmetic)?;
                    durable.last_progress_ms = now_ms;
                    return Ok(());
                }
                revision.clone()
            }
            RolloutState::Updating {
                stable_revision, ..
            }
            | RolloutState::Paused {
                stable_revision, ..
            } => {
                if mode == UpdateMode::Conflict {
                    return Err(RolloutError::TransitionConflict);
                }
                stable_revision.clone()
            }
            RolloutState::RollingBack {
                target_revision, ..
            } => {
                if mode == UpdateMode::Conflict {
                    return Err(RolloutError::TransitionConflict);
                }
                target_revision.clone()
            }
        };
        durable.spec_generation = durable
            .spec_generation
            .checked_add(1)
            .ok_or(RolloutError::Arithmetic)?;
        durable.state = RolloutState::Updating {
            stable_revision,
            target_revision,
        };
        durable.last_progress_ms = now_ms;
        durable.target_available_high_watermark = 0;
        durable.retiring_replicas_low_watermark = u32::MAX;
        Ok(())
    }

    /// Explicitly pauses an active transition with bounded structured evidence.
    pub fn pause(durable: &mut DurableRollout, now_ms: u64) {
        let (stable_revision, failed_revision) = match &durable.state {
            RolloutState::Updating {
                stable_revision,
                target_revision,
            } => (stable_revision.clone(), target_revision.clone()),
            RolloutState::RollingBack {
                failed_revision,
                target_revision,
                ..
            } => (target_revision.clone(), failed_revision.clone()),
            RolloutState::Stable { .. } | RolloutState::Paused { .. } => return,
        };
        let evidence = RolloutEvidence {
            code: RolloutFailureCode::OperatorPaused,
            failed_revision: failed_revision.clone(),
            observed_at_ms: now_ms,
            stalled_for_ms: now_ms.saturating_sub(durable.last_progress_ms),
            target_available: durable.target_available_high_watermark,
            desired_replicas: 0,
        };
        durable.state = RolloutState::Paused {
            stable_revision,
            failed_revision,
            evidence,
        };
    }

    /// Derives authenticated, revision-partitioned availability.
    ///
    /// # Errors
    ///
    /// Rejects timestamps that are internally inconsistent or from the future.
    pub fn availability(
        policy: RolloutPolicy,
        observations: &[ReplicaObservation],
        now_ms: u64,
    ) -> Result<AvailabilitySnapshot, RolloutError> {
        policy.validate()?;
        let mut counts: BTreeMap<RevisionId, (u32, u32)> = BTreeMap::new();
        let mut total_replicas = 0_u32;
        let mut total_available = 0_u32;
        for observation in observations {
            if observation.lifecycle == ReplicaLifecycle::Terminal {
                continue;
            }
            total_replicas = total_replicas
                .checked_add(1)
                .ok_or(RolloutError::Arithmetic)?;
            let counts = counts.entry(observation.revision_id.clone()).or_default();
            counts.0 = counts.0.checked_add(1).ok_or(RolloutError::Arithmetic)?;
            if is_available(observation, policy.minimum_readiness_ms, now_ms)? {
                counts.1 = counts.1.checked_add(1).ok_or(RolloutError::Arithmetic)?;
                total_available = total_available
                    .checked_add(1)
                    .ok_or(RolloutError::Arithmetic)?;
            }
        }
        Ok(AvailabilitySnapshot {
            total_replicas,
            total_available,
            revisions: counts
                .into_iter()
                .map(
                    |(revision_id, (replicas, available))| RevisionAvailability {
                        revision_id,
                        replicas,
                        available,
                    },
                )
                .collect(),
        })
    }

    /// Plans at most one scheduler mutation plus an optional audit mutation.
    ///
    /// The durable value must be persisted atomically with accepted action keys.
    /// Replaying the same observation after restart produces the same key.
    ///
    /// # Errors
    ///
    /// Rejects invalid policy, observation time, duplicate live slots, or
    /// arithmetic overflow.
    pub fn reconcile(
        durable: &mut DurableRollout,
        policy: RolloutPolicy,
        observations: &[ReplicaObservation],
        now_ms: u64,
    ) -> Result<Vec<RolloutAction>, RolloutError> {
        policy.validate()?;
        ensure_unique_live_slots(observations)?;
        let availability = Self::availability(policy, observations, now_ms)?;
        let (retiring_revision, target_revision, rollback) = match &durable.state {
            RolloutState::Stable { .. } | RolloutState::Paused { .. } => return Ok(Vec::new()),
            RolloutState::Updating {
                stable_revision,
                target_revision,
            } => (stable_revision.clone(), target_revision.clone(), false),
            RolloutState::RollingBack {
                failed_revision,
                target_revision,
                ..
            } => (failed_revision.clone(), target_revision.clone(), true),
        };
        let (target_replicas, target_available) = availability.counts(&target_revision);
        let (retiring_replicas, _) = availability.counts(&retiring_revision);

        if target_available > durable.target_available_high_watermark {
            durable.target_available_high_watermark = target_available;
            durable.last_progress_ms = now_ms;
        }
        if durable.retiring_replicas_low_watermark == u32::MAX {
            durable.retiring_replicas_low_watermark = retiring_replicas;
        } else if retiring_replicas < durable.retiring_replicas_low_watermark {
            durable.retiring_replicas_low_watermark = retiring_replicas;
            durable.last_progress_ms = now_ms;
        }

        if target_available >= policy.replicas
            && transition_complete(policy.replicas, &target_revision, observations)
        {
            durable.state = RolloutState::Stable {
                revision: target_revision,
            };
            durable.target_available_high_watermark = target_available;
            durable.retiring_replicas_low_watermark = 0;
            return Ok(Vec::new());
        }

        let stalled_for_ms = now_ms.saturating_sub(durable.last_progress_ms);
        if stalled_for_ms > policy.progress_deadline_ms {
            return Self::handle_deadline(
                durable,
                policy,
                DeadlineContext {
                    target_revision,
                    retiring_revision,
                    target_available,
                    rollback,
                    now_ms,
                    stalled_for_ms,
                },
            );
        }

        if target_available >= policy.replicas
            && let Some(old) = observations.iter().find(|item| {
                item.lifecycle != ReplicaLifecycle::Terminal
                    && item.revision_id == retiring_revision
            })
        {
            return Ok(vec![stop_action(durable.spec_generation, old)]);
        }

        let occupied: BTreeSet<u32> = observations
            .iter()
            .filter(|item| item.lifecycle != ReplicaLifecycle::Terminal)
            .map(|item| item.replica_ordinal)
            .collect();
        let capacity = policy
            .replicas
            .checked_add(policy.max_surge)
            .ok_or(RolloutError::Arithmetic)?;
        if availability.total_replicas < capacity
            && target_replicas < policy.replicas
            && let Some(replica_ordinal) = (0..capacity).find(|slot| !occupied.contains(slot))
        {
            let placement_generation = observations
                .iter()
                .filter(|item| item.replica_ordinal == replica_ordinal)
                .map(|item| item.placement_generation)
                .max()
                .unwrap_or(0)
                .checked_add(1)
                .ok_or(RolloutError::Arithmetic)?;
            return Ok(vec![start_action(
                durable.spec_generation,
                target_revision,
                replica_ordinal,
                placement_generation,
            )]);
        }

        let minimum_available = policy.replicas.saturating_sub(policy.max_unavailable);
        if availability.total_available > minimum_available
            && let Some(old) = observations.iter().find(|item| {
                item.lifecycle != ReplicaLifecycle::Terminal
                    && item.revision_id == retiring_revision
                    && !item.draining
            })
        {
            return Ok(vec![stop_action(durable.spec_generation, old)]);
        }

        // Once the old revision is gone, replace a temporary surge slot with a
        // missing canonical slot so ordinary steady-state scheduling remains safe.
        if retiring_replicas == 0 {
            let missing_canonical = (0..policy.replicas).find(|slot| !occupied.contains(slot));
            if let Some(extra) = observations.iter().find(|item| {
                item.lifecycle != ReplicaLifecycle::Terminal
                    && item.revision_id == target_revision
                    && item.replica_ordinal >= policy.replicas
            }) {
                let extra_available = is_available(extra, policy.minimum_readiness_ms, now_ms)?;
                if (missing_canonical.is_some() || target_replicas > policy.replicas)
                    && (!extra_available || availability.total_available > minimum_available)
                {
                    return Ok(vec![stop_action(durable.spec_generation, extra)]);
                }
            }
        }
        Ok(Vec::new())
    }

    fn handle_deadline(
        durable: &mut DurableRollout,
        policy: RolloutPolicy,
        context: DeadlineContext,
    ) -> Result<Vec<RolloutAction>, RolloutError> {
        let DeadlineContext {
            target_revision,
            retiring_revision,
            target_available,
            rollback,
            now_ms,
            stalled_for_ms,
        } = context;
        let evidence = RolloutEvidence {
            code: if rollback {
                RolloutFailureCode::RollbackDeadlineExceeded
            } else {
                RolloutFailureCode::ProgressDeadlineExceeded
            },
            failed_revision: if rollback {
                retiring_revision.clone()
            } else {
                target_revision.clone()
            },
            observed_at_ms: now_ms,
            stalled_for_ms,
            target_available,
            desired_replicas: policy.replicas,
        };
        if rollback || !policy.automatic_rollback {
            durable.state = RolloutState::Paused {
                stable_revision: if rollback {
                    target_revision
                } else {
                    retiring_revision
                },
                failed_revision: evidence.failed_revision.clone(),
                evidence,
            };
            return Ok(Vec::new());
        }
        durable.state = RolloutState::RollingBack {
            failed_revision: target_revision,
            target_revision: retiring_revision,
            evidence: evidence.clone(),
        };
        durable.last_progress_ms = now_ms;
        durable.target_available_high_watermark = 0;
        durable.retiring_replicas_low_watermark = u32::MAX;
        Ok(vec![RolloutAction::RecordRollback {
            key: RolloutActionKey {
                spec_generation: durable.spec_generation,
                kind: RolloutActionKind::RecordRollback,
                subject: evidence.failed_revision.0.clone(),
            },
            evidence,
        }])
    }
}

fn is_available(
    observation: &ReplicaObservation,
    minimum_readiness_ms: u64,
    now_ms: u64,
) -> Result<bool, RolloutError> {
    let Some(proof) = &observation.readiness else {
        return Ok(false);
    };
    if proof.ready_since_ms > now_ms || proof.valid_until_ms < proof.ready_since_ms {
        return Err(RolloutError::InvalidObservationTime);
    }
    Ok(observation.lifecycle == ReplicaLifecycle::Ready
        && !observation.draining
        && proof.placement_id == observation.placement_id
        && proof.node_session_epoch == observation.node_session_epoch
        && now_ms <= proof.valid_until_ms
        && now_ms.saturating_sub(proof.ready_since_ms) >= minimum_readiness_ms)
}

fn ensure_unique_live_slots(observations: &[ReplicaObservation]) -> Result<(), RolloutError> {
    let mut slots = BTreeSet::new();
    if observations
        .iter()
        .filter(|item| item.lifecycle != ReplicaLifecycle::Terminal)
        .any(|item| !slots.insert(item.replica_ordinal))
    {
        return Err(RolloutError::DuplicateReplicaOrdinal);
    }
    Ok(())
}

fn transition_complete(
    replicas: u32,
    target_revision: &RevisionId,
    observations: &[ReplicaObservation],
) -> bool {
    let live: Vec<_> = observations
        .iter()
        .filter(|item| item.lifecycle != ReplicaLifecycle::Terminal)
        .collect();
    u32::try_from(live.len()).ok() == Some(replicas)
        && live
            .iter()
            .all(|item| &item.revision_id == target_revision && item.replica_ordinal < replicas)
        && (0..replicas).all(|slot| live.iter().any(|item| item.replica_ordinal == slot))
}

fn start_action(
    spec_generation: u64,
    revision_id: RevisionId,
    replica_ordinal: u32,
    placement_generation: u64,
) -> RolloutAction {
    RolloutAction::Start {
        key: RolloutActionKey {
            spec_generation,
            kind: RolloutActionKind::Start,
            subject: format!("{}:{replica_ordinal}:{placement_generation}", revision_id.0),
        },
        revision_id,
        replica_ordinal,
        placement_generation,
    }
}

fn stop_action(spec_generation: u64, observation: &ReplicaObservation) -> RolloutAction {
    RolloutAction::Stop {
        key: RolloutActionKey {
            spec_generation,
            kind: RolloutActionKind::Stop,
            subject: observation.placement_id.0.clone(),
        },
        placement_id: observation.placement_id.clone(),
    }
}

/// Rollout validation or transition failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RolloutError {
    /// Policy values cannot preserve the requested rollout invariants.
    InvalidPolicy,
    /// Checked arithmetic failed.
    Arithmetic,
    /// Stored specification generation differs from the caller's precondition.
    VersionConflict,
    /// Another transition is active and supersede was not requested.
    TransitionConflict,
    /// A readiness timestamp is future-dated or internally inconsistent.
    InvalidObservationTime,
    /// More than one live placement claims the same scheduling slot.
    DuplicateReplicaOrdinal,
}

impl fmt::Display for RolloutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rollout error: {self:?}")
    }
}

impl Error for RolloutError {}
