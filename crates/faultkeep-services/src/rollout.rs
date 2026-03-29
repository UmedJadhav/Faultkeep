//! Durable deployment rollout planning.

use std::{collections::BTreeMap, error::Error, fmt, num::NonZeroU32, time::Duration};

/// An immutable deployment revision identifier.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RevisionId(String);
impl RevisionId {
    /// Creates a validated revision identifier.
    /// # Errors
    /// Returns [`RolloutError::InvalidIdentifier`] for an invalid identifier.
    pub fn new(value: impl Into<String>) -> Result<Self, RolloutError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(RolloutError::InvalidIdentifier);
        }
        Ok(Self(value))
    }
    /// Returns the identifier text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A placement identifier.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PlacementId(pub u64);

/// Separate health observations used by rollout policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Health {
    /// Startup completed successfully.
    pub startup: bool,
    /// Authenticated readiness observation.
    pub readiness: bool,
    /// Local liveness observation.
    pub liveness: bool,
    /// Whether readiness came from the placement session.
    pub readiness_authenticated: bool,
}
impl Health {
    /// Whether this observation may publish a healthy endpoint.
    #[must_use]
    pub const fn is_ready(self) -> bool {
        self.startup && self.readiness && self.liveness && self.readiness_authenticated
    }
}

/// Current observed state of one placement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplicaObservation {
    /// Placement identity.
    pub placement: PlacementId,
    /// Revision actually running.
    pub revision: RevisionId,
    /// Health observations.
    pub health: Health,
    /// Monotonic instant when continuous readiness began.
    pub ready_since_millis: Option<u64>,
    /// Whether the node is draining this placement.
    pub draining: bool,
}

/// Bounded rolling update policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RolloutPolicy {
    /// Desired replica count.
    pub replicas: NonZeroU32,
    /// Maximum extra placements while updating.
    pub max_surge: u32,
    /// Maximum desired placements allowed unavailable.
    pub max_unavailable: u32,
    /// Required continuous readiness duration.
    pub minimum_readiness: Duration,
    /// Maximum interval without rollout progress.
    pub progress_deadline: Duration,
    /// Automatically return to the prior revision.
    pub automatic_rollback: bool,
}
impl RolloutPolicy {
    /// Validates safety and arithmetic constraints.
    /// # Errors
    /// Rejects a policy unable to progress, a zero deadline, or overflow.
    pub fn validate(&self) -> Result<(), RolloutError> {
        if self.max_surge == 0 && self.max_unavailable == 0 {
            return Err(RolloutError::NoProgressBudget);
        }
        if self.progress_deadline.is_zero() || self.max_unavailable >= self.replicas.get() {
            return Err(RolloutError::InvalidPolicy);
        }
        self.replicas
            .get()
            .checked_add(self.max_surge)
            .ok_or(RolloutError::Arithmetic)?;
        Ok(())
    }
}

/// Durable transition state. Persist this value with the desired deployment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RolloutState {
    /// All desired replicas use one revision.
    Stable {
        /// Current healthy revision.
        revision: RevisionId,
    },
    /// Moving between revisions.
    Rolling {
        /// Last stable revision.
        from: RevisionId,
        /// Desired replacement revision.
        to: RevisionId,
    },
    /// Operator intervention is required.
    Paused {
        /// Last stable revision.
        from: RevisionId,
        /// Revision that failed to progress.
        failed: RevisionId,
        /// Retained non-secret failure evidence.
        evidence: String,
    },
    /// Returning to the prior revision.
    RollingBack {
        /// Revision being removed.
        failed: RevisionId,
        /// Prior stable revision being restored.
        target: RevisionId,
        /// Retained non-secret failure evidence.
        evidence: String,
    },
}

/// Persisted rollout record sufficient to resume after controller restart.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableRollout {
    /// Monotonic deployment specification version.
    pub spec_version: u64,
    /// Current state.
    pub state: RolloutState,
    /// Last time at which availability advanced.
    pub last_progress_millis: u64,
    /// Greatest available target count seen.
    pub target_high_watermark: u32,
}

/// Explicit handling for a spec update during an active transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateMode {
    /// Reject concurrent transition changes.
    Conflict,
    /// Replace the current target explicitly.
    Supersede,
}

/// One idempotent action for the scheduler or node supervisor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RolloutAction {
    /// Create one placement.
    Start(RevisionId),
    /// Stop a specific old placement.
    Stop(PlacementId),
    /// Restart locally before replacement policy applies.
    RestartLocally(PlacementId),
    /// Record rollback with non-secret evidence.
    AuditRollback {
        /// Revision that failed.
        failed: RevisionId,
        /// Non-secret audit evidence.
        evidence: String,
    },
}

/// Pure rollout planner.
pub struct RolloutPlanner;
impl RolloutPlanner {
    /// Starts or supersedes a rollout without silently interleaving targets.
    /// # Errors
    /// Returns a conflict for stale versions or an active transition.
    pub fn update(
        durable: &mut DurableRollout,
        expected_version: u64,
        target: RevisionId,
        mode: UpdateMode,
        now_millis: u64,
    ) -> Result<(), RolloutError> {
        if durable.spec_version != expected_version {
            return Err(RolloutError::VersionConflict);
        }
        let from = match &durable.state {
            RolloutState::Stable { revision } => revision.clone(),
            RolloutState::Rolling { from, .. } | RolloutState::Paused { from, .. } => {
                if mode == UpdateMode::Conflict {
                    return Err(RolloutError::TransitionConflict);
                }
                from.clone()
            }
            RolloutState::RollingBack { target, .. } => {
                if mode == UpdateMode::Conflict {
                    return Err(RolloutError::TransitionConflict);
                }
                target.clone()
            }
        };
        durable.spec_version = durable
            .spec_version
            .checked_add(1)
            .ok_or(RolloutError::Arithmetic)?;
        durable.state = RolloutState::Rolling { from, to: target };
        durable.last_progress_millis = now_millis;
        durable.target_high_watermark = 0;
        Ok(())
    }

    /// Plans one pass from durable state and authenticated observations.
    /// # Errors
    /// Rejects invalid policy, overflow, or future observations.
    pub fn reconcile(
        durable: &mut DurableRollout,
        policy: &RolloutPolicy,
        observations: &[ReplicaObservation],
        now_millis: u64,
    ) -> Result<Vec<RolloutAction>, RolloutError> {
        policy.validate()?;
        let min_ready_ms = u64::try_from(policy.minimum_readiness.as_millis())
            .map_err(|_| RolloutError::Arithmetic)?;
        let mut counts: BTreeMap<&RevisionId, (u32, u32)> = BTreeMap::new();
        let mut actions = Vec::new();
        for item in observations {
            let entry = counts.entry(&item.revision).or_default();
            entry.0 = entry.0.checked_add(1).ok_or(RolloutError::Arithmetic)?;
            if let Some(since) = item.ready_since_millis {
                if since > now_millis {
                    return Err(RolloutError::FutureObservation);
                }
                if item.health.is_ready()
                    && now_millis.saturating_sub(since) >= min_ready_ms
                    && !item.draining
                {
                    entry.1 = entry.1.checked_add(1).ok_or(RolloutError::Arithmetic)?;
                }
            }
            if item.health.startup && !item.health.liveness {
                actions.push(RolloutAction::RestartLocally(item.placement.clone()));
            }
        }
        let (from, target, is_rollback) = match &durable.state {
            RolloutState::Stable { .. } | RolloutState::Paused { .. } => return Ok(actions),
            RolloutState::Rolling { from, to } => (from.clone(), to.clone(), false),
            RolloutState::RollingBack { failed, target, .. } => {
                (failed.clone(), target.clone(), true)
            }
        };
        let target_counts = counts.get(&target).copied().unwrap_or_default();
        if target_counts.1 > durable.target_high_watermark {
            durable.target_high_watermark = target_counts.1;
            durable.last_progress_millis = now_millis;
        }
        let deadline_ms = u64::try_from(policy.progress_deadline.as_millis())
            .map_err(|_| RolloutError::Arithmetic)?;
        if now_millis.saturating_sub(durable.last_progress_millis) > deadline_ms {
            let evidence = format!("target unavailable after {deadline_ms} ms");
            if is_rollback {
                durable.state = RolloutState::Paused {
                    from: target,
                    failed: from,
                    evidence,
                };
            } else if policy.automatic_rollback {
                actions.push(RolloutAction::AuditRollback {
                    failed: target.clone(),
                    evidence: evidence.clone(),
                });
                durable.state = RolloutState::RollingBack {
                    failed: target,
                    target: from,
                    evidence,
                };
            } else {
                durable.state = RolloutState::Paused {
                    from,
                    failed: target,
                    evidence,
                };
            }
            return Ok(actions);
        }
        let total = u32::try_from(observations.len()).map_err(|_| RolloutError::Arithmetic)?;
        let desired = policy.replicas.get();
        if target_counts.1 >= desired {
            if let Some(old) = observations.iter().find(|item| item.revision == from) {
                actions.push(RolloutAction::Stop(old.placement.clone()));
            } else {
                durable.state = RolloutState::Stable { revision: target };
            }
            return Ok(actions);
        }
        if total
            < desired
                .checked_add(policy.max_surge)
                .ok_or(RolloutError::Arithmetic)?
        {
            actions.push(RolloutAction::Start(target));
            return Ok(actions);
        }
        let available_total = counts.values().try_fold(0_u32, |sum, (_, available)| {
            sum.checked_add(*available).ok_or(RolloutError::Arithmetic)
        })?;
        if available_total > desired.saturating_sub(policy.max_unavailable)
            && let Some(old) = observations
                .iter()
                .find(|item| item.revision == from && !item.draining)
        {
            actions.push(RolloutAction::Stop(old.placement.clone()));
        }
        Ok(actions)
    }
}

/// Rollout validation or transition failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RolloutError {
    /// Identifier is invalid.
    InvalidIdentifier,
    /// Policy is invalid.
    InvalidPolicy,
    /// Both progress budgets are zero.
    NoProgressBudget,
    /// Checked arithmetic failed.
    Arithmetic,
    /// Stored specification version differs.
    VersionConflict,
    /// Another transition is active.
    TransitionConflict,
    /// Observation uses a future time.
    FutureObservation,
}
impl fmt::Display for RolloutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::InvalidIdentifier => "invalid identifier",
                Self::InvalidPolicy => "invalid rollout policy",
                Self::NoProgressBudget => "rollout has no progress budget",
                Self::Arithmetic => "rollout arithmetic overflow",
                Self::VersionConflict => "specification version conflict",
                Self::TransitionConflict => "rollout transition conflict",
                Self::FutureObservation => "health observation is from the future",
            }
        )
    }
}
impl Error for RolloutError {}
