//! Pure deterministic placement planning with checked resource and port accounting.

use crate::model::{
    Capacity, Node, NodeId, Placement, PlacementId, RevisionId, Service, ServiceId,
};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

/// Scheduler-wide deterministic policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchedulerPolicy {
    /// Time a lost node may remain suspect before replacement.
    pub node_loss_grace_ms: u64,
    /// Lowest dynamically assigned host port.
    pub dynamic_port_start: u16,
    /// Highest dynamically assigned host port.
    pub dynamic_port_end: u16,
}

impl SchedulerPolicy {
    /// Validates scheduler bounds.
    pub fn new(
        node_loss_grace_ms: u64,
        dynamic_port_start: u16,
        dynamic_port_end: u16,
    ) -> Result<Self, ScheduleError> {
        if node_loss_grace_ms == 0
            || dynamic_port_start == 0
            || dynamic_port_start > dynamic_port_end
        {
            return Err(ScheduleError::InvalidPolicy);
        }
        Ok(Self {
            node_loss_grace_ms,
            dynamic_port_start,
            dynamic_port_end,
        })
    }
}

/// Current execution state of a placement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlacementState {
    /// Assignment was issued.
    Assigned,
    /// Node accepted the assignment.
    Accepted,
    /// Process is running but not ready.
    Running,
    /// Workload is ready.
    Ready,
    /// Workload ended.
    Terminal,
    /// A newer assignment superseded this one.
    Fenced,
}

/// Observed assignment and loss timing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedPlacement {
    /// Assignment.
    pub placement: Placement,
    /// Node-reported lifecycle state.
    pub state: PlacementState,
    /// Time the node first became unavailable.
    pub node_lost_since_ms: Option<u64>,
    /// Resource request reserved for this assignment.
    pub requested: Capacity,
}

/// Node plus reservations not represented by current placements.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeSnapshot {
    /// API node resource.
    pub node: Node,
    /// Capacity already reserved outside this scheduling batch.
    pub allocated: Capacity,
    /// Ports already durably reserved.
    pub reserved_ports: BTreeSet<u16>,
}

/// Immutable input for one scheduling decision.
pub struct SchedulerSnapshot<'a> {
    /// Store-clock time.
    pub now_ms: u64,
    /// Current leader fence.
    pub controller_epoch: u64,
    /// Desired services in arbitrary input order.
    pub services: &'a [Service],
    /// Current node view.
    pub nodes: &'a [NodeSnapshot],
    /// Current placements.
    pub placements: &'a [ObservedPlacement],
    /// Immutable revision protocol requirements indexed by revision ID.
    pub revision_protocols: &'a BTreeMap<RevisionId, (u16, u16)>,
}

/// Explainable unscheduled replica.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingReplica {
    /// Service ID.
    pub service_id: ServiceId,
    /// Missing ordinal.
    pub ordinal: u32,
    /// Stable machine-readable reason.
    pub reason: PendingReason,
}

/// Why no valid placement exists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PendingReason {
    /// No ready, non-draining node passed all filters.
    NoEligibleNode,
    /// Eligible nodes lack requested capacity.
    InsufficientResources,
    /// No atomic host-port reservation is possible.
    PortsUnavailable,
    /// Local data prevents cross-node replacement without acknowledgement.
    LocalDataProtection,
    /// Brief node loss is still inside the replacement grace period.
    NodeLossGrace,
    /// Draining this replica would violate minimum availability.
    DisruptionBudget,
    /// Integer accounting overflowed and planning stopped safely.
    AccountingOverflow,
}

/// Planned mutation applied in one serializable repository transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScheduleAction {
    /// Reserve resources and ports and create an assignment.
    Create(Placement),
    /// Fence an old assignment before any replacement becomes current.
    Fence {
        /// Superseded assignment.
        placement_id: PlacementId,
        /// Leader epoch authorizing the fence.
        controller_epoch: u64,
    },
    /// Evict during drain after respecting availability budgets.
    Evict {
        /// Assignment being drained.
        placement_id: PlacementId,
        /// Hard termination deadline.
        deadline_ms: u64,
        /// Leader epoch authorizing the eviction.
        controller_epoch: u64,
    },
}

/// Deterministic plan and its explainable pending work.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SchedulePlan {
    /// Ordered mutations.
    pub actions: Vec<ScheduleAction>,
    /// Ordered pending replicas.
    pub pending: Vec<PendingReplica>,
}

/// Validates all assignment fences at the node boundary.
pub fn validate_assignment(
    placement: &Placement,
    node_id: &NodeId,
    current_controller_epoch: u64,
    current_session_epoch: u64,
    minimum_generation: u64,
) -> Result<(), AssignmentRejection> {
    if &placement.node_id != node_id {
        return Err(AssignmentRejection::WrongNode);
    }
    if placement.controller_epoch != current_controller_epoch {
        return Err(AssignmentRejection::ControllerFenced);
    }
    if placement.node_session_epoch != current_session_epoch {
        return Err(AssignmentRejection::SessionFenced);
    }
    if placement.placement_generation < minimum_generation {
        return Err(AssignmentRejection::StaleGeneration);
    }
    Ok(())
}

/// Node-side assignment rejection reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssignmentRejection {
    /// Assignment targets another node.
    WrongNode,
    /// Issuing leader epoch is stale.
    ControllerFenced,
    /// Target session has reconnected at a newer epoch.
    SessionFenced,
    /// Replica ordinal has a newer assignment generation.
    StaleGeneration,
}

/// Invalid scheduler input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScheduleError {
    /// Scheduler policy has invalid bounds.
    InvalidPolicy,
    /// Leader epoch zero is never valid.
    InvalidEpoch,
    /// Service failed semantic validation.
    InvalidService,
    /// Checked arithmetic could not represent the plan.
    AccountingOverflow,
    /// Rollout action is stale or violates scheduler invariants.
    InvalidRolloutAction,
    /// A valid rollout start could not currently be placed.
    RolloutPlacementPending(PendingReason),
}

impl fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "scheduling error: {self:?}")
    }
}

impl Error for ScheduleError {}
