//! Pure deterministic placement planning with checked resource and port accounting.

use crate::model::{
    Capacity, HostPortPolicy, Node, NodeId, NodeState, Placement, PlacementId, RevisionId, Service,
    ServiceId,
};
use crate::rollout::{RolloutAction, RolloutActionKind};
use std::cmp::Reverse;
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

/// Pure deterministic scheduler.
pub struct Scheduler {
    policy: SchedulerPolicy,
}

impl Scheduler {
    /// Creates a scheduler with validated bounds.
    #[must_use]
    pub const fn new(policy: SchedulerPolicy) -> Self {
        Self { policy }
    }

    /// Computes a deterministic plan without mutating external state.
    pub fn plan(&self, snapshot: &SchedulerSnapshot<'_>) -> Result<SchedulePlan, ScheduleError> {
        if snapshot.controller_epoch == 0 {
            return Err(ScheduleError::InvalidEpoch);
        }
        let mut services: Vec<_> = snapshot.services.iter().collect();
        services.sort_by_key(|service| service.metadata.id.clone());
        let mut nodes: BTreeMap<NodeId, WorkingNode<'_>> = snapshot
            .nodes
            .iter()
            .map(|node| {
                (
                    node.node.node_id.clone(),
                    WorkingNode {
                        source: node,
                        allocated: node.allocated,
                        ports: node.reserved_ports.clone(),
                    },
                )
            })
            .collect();
        let mut plan = SchedulePlan::default();

        for service in services {
            service
                .spec
                .validate()
                .map_err(|_| ScheduleError::InvalidService)?;
            let service_id = ServiceId(service.metadata.id.0.clone());
            let current: BTreeMap<u32, &ObservedPlacement> = snapshot
                .placements
                .iter()
                .filter(|observed| {
                    observed.placement.service_id == service_id
                        && !matches!(
                            observed.state,
                            PlacementState::Terminal | PlacementState::Fenced
                        )
                })
                .map(|observed| (observed.placement.replica_ordinal, observed))
                .collect();
            let mut planned_nodes = Vec::new();

            let evicted = self.plan_drains(service, &current, &mut nodes, snapshot, &mut plan)?;
            for ordinal in 0..service.spec.replicas {
                if let Some(existing) = current.get(&ordinal) {
                    if evicted.contains(&existing.placement.id) {
                        // Drain planning already emitted the sole removal action and
                        // released this placement from the working capacity view.
                    } else if drain_blocked(service, existing, &current, &nodes) {
                        plan.pending.push(PendingReplica {
                            service_id: service_id.clone(),
                            ordinal,
                            reason: PendingReason::DisruptionBudget,
                        });
                        continue;
                    } else if self.keep_existing(service, existing, snapshot, &mut plan) {
                        continue;
                    } else {
                        release_placement(existing, &mut nodes)?;
                        plan.actions.push(ScheduleAction::Fence {
                            placement_id: existing.placement.id.clone(),
                            controller_epoch: snapshot.controller_epoch,
                        });
                    }
                }
                match self.place(
                    service,
                    ordinal,
                    snapshot,
                    &current,
                    &planned_nodes,
                    &mut nodes,
                ) {
                    Ok(placement) => {
                        planned_nodes.push(placement.node_id.clone());
                        plan.actions.push(ScheduleAction::Create(placement));
                    }
                    Err(reason) => plan.pending.push(PendingReplica {
                        service_id: service_id.clone(),
                        ordinal,
                        reason,
                    }),
                }
            }
            for (ordinal, existing) in current.range(service.spec.replicas..) {
                let _ = ordinal;
                if evicted.contains(&existing.placement.id) {
                    continue;
                }
                release_placement(existing, &mut nodes)?;
                plan.actions.push(ScheduleAction::Fence {
                    placement_id: existing.placement.id.clone(),
                    controller_epoch: snapshot.controller_epoch,
                });
            }
        }
        Ok(plan)
    }

    /// Materializes rollout state-machine actions into fenced scheduler mutations.
    ///
    /// This path deliberately bypasses ordinary revision convergence so a rolling
    /// deployment can retain old and new placements concurrently. Every action
    /// key must be bound to the service's current desired-state generation.
    ///
    /// # Errors
    ///
    /// Returns [`ScheduleError::InvalidRolloutAction`] for stale keys, duplicate
    /// slots, unknown placements, or a request exceeding the surge bound.
    pub fn materialize_rollout(
        &self,
        snapshot: &SchedulerSnapshot<'_>,
        service: &Service,
        actions: &[RolloutAction],
    ) -> Result<SchedulePlan, ScheduleError> {
        if snapshot.controller_epoch == 0 {
            return Err(ScheduleError::InvalidEpoch);
        }
        service
            .spec
            .validate()
            .map_err(|_| ScheduleError::InvalidService)?;
        let service_id = ServiceId(service.metadata.id.0.clone());
        let mut nodes: BTreeMap<NodeId, WorkingNode<'_>> = snapshot
            .nodes
            .iter()
            .map(|node| {
                (
                    node.node.node_id.clone(),
                    WorkingNode {
                        source: node,
                        allocated: node.allocated,
                        ports: node.reserved_ports.clone(),
                    },
                )
            })
            .collect();
        let mut current: BTreeMap<u32, &ObservedPlacement> = snapshot
            .placements
            .iter()
            .filter(|item| {
                item.placement.service_id == service_id
                    && !matches!(
                        item.state,
                        PlacementState::Terminal | PlacementState::Fenced
                    )
            })
            .map(|item| (item.placement.replica_ordinal, item))
            .collect();
        if current.len()
            != snapshot
                .placements
                .iter()
                .filter(|item| {
                    item.placement.service_id == service_id
                        && !matches!(
                            item.state,
                            PlacementState::Terminal | PlacementState::Fenced
                        )
                })
                .count()
        {
            return Err(ScheduleError::InvalidRolloutAction);
        }
        let maximum = service
            .spec
            .replicas
            .checked_add(service.spec.rollout.max_surge)
            .ok_or(ScheduleError::AccountingOverflow)?;
        let mut active =
            u32::try_from(current.len()).map_err(|_| ScheduleError::AccountingOverflow)?;
        let mut planned_nodes = Vec::new();
        let mut plan = SchedulePlan::default();

        for action in actions {
            match action {
                RolloutAction::RecordRollback { key, .. } => {
                    validate_rollout_key(
                        service,
                        key.spec_generation,
                        key.kind,
                        RolloutActionKind::RecordRollback,
                    )?;
                }
                RolloutAction::Stop { key, placement_id } => {
                    validate_rollout_key(
                        service,
                        key.spec_generation,
                        key.kind,
                        RolloutActionKind::Stop,
                    )?;
                    let Some((ordinal, observed)) = current
                        .iter()
                        .find(|(_, item)| item.placement.id == *placement_id)
                        .map(|(ordinal, item)| (*ordinal, *item))
                    else {
                        return Err(ScheduleError::InvalidRolloutAction);
                    };
                    release_placement(observed, &mut nodes)?;
                    current.remove(&ordinal);
                    active = active
                        .checked_sub(1)
                        .ok_or(ScheduleError::AccountingOverflow)?;
                    plan.actions.push(ScheduleAction::Fence {
                        placement_id: placement_id.clone(),
                        controller_epoch: snapshot.controller_epoch,
                    });
                }
                RolloutAction::Start {
                    key,
                    revision_id,
                    replica_ordinal,
                    placement_generation,
                } => {
                    validate_rollout_key(
                        service,
                        key.spec_generation,
                        key.kind,
                        RolloutActionKind::Start,
                    )?;
                    if current.contains_key(replica_ordinal) || active >= maximum {
                        return Err(ScheduleError::InvalidRolloutAction);
                    }
                    let mut target = service.clone();
                    target.spec.revision = revision_id.clone();
                    let placement = self
                        .place(
                            &target,
                            *replica_ordinal,
                            snapshot,
                            &current,
                            &planned_nodes,
                            &mut nodes,
                        )
                        .map_err(ScheduleError::RolloutPlacementPending)?;
                    if placement.placement_generation != *placement_generation {
                        return Err(ScheduleError::InvalidRolloutAction);
                    }
                    active = active
                        .checked_add(1)
                        .ok_or(ScheduleError::AccountingOverflow)?;
                    planned_nodes.push(placement.node_id.clone());
                    plan.actions.push(ScheduleAction::Create(placement));
                }
            }
        }
        Ok(plan)
    }

    fn keep_existing(
        &self,
        service: &Service,
        existing: &ObservedPlacement,
        snapshot: &SchedulerSnapshot<'_>,
        plan: &mut SchedulePlan,
    ) -> bool {
        if existing.placement.revision_id != service.spec.revision {
            return false;
        }
        let Some(node) = snapshot
            .nodes
            .iter()
            .find(|node| node.node.node_id == existing.placement.node_id)
        else {
            return self.keep_lost(service, existing, snapshot.now_ms, plan);
        };
        if existing.placement.controller_epoch != snapshot.controller_epoch
            || existing.placement.node_session_epoch != node.node.session_epoch
        {
            return false;
        }
        match node.node.state {
            NodeState::Ready | NodeState::Suspect => true,
            NodeState::NotReady => self.keep_lost(service, existing, snapshot.now_ms, plan),
            NodeState::Draining | NodeState::Deleted => false,
        }
    }

    fn keep_lost(
        &self,
        service: &Service,
        existing: &ObservedPlacement,
        now_ms: u64,
        plan: &mut SchedulePlan,
    ) -> bool {
        let elapsed = existing
            .node_lost_since_ms
            .map_or(0, |lost| now_ms.saturating_sub(lost));
        if elapsed < self.policy.node_loss_grace_ms {
            plan.pending.push(PendingReplica {
                service_id: existing.placement.service_id.clone(),
                ordinal: existing.placement.replica_ordinal,
                reason: PendingReason::NodeLossGrace,
            });
            true
        } else if !service.spec.local_data.is_empty() && !service.spec.acknowledge_local_data_loss {
            plan.pending.push(PendingReplica {
                service_id: existing.placement.service_id.clone(),
                ordinal: existing.placement.replica_ordinal,
                reason: PendingReason::LocalDataProtection,
            });
            true
        } else {
            false
        }
    }

    fn plan_drains(
        &self,
        service: &Service,
        current: &BTreeMap<u32, &ObservedPlacement>,
        nodes: &mut BTreeMap<NodeId, WorkingNode<'_>>,
        snapshot: &SchedulerSnapshot<'_>,
        plan: &mut SchedulePlan,
    ) -> Result<BTreeSet<PlacementId>, ScheduleError> {
        let ready = current
            .values()
            .filter(|item| item.state == PlacementState::Ready)
            .count();
        let minimum_ready = usize::try_from(
            service
                .spec
                .replicas
                .saturating_sub(service.spec.rollout.max_unavailable),
        )
        .map_err(|_| ScheduleError::AccountingOverflow)?;
        let mut available_to_evict = ready.saturating_sub(minimum_ready);
        let mut evicted = BTreeSet::new();
        for observed in current.values() {
            let draining = nodes
                .get(&observed.placement.node_id)
                .is_some_and(|node| node.source.node.state == NodeState::Draining);
            if draining && (observed.state != PlacementState::Ready || available_to_evict > 0) {
                if observed.state == PlacementState::Ready {
                    available_to_evict -= 1;
                }
                let deadline = snapshot
                    .now_ms
                    .checked_add(u64::from(service.spec.graceful_deadline_seconds) * 1_000)
                    .ok_or(ScheduleError::AccountingOverflow)?;
                plan.actions.push(ScheduleAction::Evict {
                    placement_id: observed.placement.id.clone(),
                    deadline_ms: deadline,
                    controller_epoch: snapshot.controller_epoch,
                });
                release_placement(observed, nodes)?;
                evicted.insert(observed.placement.id.clone());
            }
        }
        Ok(evicted)
    }

    fn place(
        &self,
        service: &Service,
        ordinal: u32,
        snapshot: &SchedulerSnapshot<'_>,
        current: &BTreeMap<u32, &ObservedPlacement>,
        planned_nodes: &[NodeId],
        nodes: &mut BTreeMap<NodeId, WorkingNode<'_>>,
    ) -> Result<Placement, PendingReason> {
        let service_id = ServiceId(service.metadata.id.0.clone());
        let request = Capacity {
            cpu_millis: service.spec.resources.cpu_request_millis,
            memory_bytes: service.spec.resources.memory_request_bytes,
            tasks: service.spec.resources.tasks_request,
        };
        let mut passed_constraints = false;
        let mut passed_resources = false;
        let mut choices = Vec::new();
        for (id, node) in nodes.iter() {
            if node.source.node.state != NodeState::Ready
                || !labels_match(service, node.source)
                || !taints_match(service, node.source)
                || !protocol_match(service, node.source, snapshot)
            {
                continue;
            }
            passed_constraints = true;
            if !fits(node.source.node.allocatable, node.allocated, request) {
                continue;
            }
            passed_resources = true;
            if let Some(ports) = allocate_ports(service, &node.ports, self.policy) {
                let preferred = service
                    .spec
                    .placement
                    .preferred_labels
                    .iter()
                    .filter(|(key, value)| node.source.node.labels.get(*key) == Some(*value))
                    .count();
                let anti = anti_affinity_count(service, id, current, planned_nodes, snapshot);
                let load = load_score(node.source.node.allocatable, node.allocated)
                    .ok_or(PendingReason::AccountingOverflow)?;
                choices.push((Reverse(preferred), anti, load, id.clone(), ports));
            }
        }
        choices.sort();
        let Some((_, _, _, node_id, ports)) = choices.into_iter().next() else {
            return Err(if !passed_constraints {
                PendingReason::NoEligibleNode
            } else if !passed_resources {
                PendingReason::InsufficientResources
            } else {
                PendingReason::PortsUnavailable
            });
        };
        let node = nodes
            .get_mut(&node_id)
            .ok_or(PendingReason::NoEligibleNode)?;
        node.allocated =
            checked_add(node.allocated, request).ok_or(PendingReason::AccountingOverflow)?;
        node.ports.extend(ports.values().copied());
        let generation = snapshot
            .placements
            .iter()
            .filter(|observed| {
                observed.placement.service_id == service_id
                    && observed.placement.replica_ordinal == ordinal
            })
            .map(|observed| observed.placement.placement_generation)
            .max()
            .map_or(Some(1), |previous| previous.checked_add(1))
            .ok_or(PendingReason::AccountingOverflow)?;
        Ok(Placement {
            id: PlacementId(format!("{}-{ordinal}-{generation}", service_id.0)),
            service_id,
            replica_ordinal: ordinal,
            node_id: node_id.clone(),
            revision_id: service.spec.revision.clone(),
            ports,
            controller_epoch: snapshot.controller_epoch,
            node_session_epoch: node.source.node.session_epoch,
            placement_generation: generation,
        })
    }
}

fn validate_rollout_key(
    service: &Service,
    spec_generation: u64,
    actual: RolloutActionKind,
    expected: RolloutActionKind,
) -> Result<(), ScheduleError> {
    if spec_generation != service.metadata.generation || actual != expected {
        return Err(ScheduleError::InvalidRolloutAction);
    }
    Ok(())
}

struct WorkingNode<'a> {
    source: &'a NodeSnapshot,
    allocated: Capacity,
    ports: BTreeSet<u16>,
}

fn labels_match(service: &Service, node: &NodeSnapshot) -> bool {
    service
        .spec
        .placement
        .required_labels
        .iter()
        .all(|(key, value)| node.node.labels.get(key) == Some(value))
}

fn taints_match(service: &Service, node: &NodeSnapshot) -> bool {
    node.node
        .taints
        .is_subset(&service.spec.placement.tolerated_taints)
}

fn protocol_match(
    service: &Service,
    node: &NodeSnapshot,
    snapshot: &SchedulerSnapshot<'_>,
) -> bool {
    snapshot
        .revision_protocols
        .get(&service.spec.revision)
        .is_some_and(|(major, minimum_minor)| {
            node.node.protocol_major == *major && node.node.protocol_minor >= *minimum_minor
        })
}

fn fits(available: Capacity, allocated: Capacity, request: Capacity) -> bool {
    checked_add(allocated, request).is_some_and(|total| {
        total.cpu_millis <= available.cpu_millis
            && total.memory_bytes <= available.memory_bytes
            && total.tasks <= available.tasks
    })
}

fn checked_add(left: Capacity, right: Capacity) -> Option<Capacity> {
    Some(Capacity {
        cpu_millis: left.cpu_millis.checked_add(right.cpu_millis)?,
        memory_bytes: left.memory_bytes.checked_add(right.memory_bytes)?,
        tasks: left.tasks.checked_add(right.tasks)?,
    })
}

fn release_placement(
    observed: &ObservedPlacement,
    nodes: &mut BTreeMap<NodeId, WorkingNode<'_>>,
) -> Result<(), ScheduleError> {
    let Some(node) = nodes.get_mut(&observed.placement.node_id) else {
        return Ok(());
    };
    node.allocated = Capacity {
        cpu_millis: node
            .allocated
            .cpu_millis
            .checked_sub(observed.requested.cpu_millis)
            .ok_or(ScheduleError::AccountingOverflow)?,
        memory_bytes: node
            .allocated
            .memory_bytes
            .checked_sub(observed.requested.memory_bytes)
            .ok_or(ScheduleError::AccountingOverflow)?,
        tasks: node
            .allocated
            .tasks
            .checked_sub(observed.requested.tasks)
            .ok_or(ScheduleError::AccountingOverflow)?,
    };
    for port in observed.placement.ports.values() {
        if !node.ports.remove(port) {
            return Err(ScheduleError::AccountingOverflow);
        }
    }
    Ok(())
}

fn load_score(available: Capacity, allocated: Capacity) -> Option<u128> {
    let cpu = u128::from(allocated.cpu_millis)
        .checked_mul(1_000_000)?
        .checked_div(u128::from(available.cpu_millis.max(1)))?;
    let memory = u128::from(allocated.memory_bytes)
        .checked_mul(1_000_000)?
        .checked_div(u128::from(available.memory_bytes.max(1)))?;
    let tasks = u128::from(allocated.tasks)
        .checked_mul(1_000_000)?
        .checked_div(u128::from(available.tasks.max(1)))?;
    cpu.checked_add(memory)?.checked_add(tasks)
}

fn anti_affinity_count(
    service: &Service,
    node_id: &NodeId,
    current: &BTreeMap<u32, &ObservedPlacement>,
    planned_nodes: &[NodeId],
    snapshot: &SchedulerSnapshot<'_>,
) -> usize {
    let Some(key) = &service.spec.placement.anti_affinity_key else {
        return 0;
    };
    let Some(value) = snapshot
        .nodes
        .iter()
        .find(|node| &node.node.node_id == node_id)
        .and_then(|node| node.node.labels.get(key))
    else {
        return 0;
    };
    let current_count = current
        .values()
        .filter(|placement| {
            snapshot
                .nodes
                .iter()
                .find(|node| node.node.node_id == placement.placement.node_id)
                .and_then(|node| node.node.labels.get(key))
                == Some(value)
        })
        .count();
    let planned_count = planned_nodes
        .iter()
        .filter(|planned| {
            snapshot
                .nodes
                .iter()
                .find(|node| &node.node.node_id == *planned)
                .and_then(|node| node.node.labels.get(key))
                == Some(value)
        })
        .count();
    current_count.saturating_add(planned_count)
}

fn drain_blocked(
    service: &Service,
    observed: &ObservedPlacement,
    current: &BTreeMap<u32, &ObservedPlacement>,
    nodes: &BTreeMap<NodeId, WorkingNode<'_>>,
) -> bool {
    if observed.state != PlacementState::Ready
        || !nodes
            .get(&observed.placement.node_id)
            .is_some_and(|node| node.source.node.state == NodeState::Draining)
    {
        return false;
    }
    let ready = current
        .values()
        .filter(|item| item.state == PlacementState::Ready)
        .count();
    let minimum = usize::try_from(
        service
            .spec
            .replicas
            .saturating_sub(service.spec.rollout.max_unavailable),
    )
    .unwrap_or(usize::MAX);
    ready <= minimum
}

fn allocate_ports(
    service: &Service,
    reserved: &BTreeSet<u16>,
    policy: SchedulerPolicy,
) -> Option<BTreeMap<String, u16>> {
    let mut used = reserved.clone();
    let mut result = BTreeMap::new();
    let mut ports: Vec<_> = service.spec.ports.iter().collect();
    ports.sort_by_key(|port| &port.name);
    for port in ports {
        let selected = match port.host_policy {
            HostPortPolicy::Fixed => port.host_port.filter(|value| !used.contains(value))?,
            HostPortPolicy::Dynamic => (policy.dynamic_port_start..=policy.dynamic_port_end)
                .find(|candidate| !used.contains(candidate))?,
        };
        used.insert(selected);
        result.insert(port.name.clone(), selected);
    }
    Some(result)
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
