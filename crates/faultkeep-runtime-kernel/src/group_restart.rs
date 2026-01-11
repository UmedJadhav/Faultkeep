//! Deterministic group restart planning and generation fencing.

use crate::topology::{GroupRestartPolicy, RestartStrategy, StateRecovery};
use std::collections::HashSet;
use std::fmt;

/// Stable identity of a member within a restart group.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ChildId(u64);

impl ChildId {
    /// Creates a non-zero child identity.
    pub const fn new(value: u64) -> Result<Self, GroupError> {
        if value == 0 {
            Err(GroupError::ZeroChildId)
        } else {
            Ok(Self(value))
        }
    }
}

/// Group-wide generation applied to references and replies.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct GroupGeneration(u64);

impl GroupGeneration {
    /// Initial generation.
    pub const INITIAL: Self = Self(1);

    /// Returns the numeric generation.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Exact, deterministic lifecycle operations for one restart transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestartPlan {
    /// Members stopped in dependency-safe reverse declaration order.
    pub stop_order: Vec<ChildId>,
    /// Members started in declaration order.
    pub start_order: Vec<ChildId>,
    /// Generation assigned to newly started members.
    pub generation: GroupGeneration,
    /// Policy captured for the transaction.
    pub policy: GroupRestartPolicy,
}

/// Serialized owner of restart decisions for one ordered group.
pub struct GroupController {
    order: Vec<ChildId>,
    policy: GroupRestartPolicy,
    generation: GroupGeneration,
    shutting_down: bool,
}

impl GroupController {
    /// Defines a non-empty group with unique members.
    pub fn new(order: Vec<ChildId>, policy: GroupRestartPolicy) -> Result<Self, GroupError> {
        let unique: HashSet<_> = order.iter().copied().collect();
        if order.is_empty() {
            return Err(GroupError::Empty);
        }
        if unique.len() != order.len() {
            return Err(GroupError::DuplicateChild);
        }
        Ok(Self {
            order,
            policy,
            generation: GroupGeneration::INITIAL,
            shutting_down: false,
        })
    }

    /// Returns the current group generation.
    pub const fn generation(&self) -> GroupGeneration {
        self.generation
    }

    /// Atomically plans one or more simultaneous failures.
    pub fn fail(&mut self, failed: &[ChildId]) -> Result<RestartPlan, GroupError> {
        if self.shutting_down {
            return Err(GroupError::ShuttingDown);
        }
        if failed.is_empty() {
            return Err(GroupError::EmptyFailureSet);
        }
        if failed.iter().any(|child| !self.order.contains(child)) {
            return Err(GroupError::UnknownChild);
        }
        let failed: HashSet<_> = failed.iter().copied().collect();
        let start_order: Vec<_> = match self.policy.strategy {
            RestartStrategy::OneForOne => self
                .order
                .iter()
                .copied()
                .filter(|child| failed.contains(child))
                .collect(),
            RestartStrategy::OneForAll => self.order.clone(),
        };
        self.generation = GroupGeneration(
            self.generation
                .0
                .checked_add(1)
                .ok_or(GroupError::GenerationExhausted)?,
        );
        Ok(RestartPlan {
            stop_order: start_order.iter().rev().copied().collect(),
            start_order,
            generation: self.generation,
            policy: self.policy,
        })
    }

    /// Marks shutdown as dominant over all later failure reports.
    pub fn begin_shutdown(&mut self) {
        self.shutting_down = true;
    }

    /// Accepts a reply only from the current group generation.
    pub const fn accepts(&self, generation: GroupGeneration) -> bool {
        !self.shutting_down && self.generation.0 == generation.0
    }
}

/// Opt-in checkpoint retrieval for replacement state.
pub trait CheckpointStore<S> {
    /// Returns the most recently committed state, if available.
    fn restore(&self) -> Option<S>;
}

/// Constructs replacement state according to the configured policy.
pub fn replacement_state<S>(
    policy: StateRecovery,
    fresh: impl FnOnce() -> S,
    checkpoints: Option<&dyn CheckpointStore<S>>,
) -> Result<S, GroupError> {
    match policy {
        StateRecovery::FreshFactory => Ok(fresh()),
        StateRecovery::Checkpoint => checkpoints
            .and_then(CheckpointStore::restore)
            .ok_or(GroupError::CheckpointUnavailable),
    }
}

/// Invalid group definition or lifecycle request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GroupError {
    /// Child identity zero is reserved.
    ZeroChildId,
    /// A group must contain a member.
    Empty,
    /// A child appeared more than once.
    DuplicateChild,
    /// No failed member was supplied.
    EmptyFailureSet,
    /// A failure named a child outside the group.
    UnknownChild,
    /// Shutdown already owns the lifecycle.
    ShuttingDown,
    /// The generation counter cannot advance.
    GenerationExhausted,
    /// Checkpoint restoration was selected without available state.
    CheckpointUnavailable,
}

impl fmt::Display for GroupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for GroupError {}
