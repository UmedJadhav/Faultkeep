//! Serialized actor ownership topology and lifecycle state machine.

use crate::actor::ActorId;
use crate::messaging::ActorAddress;
use std::error::Error;
use std::fmt;
use std::time::Instant;

macro_rules! topology_id {
    ($name:ident, $zero:ident) => {
        #[doc = concat!("Stable ", stringify!($name), " identity.")]
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(u64);
        impl $name {
            #[doc = concat!("Creates a non-zero ", stringify!($name), ".")]
            pub const fn new(value: u64) -> Result<Self, TopologyBuildError> {
                if value == 0 {
                    Err(TopologyBuildError::$zero)
                } else {
                    Ok(Self(value))
                }
            }
            /// Returns the numeric identity.
            #[must_use]
            pub const fn get(self) -> u64 {
                self.0
            }
        }
    };
}

topology_id!(SystemId, ZeroSystemId);
topology_id!(SupervisorId, ZeroSupervisorId);
topology_id!(GroupId, ZeroGroupId);

/// Closed lifecycle state set for every topology node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lifecycle {
    /// Defined but not started.
    Defined,
    /// Executing startup callbacks.
    Starting,
    /// Available for work.
    Running,
    /// Graceful shutdown is in progress.
    Draining,
    /// Graceful shutdown completed.
    Stopped,
    /// Startup, execution, or forced shutdown failed.
    Failed,
}

impl Lifecycle {
    /// Reports whether no further transitions are permitted.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Stopped | Self::Failed)
    }
}

/// Identity of a node observed in lifecycle events and snapshots.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum NodeId {
    /// Root system.
    System(SystemId),
    /// Supervisor child.
    Supervisor(SupervisorId),
    /// Actor group child.
    Group(GroupId),
    /// Actor process child.
    Actor(ActorAddress),
}

/// One completed lifecycle transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LifecycleEvent {
    /// Transitioned node.
    pub node: NodeId,
    /// Previous state.
    pub from: Lifecycle,
    /// New state.
    pub to: Lifecycle,
}

/// Policy for messages submitted before topology startup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreStartPolicy {
    /// Reject every pre-start message.
    Reject,
    /// Buffer up to the fixed per-actor capacity.
    Buffer {
        /// Maximum messages retained for each actor.
        capacity: usize,
    },
}

/// Failure scope for an actor group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestartStrategy {
    /// Restart only failed members.
    OneForOne,
    /// Restart every member when any member fails.
    OneForAll,
}

/// State source used for a restarted process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StateRecovery {
    /// Construct state from a fresh factory.
    FreshFactory,
    /// Restore state from an explicitly configured checkpoint store.
    Checkpoint,
}

/// Treatment of messages queued for a failed process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueuedMessagePolicy {
    /// Discard queued messages at the incarnation boundary.
    Discard,
    /// Preserve queued messages for deliberate replay by the group owner.
    Preserve,
}

/// Restart behavior exposed by topology introspection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroupRestartPolicy {
    /// Members affected by one failure.
    pub strategy: RestartStrategy,
    /// State source for replacement processes.
    pub state: StateRecovery,
    /// Queued-message behavior at restart.
    pub queued_messages: QueuedMessagePolicy,
}

impl Default for GroupRestartPolicy {
    fn default() -> Self {
        Self {
            strategy: RestartStrategy::OneForOne,
            state: StateRecovery::FreshFactory,
            queued_messages: QueuedMessagePolicy::Discard,
        }
    }
}

/// Whether an idempotent lifecycle command changed state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandEffect {
    /// State changed.
    Applied,
    /// The requested end state was already reached.
    AlreadyApplied,
}

/// Graceful stop result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopOutcome {
    /// Every actor acknowledged graceful stop before the deadline.
    Graceful,
    /// At least one actor required forced cancellation.
    Escalated,
    /// The topology was already terminal.
    AlreadyTerminal,
}

/// Control instruction issued while stopping an actor process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopDirective {
    /// Request orderly completion before the monotonic deadline.
    Graceful {
        /// Latest permitted completion time.
        deadline: Instant,
    },
    /// Cancel the actor after orderly completion was rejected or expired.
    Cancel,
}

/// Topology definition error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopologyBuildError {
    /// System identity must be non-zero.
    ZeroSystemId,
    /// Supervisor identity must be non-zero.
    ZeroSupervisorId,
    /// Group identity must be non-zero.
    ZeroGroupId,
    /// Buffered pre-start capacity must be non-zero.
    ZeroPreStartCapacity,
    /// Every group must contain at least one actor process.
    ZeroRedundancy,
    /// Supervisor identity was repeated.
    DuplicateSupervisor(SupervisorId),
    /// Group identity was repeated.
    DuplicateGroup(GroupId),
    /// Stable actor identity was repeated.
    DuplicateActor(ActorId),
    /// Group parent does not exist.
    UnknownSupervisor(SupervisorId),
    /// The serialized owner task could not be started.
    OwnerUnavailable,
}

impl fmt::Display for TopologyBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}
impl Error for TopologyBuildError {}
