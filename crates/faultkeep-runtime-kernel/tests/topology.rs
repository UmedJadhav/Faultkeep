//! Topology vocabulary precedes the serialized lifecycle owner.

use faultkeep_runtime_kernel::actor::ActorId;
use faultkeep_runtime_kernel::async_actor::Incarnation;
use faultkeep_runtime_kernel::messaging::ActorAddress;
use faultkeep_runtime_kernel::topology::{
    GroupId, GroupRestartPolicy, Lifecycle, NodeId, QueuedMessagePolicy, RestartStrategy,
    StateRecovery, SupervisorId, SystemId, TopologyBuildError,
};

#[test]
fn identities_reject_zero_and_preserve_nonzero_values() {
    assert_eq!(SystemId::new(0), Err(TopologyBuildError::ZeroSystemId));
    assert_eq!(
        SupervisorId::new(0),
        Err(TopologyBuildError::ZeroSupervisorId)
    );
    assert_eq!(GroupId::new(0), Err(TopologyBuildError::ZeroGroupId));
    assert_eq!(SystemId::new(u64::MAX).unwrap().get(), u64::MAX);
    assert_eq!(SupervisorId::new(7).unwrap().get(), 7);
    assert_eq!(GroupId::new(8).unwrap().get(), 8);
}

#[test]
fn only_stopped_and_failed_are_terminal() {
    for state in [
        Lifecycle::Defined,
        Lifecycle::Starting,
        Lifecycle::Running,
        Lifecycle::Draining,
    ] {
        assert!(!state.is_terminal());
    }
    assert!(Lifecycle::Stopped.is_terminal());
    assert!(Lifecycle::Failed.is_terminal());
}

#[test]
fn restart_defaults_require_fresh_state_and_discarded_messages() {
    assert_eq!(
        GroupRestartPolicy::default(),
        GroupRestartPolicy {
            strategy: RestartStrategy::OneForOne,
            state: StateRecovery::FreshFactory,
            queued_messages: QueuedMessagePolicy::Discard,
        }
    );
}

#[test]
fn actor_node_identity_includes_its_incarnation() {
    let first = ActorAddress {
        id: ActorId::new(1).unwrap(),
        incarnation: Incarnation::new(1).unwrap(),
    };
    let replacement = ActorAddress {
        incarnation: Incarnation::new(2).unwrap(),
        ..first
    };
    assert_ne!(NodeId::Actor(first), NodeId::Actor(replacement));
}
