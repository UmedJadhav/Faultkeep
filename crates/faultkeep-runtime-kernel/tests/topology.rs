//! Checked definitions, serialized startup and bounded pre-start admission.

use faultkeep_runtime_kernel::actor::ActorId;
use faultkeep_runtime_kernel::async_actor::Incarnation;
use faultkeep_runtime_kernel::messaging::ActorAddress;
use faultkeep_runtime_kernel::topology::{
    CommandEffect, GroupId, GroupRestartPolicy, Lifecycle, NodeId, PreStartError, PreStartPolicy,
    QueuedMessagePolicy, RestartStrategy, StateRecovery, SupervisorId, SystemId, Topology,
    TopologyBuildError, TopologyBuilder,
};
use std::sync::{Arc, Mutex, OnceLock, Weak};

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

fn address(index: usize) -> ActorAddress {
    ActorAddress {
        id: ActorId::new(u64::try_from(index + 1).unwrap()).unwrap(),
        incarnation: Incarnation::new(1).unwrap(),
    }
}

#[test]
fn builder_rejects_invalid_structure_without_reserving_failed_group_ids() {
    let system = SystemId::new(1).unwrap();
    assert!(matches!(
        TopologyBuilder::<u8>::new(system, PreStartPolicy::Buffer { capacity: 0 }),
        Err(TopologyBuildError::ZeroPreStartCapacity)
    ));
    let mut builder = TopologyBuilder::<u8>::new(system, PreStartPolicy::Reject).unwrap();
    let supervisor = SupervisorId::new(1).unwrap();
    let group = GroupId::new(1).unwrap();
    assert_eq!(
        builder.add_group(supervisor, group, 1, address),
        Err(TopologyBuildError::UnknownSupervisor(supervisor))
    );
    builder.add_supervisor(supervisor).unwrap();
    assert_eq!(
        builder.add_supervisor(supervisor),
        Err(TopologyBuildError::DuplicateSupervisor(supervisor))
    );
    assert_eq!(
        builder.add_group(supervisor, group, 0, address),
        Err(TopologyBuildError::ZeroRedundancy)
    );
    assert_eq!(
        builder.add_group(supervisor, group, 2, |_| address(0)),
        Err(TopologyBuildError::DuplicateActor(address(0).id))
    );
    builder.add_group(supervisor, group, 2, address).unwrap();
    assert_eq!(
        builder.add_group(supervisor, group, 1, |_| address(9)),
        Err(TopologyBuildError::DuplicateGroup(group))
    );
    assert_eq!(
        builder.add_group(supervisor, GroupId::new(2).unwrap(), 1, |_| ActorAddress {
            incarnation: Incarnation::new(2).unwrap(),
            ..address(0)
        }),
        Err(TopologyBuildError::DuplicateActor(address(0).id))
    );
    let topology = builder.build().unwrap();
    let snapshot = topology.snapshot().unwrap();
    assert_eq!(snapshot.nodes.len(), 5);
    assert_eq!(snapshot.nodes[0].id, NodeId::System(system));
    assert_eq!(snapshot.nodes[1].id, NodeId::Supervisor(supervisor));
    assert_eq!(snapshot.nodes[2].id, NodeId::Group(group));
    assert_eq!(snapshot.nodes[3].id, NodeId::Actor(address(0)));
    assert_eq!(snapshot.nodes[4].id, NodeId::Actor(address(1)));
    assert!(
        snapshot
            .nodes
            .iter()
            .all(|node| node.state == Lifecycle::Defined
                && node.terminal_events == 0
                && node.prestart_messages == 0)
    );
    assert_eq!(topology.snapshot().unwrap(), snapshot);
}

#[test]
fn snapshot_exposes_group_restart_policy() {
    let mut builder: TopologyBuilder<u8> =
        TopologyBuilder::new(SystemId::new(1).unwrap(), PreStartPolicy::Reject).unwrap();
    let supervisor = SupervisorId::new(1).unwrap();
    let expected = GroupRestartPolicy {
        strategy: RestartStrategy::OneForAll,
        state: StateRecovery::Checkpoint,
        queued_messages: QueuedMessagePolicy::Preserve,
    };
    builder.add_supervisor(supervisor).unwrap();
    builder
        .add_group_with_policy(supervisor, GroupId::new(1).unwrap(), 2, expected, address)
        .unwrap();
    let snapshot = builder.build().unwrap().snapshot().unwrap();
    let group = snapshot
        .nodes
        .iter()
        .find(|node| matches!(node.id, NodeId::Group(_)))
        .unwrap();
    assert_eq!(group.restart_policy, Some(expected));
}

fn builder(policy: PreStartPolicy) -> TopologyBuilder<u8> {
    let mut builder = TopologyBuilder::new(SystemId::new(1).unwrap(), policy).unwrap();
    builder
        .add_supervisor(SupervisorId::new(1).unwrap())
        .unwrap();
    builder
        .add_group(
            SupervisorId::new(1).unwrap(),
            GroupId::new(1).unwrap(),
            3,
            address,
        )
        .unwrap();
    builder
}

#[test]
fn startup_transitions_parents_first_and_repeated_start_emits_nothing() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let topology = builder(PreStartPolicy::Reject)
        .on_transition(move |event| captured.lock().unwrap().push(event))
        .build()
        .unwrap();
    assert_eq!(topology.start().unwrap(), CommandEffect::Applied);
    let started = events.lock().unwrap().clone();
    assert_eq!(started.len(), 12);
    let nodes = topology.snapshot().unwrap().nodes;
    for (node, pair) in nodes.iter().zip(started.chunks_exact(2)) {
        assert_eq!(pair[0].node, node.id);
        assert_eq!(pair[0].from, Lifecycle::Defined);
        assert_eq!(pair[0].to, Lifecycle::Starting);
        assert_eq!(pair[1].node, node.id);
        assert_eq!(pair[1].from, Lifecycle::Starting);
        assert_eq!(pair[1].to, Lifecycle::Running);
        assert_eq!(node.state, Lifecycle::Running);
    }
    assert_eq!(topology.start().unwrap(), CommandEffect::AlreadyApplied);
    assert_eq!(*events.lock().unwrap(), started);
}

#[test]
fn prestart_policy_is_bounded_and_incarnation_fenced() {
    let topology = builder(PreStartPolicy::Buffer { capacity: 2 })
        .build()
        .unwrap();
    assert_eq!(topology.enqueue_prestart(address(0), 1).unwrap(), 1);
    assert_eq!(topology.enqueue_prestart(address(0), 2).unwrap(), 2);
    assert!(matches!(
        topology.enqueue_prestart(address(0), 3),
        Err(PreStartError::Full(3))
    ));
    let stale = ActorAddress {
        id: address(0).id,
        incarnation: Incarnation::new(99).unwrap(),
    };
    assert!(matches!(
        topology.enqueue_prestart(stale, 4),
        Err(PreStartError::UnknownActor(4))
    ));
    topology.start().unwrap();
    assert_eq!(topology.take_prestart(address(0)).unwrap(), vec![1, 2]);
    assert!(matches!(
        topology.enqueue_prestart(address(0), 5),
        Err(PreStartError::NotDefined(5))
    ));
}

#[test]
fn callback_can_snapshot_without_reentrant_locking() {
    let topology_slot: Arc<OnceLock<Weak<Topology<u8>>>> = Arc::new(OnceLock::new());
    let callback_slot = Arc::clone(&topology_slot);
    let callbacks = Arc::new(Mutex::new(0usize));
    let callback_count = Arc::clone(&callbacks);
    let topology = Arc::new(
        builder(PreStartPolicy::Reject)
            .on_transition(move |_| {
                if let Some(topology) = callback_slot.get().and_then(Weak::upgrade) {
                    let _ = topology.snapshot();
                    *callback_count.lock().unwrap() += 1;
                }
            })
            .build()
            .unwrap(),
    );
    topology_slot.set(Arc::downgrade(&topology)).ok();
    topology.start().unwrap();
    assert!(*callbacks.lock().unwrap() > 0);
}
