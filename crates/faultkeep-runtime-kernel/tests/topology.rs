//! State-machine and ordering tests for hierarchical lifecycle ownership.

use faultkeep_runtime_kernel::actor::ActorId;
use faultkeep_runtime_kernel::async_actor::Incarnation;
use faultkeep_runtime_kernel::messaging::ActorAddress;
use faultkeep_runtime_kernel::topology::{
    CommandEffect, GroupId, GroupRestartPolicy, Lifecycle, NodeId, PreStartError, PreStartPolicy,
    QueuedMessagePolicy, RestartStrategy, StateRecovery, StopDirective, StopOutcome, SupervisorId,
    SystemId, Topology, TopologyBuilder,
};
use proptest::prelude::*;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

fn address(index: usize) -> ActorAddress {
    ActorAddress {
        id: ActorId::new(u64::try_from(index + 1).unwrap()).unwrap(),
        incarnation: Incarnation::new(u64::try_from(index + 11).unwrap()).unwrap(),
    }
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
fn startup_is_parent_first_and_shutdown_is_child_first() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let topology = builder(PreStartPolicy::Reject)
        .on_transition(move |event| captured.lock().unwrap().push(event))
        .build()
        .unwrap();
    assert_eq!(topology.start().unwrap(), CommandEffect::Applied);
    assert_eq!(topology.start().unwrap(), CommandEffect::AlreadyApplied);
    let started = events.lock().unwrap().clone();
    let running: Vec<_> = started
        .iter()
        .filter(|event| event.to == Lifecycle::Running)
        .map(|event| event.node)
        .collect();
    assert!(matches!(running[0], NodeId::System(_)));
    assert!(matches!(running[1], NodeId::Supervisor(_)));
    assert!(matches!(running[2], NodeId::Group(_)));
    assert!(
        running[3..]
            .iter()
            .all(|node| matches!(node, NodeId::Actor(_)))
    );

    events.lock().unwrap().clear();
    assert_eq!(
        topology
            .stop(Instant::now() + Duration::from_secs(1))
            .unwrap(),
        StopOutcome::Graceful
    );
    assert_eq!(
        topology
            .stop(Instant::now() + Duration::from_secs(1))
            .unwrap(),
        StopOutcome::AlreadyTerminal
    );
    let stopped: Vec<_> = events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.to == Lifecycle::Stopped)
        .map(|event| event.node)
        .collect();
    assert!(
        stopped[..3]
            .iter()
            .all(|node| matches!(node, NodeId::Actor(_)))
    );
    assert!(matches!(stopped[3], NodeId::Group(_)));
    assert!(matches!(stopped[4], NodeId::Supervisor(_)));
    assert!(matches!(stopped[5], NodeId::System(_)));
    assert!(
        topology
            .snapshot()
            .unwrap()
            .nodes
            .iter()
            .all(|node| node.terminal_events == 1)
    );
}

#[test]
fn missed_deadline_escalates_only_after_child_stop_is_attempted() {
    let topology = builder(PreStartPolicy::Reject).build().unwrap();
    topology.start().unwrap();
    let mut attempts = Vec::new();
    let outcome = topology
        .stop_with(
            Instant::now() + Duration::from_secs(1),
            |actor, directive| {
                attempts.push((actor, directive));
                actor != address(1) && matches!(directive, StopDirective::Graceful { .. })
            },
        )
        .unwrap();
    assert_eq!(outcome, StopOutcome::Escalated);
    assert_eq!(attempts.len(), 4);
    assert!(attempts.contains(&(address(1), StopDirective::Cancel)));
    let snapshot = topology.snapshot().unwrap();
    assert_eq!(
        snapshot
            .nodes
            .iter()
            .find(|node| node.id == NodeId::Actor(address(1)))
            .unwrap()
            .state,
        Lifecycle::Failed
    );
    assert_eq!(
        snapshot
            .nodes
            .iter()
            .find(|node| node.id == NodeId::Actor(address(0)))
            .unwrap()
            .state,
        Lifecycle::Stopped
    );
    assert_eq!(snapshot.nodes[0].state, Lifecycle::Failed);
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

proptest! {
    #[test]
    fn command_sequences_never_emit_duplicate_terminal_events(commands in prop::collection::vec(0_u8..3, 0..64)) {
        let topology = builder(PreStartPolicy::Buffer { capacity: 2 }).build().unwrap();
        for command in commands {
            match command {
                0 => { let _ = topology.start(); }
                1 => { let _ = topology.stop(Instant::now() + Duration::from_secs(1)); }
                _ => { let _ = topology.kill(); }
            }
            let snapshot = topology.snapshot().unwrap();
            prop_assert!(snapshot.nodes.iter().all(|node| node.terminal_events <= 1));
            let root = snapshot.nodes[0].state;
            if root.is_terminal() {
                prop_assert!(snapshot.nodes.iter().all(|node| node.state.is_terminal()));
            }
            if root == Lifecycle::Running {
                prop_assert!(snapshot.nodes.iter().all(|node| node.state == Lifecycle::Running));
            }
        }
    }
}
