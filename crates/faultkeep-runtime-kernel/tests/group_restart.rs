//! Group restart policy, ordering, and generation-fence tests.

use faultkeep_runtime_kernel::group_restart::{
    CheckpointStore, ChildId, GroupController, GroupError, replacement_state,
};
use faultkeep_runtime_kernel::topology::{
    GroupRestartPolicy, QueuedMessagePolicy, RestartStrategy, StateRecovery,
};

fn child(value: u64) -> ChildId {
    ChildId::new(value).unwrap()
}

fn policy(strategy: RestartStrategy) -> GroupRestartPolicy {
    GroupRestartPolicy {
        strategy,
        state: StateRecovery::FreshFactory,
        queued_messages: QueuedMessagePolicy::Discard,
    }
}

#[test]
fn one_for_one_restarts_exact_failed_siblings_in_dependency_order() {
    let mut group = GroupController::new(
        vec![child(1), child(2), child(3), child(4)],
        policy(RestartStrategy::OneForOne),
    )
    .unwrap();
    let plan = group.fail(&[child(3), child(1), child(3)]).unwrap();
    assert_eq!(plan.stop_order, [child(3), child(1)]);
    assert_eq!(plan.start_order, [child(1), child(3)]);
    assert_eq!(plan.generation.get(), 2);
}

#[test]
fn one_for_all_restarts_every_sibling_and_fences_old_replies() {
    let mut group = GroupController::new(
        vec![child(1), child(2), child(3)],
        policy(RestartStrategy::OneForAll),
    )
    .unwrap();
    let old = group.generation();
    let plan = group.fail(&[child(2)]).unwrap();
    assert_eq!(plan.stop_order, [child(3), child(2), child(1)]);
    assert_eq!(plan.start_order, [child(1), child(2), child(3)]);
    assert!(!group.accepts(old));
    assert!(group.accepts(plan.generation));
}

#[test]
fn shutdown_wins_over_simultaneous_failure_reports() {
    let mut group =
        GroupController::new(vec![child(1), child(2)], policy(RestartStrategy::OneForAll)).unwrap();
    group.begin_shutdown();
    assert_eq!(
        group.fail(&[child(1), child(2)]),
        Err(GroupError::ShuttingDown)
    );
    assert!(!group.accepts(group.generation()));
}

struct Stored(u8);
impl CheckpointStore<u8> for Stored {
    fn restore(&self) -> Option<u8> {
        Some(self.0)
    }
}

#[test]
fn replacement_is_fresh_by_default_and_checkpointing_is_opt_in() {
    assert_eq!(
        replacement_state(StateRecovery::FreshFactory, || 7, None).unwrap(),
        7
    );
    assert_eq!(
        replacement_state(StateRecovery::Checkpoint, || 7, Some(&Stored(11))).unwrap(),
        11
    );
    assert_eq!(
        replacement_state::<u8>(StateRecovery::Checkpoint, || 7, None),
        Err(GroupError::CheckpointUnavailable)
    );
}
