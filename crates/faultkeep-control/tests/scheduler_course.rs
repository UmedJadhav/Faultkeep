//! Stage tests: node-side assignment fence checks.

use faultkeep_control::model::*;
use faultkeep_control::scheduler::*;
use std::collections::BTreeMap;

#[test]
fn node_rejects_every_stale_assignment_fence() {
    let assignment = Placement {
        id: PlacementId("p".into()),
        service_id: ServiceId("s".into()),
        replica_ordinal: 0,
        node_id: NodeId("node-a".into()),
        revision_id: RevisionId("r".into()),
        ports: BTreeMap::new(),
        controller_epoch: 5,
        node_session_epoch: 6,
        placement_generation: 7,
    };
    assert_eq!(
        validate_assignment(&assignment, &NodeId("node-b".into()), 5, 6, 7),
        Err(AssignmentRejection::WrongNode)
    );
    assert_eq!(
        validate_assignment(&assignment, &assignment.node_id, 6, 6, 7),
        Err(AssignmentRejection::ControllerFenced)
    );
    assert_eq!(
        validate_assignment(&assignment, &assignment.node_id, 5, 7, 7),
        Err(AssignmentRejection::SessionFenced)
    );
    assert_eq!(
        validate_assignment(&assignment, &assignment.node_id, 5, 6, 8),
        Err(AssignmentRejection::StaleGeneration)
    );
}
