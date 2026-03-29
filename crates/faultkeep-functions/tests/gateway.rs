//! Synchronous admission, cancellation, quota, and cold-start tests.

use faultkeep_control::model::{NodeId, ObjectMeta, ProjectId, ResourceId, ResourceVersion};
use faultkeep_functions::gateway::*;
use faultkeep_functions::model::*;
use faultkeep_functions::protocol::WorkerResponse;
use std::collections::BTreeMap;

fn metadata(id: &str) -> ObjectMeta {
    ObjectMeta {
        id: ResourceId(id.into()),
        resource_version: ResourceVersion(1),
        generation: 1,
        name: id.into(),
    }
}
fn function() -> Function {
    Function {
        metadata: metadata("function-1"),
        spec: FunctionSpec {
            project_id: ProjectId("project-1".into()),
            revision_id: FunctionRevisionId("revision-1".into()),
            min_instances: 0,
            max_instances: 2,
            max_concurrency_per_instance: 1,
            queue_limit: 4,
            in_flight_limit: 2,
            cold_start_timeout_ms: 100,
            idle_hysteresis_ms: 500,
        },
        status: FunctionStatus::default(),
    }
}
fn revision() -> FunctionRevision {
    FunctionRevision {
        metadata: metadata("revision-1"),
        function_id: FunctionId("function-1".into()),
        release_digest: "a".repeat(64),
        artifact_size_bytes: 1_024,
        handler: "handler".into(),
        resources: FunctionResources {
            cpu_millis: 100,
            memory_bytes: 1_000,
        },
        timeout_ms: 100,
        max_concurrency: 1,
        retry: RetryPolicy {
            max_attempts: 2,
            initial_backoff_ms: 10,
            maximum_backoff_ms: 20,
            jitter_ms: 0,
        },
        configuration_refs: Vec::new(),
        secret_refs: Vec::new(),
        protocol_major: 1,
        protocol_minor: 2,
        minimum_protocol_minor: 1,
        max_request_bytes: 8,
        max_response_bytes: 16,
        maximum_age_ms: 1_000,
        result_retention_ms: 1_000,
    }
}
fn endpoint() -> FunctionEndpoint {
    FunctionEndpoint {
        id: FunctionEndpointId("endpoint-1".into()),
        function_id: FunctionId("function-1".into()),
        revision_id: FunctionRevisionId("revision-1".into()),
        node_id: NodeId("node-1".into()),
        worker_generation: 2,
        controller_epoch: 3,
        node_session_epoch: 4,
        protocol_major: 1,
        protocol_minor: 2,
        active_reservations: 0,
        concurrency_limit: 1,
        ready: true,
        resource_version: ResourceVersion(1),
    }
}
fn gateway(limit: u64) -> InvocationGateway {
    InvocationGateway::new(BTreeMap::from([(
        ProjectId("project-1".into()),
        ProjectQuota {
            invocations_per_window: limit,
            window_ms: 1_000,
            queued_limit: 10,
            in_flight_limit: 2,
        },
    )]))
}
fn request<'a>(id: &str, body: &'a [u8], deadline: u64) -> SynchronousRequest<'a> {
    SynchronousRequest {
        project_id: ProjectId("project-1".into()),
        invocation_id: InvocationId(id.into()),
        body,
        deadline_ms: deadline,
    }
}

#[test]
fn concurrent_first_requests_coalesce_one_cold_start() {
    let mut gateway = gateway(10);
    let expected_ticket = cold_start_capacity_ticket(&InvocationId("i-1".into()));
    let first = gateway
        .admit(&function(), &revision(), request("i-1", b"a", 90), 0, 3)
        .expect("cold");
    let second = gateway
        .admit(&function(), &revision(), request("i-2", b"b", 90), 0, 3)
        .expect("coalesced");
    assert!(
        matches!(first, Admission::ColdStart { ticket, coalesced_waiters: 1, .. } if ticket == expected_ticket)
    );
    assert!(
        matches!(second, Admission::ColdStart { ticket, coalesced_waiters: 2, .. } if ticket == expected_ticket)
    );
    assert_eq!(gateway.meter.cold_starts, 1);
}

#[test]
fn cold_start_tickets_survive_restart_without_reusing_other_invocations() {
    let first_id = InvocationId("restart-a".into());
    let second_id = InvocationId("restart-b".into());
    let first = cold_start_capacity_ticket(&first_id);
    assert_eq!(first, cold_start_capacity_ticket(&first_id));
    assert_ne!(first, cold_start_capacity_ticket(&second_id));
    assert_ne!(first, activity_capacity_ticket(&first_id));
    assert!(i64::try_from(first).is_ok());
}

#[test]
fn endpoint_capacity_quota_and_size_shed_load() {
    let mut subject = gateway(1);
    subject.upsert_endpoint(endpoint());
    let admitted = subject
        .admit(&function(), &revision(), request("i-1", b"ok", 100), 0, 3)
        .expect("admit");
    assert!(matches!(admitted, Admission::Reserved(_)));
    assert!(matches!(
        subject.admit(&function(), &revision(), request("i-2", b"ok", 100), 0, 3),
        Err(GatewayError::QuotaExceeded)
    ));
    let mut other = gateway(10);
    other.upsert_endpoint(endpoint());
    assert!(matches!(
        other.admit(
            &function(),
            &revision(),
            request("large", b"too large!", 100),
            0,
            3
        ),
        Err(GatewayError::RequestTooLarge)
    ));
}

#[test]
fn completion_is_fenced_once_and_metered_without_payload() {
    let mut gateway = gateway(10);
    gateway.upsert_endpoint(endpoint());
    let Admission::Reserved(reservation) = gateway
        .admit(&function(), &revision(), request("i-1", b"abc", 100), 10, 3)
        .expect("admit")
    else {
        panic!("reserved")
    };
    let response = WorkerResponse {
        invocation_id: reservation.invocation.invocation_id.clone(),
        worker_generation: 2,
        controller_epoch: 3,
        node_session_epoch: 4,
    };
    gateway
        .complete(&response, 5, &revision(), 20, true)
        .expect("complete");
    assert_eq!(gateway.meter.completed, 1);
    assert_eq!(gateway.meter.execution_ms, 10);
    assert!(matches!(
        gateway.complete(&response, 5, &revision(), 21, true),
        Err(GatewayError::UnknownInvocation)
    ));
}

#[test]
fn cancellation_before_and_after_admission_is_distinct() {
    let mut gateway = gateway(10);
    assert_eq!(
        gateway
            .cancel(&InvocationId("absent".into()), 1, 10)
            .expect("cancel"),
        CancellationAction::RemovedBeforeAdmission
    );
    gateway.upsert_endpoint(endpoint());
    let _ = gateway
        .admit(&function(), &revision(), request("i-1", b"a", 100), 0, 3)
        .expect("admit");
    assert_eq!(
        gateway
            .cancel(&InvocationId("i-1".into()), 5, 10)
            .expect("cancel"),
        CancellationAction::Cooperative {
            terminate_after_ms: 15
        }
    );
    assert_eq!(
        gateway
            .cancel(&InvocationId("i-1".into()), 6, 10)
            .expect("cancel"),
        CancellationAction::AlreadyResolved
    );
}

#[test]
fn stale_endpoint_epoch_is_not_targeted() {
    let mut gateway = gateway(10);
    let mut stale = endpoint();
    stale.controller_epoch = 2;
    gateway.upsert_endpoint(stale);
    let result = gateway.admit(&function(), &revision(), request("i-1", b"a", 100), 0, 3);
    assert!(matches!(result, Err(GatewayError::Overloaded)));
}

#[test]
fn completion_after_deadline_is_rejected_and_releases_capacity() {
    let mut subject = gateway(10);
    subject.upsert_endpoint(endpoint());
    let Admission::Reserved(reservation) = subject
        .admit(&function(), &revision(), request("late", b"a", 10), 0, 3)
        .expect("admit")
    else {
        panic!("reserved")
    };
    let response = WorkerResponse {
        invocation_id: reservation.invocation.invocation_id,
        worker_generation: 2,
        controller_epoch: 3,
        node_session_epoch: 4,
    };
    assert!(matches!(
        subject.complete(&response, 1, &revision(), 10, true),
        Err(GatewayError::Deadline)
    ));
    assert_eq!(subject.meter.failed, 1);
    assert!(matches!(
        subject.admit(&function(), &revision(), request("next", b"a", 20), 11, 3),
        Ok(Admission::Reserved(_))
    ));
}
