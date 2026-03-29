//! Durable queue, lease, retry, dead-letter, and retention tests.

use faultkeep_control::model::{ObjectMeta, ProjectId, ResourceId, ResourceVersion};
use faultkeep_functions::delivery::*;
use faultkeep_functions::model::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

fn revision() -> FunctionRevision {
    FunctionRevision {
        metadata: ObjectMeta {
            id: ResourceId("revision-1".into()),
            resource_version: ResourceVersion(1),
            generation: 1,
            name: "revision-1".into(),
        },
        function_id: FunctionId("function-1".into()),
        release_digest: "a".repeat(64),
        artifact_size_bytes: 1_024,
        handler: "handler".into(),
        resources: FunctionResources {
            cpu_millis: 10,
            memory_bytes: 100,
        },
        timeout_ms: 100,
        max_concurrency: 2,
        retry: RetryPolicy {
            max_attempts: 3,
            initial_backoff_ms: 10,
            maximum_backoff_ms: 40,
            jitter_ms: 0,
        },
        configuration_refs: Vec::new(),
        secret_refs: Vec::new(),
        protocol_major: 1,
        protocol_minor: 2,
        minimum_protocol_minor: 1,
        max_request_bytes: 64,
        max_response_bytes: 64,
        maximum_age_ms: 100,
        result_retention_ms: 50,
    }
}
fn payload(value: &[u8]) -> PayloadReference {
    PayloadReference::Inline {
        sha256: format!("{:x}", Sha256::digest(value)),
        bytes: value.to_vec(),
    }
}
fn store(queue: u64, in_flight: u64) -> AsyncInvocationStore {
    AsyncInvocationStore::new(
        BTreeMap::from([(
            ProjectId("project-1".into()),
            ProjectQuota {
                invocations_per_window: 100,
                window_ms: 1_000,
                queued_limit: queue,
                in_flight_limit: in_flight,
            },
        )]),
        BTreeMap::from([(FunctionId("function-1".into()), (queue, in_flight))]),
        2,
    )
    .expect("store")
}
fn enqueue(store: &mut AsyncInvocationStore, now: u64) -> InvocationId {
    store
        .enqueue(
            ProjectId("project-1".into()),
            FunctionId("function-1".into()),
            &revision(),
            payload(b"request"),
            now,
            now + 1_000,
        )
        .expect("enqueue")
}

#[test]
fn project_rate_window_limits_accepted_enqueues_and_resets() {
    let mut store = AsyncInvocationStore::new(
        BTreeMap::from([(
            ProjectId("project-1".into()),
            ProjectQuota {
                invocations_per_window: 2,
                window_ms: 100,
                queued_limit: 10,
                in_flight_limit: 2,
            },
        )]),
        BTreeMap::from([(FunctionId("function-1".into()), (10, 2))]),
        2,
    )
    .expect("store");

    enqueue(&mut store, 10);
    enqueue(&mut store, 20);
    assert_eq!(
        store.enqueue(
            ProjectId("project-1".into()),
            FunctionId("function-1".into()),
            &revision(),
            payload(b"limited"),
            99,
            1_000,
        ),
        Err(DeliveryError::RateLimited)
    );
    enqueue(&mut store, 110);
}

#[test]
fn invalid_rate_window_configuration_is_rejected() {
    assert!(matches!(
        AsyncInvocationStore::new(
            BTreeMap::from([(
                ProjectId("project-1".into()),
                ProjectQuota {
                    invocations_per_window: 1,
                    window_ms: 0,
                    queued_limit: 1,
                    in_flight_limit: 1,
                },
            )]),
            BTreeMap::from([(FunctionId("function-1".into()), (1, 1))]),
            1,
        ),
        Err(DeliveryError::InvalidConfiguration)
    ));
}

#[test]
fn durable_acceptance_fails_closed_during_database_loss_and_recovers() {
    let mut store = store(10, 2);
    store.set_available(false);
    assert_eq!(
        store.enqueue(
            ProjectId("project-1".into()),
            FunctionId("function-1".into()),
            &revision(),
            payload(b"request"),
            0,
            100
        ),
        Err(DeliveryError::Unavailable)
    );
    store.set_available(true);
    let id = enqueue(&mut store, 0);
    store.set_available(false);
    store.set_available(true);
    assert!(
        store
            .invocation(&ProjectId("project-1".into()), &id)
            .is_ok()
    );
}

#[test]
fn lease_expiry_redelivers_same_stable_identity() {
    let mut store = store(10, 2);
    let id = enqueue(&mut store, 0);
    let first = store
        .lease("dispatcher-a", 1, 0, 10)
        .expect("lease")
        .expect("item");
    assert_eq!(first.invocation_id, id);
    let second = store
        .lease("dispatcher-b", 1, 10, 10)
        .expect("redelivery")
        .expect("item");
    assert_eq!(second.invocation_id, id);
    assert_eq!(second.attempt, first.attempt);
    assert_eq!(
        store.succeed(&first, payload(b"late"), &revision(), 11),
        Err(DeliveryError::LeaseLost)
    );
    store
        .succeed(&second, payload(b"ok"), &revision(), 11)
        .expect("terminal");
    assert_eq!(
        store.succeed(&second, payload(b"duplicate"), &revision(), 12),
        Err(DeliveryError::Terminal)
    );
}

#[test]
fn retries_are_bounded_then_dead_lettered_and_rbac_protected() {
    let mut store = store(10, 2);
    let id = enqueue(&mut store, 0);
    for (attempt, time) in [(1, 0), (2, 11), (3, 32)] {
        let lease = store
            .lease("dispatcher", 1, time, 5)
            .expect("lease")
            .expect("item");
        assert_eq!(lease.attempt, attempt);
        store
            .fail(&lease, &revision(), "poison", time + 1)
            .expect("fail");
    }
    let none = BTreeSet::new();
    assert_eq!(
        store.inspect_dead_letters(DlqPrincipal {
            project_id: &ProjectId("project-1".into()),
            permissions: &none
        }),
        Err(DeliveryError::Unauthorized)
    );
    let permissions = BTreeSet::from([DlqPermission::Inspect, DlqPermission::Replay]);
    let project = ProjectId("project-1".into());
    assert_eq!(
        store
            .inspect_dead_letters(DlqPrincipal {
                project_id: &project,
                permissions: &permissions
            })
            .expect("inspect")
            .len(),
        1
    );
    store
        .replay_dead_letter(
            DlqPrincipal {
                project_id: &project,
                permissions: &permissions,
            },
            &id,
            40,
        )
        .expect("replay");
    assert_eq!(
        store
            .lease("dispatcher", 2, 40, 5)
            .expect("lease")
            .expect("item")
            .invocation_id,
        id
    );
}

#[test]
fn purge_dead_letter_permanently_removes_body_and_forbids_replay() {
    let mut store = store(10, 2);
    let id = enqueue(&mut store, 0);
    for time in [0, 11, 32] {
        let lease = store
            .lease("dispatcher", 1, time, 5)
            .expect("lease")
            .expect("item");
        store
            .fail(&lease, &revision(), "poison", time + 1)
            .expect("fail");
    }
    let project = ProjectId("project-1".into());
    let purge = BTreeSet::from([DlqPermission::Purge]);
    store
        .purge_dead_letter(
            DlqPrincipal {
                project_id: &project,
                permissions: &purge,
            },
            &id,
        )
        .expect("purge body");
    let invocation = store.invocation(&project, &id).expect("retained tombstone");
    assert!(matches!(
        invocation.payload,
        PayloadReference::Retained { .. }
    ));
    let replay = BTreeSet::from([DlqPermission::Replay]);
    assert_eq!(
        store.replay_dead_letter(
            DlqPrincipal {
                project_id: &project,
                permissions: &replay,
            },
            &id,
            40,
        ),
        Err(DeliveryError::NotDeadLetter)
    );
    assert_eq!(
        store.purge_dead_letter(
            DlqPrincipal {
                project_id: &project,
                permissions: &purge,
            },
            &id,
        ),
        Err(DeliveryError::NotDeadLetter)
    );
}

#[test]
fn queue_inflight_and_pool_limits_apply_backpressure() {
    let mut store = store(1, 1);
    let _ = enqueue(&mut store, 0);
    assert_eq!(
        store.enqueue(
            ProjectId("project-1".into()),
            FunctionId("function-1".into()),
            &revision(),
            payload(b"second"),
            0,
            100
        ),
        Err(DeliveryError::Overloaded)
    );
    let _lease = store
        .lease("dispatcher", 1, 0, 10)
        .expect("lease")
        .expect("item");
    let _second = enqueue(&mut store, 1);
    assert_eq!(store.lease("dispatcher", 1, 1, 10).expect("bounded"), None);
    store.set_external_pool_usage(2).expect("saturate pool");
    assert_eq!(
        store.lease("dispatcher", 1, 1, 10),
        Err(DeliveryError::Backpressure)
    );
}

#[test]
fn payload_age_and_terminal_retention_cleanup_are_explicit() {
    let mut store = store(10, 2);
    let queued = enqueue(&mut store, 0);
    let completed = enqueue(&mut store, 1);
    let lease = store
        .lease("dispatcher", 1, 1, 10)
        .expect("lease")
        .expect("item");
    assert_eq!(lease.invocation_id, queued);
    store
        .succeed(&lease, payload(b"ok"), &revision(), 2)
        .expect("complete");
    let revisions = BTreeMap::from([(FunctionRevisionId("revision-1".into()), revision())]);
    assert_eq!(store.cleanup(&revisions, 53), 1);
    assert!(
        store
            .invocation(&ProjectId("project-1".into()), &completed)
            .is_ok()
    );
    assert_eq!(store.cleanup(&revisions, 102), 1);
}

#[test]
fn object_payload_requires_digest_reference_without_body_logging() {
    let mut store = store(10, 2);
    let object = PayloadReference::Object {
        sha256: "a".repeat(64),
        object_key: "project/object".into(),
        size_bytes: 32,
    };
    let id = store
        .enqueue(
            ProjectId("project-1".into()),
            FunctionId("function-1".into()),
            &revision(),
            object,
            0,
            100,
        )
        .expect("object enqueue");
    assert!(
        store
            .invocation(&ProjectId("project-1".into()), &id)
            .is_ok()
    );
}

#[test]
fn expired_lease_cannot_commit_after_same_dispatcher_reacquires() {
    let mut store = store(10, 2);
    enqueue(&mut store, 0);
    let old = store.lease("dispatcher", 1, 0, 10).unwrap().unwrap();
    let current = store.lease("dispatcher", 1, 10, 10).unwrap().unwrap();
    assert_ne!(old.lease_token, current.lease_token);
    assert_eq!(
        store.succeed(&old, payload(b"stale"), &revision(), 11),
        Err(DeliveryError::LeaseLost)
    );
    assert_eq!(
        store.fail(&old, &revision(), "stale", 11),
        Err(DeliveryError::LeaseLost)
    );
    store
        .succeed(&current, payload(b"current"), &revision(), 11)
        .unwrap();
}

#[test]
fn dispatcher_rotates_durably_between_eligible_projects() {
    let project_a = ProjectId("project-a".into());
    let project_b = ProjectId("project-b".into());
    let function_a = FunctionId("function-a".into());
    let function_b = FunctionId("function-b".into());
    let quota = ProjectQuota {
        invocations_per_window: 100,
        window_ms: 1_000,
        queued_limit: 10,
        in_flight_limit: 10,
    };
    let mut store = AsyncInvocationStore::new(
        BTreeMap::from([(project_a.clone(), quota), (project_b.clone(), quota)]),
        BTreeMap::from([
            (function_a.clone(), (10, 10)),
            (function_b.clone(), (10, 10)),
        ]),
        2,
    )
    .expect("store");
    let mut revision_a = revision();
    revision_a.function_id = function_a.clone();
    let mut revision_b = revision();
    revision_b.function_id = function_b.clone();
    let first_a = store
        .enqueue(
            project_a.clone(),
            function_a.clone(),
            &revision_a,
            payload(b"a-1"),
            0,
            1_000,
        )
        .expect("first a");
    let second_a = store
        .enqueue(
            project_a,
            function_a,
            &revision_a,
            payload(b"a-2"),
            0,
            1_000,
        )
        .expect("second a");
    let first_b = store
        .enqueue(
            project_b.clone(),
            function_b.clone(),
            &revision_b,
            payload(b"b-1"),
            0,
            1_000,
        )
        .expect("first b");
    let second_b = store
        .enqueue(
            project_b,
            function_b,
            &revision_b,
            payload(b"b-2"),
            0,
            1_000,
        )
        .expect("second b");

    let leased = (0..4)
        .map(|sequence| {
            store
                .lease("dispatcher", 1, sequence, 100)
                .expect("lease")
                .expect("queued item")
                .invocation_id
        })
        .collect::<Vec<_>>();

    assert_eq!(leased, vec![first_a, first_b, second_a, second_b]);
}

#[test]
fn failed_dispatch_does_not_consume_project_fairness_turn() {
    let mut store = store(10, 2);
    let first = enqueue(&mut store, 0);
    store.set_available(false);
    assert_eq!(
        store.lease("dispatcher", 1, 0, 100),
        Err(DeliveryError::Unavailable)
    );
    store.set_available(true);
    assert_eq!(
        store
            .lease("dispatcher", 1, 0, 100)
            .expect("lease after recovery")
            .expect("queued item")
            .invocation_id,
        first
    );
}
