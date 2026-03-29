//! PostgreSQL queue contract and optional live integration tests.

use faultkeep_control::model::{ObjectMeta, ProjectId, ResourceId, ResourceVersion};
use faultkeep_control::store::PostgresTlsConfig;
use faultkeep_functions::delivery::{
    DlqPermission, DlqPrincipal, POSTGRES_INVOCATION_MIGRATION, POSTGRES_RETENTION_MIGRATION,
    RetentionPermission, RetentionPolicy, RetentionPrincipal,
};
use faultkeep_functions::model::{
    Function, FunctionId, FunctionResources, FunctionRevision, FunctionSpec, FunctionStatus,
    PayloadReference, ProjectQuota, RetryPolicy,
};
use faultkeep_functions::postgres_store::{InvocationStoreBounds, PostgresInvocationStore};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Barrier};

fn resources(project: ProjectId, suffix: &str) -> (Function, FunctionRevision) {
    let function_id = FunctionId(format!("function-{suffix}"));
    let function = Function {
        metadata: ObjectMeta {
            id: ResourceId(format!("resource-{suffix}")),
            resource_version: ResourceVersion(1),
            generation: 1,
            name: format!("function-{suffix}"),
        },
        spec: FunctionSpec {
            project_id: project,
            revision_id: faultkeep_functions::model::FunctionRevisionId(format!(
                "revision-{suffix}"
            )),
            min_instances: 0,
            max_instances: 2,
            max_concurrency_per_instance: 1,
            queue_limit: 8,
            in_flight_limit: 2,
            cold_start_timeout_ms: 1_000,
            idle_hysteresis_ms: 1_000,
        },
        status: FunctionStatus::default(),
    };
    let revision = FunctionRevision {
        metadata: ObjectMeta {
            id: ResourceId(format!("revision-{suffix}")),
            resource_version: ResourceVersion(1),
            generation: 1,
            name: format!("revision-{suffix}"),
        },
        function_id,
        release_digest: "a".repeat(64),
        artifact_size_bytes: 1_024,
        handler: "handler".into(),
        resources: FunctionResources {
            cpu_millis: 10,
            memory_bytes: 1024,
        },
        timeout_ms: 1_000,
        max_concurrency: 1,
        retry: RetryPolicy {
            max_attempts: 2,
            initial_backoff_ms: 1,
            maximum_backoff_ms: 2,
            jitter_ms: 0,
        },
        configuration_refs: Vec::new(),
        secret_refs: Vec::new(),
        protocol_major: 1,
        protocol_minor: 1,
        minimum_protocol_minor: 0,
        max_request_bytes: 64,
        max_response_bytes: 64,
        maximum_age_ms: 1_000,
        result_retention_ms: 1_000,
    };
    (function, revision)
}

#[test]
fn migration_encodes_idempotency_leases_and_single_terminal_result() {
    assert!(
        POSTGRES_INVOCATION_MIGRATION.contains("CREATE TABLE IF NOT EXISTS function_invocations")
    );
    assert!(POSTGRES_INVOCATION_MIGRATION.contains("lease_owner_epoch"));
    assert!(POSTGRES_INVOCATION_MIGRATION.contains("invocation_id text PRIMARY KEY"));
    assert!(POSTGRES_INVOCATION_MIGRATION.contains("CREATE TABLE IF NOT EXISTS function_results"));
    assert!(POSTGRES_INVOCATION_MIGRATION.contains("CREATE INDEX IF NOT EXISTS"));
    assert!(
        POSTGRES_INVOCATION_MIGRATION
            .contains("CREATE SEQUENCE IF NOT EXISTS function_dispatch_fairness_seq")
    );
    assert!(
        POSTGRES_INVOCATION_MIGRATION
            .contains("CREATE TABLE IF NOT EXISTS function_dispatch_fairness")
    );
    assert!(
        POSTGRES_INVOCATION_MIGRATION
            .contains("CREATE TABLE IF NOT EXISTS function_invocation_rate_windows")
    );
    assert!(POSTGRES_RETENTION_MIGRATION.contains("payload_retention_ms"));
    assert!(POSTGRES_RETENTION_MIGRATION.contains("result_retention_ms"));
    assert!(POSTGRES_RETENTION_MIGRATION.contains("function_retention_audit"));
    assert!(!POSTGRES_RETENTION_MIGRATION.contains("function_retention_archive"));
    assert_eq!(
        RetentionPolicy::new(1_000, 1_025),
        Err(faultkeep_functions::delivery::DeliveryError::InvalidConfiguration)
    );
    assert!(
        PostgresInvocationStore::connect(
            "",
            InvocationStoreBounds {
                max_connections: 1,
                query_timeout_ms: 50,
                transaction_retries: 1
            }
        )
        .is_err()
    );
}

#[test]
#[ignore = "requires isolated PostgreSQL; run the database CI gate"]
fn live_postgres_retention_is_bounded_permissioned_and_lease_safe() {
    let database = isolated_database();
    let project = ProjectId("retention-project".into());
    let (function, revision) = resources(project.clone(), "retention");
    let store = test_invocation_store(
        &database.url,
        InvocationStoreBounds {
            max_connections: 2,
            query_timeout_ms: 2_000,
            transaction_retries: 2,
        },
        BTreeMap::from([(
            project,
            ProjectQuota {
                invocations_per_window: 100,
                window_ms: 10_000,
                queued_limit: 8,
                in_flight_limit: 8,
            },
        )]),
    )
    .expect("database");
    let payload = PayloadReference::Inline {
        sha256: format!("{:x}", Sha256::digest(b"retained-body")),
        bytes: b"retained-body".to_vec(),
    };
    let dead_lettered = store
        .enqueue(&function, &revision, &payload, 100, 10_000)
        .expect("dead-letter enqueue");
    let first_dead_letter_lease = store
        .lease("retention-dead-letter", 1, 100, 10_000)
        .expect("dead-letter lease")
        .expect("dead-letter item");
    assert_eq!(first_dead_letter_lease.invocation_id, dead_lettered);
    store
        .fail(&first_dead_letter_lease, &revision, "retry", 101)
        .expect("retry");
    let retry = store
        .lease("retention-dead-letter", 1, 102, 10_000)
        .expect("retry lease")
        .expect("retry item");
    store
        .fail(&retry, &revision, "terminal", 103)
        .expect("dead letter");
    assert_eq!(retry.invocation_id, dead_lettered);

    let succeeded = store
        .enqueue(&function, &revision, &payload, 104, 10_000)
        .expect("success enqueue");
    let success_lease = store
        .lease("retention-success", 1, 104, 10_000)
        .expect("success lease")
        .expect("success item");
    assert_eq!(success_lease.invocation_id, succeeded);
    store
        .succeed(&success_lease, &payload, &revision, 110)
        .expect("success");
    let leased = store
        .enqueue(&function, &revision, &payload, 105, 10_000)
        .expect("leased enqueue");
    let lease = store
        .lease("retention-leased", 1, 105, 10_000)
        .expect("lease")
        .expect("leased item");
    assert_eq!(lease.invocation_id, leased);
    let queued = store
        .enqueue(&function, &revision, &payload, 106, 10_000)
        .expect("queued");

    let ordinary_permissions = BTreeSet::from([RetentionPermission::ExpirePayloadsAndResults]);
    let ordinary = store
        .apply_retention(
            RetentionPrincipal {
                actor: "retention-ordinary",
                permissions: &ordinary_permissions,
            },
            RetentionPolicy::new(1_000, 16).expect("policy"),
            5_000,
        )
        .expect("ordinary retention");
    assert_eq!(ordinary.expired_dead_letters, 0);
    assert_eq!(ordinary.expired_payloads, 1);
    assert_eq!(ordinary.expired_results, 1);

    let mut client = test_database_client(&database.url);
    let active_state: String = client
        .query_one(
            "SELECT state FROM function_invocations WHERE invocation_id=$1",
            &[&lease.invocation_id.0],
        )
        .expect("active lease")
        .get(0);
    assert_eq!(active_state, "leased");
    let queued_state: String = client
        .query_one(
            "SELECT state FROM function_invocations WHERE invocation_id=$1",
            &[&queued.0],
        )
        .expect("expired queued payload")
        .get(0);
    assert_eq!(queued_state, "failed");
    let dead_letter_payload: serde_json::Value = client
        .query_one(
            "SELECT payload FROM function_invocations WHERE invocation_id=$1",
            &[&retry.invocation_id.0],
        )
        .expect("dead-letter payload")
        .get(0);
    assert_eq!(dead_letter_payload["storage"], "inline");

    let dead_letter_permissions = BTreeSet::from([RetentionPermission::ExpireDeadLetters]);
    let dead_letters = store
        .apply_retention(
            RetentionPrincipal {
                actor: "retention-dead-letters",
                permissions: &dead_letter_permissions,
            },
            RetentionPolicy::new(1_000, 16).expect("policy"),
            5_000,
        )
        .expect("dead-letter retention");
    assert_eq!(dead_letters.expired_dead_letters, 1);
    let retained_payload: serde_json::Value = client
        .query_one(
            "SELECT payload FROM function_invocations WHERE invocation_id=$1",
            &[&retry.invocation_id.0],
        )
        .expect("retained payload")
        .get(0);
    assert_eq!(retained_payload["storage"], "retained");
    assert!(retained_payload.get("bytes").is_none());
}

#[test]
#[ignore = "requires isolated PostgreSQL; run the database CI gate"]
fn live_postgres_dlq_purge_redacts_payload_audits_and_forbids_replay() {
    let database = isolated_database();
    let project = ProjectId("purge-project".into());
    let (function, revision) = resources(project.clone(), "purge");
    let store = test_invocation_store(
        &database.url,
        InvocationStoreBounds {
            max_connections: 2,
            query_timeout_ms: 2_000,
            transaction_retries: 2,
        },
        BTreeMap::from([(
            project.clone(),
            ProjectQuota {
                invocations_per_window: 100,
                window_ms: 10_000,
                queued_limit: 8,
                in_flight_limit: 8,
            },
        )]),
    )
    .expect("database");
    let payload = PayloadReference::Inline {
        sha256: format!("{:x}", Sha256::digest(b"delete-me")),
        bytes: b"delete-me".to_vec(),
    };
    let id = store
        .enqueue(&function, &revision, &payload, 100, 10_000)
        .expect("enqueue");
    for now in [100, 102] {
        let lease = store
            .lease("purge-dispatcher", 1, now, 10)
            .expect("lease")
            .expect("item");
        store
            .fail(&lease, &revision, "poison", now + 1)
            .expect("failure");
    }
    let none = BTreeSet::new();
    assert_eq!(
        store.purge_dead_letter(
            DlqPrincipal {
                project_id: &project,
                permissions: &none,
            },
            &id,
            "unauthorized",
        ),
        Err(faultkeep_functions::delivery::DeliveryError::Unauthorized)
    );
    let purge = BTreeSet::from([DlqPermission::Purge]);
    store
        .purge_dead_letter(
            DlqPrincipal {
                project_id: &project,
                permissions: &purge,
            },
            &id,
            "purge-operator",
        )
        .expect("purge");
    let invocation = store.invocation(&project, &id).expect("tombstone");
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
            "replay-operator",
            200,
        ),
        Err(faultkeep_functions::delivery::DeliveryError::NotDeadLetter)
    );
    let audit = test_database_client(&database.url)
        .query_one(
            "SELECT action,actor FROM function_dlq_audit WHERE invocation_id=$1",
            &[&id.0],
        )
        .expect("purge audit");
    assert_eq!(audit.get::<_, String>(0), "purge");
    assert_eq!(audit.get::<_, String>(1), "purge-operator");
}

#[test]
#[ignore = "requires isolated PostgreSQL; run the database CI gate"]
fn live_postgres_redelivers_and_commits_one_terminal_result() {
    let database = isolated_database();
    let url = database.url.clone();
    let suffix = format!(
        "{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    );
    let project = ProjectId(format!("project-{suffix}"));
    let (function, revision) = resources(project.clone(), &suffix);
    let store = test_invocation_store(
        &url,
        InvocationStoreBounds {
            max_connections: 2,
            query_timeout_ms: 2_000,
            transaction_retries: 2,
        },
        BTreeMap::from([(
            project,
            ProjectQuota {
                invocations_per_window: 100,
                window_ms: 1_000,
                queued_limit: 8,
                in_flight_limit: 2,
            },
        )]),
    )
    .expect("database");
    let payload = PayloadReference::Inline {
        sha256: format!("{:x}", Sha256::digest(b"request")),
        bytes: b"request".to_vec(),
    };
    let id = store
        .enqueue(&function, &revision, &payload, 100, 10_000)
        .expect("enqueue");
    let first = store
        .lease("dispatcher-live", 1, 100, 10)
        .expect("lease")
        .expect("item");
    assert_eq!(first.invocation_id, id);
    let second = store
        .lease("dispatcher-live", 1, 110, 10)
        .expect("redelivery")
        .expect("item");
    assert_eq!(second.invocation_id, id);
    assert_ne!(first.lease_token, second.lease_token);
    assert!(store.succeed(&first, &payload, &revision, 111).is_err());
    assert!(store.fail(&first, &revision, "stale", 111).is_err());
    store
        .succeed(&second, &payload, &revision, 111)
        .expect("success");
    assert!(store.succeed(&second, &payload, &revision, 112).is_err());
}

#[test]
#[ignore = "requires isolated PostgreSQL; run the database CI gate"]
fn live_postgres_rate_window_survives_store_reconnect() {
    let database = isolated_database();
    let project = ProjectId("rate-window-project".into());
    let (function, revision) = resources(project.clone(), "rate-window");
    let bounds = InvocationStoreBounds {
        max_connections: 2,
        query_timeout_ms: 2_000,
        transaction_retries: 2,
    };
    let quotas = BTreeMap::from([(
        project,
        ProjectQuota {
            invocations_per_window: 2,
            window_ms: 100,
            queued_limit: 8,
            in_flight_limit: 2,
        },
    )]);
    let payload = PayloadReference::Inline {
        sha256: format!("{:x}", Sha256::digest(b"request")),
        bytes: b"request".to_vec(),
    };
    let store = test_invocation_store(&database.url, bounds, quotas.clone()).expect("database");
    store
        .enqueue(&function, &revision, &payload, 100, 10_000)
        .expect("first enqueue");
    store
        .enqueue(&function, &revision, &payload, 110, 10_000)
        .expect("second enqueue");
    drop(store);

    let store = test_invocation_store(&database.url, bounds, quotas).expect("reconnect");
    assert_eq!(
        store.enqueue(&function, &revision, &payload, 150, 10_000),
        Err(faultkeep_functions::delivery::DeliveryError::RateLimited)
    );
    store
        .enqueue(&function, &revision, &payload, 200, 10_000)
        .expect("next window");
}

#[test]
#[ignore = "requires isolated PostgreSQL; run the database CI gate"]
fn live_postgres_quota_snapshots_fail_closed_across_restart() {
    use faultkeep_functions::delivery::DeliveryError;

    let database = isolated_database();
    let project = ProjectId("quota-snapshot-project".into());
    let other_project = ProjectId("quota-snapshot-other".into());
    let (function, revision) = resources(project.clone(), "quota-snapshot");
    let bounds = InvocationStoreBounds {
        max_connections: 1,
        query_timeout_ms: 2_000,
        transaction_retries: 2,
    };
    let quota = ProjectQuota {
        invocations_per_window: 10,
        window_ms: 1_000,
        queued_limit: 8,
        in_flight_limit: 2,
    };
    let payload = PayloadReference::Inline {
        sha256: format!("{:x}", Sha256::digest(b"request")),
        bytes: b"request".to_vec(),
    };
    let store = connect_invocation_store(&database.url, bounds).expect("database");
    assert_eq!(
        store.enqueue(&function, &revision, &payload, 100, 10_000),
        Err(DeliveryError::Unauthorized)
    );
    store
        .replace_quotas(2, BTreeMap::from([(project.clone(), quota)]))
        .expect("new quota snapshot");
    assert_eq!(
        store.replace_quotas(1, BTreeMap::from([(project.clone(), quota)])),
        Err(DeliveryError::Fenced)
    );
    store
        .replace_quotas(3, BTreeMap::from([(other_project, quota)]))
        .expect("cross-project replacement");
    assert_eq!(
        store.enqueue(&function, &revision, &payload, 100, 10_000),
        Err(DeliveryError::Unauthorized)
    );
    drop(store);

    let restarted = connect_invocation_store(&database.url, bounds).expect("restart");
    assert_eq!(
        restarted.enqueue(&function, &revision, &payload, 100, 10_000),
        Err(DeliveryError::Unauthorized)
    );
}

#[test]
#[ignore = "requires isolated PostgreSQL; run the database CI gate"]
fn live_postgres_quota_lowering_withdrawal_and_concurrent_enqueue_are_atomic_without_false_fencing()
{
    use faultkeep_functions::delivery::DeliveryError;

    let database = isolated_database();
    let project = ProjectId("quota-atomic-project".into());
    let (function, revision) = resources(project.clone(), "quota-atomic");
    let bounds = InvocationStoreBounds {
        max_connections: 8,
        query_timeout_ms: 2_000,
        transaction_retries: 4,
    };
    let store = Arc::new(connect_invocation_store(&database.url, bounds).expect("database"));
    let quota = ProjectQuota {
        invocations_per_window: 100,
        window_ms: 10_000,
        queued_limit: 100,
        in_flight_limit: 2,
    };
    store
        .replace_quotas(1, BTreeMap::from([(project.clone(), quota)]))
        .expect("initial quota");
    let payload = PayloadReference::Inline {
        sha256: format!("{:x}", Sha256::digest(b"request")),
        bytes: b"request".to_vec(),
    };
    for now in [100, 101] {
        store
            .enqueue(&function, &revision, &payload, now, 10_000)
            .expect("queued invocation");
    }
    assert!(
        store
            .lease("quota-dispatcher", 1, 110, 1_000)
            .expect("first lease")
            .is_some()
    );
    let lowered = ProjectQuota {
        in_flight_limit: 1,
        ..quota
    };
    store
        .replace_quotas(2, BTreeMap::from([(project.clone(), lowered)]))
        .expect("lowered quota");
    assert_eq!(
        store
            .lease("quota-dispatcher", 1, 111, 1_000)
            .expect("lowered lease"),
        None
    );

    let barrier = Arc::new(Barrier::new(5));
    let mut workers = Vec::new();
    for offset in 0..4 {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let function = function.clone();
        let revision = revision.clone();
        let payload = payload.clone();
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            store.enqueue(&function, &revision, &payload, 200 + offset, 10_000)
        }));
    }
    barrier.wait();
    store
        .replace_quotas(3, BTreeMap::new())
        .expect("withdrawn quota");
    let committed_after_withdrawal: i64 = test_database_client(&database.url)
        .query_one("SELECT count(*) FROM function_invocations", &[])
        .expect("count after withdrawal")
        .get(0);
    for worker in workers {
        let result = worker.join().expect("enqueue worker");
        assert!(matches!(
            result,
            Ok(_)
                | Err(DeliveryError::Unauthorized
                    | DeliveryError::Backpressure
                    | DeliveryError::Unavailable)
        ));
    }
    let final_committed: i64 = test_database_client(&database.url)
        .query_one("SELECT count(*) FROM function_invocations", &[])
        .expect("final count")
        .get(0);
    assert_eq!(final_committed, committed_after_withdrawal);
    assert_eq!(
        store.enqueue(&function, &revision, &payload, 300, 10_000),
        Err(DeliveryError::Unauthorized)
    );
    assert_eq!(
        store
            .lease("quota-dispatcher", 1, 1_111, 1_000)
            .expect("withdrawn lease"),
        None
    );
}

#[test]
#[ignore = "requires isolated PostgreSQL; run the database CI gate"]
fn live_postgres_new_epoch_fences_unexpired_lease() {
    let database = isolated_database();
    let url = database.url.clone();
    let project = ProjectId("epoch-project".into());
    let (function, revision) = resources(project.clone(), "epoch-case");
    let store = test_invocation_store(
        &url,
        InvocationStoreBounds {
            max_connections: 2,
            query_timeout_ms: 2_000,
            transaction_retries: 2,
        },
        BTreeMap::from([(
            project,
            ProjectQuota {
                invocations_per_window: 100,
                window_ms: 1000,
                queued_limit: 8,
                in_flight_limit: 2,
            },
        )]),
    )
    .unwrap();
    let payload = PayloadReference::Inline {
        sha256: format!("{:x}", Sha256::digest(b"x")),
        bytes: b"x".to_vec(),
    };
    store
        .enqueue(&function, &revision, &payload, 100, 10_000)
        .unwrap();
    let old = store.lease("epoch-owner", 1, 100, 100).unwrap().unwrap();
    assert!(store.lease("epoch-owner", 2, 101, 100).unwrap().is_none());
    assert!(store.succeed(&old, &payload, &revision, 102).is_err());
    assert!(store.fail(&old, &revision, "stale", 102).is_err());
    let current = store.lease("epoch-owner", 2, 200, 100).unwrap().unwrap();
    store.succeed(&current, &payload, &revision, 201).unwrap();
}

#[test]
#[ignore = "requires isolated PostgreSQL; run the database CI gate"]
fn live_postgres_competing_dispatchers_preserve_project_fairness() {
    let database = isolated_database();
    let project_a = ProjectId("fairness-project-a".into());
    let project_b = ProjectId("fairness-project-b".into());
    let (function_a, revision_a) = resources(project_a.clone(), "fairness-a");
    let (function_b, revision_b) = resources(project_b.clone(), "fairness-b");
    let quota = ProjectQuota {
        invocations_per_window: 100,
        window_ms: 1_000,
        queued_limit: 8,
        in_flight_limit: 4,
    };
    let store = Arc::new(
        test_invocation_store(
            &database.url,
            InvocationStoreBounds {
                max_connections: 4,
                query_timeout_ms: 2_000,
                transaction_retries: 4,
            },
            BTreeMap::from([(project_a, quota), (project_b, quota)]),
        )
        .expect("database"),
    );
    let payload = PayloadReference::Inline {
        sha256: format!("{:x}", Sha256::digest(b"request")),
        bytes: b"request".to_vec(),
    };
    let first_a = store
        .enqueue(&function_a, &revision_a, &payload, 100, 10_000)
        .expect("first project-a enqueue");
    let second_a = store
        .enqueue(&function_a, &revision_a, &payload, 100, 10_000)
        .expect("second project-a enqueue");
    let first_b = store
        .enqueue(&function_b, &revision_b, &payload, 100, 10_000)
        .expect("first project-b enqueue");
    let start = Arc::new(Barrier::new(3));
    let leases = ["fairness-dispatcher-a", "fairness-dispatcher-b"]
        .into_iter()
        .map(|owner| {
            let store = Arc::clone(&store);
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                start.wait();
                store
                    .lease(owner, 1, 100, 1_000)
                    .expect("lease")
                    .expect("eligible invocation")
                    .invocation_id
            })
        })
        .collect::<Vec<_>>();
    start.wait();
    let leased = leases
        .into_iter()
        .map(|lease| lease.join().expect("dispatcher thread"))
        .collect::<BTreeSet<_>>();

    assert_eq!(leased, BTreeSet::from([first_a, first_b]));
    assert!(!leased.contains(&second_a));
}

struct TestDatabase {
    url: String,
    base: String,
    schema: String,
}
fn isolated_database() -> TestDatabase {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let base = std::env::var("FAULTKEEP_TEST_POSTGRES_URL").expect("database URL required");
    assert!(
        base.starts_with("postgres://") || base.starts_with("postgresql://"),
        "test requires URL form"
    );
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let schema = format!(
        "test_{}_{}_{}",
        std::process::id(),
        nonce,
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let mut client = test_database_client(&base);
    client
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .expect("isolated schema");
    let separator = if base.contains('?') { '&' } else { '?' };
    let url = format!("{base}{separator}options=-csearch_path%3D{schema}");
    TestDatabase { url, base, schema }
}
impl Drop for TestDatabase {
    fn drop(&mut self) {
        let result = test_database_client(&self.base)
            .batch_execute(&format!("DROP SCHEMA {} CASCADE", self.schema));
        if !std::thread::panicking() {
            result.expect("test database cleanup");
        }
    }
}

fn test_database_client(url: &str) -> postgres::Client {
    let Ok(ca_path) = std::env::var("FAULTKEEP_TEST_POSTGRES_CA") else {
        return postgres::Client::connect(url, postgres::NoTls).expect("test database connect");
    };
    let ca = std::fs::read(ca_path).expect("test database CA");
    let certificate = native_tls::Certificate::from_pem(&ca).expect("test database CA PEM");
    let mut builder = native_tls::TlsConnector::builder();
    builder.add_root_certificate(certificate);
    let connector = builder.build().expect("test database TLS connector");
    let mut config: postgres::Config = url.parse().expect("test database URL");
    config.ssl_mode(postgres::config::SslMode::Require);
    config
        .connect(postgres_native_tls::MakeTlsConnector::new(connector))
        .expect("TLS test database connect")
}

fn test_invocation_store(
    url: &str,
    bounds: InvocationStoreBounds,
    quotas: BTreeMap<ProjectId, ProjectQuota>,
) -> Result<PostgresInvocationStore, faultkeep_functions::delivery::DeliveryError> {
    let store = connect_invocation_store(url, bounds)?;
    store.replace_quotas(1, quotas)?;
    Ok(store)
}

fn connect_invocation_store(
    url: &str,
    bounds: InvocationStoreBounds,
) -> Result<PostgresInvocationStore, faultkeep_functions::delivery::DeliveryError> {
    if let Ok(ca_path) = std::env::var("FAULTKEEP_TEST_POSTGRES_CA") {
        let ca = std::fs::read(ca_path).expect("test database CA");
        let tls = PostgresTlsConfig::new(ca, 3, 50).expect("test database TLS configuration");
        PostgresInvocationStore::connect_tls(url, bounds, tls)
    } else {
        PostgresInvocationStore::connect(url, bounds)
    }
}
