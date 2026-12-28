//! Concrete PostgreSQL asynchronous invocation repository.

use crate::delivery::{
    DeliveryError, DeliveryLease, DlqPermission, DlqPrincipal, POSTGRES_INVOCATION_MIGRATION,
    POSTGRES_LEASE_TOKEN_MIGRATION, POSTGRES_RETENTION_MIGRATION, RetentionPermission,
    RetentionPolicy, RetentionPrincipal, RetentionReport,
};
use crate::model::{
    Function, FunctionId, FunctionRevision, FunctionRevisionId, Invocation, InvocationId,
    InvocationState, PayloadReference, ProjectQuota,
};
use faultkeep_control::model::ProjectId;
use faultkeep_control::store::PostgresTlsConfig;
use native_tls::{Certificate, TlsConnector};
use postgres::config::{Host, SslMode};
use postgres::error::SqlState;
use postgres::{Client, Config, IsolationLevel, NoTls, Transaction};
use postgres_native_tls::MakeTlsConnector;
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, RwLock};
use std::time::Duration;

const MIGRATION_LOCK: i64 = 0x464B_4655_4E43;
const DISPATCH_FAIRNESS_LOCK: i64 = 0x464B_4641_4952;
const POSTGRES_QUOTA_SNAPSHOT_MIGRATION: &str = "CREATE TABLE IF NOT EXISTS function_quota_snapshot (singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton), revision bigint NOT NULL CHECK(revision >= 0)); INSERT INTO function_quota_snapshot(singleton,revision) VALUES(true,0) ON CONFLICT(singleton) DO NOTHING; CREATE TABLE IF NOT EXISTS function_project_quotas (project_id text PRIMARY KEY, invocations_per_window bigint NOT NULL CHECK(invocations_per_window > 0), window_ms bigint NOT NULL CHECK(window_ms > 0), queued_limit bigint NOT NULL CHECK(queued_limit > 0), in_flight_limit bigint NOT NULL CHECK(in_flight_limit > 0));";

/// Isolated invocation database pool and retry bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvocationStoreBounds {
    /// Dedicated pool size.
    pub max_connections: u16,
    /// Connection and statement deadline.
    pub query_timeout_ms: u64,
    /// Serializable retry count.
    pub transaction_retries: u8,
}

/// Synchronous driver-backed PostgreSQL queue and result repository.
pub struct PostgresInvocationStore {
    clients: Vec<Mutex<Client>>,
    next_client: AtomicUsize,
    bounds: InvocationStoreBounds,
    quota_gate: RwLock<()>,
    quota_revision: AtomicU64,
    connection: InvocationConnectionSettings,
}

#[derive(Clone)]
struct InvocationConnectionSettings {
    config: Config,
    transport: InvocationTransport,
    reconnect_attempts: u8,
    reconnect_backoff_ms: u64,
}

#[derive(Clone)]
enum InvocationTransport {
    Plaintext,
    VerifiedTls(TlsConnector),
}

impl PostgresInvocationStore {
    /// Connects a development-only plaintext pool on loopback or Unix sockets.
    pub fn connect(
        database_url: &str,
        bounds: InvocationStoreBounds,
    ) -> Result<Self, DeliveryError> {
        if database_url.is_empty()
            || bounds.max_connections == 0
            || bounds.max_connections > 64
            || bounds.query_timeout_ms == 0
            || bounds.transaction_retries > 16
        {
            return Err(DeliveryError::InvalidConfiguration);
        }
        let mut config =
            Config::from_str(database_url).map_err(|_| DeliveryError::InvalidConfiguration)?;
        if !config.get_hosts().iter().all(loopback_database_host) {
            return Err(DeliveryError::InvalidConfiguration);
        }
        config.connect_timeout(Duration::from_millis(bounds.query_timeout_ms));
        config.application_name("faultkeep-functions");
        let connection = InvocationConnectionSettings {
            config: config.clone(),
            transport: InvocationTransport::Plaintext,
            reconnect_attempts: 1,
            reconnect_backoff_ms: 0,
        };
        let mut clients = Vec::with_capacity(usize::from(bounds.max_connections));
        for _ in 0..bounds.max_connections {
            let mut client = config
                .connect(NoTls)
                .map_err(|_| DeliveryError::Unavailable)?;
            client
                .batch_execute(&format!(
                    "SET statement_timeout = {}",
                    bounds.query_timeout_ms
                ))
                .map_err(|_| DeliveryError::Unavailable)?;
            clients.push(Mutex::new(client));
        }
        let store = Self {
            clients,
            next_client: AtomicUsize::new(0),
            bounds,
            quota_gate: RwLock::new(()),
            quota_revision: AtomicU64::new(0),
            connection,
        };
        store.migrate()?;
        Ok(store)
    }

    /// Connects with an explicit CA trust root and normal hostname validation.
    pub fn connect_tls(
        database_url: &str,
        bounds: InvocationStoreBounds,
        tls: PostgresTlsConfig,
    ) -> Result<Self, DeliveryError> {
        tls.validate()
            .map_err(|_| DeliveryError::InvalidConfiguration)?;
        if database_url.is_empty()
            || bounds.max_connections == 0
            || bounds.max_connections > 64
            || bounds.query_timeout_ms == 0
            || bounds.transaction_retries > 16
        {
            return Err(DeliveryError::InvalidConfiguration);
        }
        let mut config =
            Config::from_str(database_url).map_err(|_| DeliveryError::InvalidConfiguration)?;
        config.connect_timeout(Duration::from_millis(bounds.query_timeout_ms));
        config.application_name("faultkeep-functions");
        config.ssl_mode(SslMode::Require);
        let certificate = Certificate::from_pem(&tls.ca_certificate_pem)
            .map_err(|_| DeliveryError::InvalidConfiguration)?;
        let mut builder = TlsConnector::builder();
        builder.add_root_certificate(certificate);
        let connector = builder
            .build()
            .map_err(|_| DeliveryError::InvalidConfiguration)?;
        let connection = InvocationConnectionSettings {
            config,
            transport: InvocationTransport::VerifiedTls(connector),
            reconnect_attempts: tls.reconnect_attempts,
            reconnect_backoff_ms: tls.reconnect_backoff_ms,
        };
        let mut clients = Vec::with_capacity(usize::from(bounds.max_connections));
        for _ in 0..bounds.max_connections {
            let mut client = connect_invocation_client(&connection)?;
            configure_invocation_timeout(&mut client, bounds.query_timeout_ms)?;
            clients.push(Mutex::new(client));
        }
        let store = Self {
            clients,
            next_client: AtomicUsize::new(0),
            bounds,
            quota_gate: RwLock::new(()),
            quota_revision: AtomicU64::new(0),
            connection,
        };
        store.migrate()?;
        Ok(store)
    }

    /// Atomically replaces admission quotas from a newer controller snapshot.
    ///
    /// # Errors
    /// Rejects a zero or stale revision and internally invalid quota set.
    pub fn replace_quotas(
        &self,
        revision: u64,
        quotas: BTreeMap<ProjectId, ProjectQuota>,
    ) -> Result<(), DeliveryError> {
        if revision == 0 || invalid_quotas(&quotas) {
            return Err(DeliveryError::InvalidConfiguration);
        }
        let _quota_guard = self
            .quota_gate
            .write()
            .map_err(|_| DeliveryError::Unavailable)?;
        self.serializable(|transaction| {
            let current: i64 = transaction
                .query_one(
                    "SELECT revision FROM function_quota_snapshot WHERE singleton=true FOR UPDATE",
                    &[],
                )?
                .get(0);
            let current = u64::try_from(current)
                .map_err(|_| PgError::Domain(DeliveryError::InvalidResult))?;
            if revision < current {
                return Err(PgError::Domain(DeliveryError::Fenced));
            }
            if revision == current {
                return if durable_quotas(transaction)? == quotas {
                    Ok(())
                } else {
                    Err(PgError::Domain(DeliveryError::Fenced))
                };
            }
            transaction.execute("DELETE FROM function_project_quotas", &[])?;
            for (project, quota) in &quotas {
                transaction.execute(
                    "INSERT INTO function_project_quotas(project_id,invocations_per_window,window_ms,queued_limit,in_flight_limit) VALUES($1,$2,$3,$4,$5)",
                    &[
                        &project.0,
                        &to_i64(quota.invocations_per_window)?,
                        &to_i64(quota.window_ms)?,
                        &to_i64(quota.queued_limit)?,
                        &to_i64(quota.in_flight_limit)?,
                    ],
                )?;
            }
            transaction.execute(
                "UPDATE function_quota_snapshot SET revision=$1 WHERE singleton=true",
                &[&to_i64(revision)?],
            )?;
            Ok(())
        })?;
        self.quota_revision.store(revision, Ordering::Release);
        Ok(())
    }

    fn migrate(&self) -> Result<(), DeliveryError> {
        let mut client = self.client()?;
        let mut transaction = client
            .transaction()
            .map_err(|_| DeliveryError::Unavailable)?;
        transaction
            .query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])
            .map_err(|_| DeliveryError::Unavailable)?;
        transaction
            .batch_execute(POSTGRES_INVOCATION_MIGRATION)
            .map_err(|_| DeliveryError::Unavailable)?;
        transaction
            .batch_execute(POSTGRES_LEASE_TOKEN_MIGRATION)
            .map_err(|_| DeliveryError::Unavailable)?;
        transaction
            .batch_execute(POSTGRES_RETENTION_MIGRATION)
            .map_err(|_| DeliveryError::Unavailable)?;
        transaction
            .batch_execute(POSTGRES_QUOTA_SNAPSHOT_MIGRATION)
            .map_err(|_| DeliveryError::Unavailable)?;
        transaction.batch_execute("CREATE TABLE IF NOT EXISTS function_dlq_audit (sequence bigserial PRIMARY KEY, project_id text NOT NULL, invocation_id text NOT NULL, action text NOT NULL, actor text NOT NULL, happened_at timestamptz NOT NULL DEFAULT clock_timestamp())").map_err(|_| DeliveryError::Unavailable)?;
        transaction.commit().map_err(|_| DeliveryError::Unavailable)
    }

    /// Durably inserts a queue row before returning a stable server ID.
    pub fn enqueue(
        &self,
        function: &Function,
        revision: &FunctionRevision,
        payload: &PayloadReference,
        now_ms: u64,
        deadline_ms: u64,
    ) -> Result<InvocationId, DeliveryError> {
        payload
            .validate()
            .map_err(|_| DeliveryError::InvalidPayload)?;
        if payload.size_bytes() > revision.max_request_bytes {
            return Err(DeliveryError::PayloadTooLarge);
        }
        if deadline_ms <= now_ms {
            return Err(DeliveryError::Expired);
        }
        let _quota_guard = self
            .quota_gate
            .read()
            .map_err(|_| DeliveryError::Unavailable)?;
        let quota_revision = self.quota_revision.load(Ordering::Acquire);
        if quota_revision == 0 {
            return Err(DeliveryError::Unauthorized);
        }
        self.serializable(|transaction| {
            let durable_revision: i64 = transaction.query_one(
                "SELECT revision FROM function_quota_snapshot WHERE singleton=true FOR SHARE",
                &[],
            )?.get(0);
            if u64::try_from(durable_revision).map_err(|_| PgError::Domain(DeliveryError::InvalidResult))? != quota_revision {
                return Err(PgError::Domain(DeliveryError::Fenced));
            }
            let quota = durable_project_quota(transaction, &function.spec.project_id)?
                .ok_or(PgError::Domain(DeliveryError::Unauthorized))?;
            transaction.query_one("SELECT pg_advisory_xact_lock(hashtext($1))", &[&function.spec.project_id.0])?;
            let row = transaction.query_one(
                "SELECT count(*) FILTER (WHERE project_id=$1 AND state='queued'), count(*) FILTER (WHERE function_id=$2 AND state='queued') FROM function_invocations",
                &[&function.spec.project_id.0, &revision.function_id.0],
            )?;
            let project_queued: i64 = row.get(0); let function_queued: i64 = row.get(1);
            if u64::try_from(project_queued).unwrap_or(u64::MAX) >= quota.queued_limit
                || u64::try_from(function_queued).unwrap_or(u64::MAX) >= u64::from(function.spec.queue_limit)
            { return Err(PgError::Domain(DeliveryError::Overloaded)); }
            admit_rate_window(transaction, &function.spec.project_id, quota, now_ms)?;
            transaction.execute(
                "INSERT INTO function_invocation_limits(function_id,project_id,project_in_flight_limit,function_in_flight_limit) VALUES($1,$2,$3,$4) ON CONFLICT(function_id) DO UPDATE SET project_id=EXCLUDED.project_id,project_in_flight_limit=EXCLUDED.project_in_flight_limit,function_in_flight_limit=EXCLUDED.function_in_flight_limit",
                &[&revision.function_id.0, &function.spec.project_id.0, &to_i64(quota.in_flight_limit)?, &i64::from(function.spec.in_flight_limit)],
            )?;
            let number: i64 = transaction.query_one("SELECT nextval('function_invocation_id_seq')", &[])?.get(0);
            let id = InvocationId(format!("invocation-{number:016x}"));
            let payload = serde_json::to_value(payload).map_err(|_| PgError::Domain(DeliveryError::InvalidPayload))?;
            transaction.execute(
                "INSERT INTO function_invocations(invocation_id,project_id,function_id,revision_id,payload,created_at_ms,deadline_ms,state,available_at_ms,attempt,payload_retention_ms,result_retention_ms) VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$6,1,$8,$9)",
                &[&id.0, &function.spec.project_id.0, &revision.function_id.0, &revision.metadata.id.0, &payload, &to_i64(now_ms)?, &to_i64(deadline_ms)?, &to_i64(revision.maximum_age_ms)?, &to_i64(revision.result_retention_ms)?],
            )?;
            Ok(id)
        })
    }

    /// Reads one project-scoped invocation and its durable delivery state.
    pub fn invocation(
        &self,
        project: &ProjectId,
        id: &InvocationId,
    ) -> Result<Invocation, DeliveryError> {
        let mut client = self.client()?;
        let row = client
            .query_opt(
                "SELECT project_id,function_id,revision_id,payload,created_at_ms,deadline_ms,state,available_at_ms,attempt,lease_owner,lease_owner_epoch,lease_token,lease_until_ms,terminal FROM function_invocations WHERE invocation_id=$1",
                &[&id.0],
            )
            .map_err(|_| DeliveryError::Unavailable)?
            .ok_or(DeliveryError::UnknownInvocation)?;
        let project_id = ProjectId(row.get::<_, String>(0));
        if &project_id != project {
            return Err(DeliveryError::Unauthorized);
        }
        let payload = serde_json::from_value::<PayloadReference>(row.get(3))
            .map_err(|_| DeliveryError::InvalidResult)?;
        let created_at_ms = from_i64(row.get(4))?;
        let deadline_ms = from_i64(row.get(5))?;
        let attempt =
            u32::try_from(row.get::<_, i32>(8)).map_err(|_| DeliveryError::InvalidResult)?;
        let state_name: String = row.get(6);
        let state = match state_name.as_str() {
            "queued" => InvocationState::Queued {
                available_at_ms: from_optional_i64(row.get(7))?,
                attempt,
            },
            "leased" => InvocationState::Leased {
                owner: row
                    .get::<_, Option<String>>(9)
                    .ok_or(DeliveryError::InvalidResult)?,
                owner_epoch: from_optional_i64(row.get(10))?,
                lease_token: from_optional_i64(row.get(11))?,
                lease_until_ms: from_optional_i64(row.get(12))?,
                attempt,
            },
            "succeeded" => InvocationState::Succeeded {
                result: serde_json::from_value(
                    row.get::<_, Option<serde_json::Value>>(13)
                        .ok_or(DeliveryError::InvalidResult)?,
                )
                .map_err(|_| DeliveryError::InvalidResult)?,
                completed_at_ms: terminal_completed_at(&mut client, id)?,
            },
            "failed" => {
                let terminal = row
                    .get::<_, Option<serde_json::Value>>(13)
                    .ok_or(DeliveryError::InvalidResult)?;
                InvocationState::Failed {
                    reason: terminal_reason(&terminal)?,
                    completed_at_ms: terminal_completed_at(&mut client, id)?,
                }
            }
            "dead_lettered" => {
                let terminal = row
                    .get::<_, Option<serde_json::Value>>(13)
                    .ok_or(DeliveryError::InvalidResult)?;
                InvocationState::DeadLettered {
                    reason: terminal_reason(&terminal)?,
                    completed_at_ms: terminal_completed_at(&mut client, id)?,
                    attempts: terminal
                        .get("attempts")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|value| u32::try_from(value).ok())
                        .ok_or(DeliveryError::InvalidResult)?,
                }
            }
            _ => return Err(DeliveryError::InvalidResult),
        };
        Ok(Invocation {
            id: id.clone(),
            project_id,
            function_id: FunctionId(row.get(1)),
            revision_id: FunctionRevisionId(row.get(2)),
            payload,
            created_at_ms,
            deadline_ms,
            state,
        })
    }

    /// Reads the item owned by one still-current dispatcher lease.
    pub fn leased_invocation(
        &self,
        lease: &DeliveryLease,
        now_ms: u64,
    ) -> Result<Invocation, DeliveryError> {
        let project = {
            let mut client = self.client()?;
            let row = client
                .query_opt(
                    "SELECT project_id FROM function_invocations WHERE invocation_id=$1 AND state='leased' AND lease_owner=$2 AND lease_owner_epoch=$3 AND lease_token=$4 AND lease_until_ms>$5",
                    &[
                        &lease.invocation_id.0,
                        &lease.owner,
                        &i64::try_from(lease.owner_epoch)
                            .map_err(|_| DeliveryError::Exhausted)?,
                        &i64::try_from(lease.lease_token)
                            .map_err(|_| DeliveryError::Exhausted)?,
                        &i64::try_from(now_ms).map_err(|_| DeliveryError::Exhausted)?,
                    ],
                )
                .map_err(|_| DeliveryError::Unavailable)?
                .ok_or(DeliveryError::LeaseLost)?;
            ProjectId(row.get(0))
        };
        self.invocation(&project, &lease.invocation_id)
    }

    /// Atomically leases the oldest item from the least-recently served project.
    pub fn lease(
        &self,
        owner: &str,
        owner_epoch: u64,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<Option<DeliveryLease>, DeliveryError> {
        if owner.is_empty() || owner_epoch == 0 || lease_ms == 0 {
            return Err(DeliveryError::InvalidConfiguration);
        }
        let _quota_guard = self
            .quota_gate
            .read()
            .map_err(|_| DeliveryError::Unavailable)?;
        let quota_revision = self.quota_revision.load(Ordering::Acquire);
        if quota_revision == 0 {
            return Err(DeliveryError::Unauthorized);
        }
        self.serializable(|transaction| {
            let durable_revision: i64 = transaction.query_one(
                "SELECT revision FROM function_quota_snapshot WHERE singleton=true FOR SHARE",
                &[],
            )?.get(0);
            if u64::try_from(durable_revision).map_err(|_| PgError::Domain(DeliveryError::InvalidResult))? != quota_revision {
                return Err(PgError::Domain(DeliveryError::Fenced));
            }
            transaction.query_one(
                "SELECT pg_advisory_xact_lock($1)",
                &[&DISPATCH_FAIRNESS_LOCK],
            )?;
            let epoch = to_i64(owner_epoch)?;
            let previous = transaction.query_opt("SELECT owner_epoch FROM function_dispatcher_epochs WHERE owner=$1 FOR UPDATE", &[&owner])?;
            if previous.is_some_and(|row| row.get::<_, i64>(0) > epoch) { return Err(PgError::Domain(DeliveryError::Fenced)); }
            transaction.execute("INSERT INTO function_dispatcher_epochs(owner,owner_epoch) VALUES($1,$2) ON CONFLICT(owner) DO UPDATE SET owner_epoch=GREATEST(function_dispatcher_epochs.owner_epoch,EXCLUDED.owner_epoch)", &[&owner, &epoch])?;
            transaction.execute("UPDATE function_invocations SET state='queued',available_at_ms=$1,lease_owner=NULL,lease_owner_epoch=NULL,lease_until_ms=NULL WHERE state='leased' AND lease_until_ms<=$1", &[&to_i64(now_ms)?])?;
            let row = transaction.query_opt("SELECT q.invocation_id,q.attempt,q.project_id FROM function_invocations q JOIN function_invocation_limits l ON l.function_id=q.function_id JOIN function_project_quotas pq ON pq.project_id=q.project_id LEFT JOIN function_dispatch_fairness d ON d.project_id=q.project_id WHERE q.state='queued' AND q.available_at_ms<=$1 AND q.deadline_ms>$1 AND (SELECT count(*) FROM function_invocations p WHERE p.project_id=q.project_id AND p.state='leased') < pq.in_flight_limit AND (SELECT count(*) FROM function_invocations f WHERE f.function_id=q.function_id AND f.state='leased') < l.function_in_flight_limit ORDER BY COALESCE(d.last_leased_sequence,0),q.available_at_ms,q.invocation_id FOR UPDATE OF q SKIP LOCKED LIMIT 1", &[&to_i64(now_ms)?])?;
            let Some(row) = row else { return Ok(None); };
            let id: String = row.get(0); let attempt: i32 = row.get(1); let project_id: String = row.get(2);
            let lease_until = now_ms.checked_add(lease_ms).ok_or(PgError::Domain(DeliveryError::Exhausted))?;
            let lease_token: i64 = transaction.query_one("SELECT nextval('function_lease_token_seq')", &[])?.get(0);
            transaction.execute("UPDATE function_invocations SET state='leased',lease_owner=$2,lease_owner_epoch=$3,lease_until_ms=$4,lease_token=$5 WHERE invocation_id=$1", &[&id, &owner, &epoch, &to_i64(lease_until)?, &lease_token])?;
            transaction.execute("INSERT INTO function_dispatch_fairness(project_id,last_leased_sequence) VALUES($1,nextval('function_dispatch_fairness_seq')) ON CONFLICT(project_id) DO UPDATE SET last_leased_sequence=EXCLUDED.last_leased_sequence", &[&project_id])?;
            Ok(Some(DeliveryLease { invocation_id: InvocationId(id), owner: owner.to_owned(), owner_epoch, lease_token: u64::try_from(lease_token).map_err(|_| PgError::Domain(DeliveryError::Exhausted))?, lease_until_ms: lease_until, attempt: u32::try_from(attempt).map_err(|_| PgError::Domain(DeliveryError::InvalidResult))? }))
        })
    }

    /// Transactionally records a unique terminal success before acknowledgment.
    pub fn succeed(
        &self,
        lease: &DeliveryLease,
        result: &PayloadReference,
        revision: &FunctionRevision,
        now_ms: u64,
    ) -> Result<(), DeliveryError> {
        result
            .validate()
            .map_err(|_| DeliveryError::InvalidPayload)?;
        if result.size_bytes() > revision.max_response_bytes {
            return Err(DeliveryError::PayloadTooLarge);
        }
        let result_json =
            serde_json::to_value(result).map_err(|_| DeliveryError::InvalidPayload)?;
        self.serializable(|transaction| {
            require_lease(transaction, lease, now_ms)?;
            transaction.execute("INSERT INTO function_results(invocation_id,terminal_kind,result,completed_at_ms) VALUES($1,'succeeded',$2,$3)", &[&lease.invocation_id.0, &result_json, &to_i64(now_ms)?]).map_err(map_terminal_conflict)?;
            transaction.execute("UPDATE function_invocations SET state='succeeded',terminal=$2,lease_owner=NULL,lease_owner_epoch=NULL,lease_until_ms=NULL WHERE invocation_id=$1", &[&lease.invocation_id.0, &result_json])?;
            Ok(())
        })
    }

    /// Schedules a bounded retry or atomically dead-letters the item.
    pub fn fail(
        &self,
        lease: &DeliveryLease,
        revision: &FunctionRevision,
        reason: &str,
        now_ms: u64,
    ) -> Result<(), DeliveryError> {
        if reason.is_empty() || reason.len() > 512 {
            return Err(DeliveryError::InvalidResult);
        }
        self.serializable(|transaction| {
            let row = require_lease(transaction, lease, now_ms)?;
            let created_at: i64 = row.get(0); let deadline: i64 = row.get(1);
            let terminal = lease.attempt >= revision.retry.max_attempts
                || to_i64(now_ms)? >= deadline
                || now_ms.saturating_sub(u64::try_from(created_at).unwrap_or(0)) >= revision.maximum_age_ms;
            if terminal {
                let result = serde_json::json!({"reason": reason, "attempts": lease.attempt});
                transaction.execute("INSERT INTO function_results(invocation_id,terminal_kind,result,completed_at_ms) VALUES($1,'dead_lettered',$2,$3)", &[&lease.invocation_id.0, &result, &to_i64(now_ms)?]).map_err(map_terminal_conflict)?;
                transaction.execute("UPDATE function_invocations SET state='dead_lettered',terminal=$2,lease_owner=NULL,lease_owner_epoch=NULL,lease_until_ms=NULL WHERE invocation_id=$1", &[&lease.invocation_id.0, &result])?;
            } else {
                let available = retry_at(&lease.invocation_id, lease.attempt, revision, now_ms)?;
                let attempt = i32::try_from(lease.attempt.checked_add(1).ok_or(PgError::Domain(DeliveryError::Exhausted))?).map_err(|_| PgError::Domain(DeliveryError::Exhausted))?;
                transaction.execute("UPDATE function_invocations SET state='queued',available_at_ms=$2,attempt=$3,lease_owner=NULL,lease_owner_epoch=NULL,lease_until_ms=NULL WHERE invocation_id=$1", &[&lease.invocation_id.0, &to_i64(available)?, &attempt])?;
            }
            Ok(())
        })
    }

    /// Lists project-scoped dead-letter IDs after explicit authorization.
    pub fn inspect_dead_letters(
        &self,
        principal: DlqPrincipal<'_>,
    ) -> Result<Vec<InvocationId>, DeliveryError> {
        authorize(&principal, DlqPermission::Inspect)?;
        let mut client = self.client()?;
        let rows = client.query("SELECT invocation_id FROM function_invocations WHERE project_id=$1 AND state='dead_lettered' ORDER BY invocation_id", &[&principal.project_id.0]).map_err(|_| DeliveryError::Unavailable)?;
        Ok(rows
            .into_iter()
            .map(|row| InvocationId(row.get(0)))
            .collect())
    }

    /// Requeues a dead letter with its stable ID and audits the action.
    pub fn replay_dead_letter(
        &self,
        principal: DlqPrincipal<'_>,
        id: &InvocationId,
        actor: &str,
        now_ms: u64,
    ) -> Result<(), DeliveryError> {
        authorize(&principal, DlqPermission::Replay)?;
        self.dlq_mutation(principal.project_id, id, actor, "replay", |transaction| {
            let changed = transaction.execute("UPDATE function_invocations SET state='queued',available_at_ms=$3,attempt=1,terminal=NULL WHERE invocation_id=$1 AND project_id=$2 AND state='dead_lettered' AND payload->>'storage' IS DISTINCT FROM 'retained' AND NOT (terminal ? 'retention_expired') AND NOT (terminal ? 'payload_purged')", &[&id.0, &principal.project_id.0, &to_i64(now_ms)?])?;
            if changed != 1 { return Err(PgError::Domain(DeliveryError::NotDeadLetter)); }
            transaction.execute("DELETE FROM function_results WHERE invocation_id=$1", &[&id.0])?;
            Ok(())
        })
    }

    /// Permanently removes one dead letter's request body and audits the action.
    ///
    /// Digest, size, terminal metadata, and audit history remain available, and
    /// the invocation can no longer be replayed after its body is removed.
    pub fn purge_dead_letter(
        &self,
        principal: DlqPrincipal<'_>,
        id: &InvocationId,
        actor: &str,
    ) -> Result<(), DeliveryError> {
        authorize(&principal, DlqPermission::Purge)?;
        self.dlq_mutation(principal.project_id, id, actor, "purge", |transaction| {
            let row = transaction.query_opt(
                "SELECT payload FROM function_invocations WHERE invocation_id=$1 AND project_id=$2 AND state='dead_lettered' FOR UPDATE",
                &[&id.0, &principal.project_id.0],
            )?;
            let Some(row) = row else {
                return Err(PgError::Domain(DeliveryError::NotDeadLetter));
            };
            let payload: PayloadReference = serde_json::from_value(row.get(0))
                .map_err(|_| PgError::Domain(DeliveryError::InvalidResult))?;
            if matches!(payload, PayloadReference::Retained { .. }) {
                return Err(PgError::Domain(DeliveryError::NotDeadLetter));
            }
            let retained = serde_json::to_value(retained_reference(&payload)?)
                .map_err(|_| PgError::Domain(DeliveryError::InvalidResult))?;
            let marker = serde_json::json!({"payload_purged": true});
            let changed = transaction.execute(
                "UPDATE function_invocations SET payload=$3,terminal=terminal || $4 WHERE invocation_id=$1 AND project_id=$2 AND state='dead_lettered'",
                &[&id.0, &principal.project_id.0, &retained, &marker],
            )?;
            if changed != 1 {
                return Err(PgError::Domain(DeliveryError::NotDeadLetter));
            }
            Ok(())
        })
    }

    /// Redacts one bounded batch under declared retention policy.
    ///
    /// Digest-and-size tombstones and an audit record remain after body removal.
    /// This API deliberately exposes no row or audit deletion. Rows without
    /// persisted policy fail closed, active leases are never eligible, and queued
    /// work is selected only after its deadline or maximum age has elapsed.
    pub fn apply_retention(
        &self,
        principal: RetentionPrincipal<'_>,
        policy: RetentionPolicy,
        now_ms: u64,
    ) -> Result<RetentionReport, DeliveryError> {
        let (allow_payloads_and_results, allow_dead_letters) = authorize_retention(&principal)?;
        if principal.actor.is_empty() || principal.actor.len() > 256 {
            return Err(DeliveryError::Unauthorized);
        }
        let now = i64::try_from(now_ms).map_err(|_| DeliveryError::Exhausted)?;
        let dead_letter_retention = i64::try_from(policy.dead_letter_retention_ms())
            .map_err(|_| DeliveryError::Exhausted)?;
        let batch = i64::from(policy.maximum_batch());
        self.serializable(|transaction| {
            let rows = transaction.query(
                "SELECT i.invocation_id,i.project_id,i.state,i.payload,i.terminal,r.result,CASE WHEN i.state='dead_lettered' THEN 'dead_letter_expired' WHEN i.state IN ('succeeded','failed') THEN 'result_expired' ELSE 'payload_expired' END AS disposition,CASE WHEN i.state='dead_lettered' THEN $2 WHEN i.state IN ('succeeded','failed') THEN i.result_retention_ms ELSE i.payload_retention_ms END AS policy_ms FROM function_invocations i LEFT JOIN function_results r ON r.invocation_id=i.invocation_id WHERE ($4 AND ((i.state='queued' AND i.created_at_ms BETWEEN 0 AND $1 AND i.payload_retention_ms IS NOT NULL AND i.payload->>'storage' IS DISTINCT FROM 'retained' AND (i.deadline_ms BETWEEN 0 AND $1 OR i.payload_retention_ms <= $1-i.created_at_ms)) OR (i.state IN ('succeeded','failed') AND r.completed_at_ms BETWEEN 0 AND $1 AND i.result_retention_ms IS NOT NULL AND i.payload->>'storage' IS DISTINCT FROM 'retained' AND i.result_retention_ms <= $1-r.completed_at_ms))) OR ($5 AND i.state='dead_lettered' AND r.completed_at_ms BETWEEN 0 AND $1 AND i.payload->>'storage' IS DISTINCT FROM 'retained' AND $2 <= $1-r.completed_at_ms) ORDER BY i.created_at_ms,i.invocation_id FOR UPDATE OF i SKIP LOCKED LIMIT $3",
                &[&now, &dead_letter_retention, &batch, &allow_payloads_and_results, &allow_dead_letters],
            )?;
            let mut report = RetentionReport::default();
            for row in rows {
                retain_row(transaction, &principal, now, &row, &mut report)?;
            }
            Ok(report)
        })
    }

    fn dlq_mutation(
        &self,
        project: &ProjectId,
        id: &InvocationId,
        actor: &str,
        action: &str,
        mut mutation: impl for<'a> FnMut(&mut Transaction<'a>) -> Result<(), PgError>,
    ) -> Result<(), DeliveryError> {
        if actor.is_empty() || actor.len() > 256 {
            return Err(DeliveryError::Unauthorized);
        }
        self.serializable(|transaction| {
            mutation(transaction)?;
            transaction.execute("INSERT INTO function_dlq_audit(project_id,invocation_id,action,actor) VALUES($1,$2,$3,$4)", &[&project.0, &id.0, &action, &actor])?;
            Ok(())
        })
    }

    fn client(&self) -> Result<MutexGuard<'_, Client>, DeliveryError> {
        let index = self.next_client.fetch_add(1, Ordering::Relaxed) % self.clients.len();
        let mut client = self.clients[index]
            .try_lock()
            .map_err(|_| DeliveryError::Backpressure)?;
        if client.is_closed() {
            self.reconnect_client(&mut client)?;
        }
        Ok(client)
    }

    fn reconnect_client(&self, client: &mut Client) -> Result<(), DeliveryError> {
        for attempt in 0..self.connection.reconnect_attempts {
            match connect_invocation_client(&self.connection) {
                Ok(mut replacement) => {
                    configure_invocation_timeout(&mut replacement, self.bounds.query_timeout_ms)?;
                    *client = replacement;
                    return Ok(());
                }
                Err(error) if attempt.saturating_add(1) < self.connection.reconnect_attempts => {
                    std::thread::sleep(Duration::from_millis(self.connection.reconnect_backoff_ms));
                    let _ = error;
                }
                Err(error) => return Err(error),
            }
        }
        Err(DeliveryError::Unavailable)
    }

    fn serializable<T>(
        &self,
        mut operation: impl for<'a> FnMut(&mut Transaction<'a>) -> Result<T, PgError>,
    ) -> Result<T, DeliveryError> {
        let mut transaction_attempts = 0_u8;
        let mut reconnect_attempts = 0_u8;
        loop {
            let mut client = self.client()?;
            match run_invocation_transaction(&mut client, &mut operation) {
                InvocationTransactionAttempt::StartFailed(_error)
                    if reconnect_attempts < self.connection.reconnect_attempts =>
                {
                    reconnect_attempts = reconnect_attempts.saturating_add(1);
                    self.reconnect_client(&mut client)?;
                }
                InvocationTransactionAttempt::StartFailed(_error) => {
                    return Err(DeliveryError::Unavailable);
                }
                InvocationTransactionAttempt::Committed(value) => return Ok(value),
                InvocationTransactionAttempt::Domain(error) => return Err(error),
                InvocationTransactionAttempt::Database(error)
                    if retryable(&error)
                        && transaction_attempts < self.bounds.transaction_retries =>
                {
                    transaction_attempts = transaction_attempts.saturating_add(1);
                }
                InvocationTransactionAttempt::Database(error) => return Err(map_database(error)),
            }
        }
    }
}

fn retain_row(
    transaction: &mut Transaction<'_>,
    principal: &RetentionPrincipal<'_>,
    now: i64,
    row: &postgres::Row,
    report: &mut RetentionReport,
) -> Result<(), PgError> {
    let invocation_id: String = row.get(0);
    let project_id: String = row.get(1);
    let state: String = row.get(2);
    let payload: PayloadReference = serde_json::from_value(row.get(3))
        .map_err(|_| PgError::Domain(DeliveryError::InvalidResult))?;
    let terminal: Option<serde_json::Value> = row.get(4);
    let archived_result: Option<serde_json::Value> = row.get(5);
    let disposition: String = row.get(6);
    let policy_ms: i64 = row.get(7);
    authorize_disposition(principal, &disposition)?;
    let retained_payload = serde_json::to_value(retained_reference(&payload)?)
        .map_err(|_| PgError::Domain(DeliveryError::InvalidResult))?;
    match disposition.as_str() {
        "payload_expired" => {
            let tombstone = serde_json::json!({
                "reason": "payload retention elapsed",
                "retention_expired": true
            });
            transaction.execute(
                "INSERT INTO function_results(invocation_id,terminal_kind,result,completed_at_ms) VALUES($1,'failed',$2,$3)",
                &[&invocation_id, &tombstone, &now],
            )?;
            let changed = transaction.execute(
                "UPDATE function_invocations SET payload=$2,state='failed',terminal=$3,available_at_ms=NULL WHERE invocation_id=$1 AND state='queued'",
                &[&invocation_id, &retained_payload, &tombstone],
            )?;
            require_single_retention_update(changed)?;
            report.expired_payloads = report.expired_payloads.saturating_add(1);
        }
        "result_expired" => {
            let retained_terminal = retained_terminal(&state, terminal, archived_result.as_ref())?;
            transaction.execute(
                "UPDATE function_results SET result=$2 WHERE invocation_id=$1",
                &[&invocation_id, &retained_terminal],
            )?;
            let changed = transaction.execute(
                "UPDATE function_invocations SET payload=$2,terminal=$3 WHERE invocation_id=$1 AND state IN ('succeeded','failed')",
                &[&invocation_id, &retained_payload, &retained_terminal],
            )?;
            require_single_retention_update(changed)?;
            report.expired_results = report.expired_results.saturating_add(1);
        }
        "dead_letter_expired" => {
            let attempts = terminal
                .as_ref()
                .and_then(|value| value.get("attempts"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let retained_terminal = serde_json::json!({
                "reason": "dead-letter retention elapsed",
                "attempts": attempts,
                "retention_expired": true
            });
            transaction.execute(
                "UPDATE function_results SET result=$2 WHERE invocation_id=$1",
                &[&invocation_id, &retained_terminal],
            )?;
            let changed = transaction.execute(
                "UPDATE function_invocations SET payload=$2,terminal=$3 WHERE invocation_id=$1 AND state='dead_lettered'",
                &[&invocation_id, &retained_payload, &retained_terminal],
            )?;
            require_single_retention_update(changed)?;
            report.expired_dead_letters = report.expired_dead_letters.saturating_add(1);
        }
        _ => return Err(PgError::Domain(DeliveryError::InvalidResult)),
    }
    transaction.execute(
        "INSERT INTO function_retention_audit(project_id,invocation_id,disposition,actor,policy_ms,happened_at_ms) VALUES($1,$2,$3,$4,$5,$6)",
        &[&project_id, &invocation_id, &disposition, &principal.actor, &policy_ms, &now],
    )?;
    Ok(())
}

fn retained_reference(payload: &PayloadReference) -> Result<PayloadReference, PgError> {
    if matches!(payload, PayloadReference::Retained { .. }) {
        return Err(PgError::Domain(DeliveryError::InvalidResult));
    }
    Ok(PayloadReference::Retained {
        sha256: payload.digest().to_owned(),
        size_bytes: payload.size_bytes(),
    })
}

fn retained_terminal(
    state: &str,
    terminal: Option<serde_json::Value>,
    archived_result: Option<&serde_json::Value>,
) -> Result<serde_json::Value, PgError> {
    match state {
        "succeeded" => {
            let result = archived_result
                .and_then(|value| value.get("result").or(Some(value)))
                .cloned()
                .ok_or(PgError::Domain(DeliveryError::InvalidResult))?;
            let payload: PayloadReference = serde_json::from_value(result)
                .map_err(|_| PgError::Domain(DeliveryError::InvalidResult))?;
            serde_json::to_value(retained_reference(&payload)?)
                .map_err(|_| PgError::Domain(DeliveryError::InvalidResult))
        }
        "failed" => Ok(serde_json::json!({
            "reason": "result retention elapsed",
            "retention_expired": true
        })),
        _ => {
            let _ = terminal;
            Err(PgError::Domain(DeliveryError::InvalidResult))
        }
    }
}

fn require_single_retention_update(changed: u64) -> Result<(), PgError> {
    if changed == 1 {
        Ok(())
    } else {
        Err(PgError::Domain(DeliveryError::InvalidResult))
    }
}

fn authorize_retention(principal: &RetentionPrincipal<'_>) -> Result<(bool, bool), DeliveryError> {
    let payloads_and_results = principal
        .permissions
        .contains(&RetentionPermission::ExpirePayloadsAndResults);
    let dead_letters = principal
        .permissions
        .contains(&RetentionPermission::ExpireDeadLetters);
    if payloads_and_results || dead_letters {
        Ok((payloads_and_results, dead_letters))
    } else {
        Err(DeliveryError::Unauthorized)
    }
}

fn authorize_disposition(
    principal: &RetentionPrincipal<'_>,
    disposition: &str,
) -> Result<(), PgError> {
    let permission = match disposition {
        "payload_expired" | "result_expired" => RetentionPermission::ExpirePayloadsAndResults,
        "dead_letter_expired" => RetentionPermission::ExpireDeadLetters,
        _ => return Err(PgError::Domain(DeliveryError::InvalidResult)),
    };
    principal
        .permissions
        .contains(&permission)
        .then_some(())
        .ok_or(PgError::Domain(DeliveryError::Unauthorized))
}

fn invalid_quotas(quotas: &BTreeMap<ProjectId, ProjectQuota>) -> bool {
    quotas.values().any(|quota| {
        quota.invocations_per_window == 0
            || quota.window_ms == 0
            || quota.queued_limit == 0
            || quota.in_flight_limit == 0
    })
}

fn durable_quotas(
    transaction: &mut Transaction<'_>,
) -> Result<BTreeMap<ProjectId, ProjectQuota>, PgError> {
    transaction
        .query(
            "SELECT project_id,invocations_per_window,window_ms,queued_limit,in_flight_limit FROM function_project_quotas ORDER BY project_id",
            &[],
        )?
        .into_iter()
        .map(|row| {
            Ok((
                ProjectId(row.get(0)),
                ProjectQuota {
                    invocations_per_window: from_i64(row.get(1)).map_err(PgError::Domain)?,
                    window_ms: from_i64(row.get(2)).map_err(PgError::Domain)?,
                    queued_limit: from_i64(row.get(3)).map_err(PgError::Domain)?,
                    in_flight_limit: from_i64(row.get(4)).map_err(PgError::Domain)?,
                },
            ))
        })
        .collect()
}

fn durable_project_quota(
    transaction: &mut Transaction<'_>,
    project: &ProjectId,
) -> Result<Option<ProjectQuota>, PgError> {
    transaction
        .query_opt(
            "SELECT invocations_per_window,window_ms,queued_limit,in_flight_limit FROM function_project_quotas WHERE project_id=$1",
            &[&project.0],
        )?
        .map(|row| {
            Ok(ProjectQuota {
                invocations_per_window: from_i64(row.get(0)).map_err(PgError::Domain)?,
                window_ms: from_i64(row.get(1)).map_err(PgError::Domain)?,
                queued_limit: from_i64(row.get(2)).map_err(PgError::Domain)?,
                in_flight_limit: from_i64(row.get(3)).map_err(PgError::Domain)?,
            })
        })
        .transpose()
}

fn admit_rate_window(
    transaction: &mut Transaction<'_>,
    project_id: &ProjectId,
    quota: ProjectQuota,
    now_ms: u64,
) -> Result<(), PgError> {
    let current = transaction.query_opt(
        "SELECT starts_at_ms,admitted FROM function_invocation_rate_windows WHERE project_id=$1 FOR UPDATE",
        &[&project_id.0],
    )?;
    let now = to_i64(now_ms)?;
    let limit = to_i64(quota.invocations_per_window)?;
    match current {
        None => {
            transaction.execute(
                "INSERT INTO function_invocation_rate_windows(project_id,starts_at_ms,admitted) VALUES($1,$2,1)",
                &[&project_id.0, &now],
            )?;
        }
        Some(row) => {
            let starts_at_ms = from_i64(row.get(0)).map_err(PgError::Domain)?;
            let admitted: i64 = row.get(1);
            if now_ms.saturating_sub(starts_at_ms) >= quota.window_ms {
                transaction.execute(
                    "UPDATE function_invocation_rate_windows SET starts_at_ms=$2,admitted=1 WHERE project_id=$1",
                    &[&project_id.0, &now],
                )?;
            } else if admitted >= limit {
                return Err(PgError::Domain(DeliveryError::RateLimited));
            } else {
                transaction.execute(
                    "UPDATE function_invocation_rate_windows SET admitted=admitted+1 WHERE project_id=$1",
                    &[&project_id.0],
                )?;
            }
        }
    }
    Ok(())
}

fn loopback_database_host(host: &Host) -> bool {
    match host {
        Host::Tcp(name) => {
            name == "localhost"
                || name
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|address| address.is_loopback())
        }
        #[cfg(unix)]
        Host::Unix(_) => true,
    }
}

enum InvocationTransactionAttempt<T> {
    Committed(T),
    Domain(DeliveryError),
    Database(postgres::Error),
    StartFailed(postgres::Error),
}

fn run_invocation_transaction<T>(
    client: &mut Client,
    operation: &mut impl for<'a> FnMut(&mut Transaction<'a>) -> Result<T, PgError>,
) -> InvocationTransactionAttempt<T> {
    let mut transaction = match client
        .build_transaction()
        .isolation_level(IsolationLevel::Serializable)
        .start()
    {
        Ok(transaction) => transaction,
        Err(error) => return InvocationTransactionAttempt::StartFailed(error),
    };
    match operation(&mut transaction) {
        Ok(value) => match transaction.commit() {
            Ok(()) => InvocationTransactionAttempt::Committed(value),
            Err(error) => InvocationTransactionAttempt::Database(error),
        },
        Err(PgError::Domain(error)) => InvocationTransactionAttempt::Domain(error),
        Err(PgError::Database(error)) => InvocationTransactionAttempt::Database(error),
    }
}

fn connect_invocation_client(
    settings: &InvocationConnectionSettings,
) -> Result<Client, DeliveryError> {
    match &settings.transport {
        InvocationTransport::Plaintext => settings
            .config
            .connect(NoTls)
            .map_err(|_| DeliveryError::Unavailable),
        InvocationTransport::VerifiedTls(connector) => settings
            .config
            .connect(MakeTlsConnector::new(connector.clone()))
            .map_err(|_| DeliveryError::Unavailable),
    }
}

fn configure_invocation_timeout(client: &mut Client, timeout_ms: u64) -> Result<(), DeliveryError> {
    client
        .batch_execute(&format!("SET statement_timeout = {timeout_ms}"))
        .map_err(|_| DeliveryError::Unavailable)
}

enum PgError {
    Domain(DeliveryError),
    Database(postgres::Error),
}
impl From<postgres::Error> for PgError {
    fn from(value: postgres::Error) -> Self {
        Self::Database(value)
    }
}

fn require_lease(
    transaction: &mut Transaction<'_>,
    lease: &DeliveryLease,
    now_ms: u64,
) -> Result<postgres::Row, PgError> {
    let epoch = transaction.query_opt(
        "SELECT owner_epoch FROM function_dispatcher_epochs WHERE owner=$1 FOR SHARE",
        &[&lease.owner],
    )?;
    if epoch
        .is_none_or(|row| row.get::<_, i64>(0) != i64::try_from(lease.owner_epoch).unwrap_or(-1))
    {
        return Err(PgError::Domain(DeliveryError::Fenced));
    }
    let row = transaction.query_opt("SELECT created_at_ms,deadline_ms FROM function_invocations WHERE invocation_id=$1 AND state='leased' AND lease_owner=$2 AND lease_owner_epoch=$3 AND attempt=$4 AND lease_until_ms>$5 AND lease_token=$6 FOR UPDATE", &[&lease.invocation_id.0, &lease.owner, &to_i64(lease.owner_epoch)?, &i32::try_from(lease.attempt).map_err(|_| PgError::Domain(DeliveryError::InvalidResult))?, &to_i64(now_ms)?, &to_i64(lease.lease_token)?])?;
    row.ok_or(PgError::Domain(DeliveryError::LeaseLost))
}

fn retry_at(
    id: &InvocationId,
    attempt: u32,
    revision: &FunctionRevision,
    now_ms: u64,
) -> Result<u64, PgError> {
    let shift = attempt.saturating_sub(1).min(63);
    let backoff = revision
        .retry
        .initial_backoff_ms
        .saturating_mul(1_u64 << shift)
        .min(revision.retry.maximum_backoff_ms);
    let jitter = if revision.retry.jitter_ms == 0 {
        0
    } else {
        id.0.bytes().fold(0_u64, |state, byte| {
            state.wrapping_mul(131).wrapping_add(u64::from(byte))
        }) % revision.retry.jitter_ms.saturating_add(1)
    };
    now_ms
        .checked_add(backoff)
        .and_then(|value| value.checked_add(jitter))
        .ok_or(PgError::Domain(DeliveryError::Exhausted))
}

fn authorize(principal: &DlqPrincipal<'_>, permission: DlqPermission) -> Result<(), DeliveryError> {
    if principal.permissions.contains(&permission) {
        Ok(())
    } else {
        Err(DeliveryError::Unauthorized)
    }
}
fn to_i64(value: u64) -> Result<i64, PgError> {
    i64::try_from(value).map_err(|_| PgError::Domain(DeliveryError::Exhausted))
}
fn from_i64(value: i64) -> Result<u64, DeliveryError> {
    u64::try_from(value).map_err(|_| DeliveryError::InvalidResult)
}
fn from_optional_i64(value: Option<i64>) -> Result<u64, DeliveryError> {
    from_i64(value.ok_or(DeliveryError::InvalidResult)?)
}
fn terminal_reason(value: &serde_json::Value) -> Result<String, DeliveryError> {
    value
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .filter(|reason| !reason.is_empty() && reason.len() <= 512)
        .map(ToOwned::to_owned)
        .ok_or(DeliveryError::InvalidResult)
}
fn terminal_completed_at(client: &mut Client, id: &InvocationId) -> Result<u64, DeliveryError> {
    let completed: i64 = client
        .query_opt(
            "SELECT completed_at_ms FROM function_results WHERE invocation_id=$1",
            &[&id.0],
        )
        .map_err(|_| DeliveryError::Unavailable)?
        .ok_or(DeliveryError::InvalidResult)?
        .get(0);
    from_i64(completed)
}
fn retryable(error: &postgres::Error) -> bool {
    matches!(error.code(), Some(code) if code == &SqlState::T_R_SERIALIZATION_FAILURE || code == &SqlState::T_R_DEADLOCK_DETECTED)
}
fn map_database(error: postgres::Error) -> DeliveryError {
    match error.code() {
        Some(code) if code == &SqlState::UNIQUE_VIOLATION => DeliveryError::Terminal,
        Some(code)
            if code == &SqlState::T_R_SERIALIZATION_FAILURE
                || code == &SqlState::T_R_DEADLOCK_DETECTED =>
        {
            DeliveryError::Backpressure
        }
        _ => DeliveryError::Unavailable,
    }
}
fn map_terminal_conflict(error: postgres::Error) -> PgError {
    if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
        PgError::Domain(DeliveryError::Terminal)
    } else {
        PgError::Database(error)
    }
}
