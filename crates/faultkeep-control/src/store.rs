//! Repository contracts, PostgreSQL schema operations, and a deterministic test store.

use std::error::Error;
use std::fmt;

/// Limits every database interaction so outages cannot stall reconciliation forever.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreBounds {
    /// Maximum checked-out connections.
    pub max_connections: u16,
    /// Per-query timeout in milliseconds.
    pub query_timeout_ms: u64,
    /// Maximum serialization retry attempts.
    pub transaction_retries: u8,
}

impl StoreBounds {
    /// Validates operational bounds.
    pub fn new(
        max_connections: u16,
        query_timeout_ms: u64,
        transaction_retries: u8,
    ) -> Result<Self, StoreError> {
        if max_connections == 0 || query_timeout_ms == 0 || transaction_retries > 16 {
            return Err(StoreError::InvalidInput);
        }
        Ok(Self {
            max_connections,
            query_timeout_ms,
            transaction_retries,
        })
    }
}

/// One forward database migration with a restore-compatible inverse.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SqlMigration {
    /// Monotonic schema number.
    pub version: u32,
    /// Transactional forward SQL.
    pub up: &'static str,
    /// Transactional rollback SQL for restore rehearsal.
    pub down: &'static str,
}

/// PostgreSQL contract consumed by a production adapter.
pub const POSTGRES_MIGRATIONS: &[SqlMigration] = &[
    SqlMigration {
        version: 1,
        up: "CREATE SEQUENCE resource_id_seq; CREATE SEQUENCE resource_version_seq; CREATE TABLE control_resources (resource_id text PRIMARY KEY, project_id text NOT NULL, resource_kind text NOT NULL, name text NOT NULL, resource_version bigint NOT NULL CHECK (resource_version > 0), body jsonb NOT NULL, UNIQUE(project_id, resource_kind, name)); CREATE TABLE audit_records (sequence bigserial PRIMARY KEY, resource_id text NOT NULL, resource_version bigint NOT NULL, action text NOT NULL, actor text NOT NULL); CREATE TABLE outbox (sequence bigserial PRIMARY KEY, resource_id text NOT NULL, resource_version bigint NOT NULL, event_kind text NOT NULL, body jsonb NOT NULL);",
        down: "DROP TABLE outbox; DROP TABLE audit_records; DROP TABLE control_resources; DROP SEQUENCE resource_version_seq; DROP SEQUENCE resource_id_seq;",
    },
    SqlMigration {
        version: 2,
        up: "CREATE TABLE leader_lease (singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton), holder text NOT NULL, fencing_epoch bigint NOT NULL CHECK (fencing_epoch > 0), expires_at timestamptz NOT NULL); CREATE TABLE placements (placement_id text PRIMARY KEY, service_id text NOT NULL, replica_ordinal integer NOT NULL, node_id text NOT NULL, controller_epoch bigint NOT NULL, body jsonb NOT NULL, UNIQUE(service_id, replica_ordinal)); CREATE TABLE port_reservations (node_id text NOT NULL, host_port integer NOT NULL CHECK (host_port BETWEEN 1 AND 65535), placement_id text NOT NULL, PRIMARY KEY(node_id, host_port));",
        down: "DROP TABLE port_reservations; DROP TABLE placements; DROP TABLE leader_lease;",
    },
    SqlMigration {
        version: 3,
        up: "CREATE TABLE idempotency_results (idempotency_key text PRIMARY KEY, request_fingerprint text NOT NULL, resource_id text NOT NULL, resource_version bigint NOT NULL); CREATE INDEX outbox_resource_version_idx ON outbox(resource_id, resource_version);",
        down: "DROP TABLE idempotency_results; DROP INDEX outbox_resource_version_idx;",
    },
    SqlMigration {
        version: 4,
        up: "CREATE TABLE control_commands (request_id text PRIMARY KEY, request_fingerprint text NOT NULL, command jsonb NOT NULL, state text NOT NULL CHECK(state IN ('pending','completed')), controller_epoch bigint NOT NULL CHECK(controller_epoch > 0), resource_version bigint NOT NULL CHECK(resource_version > 0), result jsonb, submitted_at timestamptz NOT NULL DEFAULT clock_timestamp(), completed_at timestamptz); CREATE INDEX control_commands_state_idx ON control_commands(state,submitted_at,request_id); CREATE TABLE node_drain_intents (node_id text PRIMARY KEY, force boolean NOT NULL, controller_epoch bigint NOT NULL CHECK(controller_epoch > 0), requested_at timestamptz NOT NULL DEFAULT clock_timestamp());",
        down: "DROP TABLE node_drain_intents; DROP INDEX control_commands_state_idx; DROP TABLE control_commands;",
    },
    SqlMigration {
        version: 5,
        up: "CREATE TABLE node_identities (node_id text PRIMARY KEY, certificate_sha256 text NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp()); CREATE TABLE node_sessions (node_id text PRIMARY KEY REFERENCES node_identities(node_id), session_epoch bigint NOT NULL CHECK(session_epoch > 0), controller_epoch bigint NOT NULL CHECK(controller_epoch > 0), boot_id text NOT NULL, agent_incarnation text NOT NULL, protocol_major integer NOT NULL, protocol_minor integer NOT NULL, state text NOT NULL CHECK(state IN ('ready','suspect','not_ready','draining','deleted')), last_heartbeat_at timestamptz NOT NULL DEFAULT clock_timestamp(), observed_revision bigint NOT NULL CHECK(observed_revision >= 0), capacity jsonb NOT NULL, allocatable jsonb NOT NULL, labels jsonb NOT NULL, conditions jsonb NOT NULL); CREATE TABLE node_api_requests (request_id text PRIMARY KEY, node_id text NOT NULL, request_fingerprint text NOT NULL, response jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp()); CREATE TABLE placement_reports (placement_id text PRIMARY KEY REFERENCES placements(placement_id), node_id text NOT NULL REFERENCES node_identities(node_id), placement_generation bigint NOT NULL CHECK(placement_generation > 0), state text NOT NULL CHECK(state IN ('starting','ready','stopped','failed')), detail_code text, session_epoch bigint NOT NULL CHECK(session_epoch > 0), reported_at timestamptz NOT NULL DEFAULT clock_timestamp()); CREATE INDEX placements_node_id_idx ON placements(node_id,placement_id);",
        down: "DROP INDEX placements_node_id_idx; DROP TABLE placement_reports; DROP TABLE node_api_requests; DROP TABLE node_sessions; DROP TABLE node_identities;",
    },
    SqlMigration {
        version: 6,
        up: "CREATE TABLE acceptance_intents (resource_version bigint PRIMARY KEY CHECK(resource_version > 0), name text NOT NULL, parameters jsonb NOT NULL, state text NOT NULL CHECK(state IN ('pending','completed','failed')), controller_epoch bigint NOT NULL CHECK(controller_epoch > 0), created_at timestamptz NOT NULL DEFAULT clock_timestamp(), completed_at timestamptz); CREATE INDEX acceptance_intents_state_idx ON acceptance_intents(state,created_at,resource_version);",
        down: "DROP INDEX acceptance_intents_state_idx; DROP TABLE acceptance_intents;",
    },
    SqlMigration {
        version: 7,
        up: "ALTER TABLE node_sessions ADD COLUMN advertise_address inet NOT NULL DEFAULT '192.0.2.1'; ALTER TABLE node_sessions ALTER COLUMN advertise_address DROP DEFAULT;",
        down: "ALTER TABLE node_sessions DROP COLUMN advertise_address;",
    },
    SqlMigration {
        version: 8,
        up: "ALTER TABLE acceptance_intents ADD COLUMN step text NOT NULL DEFAULT 'requested'; ALTER TABLE acceptance_intents ADD COLUMN status jsonb NOT NULL DEFAULT '{}'::jsonb; CREATE INDEX acceptance_intents_step_idx ON acceptance_intents(state,step,resource_version); CREATE TABLE controller_members (controller_id text PRIMARY KEY, software_version text NOT NULL, controller_epoch bigint NOT NULL CHECK(controller_epoch > 0), last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp()); ALTER TABLE node_sessions ADD COLUMN agent_version text; ALTER TABLE node_sessions ADD COLUMN platform_version text; ALTER TABLE control_commands DROP CONSTRAINT control_commands_state_check; ALTER TABLE control_commands ADD CONSTRAINT control_commands_state_check CHECK(state IN ('pending','completed','failed'));",
        down: "ALTER TABLE control_commands DROP CONSTRAINT control_commands_state_check; ALTER TABLE control_commands ADD CONSTRAINT control_commands_state_check CHECK(state IN ('pending','completed')); ALTER TABLE node_sessions DROP COLUMN platform_version; ALTER TABLE node_sessions DROP COLUMN agent_version; DROP TABLE controller_members; DROP INDEX acceptance_intents_step_idx; ALTER TABLE acceptance_intents DROP COLUMN status; ALTER TABLE acceptance_intents DROP COLUMN step;",
    },
    SqlMigration {
        version: 9,
        up: "CREATE TABLE function_invocation_intents (resource_version bigint PRIMARY KEY CHECK(resource_version > 0), function_id text NOT NULL, payload_digest text NOT NULL, asynchronous boolean NOT NULL, state text NOT NULL CHECK(state IN ('pending','completed','failed')), controller_epoch bigint NOT NULL CHECK(controller_epoch > 0), created_at timestamptz NOT NULL DEFAULT clock_timestamp(), completed_at timestamptz); CREATE INDEX function_invocation_intents_state_idx ON function_invocation_intents(state,created_at,resource_version); CREATE TABLE function_dead_letter_intents (resource_version bigint PRIMARY KEY CHECK(resource_version > 0), invocation_id text NOT NULL, action text NOT NULL CHECK(action IN ('inspect','replay')), state text NOT NULL CHECK(state IN ('pending','completed','failed')), controller_epoch bigint NOT NULL CHECK(controller_epoch > 0), created_at timestamptz NOT NULL DEFAULT clock_timestamp(), completed_at timestamptz); CREATE INDEX function_dead_letter_intents_state_idx ON function_dead_letter_intents(state,created_at,resource_version); CREATE TABLE function_capacity_demands (resource_version bigint PRIMARY KEY CHECK(resource_version > 0), project_id text NOT NULL, function_id text NOT NULL, revision_id text NOT NULL, ticket bigint NOT NULL CHECK(ticket > 0), wait_until_ms bigint NOT NULL CHECK(wait_until_ms > 0), state text NOT NULL CHECK(state IN ('pending','completed','failed')), controller_epoch bigint NOT NULL CHECK(controller_epoch > 0), created_at timestamptz NOT NULL DEFAULT clock_timestamp(), completed_at timestamptz, UNIQUE(function_id,revision_id,ticket)); CREATE INDEX function_capacity_demands_state_idx ON function_capacity_demands(state,created_at,resource_version);",
        down: "DROP INDEX function_capacity_demands_state_idx; DROP TABLE function_capacity_demands; DROP INDEX function_dead_letter_intents_state_idx; DROP TABLE function_dead_letter_intents; DROP INDEX function_invocation_intents_state_idx; DROP TABLE function_invocation_intents;",
    },
    SqlMigration {
        version: 10,
        up: "ALTER TABLE placement_reports ADD COLUMN ready_since_at timestamptz; UPDATE placement_reports SET ready_since_at=reported_at WHERE state='ready'; CREATE TABLE rollout_action_keys (action_key text PRIMARY KEY, service_id text NOT NULL, action_kind text NOT NULL, controller_epoch bigint NOT NULL CHECK(controller_epoch > 0), created_at timestamptz NOT NULL DEFAULT clock_timestamp()); CREATE INDEX rollout_action_keys_service_idx ON rollout_action_keys(service_id,created_at);",
        down: "DROP INDEX rollout_action_keys_service_idx; DROP TABLE rollout_action_keys; ALTER TABLE placement_reports DROP COLUMN ready_since_at;",
    },
    SqlMigration {
        version: 11,
        up: "CREATE TABLE function_desired_capacity (function_id text PRIMARY KEY, project_id text NOT NULL, revision_id text NOT NULL, desired_instances integer NOT NULL CHECK(desired_instances >= 0), controller_epoch bigint NOT NULL CHECK(controller_epoch > 0), source_resource_version bigint NOT NULL CHECK(source_resource_version > 0), updated_at timestamptz NOT NULL DEFAULT clock_timestamp()); CREATE INDEX function_desired_capacity_project_idx ON function_desired_capacity(project_id,function_id);",
        down: "DROP INDEX function_desired_capacity_project_idx; DROP TABLE function_desired_capacity;",
    },
    SqlMigration {
        version: 12,
        up: "ALTER TABLE control_commands DROP CONSTRAINT control_commands_state_check; UPDATE control_commands SET state=CASE state WHEN 'pending' THEN 'accepted' WHEN 'completed' THEN 'succeeded' ELSE state END; ALTER TABLE control_commands ADD CONSTRAINT control_commands_state_check CHECK(state IN ('accepted','reconciling','succeeded','failed','cancelled')); ALTER TABLE control_commands ADD COLUMN actor text NOT NULL DEFAULT 'legacy'; ALTER TABLE control_commands ALTER COLUMN actor DROP DEFAULT; ALTER TABLE control_commands ADD COLUMN project_id text; CREATE INDEX control_commands_scope_idx ON control_commands(actor,project_id,submitted_at,request_id); ALTER TABLE acceptance_intents DROP CONSTRAINT acceptance_intents_state_check; ALTER TABLE acceptance_intents ADD CONSTRAINT acceptance_intents_state_check CHECK(state IN ('pending','completed','failed','cancelled')); ALTER TABLE function_invocation_intents DROP CONSTRAINT function_invocation_intents_state_check; ALTER TABLE function_invocation_intents ADD CONSTRAINT function_invocation_intents_state_check CHECK(state IN ('pending','completed','failed','cancelled')); ALTER TABLE function_dead_letter_intents DROP CONSTRAINT function_dead_letter_intents_state_check; ALTER TABLE function_dead_letter_intents ADD CONSTRAINT function_dead_letter_intents_state_check CHECK(state IN ('pending','completed','failed','cancelled')); ALTER TABLE function_capacity_demands DROP CONSTRAINT function_capacity_demands_state_check; ALTER TABLE function_capacity_demands ADD CONSTRAINT function_capacity_demands_state_check CHECK(state IN ('pending','completed','failed','cancelled'));",
        down: "ALTER TABLE function_capacity_demands DROP CONSTRAINT function_capacity_demands_state_check; ALTER TABLE function_capacity_demands ADD CONSTRAINT function_capacity_demands_state_check CHECK(state IN ('pending','completed','failed')); ALTER TABLE function_dead_letter_intents DROP CONSTRAINT function_dead_letter_intents_state_check; ALTER TABLE function_dead_letter_intents ADD CONSTRAINT function_dead_letter_intents_state_check CHECK(state IN ('pending','completed','failed')); ALTER TABLE function_invocation_intents DROP CONSTRAINT function_invocation_intents_state_check; ALTER TABLE function_invocation_intents ADD CONSTRAINT function_invocation_intents_state_check CHECK(state IN ('pending','completed','failed')); ALTER TABLE acceptance_intents DROP CONSTRAINT acceptance_intents_state_check; ALTER TABLE acceptance_intents ADD CONSTRAINT acceptance_intents_state_check CHECK(state IN ('pending','completed','failed')); DROP INDEX control_commands_scope_idx; ALTER TABLE control_commands DROP COLUMN project_id; ALTER TABLE control_commands DROP COLUMN actor; ALTER TABLE control_commands DROP CONSTRAINT control_commands_state_check; UPDATE control_commands SET state=CASE state WHEN 'accepted' THEN 'pending' WHEN 'reconciling' THEN 'pending' WHEN 'succeeded' THEN 'completed' WHEN 'cancelled' THEN 'failed' ELSE state END; ALTER TABLE control_commands ADD CONSTRAINT control_commands_state_check CHECK(state IN ('pending','completed','failed'));",
    },
    SqlMigration {
        version: 13,
        up: "CREATE TABLE cluster_state (singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton), incarnation text NOT NULL CHECK(length(incarnation) BETWEEN 16 AND 128 AND incarnation ~ '^[A-Za-z0-9._-]+$')); INSERT INTO cluster_state(singleton,incarnation) VALUES(true,md5(random()::text || clock_timestamp()::text || pg_backend_pid()::text) || md5(txid_current()::text || random()::text)); ALTER TABLE leader_lease ADD COLUMN cluster_incarnation text; UPDATE leader_lease SET cluster_incarnation=(SELECT incarnation FROM cluster_state WHERE singleton=true); ALTER TABLE leader_lease ALTER COLUMN cluster_incarnation SET NOT NULL; ALTER TABLE node_sessions ADD COLUMN cluster_incarnation text; UPDATE node_sessions SET cluster_incarnation=(SELECT incarnation FROM cluster_state WHERE singleton=true); ALTER TABLE node_sessions ALTER COLUMN cluster_incarnation SET NOT NULL; ALTER TABLE node_api_requests ADD COLUMN cluster_incarnation text; UPDATE node_api_requests SET cluster_incarnation=(SELECT incarnation FROM cluster_state WHERE singleton=true); ALTER TABLE node_api_requests ALTER COLUMN cluster_incarnation SET NOT NULL;",
        down: "ALTER TABLE node_api_requests DROP COLUMN cluster_incarnation; ALTER TABLE node_sessions DROP COLUMN cluster_incarnation; ALTER TABLE leader_lease DROP COLUMN cluster_incarnation; DROP TABLE cluster_state;",
    },
];

/// Stable PostgreSQL advisory-lock namespace for schema migration ownership.
pub const MIGRATION_ADVISORY_LOCK_KEY: i64 = 0x464B_4354_524C;

/// Returns the ordered forward migrations required from a supported schema.
pub fn migration_path(current_version: u32) -> Result<&'static [SqlMigration], StoreError> {
    let current = usize::try_from(current_version).map_err(|_| StoreError::UnsupportedSchema)?;
    if current > POSTGRES_MIGRATIONS.len() {
        return Err(StoreError::UnsupportedSchema);
    }
    Ok(&POSTGRES_MIGRATIONS[current..])
}

/// Repository failure with distinct retry/fencing semantics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum StoreError {
    /// Input violates a repository bound.
    InvalidInput,
    /// Unique constraint violation.
    AlreadyExists,
    /// Resource was absent.
    NotFound,
    /// Compare-and-swap precondition failed.
    Conflict,
    /// Idempotency key was reused with different input.
    IdempotencyMismatch,
    /// An immutable scope or name changed.
    ImmutableField,
    /// Another unexpired leader owns the lease.
    LeaseHeld,
    /// Leader epoch is stale.
    Fenced,
    /// Presented transport identity does not own the durable node identity.
    Unauthenticated,
    /// A host port is already reserved.
    PortConflict,
    /// Aggregate service desired state exceeds its durable project policy.
    QuotaExceeded,
    /// Monotonic sequence space was exhausted.
    Exhausted,
    /// Restored data violates a durable invariant.
    CorruptSnapshot,
    /// Stored schema is newer than this binary understands.
    UnsupportedSchema,
    /// Production database was unavailable within configured bounds.
    Unavailable,
    /// Serializable transaction exhausted its retry bound.
    RetryLimit,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "control repository error: {self:?}")
    }
}

impl Error for StoreError {}
