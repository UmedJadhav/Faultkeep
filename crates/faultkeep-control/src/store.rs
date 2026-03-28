//! Repository contracts, PostgreSQL schema operations, and a deterministic test store.

use crate::capacity::{
    CapacityDemandTerminal, FunctionCapacityCatalog, FunctionCapacityDemand,
    FunctionCapacityReconciler, MAX_CAPACITY_DEMAND_BATCH,
};
use crate::function_model::{Function, FunctionId, FunctionRevision, FunctionRevisionId};
use crate::model::{
    Capacity, DeploymentStatus, Node, NodeId, NodeState, ObjectMeta, Placement, PlacementId,
    Project, ProjectArtifactQuota, ProjectId, ProjectServiceQuota, ResourceId, ResourceVersion,
    Revision, RevisionId, Service, ServiceId,
};
use crate::node_api::{
    ArtifactSignature, AssignmentReportRequest, AssignmentReportResponse, AssignmentWatchMode,
    AssignmentWatchRequest, AssignmentWatchResponse, AuthenticatedNodePeer, EndpointWatchRequest,
    EndpointWatchResponse, ExecutableAssignment, NodeEnrollRequest, NodeEnrollResponse,
    NodeHeartbeatRequest, NodeHeartbeatResponse, NodeProviderEndpoints, NodeRepository,
    ReadyEndpoint, ReadyFunction, ReadyProjectQuota,
};
use crate::rollout::{
    AuthenticatedReadiness, DurableRollout, ReplicaLifecycle, ReplicaObservation, RolloutAction,
    RolloutController, RolloutPolicy, RolloutState, UpdateMode,
};
use crate::scheduler::{
    NodeSnapshot, ObservedPlacement, PlacementState, ScheduleAction, ScheduleError, Scheduler,
    SchedulerPolicy, SchedulerSnapshot,
};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use native_tls::{Certificate, TlsConnector};
use postgres::config::{Host, SslMode};
use postgres::error::SqlState;
use postgres::{Client, Config, IsolationLevel, NoTls, Transaction};
use postgres_native_tls::MakeTlsConnector;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_OPERATION_RESULT_BYTES: usize = 16 * 1024;
const MEMORY_CLUSTER_INCARNATION: &str = "memory-cluster-incarnation-1";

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

/// Verified PostgreSQL transport and bounded primary-reconnect policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PostgresTlsConfig {
    /// PEM-encoded CA certificate used as an explicit trust root.
    pub ca_certificate_pem: Vec<u8>,
    /// Maximum reconnect attempts when a pooled connection is closed.
    pub reconnect_attempts: u8,
    /// Delay between reconnect attempts.
    pub reconnect_backoff_ms: u64,
}

impl PostgresTlsConfig {
    /// Validates a fail-closed TLS and reconnect configuration.
    pub fn new(
        ca_certificate_pem: Vec<u8>,
        reconnect_attempts: u8,
        reconnect_backoff_ms: u64,
    ) -> Result<Self, StoreError> {
        let config = Self {
            ca_certificate_pem,
            reconnect_attempts,
            reconnect_backoff_ms,
        };
        config.validate()?;
        Ok(config)
    }

    /// Revalidates a configuration assembled through deserialization or struct syntax.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.ca_certificate_pem.is_empty()
            || self.reconnect_attempts == 0
            || self.reconnect_attempts > 16
            || self.reconnect_backoff_ms > 60_000
        {
            return Err(StoreError::InvalidInput);
        }
        Certificate::from_pem(&self.ca_certificate_pem).map_err(|_| StoreError::InvalidInput)?;
        Ok(())
    }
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

const READINESS_OBSERVATION_TTL_MS: u64 = 20_000;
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

/// Current leader lease returned from durable storage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaderLease {
    /// Controller identity.
    pub holder: String,
    /// Monotonic fence attached to all owned work.
    pub fencing_epoch: u64,
    /// Store-clock expiration instant in milliseconds.
    pub expires_at_ms: u64,
}

/// Durable operator command journal entry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum DurableControlCommand {
    /// Make a node ineligible for new placements.
    Drain {
        /// Stable node identity.
        node: String,
        /// Whether disruption constraints may be overridden.
        force: bool,
    },
    /// Request a coordinated fleet drain.
    DrainAll {
        /// Maximum drain duration.
        timeout_seconds: u32,
    },
    /// Atomically change a service desired revision.
    Rollout {
        /// Stable service resource identity.
        service: String,
        /// Immutable target revision.
        revision: String,
    },
    /// Atomically restore a service desired revision.
    Rollback {
        /// Stable service resource identity.
        service: String,
        /// Known-good target revision.
        revision: String,
    },
    /// Journal invocation metadata without accepting or transmitting payload bytes.
    Invoke {
        /// Target function identity.
        function: String,
        /// Lowercase SHA-256 digest binding the externally held request body.
        payload_digest: String,
        /// Whether durable asynchronous execution was requested.
        asynchronous: bool,
    },
    /// Journal a non-destructive dead-letter operation for an authorized reconciler.
    DeadLetter {
        /// Inspect or replay; permanent deletion is intentionally unsupported.
        action: DurableDeadLetterAction,
        /// Stable invocation identity.
        invocation: String,
    },
    /// Journal one coalesced metadata-only scale-from-zero request.
    CapacityDemand {
        /// Owning project identity.
        project_id: String,
        /// Function requiring capacity.
        function_id: String,
        /// Immutable revision that must become ready.
        revision_id: String,
        /// Gateway coalescing ticket.
        ticket: u64,
        /// Absolute admission deadline.
        wait_until_ms: u64,
    },
    /// Query or run the startup-managed migration contract.
    Migrate {
        /// Optional non-secret configuration identity.
        config: Option<String>,
        /// Whether to report without applying.
        check_only: bool,
    },
    /// Bounded extension operation retained for an explicit reconciler.
    Acceptance {
        /// Bounded acceptance operation name.
        name: String,
        /// Bounded non-secret arguments.
        parameters: BTreeMap<String, String>,
    },
}

/// Non-destructive dead-letter actions accepted by the controller journal.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DurableDeadLetterAction {
    /// Read terminal metadata through an authorized reconciler.
    Inspect,
    /// Requeue a terminal invocation while retaining its stable identity.
    Replay,
}

/// Durable command state returned after idempotent submission.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DurableCommandState {
    /// The immutable request was durably accepted.
    Accepted,
    /// A capable reconciler has begun processing the request.
    Reconciling,
    /// The requested mutation committed atomically.
    Succeeded,
    /// The reconciler observed a terminal failure.
    Failed,
    /// The owner explicitly cancelled the request before completion.
    Cancelled,
}

/// Result of one idempotent durable command submission.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableCommandResult {
    /// Stable request identity.
    pub request_id: String,
    /// Stable operation identity. Equal to the original request identity.
    pub operation_id: String,
    /// Authenticated actor that created the operation.
    pub actor: String,
    /// Project scope resolved when the operation was accepted.
    pub project_id: Option<String>,
    /// Immutable SHA-256 fingerprint of the canonical command payload.
    pub payload_fingerprint: String,
    /// Current durable state.
    pub state: DurableCommandState,
    /// Leader epoch that accepted the command.
    pub controller_epoch: u64,
    /// Non-sensitive result metadata.
    pub result: serde_json::Value,
}

/// Bounded result of one leader-only scheduler reconciliation transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconcileResult {
    /// Assignment mutations committed.
    pub applied_actions: usize,
    /// Replicas left pending without violating constraints.
    pub pending_replicas: usize,
}

/// Audit entry committed atomically with a resource mutation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditRecord {
    /// Global audit sequence.
    pub sequence: u64,
    /// Affected resource.
    pub resource_id: ResourceId,
    /// New resource version.
    pub resource_version: ResourceVersion,
    /// Sanitized action.
    pub action: String,
    /// Authenticated actor identity.
    pub actor: String,
}

/// Durable watcher event committed with its source mutation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboxEvent {
    /// Gap-detectable global sequence.
    pub sequence: u64,
    /// Affected resource.
    pub resource_id: ResourceId,
    /// New version.
    pub resource_version: ResourceVersion,
    /// Event kind.
    pub kind: String,
}

/// Result of a bounded outbox read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WatchBatch {
    /// Contiguous events after the requested sequence.
    Events(Vec<OutboxEvent>),
    /// The requested cursor predates retained history; take a snapshot.
    SnapshotRequired {
        /// Oldest event that remains readable.
        oldest_available: u64,
        /// Latest committed sequence.
        current: u64,
    },
}

/// Serializable repository operations required by controllers.
pub trait ControlRepository {
    /// Atomically creates a function and its first immutable revision.
    fn create_function_with_revision(
        &mut self,
        function: Function,
        revision: FunctionRevision,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<(Function, FunctionRevision), StoreError>;
    /// Creates one immutable function revision exactly once.
    fn create_function_revision_idempotent(
        &mut self,
        revision: FunctionRevision,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<FunctionRevision, StoreError>;
    /// Replaces a function specification using compare-and-swap.
    fn update_function(
        &mut self,
        function: Function,
        expected: ResourceVersion,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Function, StoreError>;
    /// Fetches one function by stable identity.
    fn function(&self, id: &ResourceId) -> Result<Option<Function>, StoreError>;
    /// Lists one project page of functions in stable identity order.
    fn list_functions(
        &self,
        project: &ProjectId,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<Function>, StoreError>;
    /// Fetches one immutable function revision.
    fn function_revision(&self, id: &ResourceId) -> Result<Option<FunctionRevision>, StoreError>;
    /// Lists immutable function revisions in one project.
    fn list_function_revisions(
        &self,
        project: &ProjectId,
        function: Option<&FunctionId>,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<FunctionRevision>, StoreError>;
    /// Atomically creates an initial service and its first immutable revision.
    fn create_service_with_revision(
        &mut self,
        service: Service,
        revision: Revision,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<(Service, Revision), StoreError>;
    /// Creates a top-level project exactly once for an idempotency key.
    fn create_project(
        &mut self,
        project: Project,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Project, StoreError>;
    /// Replaces user-authored project policy using compare-and-swap.
    fn update_project(
        &mut self,
        project: Project,
        expected: ResourceVersion,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Project, StoreError>;
    /// Fetches one project by its canonical resource identity.
    fn project(&self, id: &ResourceId) -> Result<Option<Project>, StoreError>;
    /// Lists projects visible to a caller in stable resource-identity order.
    fn list_projects(
        &self,
        visible: Option<&BTreeSet<ProjectId>>,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<Project>, StoreError>;
    /// Creates an immutable service revision exactly once.
    fn create_revision_idempotent(
        &mut self,
        revision: Revision,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Revision, StoreError>;
    /// Fetches one immutable revision.
    fn revision(&self, id: &ResourceId) -> Result<Option<Revision>, StoreError>;
    /// Lists project revisions, optionally restricted to one service.
    fn list_revisions(
        &self,
        project: &ProjectId,
        service: Option<&ServiceId>,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<Revision>, StoreError>;
    /// Fetches one service by its stable identity.
    fn service(&self, id: &ResourceId) -> Result<Option<Service>, StoreError>;
    /// Lists one project page in stable resource-identity order.
    fn list_services(
        &self,
        project: &ProjectId,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<Service>, StoreError>;
    /// Reads a bounded project-scoped outbox page.
    fn watch_project(
        &self,
        project: &ProjectId,
        after_sequence: u64,
        limit: usize,
    ) -> Result<WatchBatch, StoreError>;
    /// Creates a service exactly once for an idempotency key.
    fn create_service(
        &mut self,
        service: Service,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Service, StoreError>;
    /// Replaces user-authored desired state using compare-and-swap.
    fn update_service(
        &mut self,
        service: Service,
        expected: ResourceVersion,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Service, StoreError>;
    /// Replaces controller-authored status under resource-version and leader fences.
    fn update_service_status(
        &mut self,
        id: &ResourceId,
        status: DeploymentStatus,
        expected: ResourceVersion,
        controller_epoch: u64,
        now_ms: u64,
        actor: &str,
    ) -> Result<Service, StoreError>;
    /// Acquires or renews the singleton lease using the store clock.
    fn acquire_leader(
        &mut self,
        holder: &str,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<LeaderLease, StoreError>;
    /// Atomically reserves an ordinal, ports, and a fenced placement.
    fn create_placement(
        &mut self,
        placement: Placement,
        actor: &str,
        now_ms: u64,
    ) -> Result<(), StoreError>;
    /// Reads a bounded contiguous outbox page.
    fn watch(&self, after_sequence: u64, limit: usize) -> Result<WatchBatch, StoreError>;
}

/// Portable snapshot used for backup/restore and clean-environment rehearsals.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreSnapshot {
    projects: BTreeMap<ProjectId, Project>,
    services: BTreeMap<ResourceId, Service>,
    placements: BTreeMap<crate::model::PlacementId, Placement>,
    leader: Option<LeaderLease>,
    leader_incarnation: Option<String>,
    cluster_incarnation: String,
    audit: Vec<AuditRecord>,
    outbox: Vec<OutboxEvent>,
    next_resource_version: u64,
    next_sequence: u64,
    idempotency: BTreeMap<String, IdempotencyResult>,
    oldest_retained_sequence: u64,
    next_resource_id: u64,
    nodes: BTreeMap<NodeId, StoredNodeSession>,
    node_requests: BTreeMap<String, StoredNodeRequest>,
    placement_reports: BTreeMap<PlacementId, StoredPlacementReport>,
    revisions: BTreeMap<RevisionId, Revision>,
    project_idempotency: BTreeMap<String, ProjectIdempotencyResult>,
    revision_idempotency: BTreeMap<String, RevisionIdempotencyResult>,
    bootstrap_idempotency: BTreeMap<String, BootstrapIdempotencyResult>,
    rollout_action_keys: BTreeSet<String>,
    functions: BTreeMap<FunctionId, Function>,
    function_revisions: BTreeMap<FunctionRevisionId, FunctionRevision>,
    function_idempotency: BTreeMap<String, FunctionIdempotencyResult>,
    function_revision_idempotency: BTreeMap<String, FunctionRevisionIdempotencyResult>,
    function_bootstrap_idempotency: BTreeMap<String, FunctionBootstrapIdempotencyResult>,
}

/// Driver-backed PostgreSQL repository using an eagerly bounded connection pool.
///
/// Every mutation runs at serializable isolation and commits the resource,
/// audit record, and watcher event in one transaction. Serialization failures
/// and deadlocks are retried only up to [`StoreBounds::transaction_retries`].
#[derive(Clone)]
pub struct PostgresRepository {
    bounds: StoreBounds,
    clients: Arc<Vec<Mutex<Client>>>,
    next_client: Arc<AtomicUsize>,
    connection: PostgresConnectionSettings,
    cluster_incarnation: String,
}

#[derive(Clone)]
struct PostgresConnectionSettings {
    config: Config,
    transport: PostgresTransport,
    reconnect_attempts: u8,
    reconnect_backoff_ms: u64,
}

#[derive(Clone)]
enum PostgresTransport {
    Plaintext,
    VerifiedTls(TlsConnector),
}

impl PostgresRepository {
    /// Connects a development-only plaintext pool on loopback or Unix sockets.
    pub fn connect(database_url: &str, bounds: StoreBounds) -> Result<Self, StoreError> {
        if database_url.is_empty() || bounds.max_connections > 64 {
            return Err(StoreError::InvalidInput);
        }
        let mut config = Config::from_str(database_url).map_err(|_| StoreError::InvalidInput)?;
        if !config.get_hosts().iter().all(loopback_database_host) {
            return Err(StoreError::InvalidInput);
        }
        config.connect_timeout(Duration::from_millis(bounds.query_timeout_ms));
        let connection = PostgresConnectionSettings {
            config: config.clone(),
            transport: PostgresTransport::Plaintext,
            reconnect_attempts: 1,
            reconnect_backoff_ms: 0,
        };
        let mut clients = Vec::with_capacity(usize::from(bounds.max_connections));
        for _ in 0..bounds.max_connections {
            let mut client = config.connect(NoTls).map_err(map_database_error)?;
            let statement_timeout = format!("SET statement_timeout = {}", bounds.query_timeout_ms);
            client
                .batch_execute(&statement_timeout)
                .map_err(map_database_error)?;
            clients.push(Mutex::new(client));
        }
        let mut repository = Self {
            bounds,
            clients: Arc::new(clients),
            next_client: Arc::new(AtomicUsize::new(0)),
            connection,
            cluster_incarnation: String::new(),
        };
        repository.apply_migrations()?;
        repository.cluster_incarnation = repository.load_cluster_incarnation()?;
        Ok(repository)
    }

    /// Connects with an explicit CA trust root and normal hostname validation.
    pub fn connect_tls(
        database_url: &str,
        bounds: StoreBounds,
        tls: PostgresTlsConfig,
    ) -> Result<Self, StoreError> {
        tls.validate()?;
        if database_url.is_empty() || bounds.max_connections > 64 {
            return Err(StoreError::InvalidInput);
        }
        let mut config = Config::from_str(database_url).map_err(|_| StoreError::InvalidInput)?;
        config.connect_timeout(Duration::from_millis(bounds.query_timeout_ms));
        config.ssl_mode(SslMode::Require);
        let certificate =
            Certificate::from_pem(&tls.ca_certificate_pem).map_err(|_| StoreError::InvalidInput)?;
        let mut builder = TlsConnector::builder();
        builder.add_root_certificate(certificate);
        let connector = builder.build().map_err(|_| StoreError::InvalidInput)?;
        let connection = PostgresConnectionSettings {
            config,
            transport: PostgresTransport::VerifiedTls(connector),
            reconnect_attempts: tls.reconnect_attempts,
            reconnect_backoff_ms: tls.reconnect_backoff_ms,
        };
        let mut clients = Vec::with_capacity(usize::from(bounds.max_connections));
        for _ in 0..bounds.max_connections {
            let mut client = connect_postgres_client(&connection)?;
            configure_statement_timeout(&mut client, bounds.query_timeout_ms)?;
            clients.push(Mutex::new(client));
        }
        let mut repository = Self {
            bounds,
            clients: Arc::new(clients),
            next_client: Arc::new(AtomicUsize::new(0)),
            connection,
            cluster_incarnation: String::new(),
        };
        repository.apply_migrations()?;
        repository.cluster_incarnation = repository.load_cluster_incarnation()?;
        Ok(repository)
    }

    /// Returns the effective connection, query, and retry bounds.
    #[must_use]
    pub const fn bounds(&self) -> StoreBounds {
        self.bounds
    }

    /// Persists an immutable revision used to resolve executable assignments.
    pub fn create_revision(
        &self,
        mut revision: Revision,
        actor: &str,
    ) -> Result<Revision, StoreError> {
        validate_revision(&revision)?;
        check_actor(actor)?;
        self.serializable(|transaction| {
            let service = transaction.query_opt(
                "SELECT project_id FROM control_resources WHERE resource_id=$1 AND resource_kind='service'",
                &[&revision.service_id.0],
            )?.ok_or(StoreError::NotFound)?;
            let version: i64 = transaction.query_one("SELECT nextval('resource_version_seq')", &[])?.get(0);
            revision.metadata.resource_version = ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?);
            revision.metadata.generation = 1;
            let project: String = service.get(0);
            enforce_postgres_artifact_quota(
                transaction,
                &project,
                (&revision.artifact_digest, revision.artifact_size_bytes),
            )?;
            let body = serde_json::to_value(&revision).map_err(|_| StoreError::InvalidInput)?;
            transaction.execute(
                "INSERT INTO control_resources(resource_id,project_id,resource_kind,name,resource_version,body) VALUES($1,$2,'revision',$3,$4,$5)",
                &[&revision.metadata.id.0, &project, &revision.metadata.name, &version, &body],
            )?;
            write_postgres_event(transaction, &revision.metadata.id, revision.metadata.resource_version, "revision.created", actor, &body)?;
            Ok(revision.clone())
        })
    }

    /// Idempotently journals a leader-fenced operator command and applies supported mutations.
    pub fn submit_control_command(
        &self,
        holder: &str,
        actor: &str,
        request_id: &str,
        command: &DurableControlCommand,
    ) -> Result<DurableCommandResult, StoreError> {
        if !valid_simple(holder)
            || !valid_simple(actor)
            || !valid_simple(request_id)
            || request_id.len() > 128
        {
            return Err(StoreError::InvalidInput);
        }
        let command_json = serde_json::to_value(command).map_err(|_| StoreError::InvalidInput)?;
        let canonical = serde_json::to_string(command).map_err(|_| StoreError::InvalidInput)?;
        let fingerprint = format!("{:x}", Sha256::digest(canonical.as_bytes()));
        self.serializable(|transaction| {
            let epoch = require_postgres_holder(transaction, holder)?;
            if let Some(row) = transaction.query_opt(
                "SELECT request_fingerprint,state,controller_epoch,COALESCE(result,'{}'::jsonb),actor,project_id FROM control_commands WHERE request_id=$1",
                &[&request_id],
            )? {
                let stored_fingerprint: String = row.get(0);
                if (stored_fingerprint != fingerprint && stored_fingerprint != canonical)
                    || row.get::<_, String>(4) != actor
                {
                    return Err(StoreError::IdempotencyMismatch.into());
                }
                return decode_command_result(request_id, &fingerprint, &row).map_err(Into::into);
            }
            let command_version: i64 = transaction.query_one("SELECT nextval('resource_version_seq')", &[])?.get(0);
            let project_id = resolve_command_project(transaction, command)?;
            let (state, result) = apply_control_command(
                transaction,
                command,
                actor,
                epoch,
                command_version,
            )?;
            validate_operation_result(&result)?;
            transaction.execute(
                "INSERT INTO control_commands(request_id,request_fingerprint,command,state,controller_epoch,resource_version,result,completed_at,actor,project_id) VALUES($1,$2,$3,$4,$5,$6,$7,CASE WHEN $4 IN ('succeeded','failed','cancelled') THEN clock_timestamp() ELSE NULL END,$8,$9)",
                &[&request_id, &fingerprint, &command_json, &state, &epoch, &command_version, &result, &actor, &project_id],
            )?;
            let resource_id = ResourceId(format!("command-{request_id}"));
            write_postgres_event(
                transaction,
                &resource_id,
                ResourceVersion(u64::try_from(command_version).map_err(|_| StoreError::Exhausted)?),
                "control.command.submitted",
                actor,
                &command_json,
            )?;
            Ok(DurableCommandResult {
                request_id: request_id.to_owned(),
                operation_id: request_id.to_owned(),
                actor: actor.to_owned(),
                project_id,
                payload_fingerprint: fingerprint.clone(),
                state: match state {
                    "succeeded" => DurableCommandState::Succeeded,
                    "failed" => DurableCommandState::Failed,
                    "cancelled" => DurableCommandState::Cancelled,
                    "reconciling" => DurableCommandState::Reconciling,
                    _ => DurableCommandState::Accepted,
                },
                controller_epoch: u64::try_from(epoch).map_err(|_| StoreError::CorruptSnapshot)?,
                result,
            })
        })
    }

    /// Looks up one immutable operation through its authenticated actor scope.
    pub fn control_operation(
        &self,
        actor: &str,
        project_id: Option<&str>,
        operation_id: &str,
    ) -> Result<DurableCommandResult, StoreError> {
        check_actor(actor)?;
        check_key(operation_id)?;
        if project_id.is_some_and(|project| !valid_simple(project)) {
            return Err(StoreError::InvalidInput);
        }
        let mut client = self.client()?;
        let row = client
            .query_opt(
                "SELECT request_fingerprint,state,controller_epoch,COALESCE(result,'{}'::jsonb),actor,project_id FROM control_commands WHERE request_id=$1 AND actor=$2 AND project_id IS NOT DISTINCT FROM $3",
                &[&operation_id, &actor, &project_id],
            )
            .map_err(map_database_error)?
            .ok_or(StoreError::NotFound)?;
        let stored_fingerprint: String = row.get(0);
        let payload_fingerprint = if valid_sha256(&stored_fingerprint) {
            stored_fingerprint
        } else {
            format!("{:x}", Sha256::digest(stored_fingerprint.as_bytes()))
        };
        decode_command_result(operation_id, &payload_fingerprint, &row)
    }

    /// Explicitly cancels an owned accepted operation before reconciliation starts.
    pub fn cancel_control_operation(
        &self,
        holder: &str,
        actor: &str,
        project_id: Option<&str>,
        operation_id: &str,
    ) -> Result<DurableCommandResult, StoreError> {
        check_actor(holder)?;
        check_actor(actor)?;
        check_key(operation_id)?;
        if project_id.is_some_and(|project| !valid_simple(project)) {
            return Err(StoreError::InvalidInput);
        }
        self.serializable(|transaction| {
            let epoch = require_postgres_holder(transaction, holder)?;
            let row = transaction
                .query_opt(
                    "SELECT request_fingerprint,state,controller_epoch,COALESCE(result,'{}'::jsonb),actor,project_id,resource_version FROM control_commands WHERE request_id=$1 FOR UPDATE",
                    &[&operation_id],
                )?
                .ok_or(StoreError::NotFound)?;
            if row.get::<_, String>(4) != actor {
                return Err(StoreError::NotFound.into());
            }
            if row.get::<_, Option<String>>(5).as_deref() != project_id {
                return Err(StoreError::NotFound.into());
            }
            let state: String = row.get(1);
            let stored_fingerprint: String = row.get(0);
            let payload_fingerprint = if valid_sha256(&stored_fingerprint) {
                stored_fingerprint
            } else {
                format!("{:x}", Sha256::digest(stored_fingerprint.as_bytes()))
            };
            if state == "cancelled" {
                return decode_command_result(operation_id, &payload_fingerprint, &row)
                    .map_err(Into::into);
            }
            if !matches!(state.as_str(), "accepted" | "pending") {
                return Err(StoreError::Conflict.into());
            }
            let resource_version: i64 = row.get(6);
            cancel_pending_intent(transaction, resource_version)?;
            let result = serde_json::json!({"code": "cancelled_by_owner"});
            transaction.execute(
                "UPDATE control_commands SET state='cancelled',result=$2,controller_epoch=$3,completed_at=clock_timestamp() WHERE request_id=$1",
                &[&operation_id, &result, &epoch],
            )?;
            let refreshed = transaction.query_one(
                "SELECT request_fingerprint,state,controller_epoch,COALESCE(result,'{}'::jsonb),actor,project_id,resource_version FROM control_commands WHERE request_id=$1",
                &[&operation_id],
            )?;
            decode_command_result(operation_id, &payload_fingerprint, &refreshed)
                .map_err(Into::into)
        })
    }

    /// Advances heartbeat-derived node health under the current leader lease.
    pub fn detect_node_health(
        &self,
        holder: &str,
        suspect_after_ms: u64,
        not_ready_after_ms: u64,
    ) -> Result<(), StoreError> {
        check_actor(holder)?;
        if suspect_after_ms == 0 || not_ready_after_ms <= suspect_after_ms {
            return Err(StoreError::InvalidInput);
        }
        let suspect = i64::try_from(suspect_after_ms).map_err(|_| StoreError::InvalidInput)?;
        let not_ready = i64::try_from(not_ready_after_ms).map_err(|_| StoreError::InvalidInput)?;
        self.serializable(|transaction| {
            require_postgres_holder(transaction, holder)?;
            let transitions = transaction.query(
                "SELECT node_id,CASE WHEN last_heartbeat_at <= clock_timestamp()-$2::bigint*interval '1 millisecond' THEN 'not_ready' WHEN last_heartbeat_at <= clock_timestamp()-$1::bigint*interval '1 millisecond' THEN 'suspect' ELSE 'ready' END AS next_state FROM node_sessions WHERE state NOT IN ('draining','deleted') AND state<>CASE WHEN last_heartbeat_at <= clock_timestamp()-$2::bigint*interval '1 millisecond' THEN 'not_ready' WHEN last_heartbeat_at <= clock_timestamp()-$1::bigint*interval '1 millisecond' THEN 'suspect' ELSE 'ready' END ORDER BY node_id FOR UPDATE LIMIT 10000",
                &[&suspect, &not_ready],
            )?;
            for transition in transitions {
                let node_id: String = transition.get(0);
                let next_state: String = transition.get(1);
                transaction.execute(
                    "UPDATE node_sessions SET state=$2 WHERE node_id=$1",
                    &[&node_id, &next_state],
                )?;
                let version: i64 = transaction
                    .query_one("SELECT nextval('resource_version_seq')", &[])?
                    .get(0);
                write_postgres_event(
                    transaction,
                    &ResourceId(node_id),
                    ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?),
                    "endpoint.node_health.changed",
                    holder,
                    &serde_json::json!({"state": next_state}),
                )?;
            }
            Ok(())
        })
    }

    /// Loads durable desired/observed state, plans deterministically, and commits
    /// all assignment mutations under one leader-fenced serializable transaction.
    pub fn reconcile_once(&self, holder: &str) -> Result<ReconcileResult, StoreError> {
        check_actor(holder)?;
        self.serializable(|transaction| {
            let controller_epoch = require_postgres_holder(transaction, holder)?;
            reconcile_acceptance_intents(transaction, holder, controller_epoch)?;
            let now: i64 = transaction
                .query_one(
                    "SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint",
                    &[],
                )?
                .get(0);
            reconcile_function_capacity_demands(
                transaction,
                u64::try_from(now).map_err(|_| StoreError::CorruptSnapshot)?,
                controller_epoch,
                holder,
            )?;
            reconcile_idle_function_capacity(
                transaction,
                u64::try_from(now).map_err(|_| StoreError::CorruptSnapshot)?,
                controller_epoch,
                holder,
            )?;
            let services = transaction
                .query(
                    "SELECT body FROM control_resources WHERE resource_kind='service' ORDER BY resource_id LIMIT 10000",
                    &[],
                )?
                .into_iter()
                .map(|row| serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot))
                .collect::<Result<Vec<Service>, StoreError>>()?;
            let revisions = transaction
                .query(
                    "SELECT body FROM control_resources WHERE resource_kind='revision' ORDER BY resource_id LIMIT 10000",
                    &[],
                )?
                .into_iter()
                .map(|row| serde_json::from_value::<Revision>(row.get(0)).map_err(|_| StoreError::CorruptSnapshot))
                .collect::<Result<Vec<_>, _>>()?;
            let revision_protocols = revisions
                .iter()
                .map(|revision| {
                    (
                        RevisionId(revision.metadata.id.0.clone()),
                        (revision.protocol_major, revision.minimum_protocol_minor),
                    )
                })
                .collect::<BTreeMap<_, _>>();
            let placement_rows = transaction.query(
                "SELECT p.body,pr.state,pr.session_epoch,pr.placement_generation,floor(extract(epoch FROM pr.ready_since_at)*1000)::bigint,floor(extract(epoch FROM pr.reported_at)*1000)::bigint FROM placements p LEFT JOIN placement_reports pr ON pr.placement_id=p.placement_id ORDER BY p.placement_id LIMIT 100000",
                &[],
            )?;
            let mut observed = Vec::with_capacity(placement_rows.len());
            let mut terminal_placements = Vec::new();
            let mut rollout_reports = BTreeMap::new();
            for row in placement_rows {
                let placement: Placement = serde_json::from_value(row.get(0))
                    .map_err(|_| StoreError::CorruptSnapshot)?;
                let report_session = row
                    .get::<_, Option<i64>>(2)
                    .map(u64::try_from)
                    .transpose()
                    .map_err(|_| StoreError::CorruptSnapshot)?;
                let report_generation = row
                    .get::<_, Option<i64>>(3)
                    .map(u64::try_from)
                    .transpose()
                    .map_err(|_| StoreError::CorruptSnapshot)?;
                let report_matches = report_session == Some(placement.node_session_epoch)
                    && report_generation == Some(placement.placement_generation);
                let report_state = row.get::<_, Option<String>>(1);
                let state = match report_state.as_deref().filter(|_| report_matches) {
                    Some("starting") => PlacementState::Running,
                    Some("ready") => PlacementState::Ready,
                    Some("stopped" | "failed") => PlacementState::Terminal,
                    None => PlacementState::Assigned,
                    _ => return Err(StoreError::CorruptSnapshot.into()),
                };
                if state == PlacementState::Terminal {
                    terminal_placements.push(placement.id.clone());
                }
                let ready_since_ms = row
                    .get::<_, Option<i64>>(4)
                    .map(u64::try_from)
                    .transpose()
                    .map_err(|_| StoreError::CorruptSnapshot)?;
                let reported_at_ms = row
                    .get::<_, Option<i64>>(5)
                    .map(u64::try_from)
                    .transpose()
                    .map_err(|_| StoreError::CorruptSnapshot)?;
                rollout_reports.insert(
                    placement.id.clone(),
                    (report_state, report_session, report_generation, ready_since_ms, reported_at_ms),
                );
                let service = services
                    .iter()
                    .find(|service| service.metadata.id.0 == placement.service_id.0)
                    .ok_or(StoreError::CorruptSnapshot)?;
                observed.push(ObservedPlacement {
                    placement,
                    state,
                    node_lost_since_ms: None,
                    requested: Capacity {
                        cpu_millis: service.spec.resources.cpu_request_millis,
                        memory_bytes: service.spec.resources.memory_request_bytes,
                        tasks: service.spec.resources.tasks_request,
                    },
                });
            }
            let node_rows = transaction.query(
                "SELECT node_id,session_epoch,protocol_major,protocol_minor,state,capacity,allocatable,labels,floor(extract(epoch FROM last_heartbeat_at)*1000)::bigint,host(advertise_address) FROM node_sessions ORDER BY node_id LIMIT 10000",
                &[],
            )?;
            let mut nodes = Vec::with_capacity(node_rows.len());
            for row in node_rows {
                let node_id = NodeId(row.get(0));
                let session_epoch = u64::try_from(row.get::<_, i64>(1))
                    .map_err(|_| StoreError::CorruptSnapshot)?;
                let state = parse_node_state(&row.get::<_, String>(4))
                    .ok_or(StoreError::CorruptSnapshot)?;
                let last_heartbeat: i64 = row.get(8);
                for placement in observed
                    .iter_mut()
                    .filter(|placement| placement.placement.node_id == node_id)
                {
                    if placement.placement.controller_epoch
                        != u64::try_from(controller_epoch)
                            .map_err(|_| StoreError::CorruptSnapshot)?
                        || placement.placement.node_session_epoch != session_epoch
                    {
                        placement.state = PlacementState::Fenced;
                        if !terminal_placements.contains(&placement.placement.id) {
                            terminal_placements.push(placement.placement.id.clone());
                        }
                    } else if state == NodeState::NotReady {
                        placement.node_lost_since_ms = Some(
                            u64::try_from(last_heartbeat)
                                .map_err(|_| StoreError::CorruptSnapshot)?,
                        );
                    }
                }
                let allocated = observed
                    .iter()
                    .filter(|placement| {
                        placement.placement.node_id == node_id
                            && !matches!(placement.state, PlacementState::Terminal | PlacementState::Fenced)
                    })
                    .try_fold(Capacity::default(), checked_capacity_add)?;
                let ports = transaction
                    .query(
                        "SELECT host_port FROM port_reservations WHERE node_id=$1 ORDER BY host_port",
                        &[&node_id.0],
                    )?
                    .into_iter()
                    .map(|port| {
                        u16::try_from(port.get::<_, i32>(0))
                            .map_err(|_| StoreError::CorruptSnapshot)
                    })
                    .collect::<Result<BTreeSet<_>, _>>()?;
                nodes.push(NodeSnapshot {
                    node: Node {
                        metadata: ObjectMeta {
                            id: ResourceId(node_id.0.clone()),
                            resource_version: ResourceVersion(0),
                            generation: 1,
                            name: node_id.0.clone(),
                        },
                        node_id,
                        labels: serde_json::from_value(row.get(7))
                            .map_err(|_| StoreError::CorruptSnapshot)?,
                        taints: BTreeSet::new(),
                        capacity: serde_json::from_value(row.get(5))
                            .map_err(|_| StoreError::CorruptSnapshot)?,
                        allocatable: serde_json::from_value(row.get(6))
                            .map_err(|_| StoreError::CorruptSnapshot)?,
                        state,
                        session_epoch,
                        protocol_major: u16::try_from(row.get::<_, i32>(2))
                            .map_err(|_| StoreError::CorruptSnapshot)?,
                        protocol_minor: u16::try_from(row.get::<_, i32>(3))
                            .map_err(|_| StoreError::CorruptSnapshot)?,
                    },
                    allocated,
                    reserved_ports: ports,
                });
            }
            let scheduler = Scheduler::new(
                SchedulerPolicy::new(30_000, 20_000, 40_000)
                    .map_err(|_| StoreError::InvalidInput)?,
            );
            let now_ms = u64::try_from(now).map_err(|_| StoreError::CorruptSnapshot)?;
            let controller_epoch = u64::try_from(controller_epoch)
                .map_err(|_| StoreError::CorruptSnapshot)?;
            let mut rollout_observations = BTreeMap::<ServiceId, Vec<ReplicaObservation>>::new();
            for item in &observed {
                    let node = nodes
                        .iter()
                        .find(|node| node.node.node_id == item.placement.node_id);
                    let lifecycle = match item.state {
                        PlacementState::Assigned | PlacementState::Accepted => {
                            ReplicaLifecycle::Pending
                        }
                        PlacementState::Running => ReplicaLifecycle::Running,
                        PlacementState::Ready => ReplicaLifecycle::Ready,
                        PlacementState::Terminal | PlacementState::Fenced => {
                            ReplicaLifecycle::Terminal
                        }
                    };
                    let readiness = rollout_reports.get(&item.placement.id).and_then(
                        |(state, session, generation, ready_since, reported_at)| {
                            let node_is_current = node.is_some_and(|node| {
                                node.node.state == NodeState::Ready
                                    && node.node.session_epoch == item.placement.node_session_epoch
                            });
                            (state.as_deref() == Some("ready")
                                && *session == Some(item.placement.node_session_epoch)
                                && *generation == Some(item.placement.placement_generation)
                                && node_is_current)
                                .then(|| {
                                    Some(AuthenticatedReadiness {
                                        placement_id: item.placement.id.clone(),
                                        node_session_epoch: item.placement.node_session_epoch,
                                        ready_since_ms: (*ready_since)?,
                                        valid_until_ms: (*reported_at)?.checked_add(
                                            READINESS_OBSERVATION_TTL_MS,
                                        )?,
                                    })
                                })
                                .flatten()
                        },
                    );
                    let observation = ReplicaObservation {
                        placement_id: item.placement.id.clone(),
                        replica_ordinal: item.placement.replica_ordinal,
                        placement_generation: item.placement.placement_generation,
                        revision_id: item.placement.revision_id.clone(),
                        node_session_epoch: item.placement.node_session_epoch,
                        lifecycle,
                        readiness,
                        draining: node.is_some_and(|node| node.node.state == NodeState::Draining),
                    };
                    rollout_observations
                        .entry(item.placement.service_id.clone())
                        .or_default()
                        .push(observation);
            }
            let mut reconciled_services = Vec::with_capacity(services.len());
            let mut ordinary_services = Vec::with_capacity(services.len());
            let mut rollout_actions = Vec::new();
            for service in &services {
                let service_id = ServiceId(service.metadata.id.0.clone());
                let service_observations = rollout_observations
                    .get(&service_id)
                    .map_or(&[][..], Vec::as_slice);
                let decision = reconcile_service_rollout(service, service_observations, now_ms)?;
                if decision.changed {
                    persist_postgres_rollout_status(transaction, &decision.service, holder)?;
                }
                if !decision.active {
                    ordinary_services.push(decision.service.clone());
                }
                rollout_actions.extend(
                    decision
                        .actions
                        .into_iter()
                        .map(|action| (decision.service.metadata.id.clone(), action)),
                );
                reconciled_services.push(decision.service);
            }
            let snapshot = SchedulerSnapshot {
                now_ms,
                controller_epoch,
                services: &reconciled_services,
                nodes: &nodes,
                placements: &observed,
                revision_protocols: &revision_protocols,
            };
            let mut rollout_schedule_action = None;
            let mut rollout_pending = 0_usize;
            let mut completed_actions = 0_usize;
            for (service_id, action) in rollout_actions {
                let service = reconciled_services
                    .iter()
                    .find(|service| service.metadata.id == service_id)
                    .ok_or(StoreError::CorruptSnapshot)?;
                match &action {
                    RolloutAction::RecordRollback { evidence, .. } => {
                        if reserve_postgres_rollout_action(
                            transaction,
                            service,
                            &action,
                            controller_epoch,
                        )? {
                            write_postgres_rollout_evidence(
                                transaction,
                                service,
                                evidence,
                                holder,
                            )?;
                            completed_actions = completed_actions.saturating_add(1);
                        }
                    }
                    RolloutAction::Start { .. } | RolloutAction::Stop { .. }
                        if rollout_schedule_action.is_none() =>
                    {
                        match scheduler.materialize_rollout(
                            &snapshot,
                            service,
                            std::slice::from_ref(&action),
                        ) {
                            Ok(mut plan) => {
                                if let Some(schedule_action) = plan.actions.pop() {
                                    rollout_schedule_action =
                                        Some((service.clone(), action, schedule_action));
                                }
                            }
                            Err(ScheduleError::RolloutPlacementPending(_)) => {
                                rollout_pending = rollout_pending.saturating_add(1);
                            }
                            Err(_) => return Err(StoreError::InvalidInput.into()),
                        }
                    }
                    RolloutAction::Start { .. } | RolloutAction::Stop { .. } => {
                        rollout_pending = rollout_pending.saturating_add(1);
                    }
                }
            }
            let ordinary_plan = if rollout_schedule_action.is_none() {
                scheduler
                    .plan(&SchedulerSnapshot {
                        now_ms,
                        controller_epoch,
                        services: &ordinary_services,
                        nodes: &nodes,
                        placements: &observed,
                        revision_protocols: &revision_protocols,
                    })
                    .map_err(|_| StoreError::InvalidInput)?
            } else {
                Default::default()
            };
            if ordinary_plan.actions.len() > 10_000 {
                return Err(StoreError::InvalidInput.into());
            }
            for placement_id in terminal_placements {
                apply_schedule_action(
                    transaction,
                    &ScheduleAction::Fence {
                        placement_id,
                        controller_epoch,
                    },
                    holder,
                )?;
                completed_actions = completed_actions.saturating_add(1);
            }
            if let Some((service, rollout_action, schedule_action)) = rollout_schedule_action
                && reserve_postgres_rollout_action(
                    transaction,
                    &service,
                    &rollout_action,
                    controller_epoch,
                )?
            {
                apply_schedule_action(transaction, &schedule_action, holder)?;
                completed_actions = completed_actions.saturating_add(1);
            }
            for action in &ordinary_plan.actions {
                apply_schedule_action(transaction, action, holder)?;
            }
            Ok(ReconcileResult {
                applied_actions: completed_actions.saturating_add(ordinary_plan.actions.len()),
                pending_replicas: ordinary_plan.pending.len().saturating_add(rollout_pending),
            })
        })
    }

    fn apply_migrations(&self) -> Result<(), StoreError> {
        let mut client = self.client()?;
        let mut transaction = client.transaction().map_err(map_database_error)?;
        transaction
            .query_one(
                "SELECT pg_advisory_xact_lock($1)",
                &[&MIGRATION_ADVISORY_LOCK_KEY],
            )
            .map_err(map_database_error)?;
        transaction
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT clock_timestamp())",
            )
            .map_err(map_database_error)?;
        let newest: i32 = transaction
            .query_one(
                "SELECT COALESCE(max(version), 0) FROM schema_migrations",
                &[],
            )
            .map_err(map_database_error)?
            .get(0);
        if usize::try_from(newest).map_or(true, |version| version > POSTGRES_MIGRATIONS.len()) {
            return Err(StoreError::UnsupportedSchema);
        }
        for migration in POSTGRES_MIGRATIONS {
            let applied = transaction
                .query_opt(
                    "SELECT version FROM schema_migrations WHERE version = $1",
                    &[&i32::try_from(migration.version).map_err(|_| StoreError::Exhausted)?],
                )
                .map_err(map_database_error)?
                .is_some();
            if !applied {
                transaction
                    .batch_execute(migration.up)
                    .map_err(map_database_error)?;
                transaction
                    .execute(
                        "INSERT INTO schema_migrations(version) VALUES ($1)",
                        &[&i32::try_from(migration.version).map_err(|_| StoreError::Exhausted)?],
                    )
                    .map_err(map_database_error)?;
            }
        }
        transaction.commit().map_err(map_database_error)
    }

    fn client(&self) -> Result<std::sync::MutexGuard<'_, Client>, StoreError> {
        let index = self.next_client.fetch_add(1, Ordering::Relaxed) % self.clients.len();
        let mut client = self.clients[index]
            .try_lock()
            .map_err(|_| StoreError::Unavailable)?;
        if client.is_closed() {
            self.reconnect_client(&mut client)?;
        }
        if !self.cluster_incarnation.is_empty() {
            let current: String = match query_cluster_incarnation(&mut client) {
                Ok(current) => current,
                Err(error) if is_transport_error(&error) => {
                    trace_database_failure("client_preflight", &error);
                    self.reconnect_client(&mut client)?;
                    query_cluster_incarnation(&mut client).map_err(|retry_error| {
                        trace_database_failure("client_preflight_retry", &retry_error);
                        map_database_error(retry_error)
                    })?
                }
                Err(error) => {
                    trace_database_failure("client_preflight", &error);
                    return Err(map_database_error(error));
                }
            }
            .ok_or(StoreError::CorruptSnapshot)?
            .get(0);
            if current != self.cluster_incarnation {
                return Err(StoreError::Fenced);
            }
        }
        Ok(client)
    }

    fn load_cluster_incarnation(&self) -> Result<String, StoreError> {
        let mut client = self.client()?;
        let incarnation: String = client
            .query_opt(
                "SELECT incarnation FROM cluster_state WHERE singleton=true",
                &[],
            )
            .map_err(map_database_error)?
            .ok_or(StoreError::CorruptSnapshot)?
            .get(0);
        if !valid_simple(&incarnation) {
            return Err(StoreError::CorruptSnapshot);
        }
        Ok(incarnation)
    }

    fn reconnect_client(&self, client: &mut Client) -> Result<(), StoreError> {
        for attempt in 0..self.connection.reconnect_attempts {
            match connect_postgres_client(&self.connection) {
                Ok(mut replacement) => {
                    configure_statement_timeout(&mut replacement, self.bounds.query_timeout_ms)?;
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
        Err(StoreError::Unavailable)
    }

    fn serializable<T>(
        &self,
        mut operation: impl for<'a> FnMut(&mut Transaction<'a>) -> Result<T, PostgresOperationError>,
    ) -> Result<T, StoreError> {
        let mut transaction_attempts = 0_u8;
        let mut reconnect_attempts = 0_u8;
        loop {
            let mut client = self.client()?;
            let expected_incarnation = self.cluster_incarnation.clone();
            let mut fenced_operation = |transaction: &mut Transaction<'_>| {
                if postgres_cluster_incarnation(transaction)? != expected_incarnation {
                    return Err(StoreError::Fenced.into());
                }
                operation(transaction)
            };
            match run_postgres_transaction(&mut client, &mut fenced_operation) {
                PostgresTransactionAttempt::StartFailed(error) => {
                    trace_database_failure("transaction_start", &error);
                    if reconnect_attempts >= self.connection.reconnect_attempts {
                        return Err(map_database_error(error));
                    }
                    reconnect_attempts = reconnect_attempts.saturating_add(1);
                    self.reconnect_client(&mut client)?;
                }
                PostgresTransactionAttempt::Committed(value) => return Ok(value),
                PostgresTransactionAttempt::Store(error) => return Err(error),
                PostgresTransactionAttempt::Database(error)
                    if is_retryable(&error)
                        && transaction_attempts < self.bounds.transaction_retries =>
                {
                    transaction_attempts = transaction_attempts.saturating_add(1);
                }
                PostgresTransactionAttempt::Database(error) => {
                    trace_database_failure("transaction_operation", &error);
                    return Err(map_database_error(error));
                }
                PostgresTransactionAttempt::OperationTransport(error) => {
                    trace_database_failure("transaction_operation", &error);
                    if reconnect_attempts >= self.connection.reconnect_attempts {
                        return Err(map_database_error(error));
                    }
                    reconnect_attempts = reconnect_attempts.saturating_add(1);
                    self.reconnect_client(&mut client)?;
                }
                PostgresTransactionAttempt::CommitFailed(error) => {
                    trace_database_failure("transaction_commit", &error);
                    return Err(map_database_error(error));
                }
            }
        }
    }
}

fn query_cluster_incarnation(
    client: &mut Client,
) -> Result<Option<postgres::Row>, postgres::Error> {
    client.query_opt(
        "SELECT incarnation FROM cluster_state WHERE singleton=true",
        &[],
    )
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

enum PostgresTransactionAttempt<T> {
    Committed(T),
    Store(StoreError),
    Database(postgres::Error),
    OperationTransport(postgres::Error),
    CommitFailed(postgres::Error),
    StartFailed(postgres::Error),
}

fn run_postgres_transaction<T>(
    client: &mut Client,
    operation: &mut impl for<'a> FnMut(&mut Transaction<'a>) -> Result<T, PostgresOperationError>,
) -> PostgresTransactionAttempt<T> {
    let mut transaction = match client
        .build_transaction()
        .isolation_level(IsolationLevel::Serializable)
        .start()
    {
        Ok(transaction) => transaction,
        Err(error) => return PostgresTransactionAttempt::StartFailed(error),
    };
    match operation(&mut transaction) {
        Ok(value) => match transaction.commit() {
            Ok(()) => PostgresTransactionAttempt::Committed(value),
            Err(error) => PostgresTransactionAttempt::CommitFailed(error),
        },
        Err(PostgresOperationError::Store(error)) => PostgresTransactionAttempt::Store(error),
        Err(PostgresOperationError::Database(error)) if is_transport_error(&error) => {
            PostgresTransactionAttempt::OperationTransport(error)
        }
        Err(PostgresOperationError::Database(error)) => PostgresTransactionAttempt::Database(error),
    }
}

fn connect_postgres_client(settings: &PostgresConnectionSettings) -> Result<Client, StoreError> {
    match &settings.transport {
        PostgresTransport::Plaintext => settings.config.connect(NoTls).map_err(map_database_error),
        PostgresTransport::VerifiedTls(connector) => settings
            .config
            .connect(MakeTlsConnector::new(connector.clone()))
            .map_err(map_database_error),
    }
}

fn configure_statement_timeout(client: &mut Client, timeout_ms: u64) -> Result<(), StoreError> {
    client
        .batch_execute(&format!("SET statement_timeout = {timeout_ms}"))
        .map_err(map_database_error)
}

fn apply_control_command(
    transaction: &mut Transaction<'_>,
    command: &DurableControlCommand,
    actor: &str,
    controller_epoch: i64,
    command_version: i64,
) -> Result<(&'static str, serde_json::Value), PostgresOperationError> {
    match command {
        DurableControlCommand::Rollout { service, revision }
        | DurableControlCommand::Rollback { service, revision } => {
            if !valid_simple(service) || !valid_simple(revision) {
                return Err(StoreError::InvalidInput.into());
            }
            let row = transaction.query_opt(
                "SELECT body,resource_version FROM control_resources WHERE resource_id=$1 AND resource_kind='service' FOR UPDATE",
                &[&service],
            )?.ok_or(StoreError::NotFound)?;
            let mut resource: Service =
                serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
            resource.spec.revision = RevisionId(revision.clone());
            resource
                .spec
                .validate()
                .map_err(|_| StoreError::InvalidInput)?;
            resource.metadata.generation = resource
                .metadata
                .generation
                .checked_add(1)
                .ok_or(StoreError::Exhausted)?;
            let version: i64 = transaction
                .query_one("SELECT nextval('resource_version_seq')", &[])?
                .get(0);
            resource.metadata.resource_version =
                ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?);
            let body = serde_json::to_value(&resource).map_err(|_| StoreError::InvalidInput)?;
            transaction.execute(
                "UPDATE control_resources SET resource_version=$2,body=$3 WHERE resource_id=$1",
                &[&service, &version, &body],
            )?;
            let action = if matches!(command, DurableControlCommand::Rollout { .. }) {
                "service.rollout.requested"
            } else {
                "service.rollback.requested"
            };
            write_postgres_event(
                transaction,
                &resource.metadata.id,
                resource.metadata.resource_version,
                action,
                actor,
                &body,
            )?;
            Ok((
                "succeeded",
                serde_json::json!({"resource_id": service, "resource_version": resource.metadata.resource_version.0, "generation": resource.metadata.generation}),
            ))
        }
        DurableControlCommand::Migrate {
            check_only: true, ..
        } => Ok((
            "succeeded",
            serde_json::json!({"migration_count": POSTGRES_MIGRATIONS.len(), "mode": "startup_managed"}),
        )),
        DurableControlCommand::Migrate {
            check_only: false, ..
        } => Ok((
            "succeeded",
            serde_json::json!({"migration_count": POSTGRES_MIGRATIONS.len(), "mode": "already_applied_at_startup"}),
        )),
        DurableControlCommand::Drain { node, force } => {
            if !valid_simple(node) {
                return Err(StoreError::InvalidInput.into());
            }
            if transaction.execute(
                "UPDATE node_sessions SET state='draining' WHERE node_id=$1 AND state<>'deleted'",
                &[&node],
            )? != 1
            {
                return Err(StoreError::NotFound.into());
            }
            transaction.execute(
                "INSERT INTO node_drain_intents(node_id,force,controller_epoch) VALUES($1,$2,$3) ON CONFLICT(node_id) DO UPDATE SET force=EXCLUDED.force,controller_epoch=EXCLUDED.controller_epoch,requested_at=clock_timestamp()",
                &[&node, force, &controller_epoch],
            )?;
            let version: i64 = transaction
                .query_one("SELECT nextval('resource_version_seq')", &[])?
                .get(0);
            write_postgres_event(
                transaction,
                &ResourceId(node.clone()),
                ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?),
                "endpoint.node.draining",
                actor,
                &serde_json::json!({"force": force}),
            )?;
            Ok((
                "succeeded",
                serde_json::json!({"node": node, "draining": true, "force": force}),
            ))
        }
        DurableControlCommand::DrainAll { timeout_seconds } => {
            transaction.execute(
                "INSERT INTO node_drain_intents(node_id,force,controller_epoch) VALUES('*',false,$1) ON CONFLICT(node_id) DO UPDATE SET controller_epoch=EXCLUDED.controller_epoch,requested_at=clock_timestamp()",
                &[&controller_epoch],
            )?;
            Ok((
                "succeeded",
                serde_json::json!({"fleet_draining": true, "timeout_seconds": timeout_seconds}),
            ))
        }
        DurableControlCommand::Invoke {
            function,
            payload_digest,
            asynchronous,
        } => {
            if !valid_simple(function) || !valid_sha256(payload_digest) {
                return Err(StoreError::InvalidInput.into());
            }
            transaction.execute(
                "INSERT INTO function_invocation_intents(resource_version,function_id,payload_digest,asynchronous,state,controller_epoch) VALUES($1,$2,$3,$4,'pending',$5)",
                &[&command_version, function, payload_digest, asynchronous, &controller_epoch],
            )?;
            Ok((
                "accepted",
                serde_json::json!({"intent_resource_version": command_version, "function_id": function, "asynchronous": asynchronous, "state": "pending", "payload_transmitted": false}),
            ))
        }
        DurableControlCommand::DeadLetter { action, invocation } => {
            if !valid_simple(invocation) {
                return Err(StoreError::InvalidInput.into());
            }
            let action = match action {
                DurableDeadLetterAction::Inspect => "inspect",
                DurableDeadLetterAction::Replay => "replay",
            };
            transaction.execute(
                "INSERT INTO function_dead_letter_intents(resource_version,invocation_id,action,state,controller_epoch) VALUES($1,$2,$3,'pending',$4)",
                &[&command_version, invocation, &action, &controller_epoch],
            )?;
            Ok((
                "accepted",
                serde_json::json!({"intent_resource_version": command_version, "invocation_id": invocation, "action": action, "state": "pending"}),
            ))
        }
        DurableControlCommand::CapacityDemand {
            project_id,
            function_id,
            revision_id,
            ticket,
            wait_until_ms,
        } => {
            if !valid_simple(project_id)
                || !valid_simple(function_id)
                || !valid_simple(revision_id)
                || *ticket == 0
                || *wait_until_ms == 0
            {
                return Err(StoreError::InvalidInput.into());
            }
            let ticket = i64::try_from(*ticket).map_err(|_| StoreError::Exhausted)?;
            let wait_until_ms = i64::try_from(*wait_until_ms).map_err(|_| StoreError::Exhausted)?;
            transaction.execute(
                "INSERT INTO function_capacity_demands(resource_version,project_id,function_id,revision_id,ticket,wait_until_ms,state,controller_epoch) VALUES($1,$2,$3,$4,$5,$6,'pending',$7)",
                &[&command_version, project_id, function_id, revision_id, &ticket, &wait_until_ms, &controller_epoch],
            )?;
            Ok((
                "accepted",
                serde_json::json!({"intent_resource_version": command_version, "project_id": project_id, "function_id": function_id, "revision_id": revision_id, "ticket": ticket, "wait_until_ms": wait_until_ms, "state": "pending"}),
            ))
        }
        DurableControlCommand::Acceptance { name, parameters } => {
            validate_acceptance_intent(name, parameters)?;
            if name == "drain" {
                let node = parameters.get("node").ok_or(StoreError::InvalidInput)?;
                let force = parameters
                    .get("respect-disruption-budget")
                    .is_some_and(|value| value == "false");
                if transaction.execute(
                    "UPDATE node_sessions SET state='draining' WHERE node_id=$1 AND state<>'deleted'",
                    &[&node],
                )? != 1
                {
                    return Err(StoreError::NotFound.into());
                }
                transaction.execute(
                    "INSERT INTO node_drain_intents(node_id,force,controller_epoch) VALUES($1,$2,$3) ON CONFLICT(node_id) DO UPDATE SET force=EXCLUDED.force,controller_epoch=EXCLUDED.controller_epoch,requested_at=clock_timestamp()",
                    &[&node, &force, &controller_epoch],
                )?;
                let version: i64 = transaction
                    .query_one("SELECT nextval('resource_version_seq')", &[])?
                    .get(0);
                write_postgres_event(
                    transaction,
                    &ResourceId(node.clone()),
                    ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?),
                    "endpoint.node.draining",
                    actor,
                    &serde_json::json!({"force": force, "acceptance": true}),
                )?;
                return Ok((
                    "succeeded",
                    serde_json::json!({"node": node, "draining": true, "force": force}),
                ));
            }
            let parameters =
                serde_json::to_value(parameters).map_err(|_| StoreError::InvalidInput)?;
            transaction.execute(
                "INSERT INTO acceptance_intents(resource_version,name,parameters,state,controller_epoch) VALUES($1,$2,$3,'pending',$4)",
                &[&command_version, name, &parameters, &controller_epoch],
            )?;
            Ok((
                "accepted",
                serde_json::json!({
                    "intent_resource_version": command_version,
                    "name": name,
                    "state": "pending"
                }),
            ))
        }
    }
}

fn validate_acceptance_intent(
    name: &str,
    parameters: &BTreeMap<String, String>,
) -> Result<(), StoreError> {
    let exact = |keys: &[&str]| {
        parameters.len() == keys.len() && keys.iter().all(|key| parameters.contains_key(*key))
    };
    let boolean = |key: &str| {
        matches!(
            parameters.get(key).map(String::as_str),
            Some("true" | "false")
        )
    };
    let bounded_count = |key: &str| {
        parameters
            .get(key)
            .and_then(|value| value.parse::<u16>().ok())
            .is_some_and(|value| (1..=1_024).contains(&value))
    };
    let identity = |key: &str| {
        parameters
            .get(key)
            .is_some_and(|value| value.len() <= 128 && valid_simple(value))
    };
    let identity_list = |key: &str| {
        parameters.get(key).is_some_and(|value| {
            !value.is_empty()
                && value.len() <= 4_096
                && value.split(',').count() <= 1_024
                && value
                    .split(',')
                    .all(|item| item.len() <= 128 && valid_simple(item))
        })
    };
    let valid = match name {
        "bootstrap" => {
            exact(&[
                "controller-members",
                "node-members",
                "service-ids",
                "store-target",
            ]) && identity_list("controller-members")
                && identity_list("node-members")
                && identity_list("service-ids")
                && identity("store-target")
        }
        "rollout" => {
            exact(&[
                "service",
                "target-revision",
                "rollback-revision",
                "inject-readiness-failure",
                "expect-rollback",
            ]) && identity("service")
                && identity("target-revision")
                && identity("rollback-revision")
                && boolean("inject-readiness-failure")
                && boolean("expect-rollback")
        }
        "drain" => {
            exact(&["node", "respect-disruption-budget"])
                && parameters
                    .get("node")
                    .is_some_and(|node| valid_simple(node))
                && boolean("respect-disruption-budget")
        }
        "rotate-secret" => {
            exact(&[
                "service-ids",
                "from-secret",
                "to-secret",
                "replicas",
                "redact",
            ]) && identity_list("service-ids")
                && identity("from-secret")
                && identity("to-secret")
                && bounded_count("replicas")
                && boolean("redact")
        }
        "platform-upgrade-rollback" => {
            exact(&["current-version", "target-version", "ordered-nodes"])
                && identity("current-version")
                && identity("target-version")
                && identity_list("ordered-nodes")
        }
        "controller-upgrade-one-at-a-time" => {
            exact(&["current-version", "target-version", "ordered-controllers"])
                && identity("current-version")
                && identity("target-version")
                && identity_list("ordered-controllers")
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(StoreError::InvalidInput)
    }
}

fn reconcile_acceptance_intents(
    transaction: &mut Transaction<'_>,
    actor: &str,
    controller_epoch: i64,
) -> Result<usize, PostgresOperationError> {
    let rows = transaction.query(
        "SELECT resource_version,name,parameters,step FROM acceptance_intents WHERE state='pending' ORDER BY resource_version FOR UPDATE SKIP LOCKED LIMIT 100",
        &[],
    )?;
    let mut progressed = 0_usize;
    for row in rows {
        let intent_version: i64 = row.get(0);
        let name: String = row.get(1);
        let parameters: BTreeMap<String, String> =
            serde_json::from_value(row.get(2)).map_err(|_| StoreError::CorruptSnapshot)?;
        let step: String = row.get(3);
        let transition = match name.as_str() {
            "bootstrap" => reconcile_bootstrap(transaction, &parameters),
            "rollout" => reconcile_rollout(
                transaction,
                actor,
                u64::try_from(controller_epoch).map_err(|_| StoreError::CorruptSnapshot)?,
                &parameters,
                &step,
            ),
            "rotate-secret" => reconcile_secret_rotation(
                transaction,
                actor,
                u64::try_from(controller_epoch).map_err(|_| StoreError::CorruptSnapshot)?,
                &parameters,
                &step,
            ),
            "platform-upgrade-rollback" => {
                reconcile_platform_upgrade(transaction, &parameters, &step)
            }
            "controller-upgrade-one-at-a-time" => {
                reconcile_controller_upgrade(transaction, &parameters, &step)
            }
            "drain" => continue,
            _ => return Err(StoreError::CorruptSnapshot.into()),
        };
        let transition = match transition {
            Ok(transition) => transition,
            Err(PostgresOperationError::Store(
                error @ (StoreError::InvalidInput
                | StoreError::NotFound
                | StoreError::Conflict
                | StoreError::ImmutableField),
            )) => AcceptanceTransition::Failed(serde_json::json!({
                "code": "acceptance_target_rejected",
                "reason": format!("{error:?}"),
            })),
            Err(error) => return Err(error),
        };
        let (intent_state, command_state, next_step, status) = match transition {
            AcceptanceTransition::Pending { step, status } => {
                ("pending", "reconciling", step, status)
            }
            AcceptanceTransition::Completed(status) => {
                ("completed", "succeeded", "completed".into(), status)
            }
            AcceptanceTransition::Failed(status) => ("failed", "failed", "failed".into(), status),
        };
        validate_operation_result(&status)?;
        transaction.execute(
            "UPDATE acceptance_intents SET state=$2,step=$3,status=$4,controller_epoch=$5,completed_at=CASE WHEN $2='pending' THEN NULL ELSE clock_timestamp() END WHERE resource_version=$1",
            &[&intent_version, &intent_state, &next_step, &status, &controller_epoch],
        )?;
        transaction.execute(
            "UPDATE control_commands SET state=$2,result=$3,completed_at=CASE WHEN $2 IN ('accepted','reconciling') THEN NULL ELSE clock_timestamp() END,controller_epoch=$4 WHERE resource_version=$1 AND state IN ('accepted','reconciling')",
            &[&intent_version, &command_state, &status, &controller_epoch],
        )?;
        progressed = progressed.checked_add(1).ok_or(StoreError::Exhausted)?;
    }
    Ok(progressed)
}

fn reconcile_function_capacity_demands(
    transaction: &mut Transaction<'_>,
    now_ms: u64,
    controller_epoch: i64,
    actor: &str,
) -> Result<usize, PostgresOperationError> {
    let epoch = u64::try_from(controller_epoch).map_err(|_| StoreError::CorruptSnapshot)?;
    let rows = transaction.query(
        "SELECT resource_version,project_id,function_id,revision_id,ticket,wait_until_ms FROM function_capacity_demands WHERE state='pending' ORDER BY resource_version FOR UPDATE SKIP LOCKED LIMIT 100",
        &[],
    )?;
    if rows.is_empty() {
        return Ok(0);
    }
    let mut pending = Vec::with_capacity(rows.len());
    for row in rows {
        pending.push(FunctionCapacityDemand {
            resource_version: u64::try_from(row.get::<_, i64>(0))
                .map_err(|_| StoreError::CorruptSnapshot)?,
            project_id: row.get(1),
            function_id: row.get(2),
            revision_id: row.get(3),
            ticket: u64::try_from(row.get::<_, i64>(4)).map_err(|_| StoreError::CorruptSnapshot)?,
            wait_until_ms: u64::try_from(row.get::<_, i64>(5))
                .map_err(|_| StoreError::CorruptSnapshot)?,
        });
    }

    let mut catalog = BTreeMap::new();
    let mut service_targets = BTreeMap::new();
    let keys = pending
        .iter()
        .map(|demand| (demand.function_id.clone(), demand.revision_id.clone()))
        .collect::<BTreeSet<_>>();
    for (function_id, revision_id) in keys {
        let row = transaction.query_opt(
            "SELECT f.project_id,f.body,r.project_id,r.body,d.desired_instances,EXISTS(SELECT 1 FROM control_resources p WHERE p.resource_id=f.project_id AND p.resource_kind='project') FROM control_resources f JOIN control_resources r ON r.resource_id=$2 AND r.resource_kind='function_revision' LEFT JOIN function_desired_capacity d ON d.function_id=f.resource_id AND d.revision_id=$2 WHERE f.resource_id=$1 AND f.resource_kind='function'",
            &[&function_id, &revision_id],
        )?;
        let Some(row) = row else {
            continue;
        };
        let project_id: String = row.get(0);
        let Ok(function) = serde_json::from_value::<Function>(row.get(1)) else {
            continue;
        };
        let revision_project: String = row.get(2);
        let Ok(revision) = serde_json::from_value::<FunctionRevision>(row.get(3)) else {
            continue;
        };
        let persisted_desired: Option<i32> = row.get(4);
        let project_exists: bool = row.get(5);
        if !project_exists
            || revision_project != project_id
            || function.metadata.id.0 != function_id
            || function.spec.project_id.0 != project_id
            || function.spec.revision_id.0 != revision_id
            || function.spec.validate().is_err()
            || revision.metadata.id.0 != revision_id
            || revision.function_id.0 != function_id
            || revision.validate().is_err()
        {
            continue;
        }
        let Some(target) = validated_function_service_target(
            transaction,
            &project_id,
            &function_id,
            &revision.handler,
        )?
        else {
            continue;
        };
        let desired_instances = persisted_desired
            .and_then(|value| u32::try_from(value).ok())
            .unwrap_or(function.status.desired_instances);
        catalog.insert(
            (function_id.clone(), revision_id.clone()),
            FunctionCapacityCatalog {
                project_id,
                function_id: function_id.clone(),
                revision_id: revision_id.clone(),
                min_instances: function.spec.min_instances,
                max_instances: function.spec.max_instances,
                max_concurrency_per_instance: function.spec.max_concurrency_per_instance,
                desired_instances,
            },
        );
        service_targets.insert((function_id, revision_id), target);
    }

    let decisions = FunctionCapacityReconciler::new(MAX_CAPACITY_DEMAND_BATCH)
        .map_err(|_| StoreError::InvalidInput)?
        .plan(now_ms, epoch, &pending, &catalog)
        .map_err(|_| StoreError::Fenced)?;
    let by_version = pending
        .iter()
        .map(|demand| (demand.resource_version, demand))
        .collect::<BTreeMap<_, _>>();
    let mut persisted = BTreeSet::new();
    for decision in &decisions {
        let demand = by_version
            .get(&decision.resource_version)
            .ok_or(StoreError::CorruptSnapshot)?;
        if let Some(desired) = decision.desired_instances {
            let key = (demand.function_id.as_str(), demand.revision_id.as_str());
            if persisted.insert(key) {
                let desired = i32::try_from(desired).map_err(|_| StoreError::Exhausted)?;
                let source =
                    i64::try_from(decision.resource_version).map_err(|_| StoreError::Exhausted)?;
                let changed = transaction.execute(
                    "INSERT INTO function_desired_capacity(function_id,project_id,revision_id,desired_instances,controller_epoch,source_resource_version) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(function_id) DO UPDATE SET project_id=EXCLUDED.project_id,revision_id=EXCLUDED.revision_id,desired_instances=EXCLUDED.desired_instances,controller_epoch=EXCLUDED.controller_epoch,source_resource_version=EXCLUDED.source_resource_version,updated_at=clock_timestamp() WHERE function_desired_capacity.controller_epoch<=EXCLUDED.controller_epoch",
                    &[&demand.function_id, &demand.project_id, &demand.revision_id, &desired, &controller_epoch, &source],
                )?;
                if changed != 1 {
                    return Err(StoreError::Fenced.into());
                }
                let target = service_targets
                    .get(&(demand.function_id.clone(), demand.revision_id.clone()))
                    .ok_or(StoreError::CorruptSnapshot)?;
                persist_function_service_capacity(
                    transaction,
                    &demand.function_id,
                    target,
                    u32::try_from(desired).map_err(|_| StoreError::Exhausted)?,
                    actor,
                )?;
            }
        }
        let intent_version =
            i64::try_from(decision.resource_version).map_err(|_| StoreError::Exhausted)?;
        let (intent_state, command_state, code) = match decision.terminal {
            CapacityDemandTerminal::Completed => ("completed", "succeeded", "capacity_desired"),
            CapacityDemandTerminal::Expired => ("failed", "failed", "capacity_demand_expired"),
            CapacityDemandTerminal::InvalidCatalog => {
                ("failed", "failed", "capacity_catalog_rejected")
            }
        };
        let result = serde_json::json!({
            "code": code,
            "function_id": demand.function_id,
            "revision_id": demand.revision_id,
            "ticket": demand.ticket,
            "desired_instances": decision.desired_instances,
        });
        validate_operation_result(&result)?;
        transaction.execute(
            "UPDATE function_capacity_demands SET state=$2,controller_epoch=$3,completed_at=clock_timestamp() WHERE resource_version=$1 AND state='pending'",
            &[&intent_version, &intent_state, &controller_epoch],
        )?;
        transaction.execute(
            "UPDATE control_commands SET state=$2,result=$3,controller_epoch=$4,completed_at=clock_timestamp() WHERE resource_version=$1 AND state IN ('accepted','reconciling')",
            &[&intent_version, &command_state, &result, &controller_epoch],
        )?;
    }
    Ok(decisions.len())
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FunctionServiceTarget {
    service_id: String,
    revision_id: String,
}

fn function_service_target(handler: &str) -> Option<FunctionServiceTarget> {
    let target = handler.strip_prefix("service:")?;
    let (service_id, revision_id) = target.split_once('@')?;
    if !valid_simple(service_id) || !valid_simple(revision_id) || revision_id.contains('@') {
        return None;
    }
    Some(FunctionServiceTarget {
        service_id: service_id.to_owned(),
        revision_id: revision_id.to_owned(),
    })
}

fn validated_function_service_target(
    transaction: &mut Transaction<'_>,
    project_id: &str,
    function_id: &str,
    handler: &str,
) -> Result<Option<FunctionServiceTarget>, PostgresOperationError> {
    let Some(target) = function_service_target(handler) else {
        return Ok(None);
    };
    let Some(row) = transaction.query_opt(
        "SELECT s.body,r.body FROM control_resources s JOIN control_resources r ON r.resource_id=$3 AND r.resource_kind='revision' AND r.project_id=$2 WHERE s.resource_id=$1 AND s.resource_kind='service' AND s.project_id=$2",
        &[&target.service_id, &project_id, &target.revision_id],
    )? else {
        return Ok(None);
    };
    let service: Service =
        serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
    let revision: Revision =
        serde_json::from_value(row.get(1)).map_err(|_| StoreError::CorruptSnapshot)?;
    if service.metadata.id.0 != target.service_id
        || service.spec.project.0 != project_id
        || service.spec.revision.0 != target.revision_id
        || service.spec.validate().is_err()
        || revision.metadata.id.0 != target.revision_id
        || revision.service_id.0 != target.service_id
    {
        return Ok(None);
    }
    let active_functions = transaction.query(
        "SELECT f.resource_id,fr.body FROM control_resources f JOIN control_resources fr ON fr.resource_id=f.body->'spec'->>'revision_id' AND fr.resource_kind='function_revision' WHERE f.resource_kind='function' AND f.project_id=$1",
        &[&project_id],
    )?;
    for row in active_functions {
        let other_function: String = row.get(0);
        if other_function == function_id {
            continue;
        }
        let other_revision: FunctionRevision =
            serde_json::from_value(row.get(1)).map_err(|_| StoreError::CorruptSnapshot)?;
        if function_service_target(&other_revision.handler)
            .is_some_and(|other| other.service_id == target.service_id)
        {
            return Ok(None);
        }
    }
    Ok(Some(target))
}

fn persist_function_service_capacity(
    transaction: &mut Transaction<'_>,
    function_id: &str,
    target: &FunctionServiceTarget,
    desired_instances: u32,
    actor: &str,
) -> Result<(), PostgresOperationError> {
    let row = transaction
        .query_opt(
            "SELECT body FROM control_resources WHERE resource_id=$1 AND resource_kind='service' FOR UPDATE",
            &[&target.service_id],
        )?
        .ok_or(StoreError::NotFound)?;
    let mut service: Service =
        serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
    if service.spec.revision.0 != target.revision_id {
        return Err(StoreError::Conflict.into());
    }
    if service.spec.replicas != desired_instances {
        service.spec.replicas = desired_instances;
        service
            .spec
            .validate()
            .map_err(|_| StoreError::InvalidInput)?;
        enforce_postgres_service_quota(transaction, &service, Some(&service.metadata.id))?;
        service.metadata.generation = service
            .metadata
            .generation
            .checked_add(1)
            .ok_or(StoreError::Exhausted)?;
        let version: i64 = transaction
            .query_one("SELECT nextval('resource_version_seq')", &[])?
            .get(0);
        service.metadata.resource_version =
            ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?);
        let body = serde_json::to_value(&service).map_err(|_| StoreError::InvalidInput)?;
        transaction.execute(
            "UPDATE control_resources SET resource_version=$2,body=$3 WHERE resource_id=$1 AND resource_kind='service'",
            &[&target.service_id, &version, &body],
        )?;
        write_postgres_event(
            transaction,
            &service.metadata.id,
            service.metadata.resource_version,
            "function.capacity.scaled",
            actor,
            &body,
        )?;
    }

    let row = transaction
        .query_opt(
            "SELECT body FROM control_resources WHERE resource_id=$1 AND resource_kind='function' FOR UPDATE",
            &[&function_id],
        )?
        .ok_or(StoreError::NotFound)?;
    let mut function: Function =
        serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
    if function.status.desired_instances == desired_instances
        && function.status.observed_generation == function.metadata.generation
    {
        return Ok(());
    }
    function.status.desired_instances = desired_instances;
    function.status.observed_generation = function.metadata.generation;
    function.status.condition = Some(if desired_instances == 0 {
        "scaled_to_zero".into()
    } else {
        "capacity_requested".into()
    });
    let version: i64 = transaction
        .query_one("SELECT nextval('resource_version_seq')", &[])?
        .get(0);
    function.metadata.resource_version =
        ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?);
    let body = serde_json::to_value(&function).map_err(|_| StoreError::InvalidInput)?;
    transaction.execute(
        "UPDATE control_resources SET resource_version=$2,body=$3 WHERE resource_id=$1 AND resource_kind='function'",
        &[&function_id, &version, &body],
    )?;
    write_postgres_event(
        transaction,
        &function.metadata.id,
        function.metadata.resource_version,
        "function.status.updated",
        actor,
        &body,
    )
}

fn reconcile_idle_function_capacity(
    transaction: &mut Transaction<'_>,
    now_ms: u64,
    controller_epoch: i64,
    actor: &str,
) -> Result<usize, PostgresOperationError> {
    let invocation_table_exists: bool = transaction
        .query_one(
            "SELECT to_regclass('function_invocations') IS NOT NULL",
            &[],
        )?
        .get(0);
    let rows = transaction.query(
        "SELECT d.function_id,d.project_id,d.revision_id,d.desired_instances,f.body,r.body,floor(extract(epoch FROM d.updated_at)*1000)::bigint FROM function_desired_capacity d JOIN control_resources f ON f.resource_id=d.function_id AND f.resource_kind='function' JOIN control_resources r ON r.resource_id=d.revision_id AND r.resource_kind='function_revision' WHERE d.desired_instances>0 ORDER BY d.updated_at,d.function_id FOR UPDATE OF d SKIP LOCKED LIMIT 100",
        &[],
    )?;
    let mut scaled = 0_usize;
    for row in rows {
        let function_id: String = row.get(0);
        let project_id: String = row.get(1);
        let revision_id: String = row.get(2);
        let desired =
            u32::try_from(row.get::<_, i32>(3)).map_err(|_| StoreError::CorruptSnapshot)?;
        let function: Function =
            serde_json::from_value(row.get(4)).map_err(|_| StoreError::CorruptSnapshot)?;
        let revision: FunctionRevision =
            serde_json::from_value(row.get(5)).map_err(|_| StoreError::CorruptSnapshot)?;
        let updated_at_ms =
            u64::try_from(row.get::<_, i64>(6)).map_err(|_| StoreError::CorruptSnapshot)?;
        if function.metadata.id.0 != function_id
            || function.spec.project_id.0 != project_id
            || function.spec.revision_id.0 != revision_id
            || revision.metadata.id.0 != revision_id
            || revision.function_id.0 != function_id
            || function.spec.validate().is_err()
            || revision.validate().is_err()
            || !idle_function_capacity_due(
                now_ms,
                updated_at_ms,
                desired,
                function.spec.min_instances,
                function.spec.idle_hysteresis_ms,
                revision.timeout_ms,
            )
        {
            continue;
        }
        let pending: bool = transaction
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM function_capacity_demands WHERE function_id=$1 AND revision_id=$2 AND state='pending')",
                &[&function_id, &revision_id],
            )?
            .get(0);
        if pending {
            continue;
        }
        if invocation_table_exists {
            let active: bool = transaction
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM function_invocations WHERE function_id=$1 AND revision_id=$2 AND state IN ('queued','leased'))",
                    &[&function_id, &revision_id],
                )?
                .get(0);
            if active {
                transaction.execute(
                    "UPDATE function_desired_capacity SET updated_at=clock_timestamp(),controller_epoch=$2 WHERE function_id=$1 AND controller_epoch<=$2",
                    &[&function_id, &controller_epoch],
                )?;
                continue;
            }
        }
        let Some(target) = validated_function_service_target(
            transaction,
            &project_id,
            &function_id,
            &revision.handler,
        )?
        else {
            continue;
        };
        let minimum =
            i32::try_from(function.spec.min_instances).map_err(|_| StoreError::Exhausted)?;
        let changed = transaction.execute(
            "UPDATE function_desired_capacity SET desired_instances=$2,controller_epoch=$3,updated_at=clock_timestamp() WHERE function_id=$1 AND controller_epoch<=$3",
            &[&function_id, &minimum, &controller_epoch],
        )?;
        if changed != 1 {
            return Err(StoreError::Fenced.into());
        }
        persist_function_service_capacity(
            transaction,
            &function_id,
            &target,
            function.spec.min_instances,
            actor,
        )?;
        scaled = scaled.checked_add(1).ok_or(StoreError::Exhausted)?;
    }
    Ok(scaled)
}

fn idle_function_capacity_due(
    now_ms: u64,
    updated_at_ms: u64,
    desired_instances: u32,
    minimum_instances: u32,
    idle_hysteresis_ms: u64,
    execution_timeout_ms: u64,
) -> bool {
    desired_instances > minimum_instances
        && now_ms.saturating_sub(updated_at_ms) >= idle_hysteresis_ms.max(execution_timeout_ms)
}

enum AcceptanceTransition {
    Pending {
        step: String,
        status: serde_json::Value,
    },
    Completed(serde_json::Value),
    Failed(serde_json::Value),
}

fn reconcile_bootstrap(
    transaction: &mut Transaction<'_>,
    parameters: &BTreeMap<String, String>,
) -> Result<AcceptanceTransition, PostgresOperationError> {
    let store_target = required_parameter(parameters, "store-target")?;
    let database: String = transaction
        .query_one("SELECT current_database()", &[])?
        .get(0);
    let missing_nodes = missing_ids(
        transaction,
        "SELECT node_id FROM node_sessions WHERE node_id=ANY($1) AND state<>'deleted'",
        required_parameter(parameters, "node-members")?,
    )?;
    let missing_services = missing_ids(
        transaction,
        "SELECT resource_id FROM control_resources WHERE resource_id=ANY($1) AND resource_kind='service'",
        required_parameter(parameters, "service-ids")?,
    )?;
    let missing_controllers = missing_ids(
        transaction,
        "SELECT controller_id FROM controller_members WHERE controller_id=ANY($1) AND last_seen_at>clock_timestamp()-interval '30 seconds'",
        required_parameter(parameters, "controller-members")?,
    )?;
    if database == store_target
        && missing_nodes.is_empty()
        && missing_services.is_empty()
        && missing_controllers.is_empty()
    {
        Ok(AcceptanceTransition::Completed(serde_json::json!({
            "code": "topology_observed",
            "store_target": store_target,
        })))
    } else {
        Ok(AcceptanceTransition::Pending {
            step: "awaiting_topology".into(),
            status: serde_json::json!({
                "code": "awaiting_topology",
                "store_matches": database == store_target,
                "missing_nodes": missing_nodes,
                "missing_services": missing_services,
                "missing_controllers": missing_controllers,
            }),
        })
    }
}

fn reconcile_rollout(
    transaction: &mut Transaction<'_>,
    actor: &str,
    controller_epoch: u64,
    parameters: &BTreeMap<String, String>,
    step: &str,
) -> Result<AcceptanceTransition, PostgresOperationError> {
    let service = required_parameter(parameters, "service")?;
    let target = required_parameter(parameters, "target-revision")?;
    let rollback = required_parameter(parameters, "rollback-revision")?;
    match step {
        "requested" => {
            mutate_service_revision(
                transaction,
                service,
                target,
                actor,
                "service.rollout.requested",
            )?;
            Ok(AcceptanceTransition::Pending {
                step: "awaiting_target".into(),
                status: serde_json::json!({"code":"awaiting_target","revision":target}),
            })
        }
        "awaiting_target" => {
            let (ready, failed) = service_revision_observation(transaction, service, target)?;
            let expect_rollback = required_parameter(parameters, "expect-rollback")? == "true";
            if failed && expect_rollback {
                mutate_service_revision(
                    transaction,
                    service,
                    rollback,
                    actor,
                    "service.rollback.requested",
                )?;
                fence_service_placements(transaction, service, controller_epoch, actor)?;
                Ok(AcceptanceTransition::Pending {
                    step: "awaiting_rollback".into(),
                    status: serde_json::json!({"code":"rollback_requested","revision":rollback}),
                })
            } else if ready && !expect_rollback {
                Ok(AcceptanceTransition::Completed(
                    serde_json::json!({"code":"rollout_observed","revision":target}),
                ))
            } else {
                Ok(AcceptanceTransition::Pending {
                    step: "awaiting_target".into(),
                    status: serde_json::json!({"code":"awaiting_target","ready":ready,"failed":failed}),
                })
            }
        }
        "awaiting_rollback" => {
            let (ready, _) = service_revision_observation(transaction, service, rollback)?;
            if ready {
                Ok(AcceptanceTransition::Completed(
                    serde_json::json!({"code":"rollback_observed","revision":rollback}),
                ))
            } else {
                Ok(AcceptanceTransition::Pending {
                    step: "awaiting_rollback".into(),
                    status: serde_json::json!({"code":"awaiting_rollback","revision":rollback}),
                })
            }
        }
        _ => Ok(AcceptanceTransition::Failed(
            serde_json::json!({"code":"invalid_rollout_step"}),
        )),
    }
}

fn reconcile_secret_rotation(
    transaction: &mut Transaction<'_>,
    actor: &str,
    controller_epoch: u64,
    parameters: &BTreeMap<String, String>,
    step: &str,
) -> Result<AcceptanceTransition, PostgresOperationError> {
    let services = split_ids(required_parameter(parameters, "service-ids")?);
    let from = required_parameter(parameters, "from-secret")?;
    let to = required_parameter(parameters, "to-secret")?;
    if step == "requested" {
        for service_id in &services {
            mutate_service_secret(transaction, service_id, from, to, actor)?;
            fence_service_placements(transaction, service_id, controller_epoch, actor)?;
        }
        return Ok(AcceptanceTransition::Pending {
            step: "awaiting_rotation".into(),
            status: serde_json::json!({"code":"awaiting_rotation","service_ids":services}),
        });
    }
    if step != "awaiting_rotation" {
        return Ok(AcceptanceTransition::Failed(
            serde_json::json!({"code":"invalid_rotation_step"}),
        ));
    }
    let mut ready_replicas = 0_u64;
    let mut desired_replicas = 0_u64;
    for service_id in &services {
        let row = transaction
            .query_opt(
                "SELECT body FROM control_resources WHERE resource_id=$1 AND resource_kind='service'",
                &[service_id],
            )?
            .ok_or(StoreError::NotFound)?;
        let service: Service =
            serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
        if service.spec.secret_refs.iter().any(|value| value == from)
            || !service.spec.secret_refs.iter().any(|value| value == to)
        {
            return Ok(AcceptanceTransition::Failed(
                serde_json::json!({"code":"secret_reference_diverged","service":service_id}),
            ));
        }
        desired_replicas = desired_replicas
            .checked_add(u64::from(service.spec.replicas))
            .ok_or(StoreError::Exhausted)?;
        let ready: i64 = transaction
            .query_one(
                "SELECT count(*) FROM placements p JOIN placement_reports r ON r.placement_id=p.placement_id WHERE p.service_id=$1 AND r.state='ready' AND r.placement_generation=(p.body->>'placement_generation')::bigint AND r.session_epoch=(p.body->>'node_session_epoch')::bigint",
                &[service_id],
            )?
            .get(0);
        ready_replicas = ready_replicas
            .checked_add(u64::try_from(ready).map_err(|_| StoreError::CorruptSnapshot)?)
            .ok_or(StoreError::Exhausted)?;
    }
    let expected = required_parameter(parameters, "replicas")?
        .parse::<u64>()
        .map_err(|_| StoreError::CorruptSnapshot)?;
    if desired_replicas != expected {
        return Ok(AcceptanceTransition::Failed(serde_json::json!({
            "code":"replica_scope_mismatch",
            "declared":expected,
            "desired":desired_replicas,
        })));
    }
    if ready_replicas == desired_replicas {
        Ok(AcceptanceTransition::Completed(serde_json::json!({
            "code":"secret_rotation_observed",
            "ready_replicas":ready_replicas,
        })))
    } else {
        Ok(AcceptanceTransition::Pending {
            step: "awaiting_rotation".into(),
            status: serde_json::json!({"code":"awaiting_rotation","ready_replicas":ready_replicas,"desired_replicas":desired_replicas}),
        })
    }
}

fn reconcile_controller_upgrade(
    transaction: &mut Transaction<'_>,
    parameters: &BTreeMap<String, String>,
    step: &str,
) -> Result<AcceptanceTransition, PostgresOperationError> {
    let ordered = split_ids(required_parameter(parameters, "ordered-controllers")?);
    let current = required_parameter(parameters, "current-version")?;
    let target = required_parameter(parameters, "target-version")?;
    reconcile_ordered_versions(
        &ordered,
        current,
        target,
        step,
        "controller",
        |id| {
            Ok(transaction
                .query_opt(
                    "SELECT software_version FROM controller_members WHERE controller_id=$1 AND last_seen_at>clock_timestamp()-interval '30 seconds'",
                    &[&id],
                )?
                .map(|row| row.get(0)))
        },
        false,
    )
}

fn reconcile_platform_upgrade(
    transaction: &mut Transaction<'_>,
    parameters: &BTreeMap<String, String>,
    step: &str,
) -> Result<AcceptanceTransition, PostgresOperationError> {
    let ordered = split_ids(required_parameter(parameters, "ordered-nodes")?);
    let current = required_parameter(parameters, "current-version")?;
    let target = required_parameter(parameters, "target-version")?;
    reconcile_ordered_versions(
        &ordered,
        current,
        target,
        step,
        "node",
        |id| {
            Ok(transaction
                .query_opt(
                    "SELECT platform_version FROM node_sessions WHERE node_id=$1 AND state<>'deleted'",
                    &[&id],
                )?
                .and_then(|row| row.get(0)))
        },
        true,
    )
}

fn reconcile_ordered_versions<F>(
    ordered: &[String],
    current: &str,
    target: &str,
    step: &str,
    member_kind: &str,
    mut observed_version: F,
    rollback_after_success: bool,
) -> Result<AcceptanceTransition, PostgresOperationError>
where
    F: FnMut(&str) -> Result<Option<String>, PostgresOperationError>,
{
    if ordered.is_empty() {
        return Ok(AcceptanceTransition::Failed(
            serde_json::json!({"code":"empty_upgrade_order"}),
        ));
    }
    let (mode, index) = parse_ordered_step(step)?;
    if mode == OrderedUpgradeMode::Completed {
        return Ok(AcceptanceTransition::Completed(
            serde_json::json!({"code":"upgrade_observed","target_version":target}),
        ));
    }
    let index = index.min(ordered.len().saturating_sub(1));
    let mut versions = Vec::with_capacity(ordered.len());
    for member in ordered {
        versions.push(observed_version(member)?);
    }
    match mode {
        OrderedUpgradeMode::Upgrade => {
            for (prior, version) in versions.iter().enumerate().take(index) {
                if version.as_deref() != Some(target) {
                    return Ok(failed_upgrade_rollback(
                        ordered,
                        prior,
                        current,
                        member_kind,
                        "upgrade_order_violated",
                    ));
                }
            }
            for version in versions.iter().skip(index.saturating_add(1)) {
                if version.as_deref().is_some_and(|value| value != current) {
                    return Ok(failed_upgrade_rollback(
                        ordered,
                        index,
                        current,
                        member_kind,
                        "upgrade_order_violated",
                    ));
                }
            }
            match versions[index].as_deref() {
                Some(value) if value == target => {
                    if index + 1 < ordered.len() {
                        Ok(AcceptanceTransition::Pending {
                            step: format!("upgrade:{}", index + 1),
                            status: desired_version_status(
                                member_kind,
                                &ordered[index + 1],
                                target,
                                "awaiting_ordered_upgrade",
                            ),
                        })
                    } else if rollback_after_success {
                        Ok(AcceptanceTransition::Pending {
                            step: "rollback:0".into(),
                            status: desired_version_status(
                                member_kind,
                                &ordered[0],
                                current,
                                "awaiting_ordered_rollback",
                            ),
                        })
                    } else {
                        Ok(AcceptanceTransition::Completed(serde_json::json!({
                            "code":"ordered_upgrade_observed",
                            "target_version":target,
                        })))
                    }
                }
                Some(value) if value == current => Ok(AcceptanceTransition::Pending {
                    step: format!("upgrade:{index}"),
                    status: desired_version_status(
                        member_kind,
                        &ordered[index],
                        target,
                        "awaiting_ordered_upgrade",
                    ),
                }),
                Some(_) => Ok(failed_upgrade_rollback(
                    ordered,
                    index,
                    current,
                    member_kind,
                    "unexpected_observed_version",
                )),
                None => Ok(AcceptanceTransition::Pending {
                    step: format!("upgrade:{index}"),
                    status: desired_version_status(
                        member_kind,
                        &ordered[index],
                        target,
                        "awaiting_version_report",
                    ),
                }),
            }
        }
        OrderedUpgradeMode::Rollback | OrderedUpgradeMode::FailureRollback => {
            let maximum = if mode == OrderedUpgradeMode::FailureRollback {
                index
            } else {
                ordered.len().saturating_sub(1)
            };
            let pending =
                (0..=maximum).find(|position| versions[*position].as_deref() != Some(current));
            if let Some(position) = pending {
                Ok(AcceptanceTransition::Pending {
                    step: format!(
                        "{}:{maximum}",
                        if mode == OrderedUpgradeMode::FailureRollback {
                            "failure_rollback"
                        } else {
                            "rollback"
                        }
                    ),
                    status: desired_version_status(
                        member_kind,
                        &ordered[position],
                        current,
                        "awaiting_ordered_rollback",
                    ),
                })
            } else if mode == OrderedUpgradeMode::FailureRollback {
                Ok(AcceptanceTransition::Failed(serde_json::json!({
                    "code":"upgrade_failed_rollback_observed",
                    "restored_version":current,
                })))
            } else {
                Ok(AcceptanceTransition::Completed(serde_json::json!({
                    "code":"upgrade_and_rollback_observed",
                    "restored_version":current,
                })))
            }
        }
        OrderedUpgradeMode::Completed => unreachable!("handled above"),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OrderedUpgradeMode {
    Upgrade,
    Rollback,
    FailureRollback,
    Completed,
}

fn parse_ordered_step(step: &str) -> Result<(OrderedUpgradeMode, usize), StoreError> {
    if step == "requested" {
        return Ok((OrderedUpgradeMode::Upgrade, 0));
    }
    if step == "completed" {
        return Ok((OrderedUpgradeMode::Completed, 0));
    }
    let (kind, index) = step.split_once(':').ok_or(StoreError::CorruptSnapshot)?;
    let index = index.parse().map_err(|_| StoreError::CorruptSnapshot)?;
    let mode = match kind {
        "upgrade" => OrderedUpgradeMode::Upgrade,
        "rollback" => OrderedUpgradeMode::Rollback,
        "failure_rollback" => OrderedUpgradeMode::FailureRollback,
        _ => return Err(StoreError::CorruptSnapshot),
    };
    Ok((mode, index))
}

fn failed_upgrade_rollback(
    ordered: &[String],
    index: usize,
    current: &str,
    member_kind: &str,
    code: &str,
) -> AcceptanceTransition {
    AcceptanceTransition::Pending {
        step: format!("failure_rollback:{index}"),
        status: desired_version_status(member_kind, &ordered[0], current, code),
    }
}

fn desired_version_status(
    member_kind: &str,
    member: &str,
    version: &str,
    code: &str,
) -> serde_json::Value {
    serde_json::json!({
        "code": code,
        "desired_member_kind": member_kind,
        "desired_member": member,
        "desired_version": version,
    })
}

fn required_parameter<'a>(
    parameters: &'a BTreeMap<String, String>,
    key: &str,
) -> Result<&'a str, StoreError> {
    parameters
        .get(key)
        .map(String::as_str)
        .ok_or(StoreError::CorruptSnapshot)
}

fn split_ids(value: &str) -> Vec<String> {
    value.split(',').map(str::to_owned).collect()
}

fn missing_ids(
    transaction: &mut Transaction<'_>,
    query: &str,
    requested: &str,
) -> Result<Vec<String>, PostgresOperationError> {
    let requested = split_ids(requested);
    let observed = transaction
        .query(query, &[&requested])?
        .into_iter()
        .map(|row| row.get::<_, String>(0))
        .collect::<BTreeSet<_>>();
    Ok(requested
        .into_iter()
        .filter(|value| !observed.contains(value))
        .collect())
}

fn mutate_service_revision(
    transaction: &mut Transaction<'_>,
    service_id: &str,
    revision_id: &str,
    actor: &str,
    action: &str,
) -> Result<(), PostgresOperationError> {
    let revision = transaction
        .query_opt(
            "SELECT body FROM control_resources WHERE resource_id=$1 AND resource_kind='revision'",
            &[&revision_id],
        )?
        .ok_or(StoreError::NotFound)?;
    let revision: Revision =
        serde_json::from_value(revision.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
    if revision.service_id.0 != service_id {
        return Err(StoreError::Conflict.into());
    }
    let row = transaction
        .query_opt(
            "SELECT body FROM control_resources WHERE resource_id=$1 AND resource_kind='service' FOR UPDATE",
            &[&service_id],
        )?
        .ok_or(StoreError::NotFound)?;
    let mut service: Service =
        serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
    if service.spec.revision.0 == revision_id {
        return Ok(());
    }
    service.spec.revision = RevisionId(revision_id.to_owned());
    persist_acceptance_service(transaction, &mut service, actor, action)
}

fn mutate_service_secret(
    transaction: &mut Transaction<'_>,
    service_id: &str,
    from: &str,
    to: &str,
    actor: &str,
) -> Result<(), PostgresOperationError> {
    let row = transaction
        .query_opt(
            "SELECT body FROM control_resources WHERE resource_id=$1 AND resource_kind='service' FOR UPDATE",
            &[&service_id],
        )?
        .ok_or(StoreError::NotFound)?;
    let mut service: Service =
        serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
    if service.spec.secret_refs.iter().any(|value| value == to)
        && !service.spec.secret_refs.iter().any(|value| value == from)
    {
        return Ok(());
    }
    let Some(secret) = service
        .spec
        .secret_refs
        .iter_mut()
        .find(|value| *value == from)
    else {
        return Err(StoreError::Conflict.into());
    };
    *secret = to.to_owned();
    persist_acceptance_service(transaction, &mut service, actor, "service.secret.rotated")
}

fn persist_acceptance_service(
    transaction: &mut Transaction<'_>,
    service: &mut Service,
    actor: &str,
    action: &str,
) -> Result<(), PostgresOperationError> {
    service.metadata.generation = service
        .metadata
        .generation
        .checked_add(1)
        .ok_or(StoreError::Exhausted)?;
    let version: i64 = transaction
        .query_one("SELECT nextval('resource_version_seq')", &[])?
        .get(0);
    service.metadata.resource_version =
        ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?);
    let body = serde_json::to_value(&*service).map_err(|_| StoreError::InvalidInput)?;
    transaction.execute(
        "UPDATE control_resources SET resource_version=$2,body=$3 WHERE resource_id=$1",
        &[&service.metadata.id.0, &version, &body],
    )?;
    write_postgres_event(
        transaction,
        &service.metadata.id,
        service.metadata.resource_version,
        action,
        actor,
        &body,
    )
}

fn fence_service_placements(
    transaction: &mut Transaction<'_>,
    service_id: &str,
    controller_epoch: u64,
    actor: &str,
) -> Result<(), PostgresOperationError> {
    let placements = transaction
        .query(
            "SELECT placement_id FROM placements WHERE service_id=$1 ORDER BY placement_id LIMIT 10000",
            &[&service_id],
        )?
        .into_iter()
        .map(|row| PlacementId(row.get(0)))
        .collect::<Vec<_>>();
    for placement_id in placements {
        apply_schedule_action(
            transaction,
            &ScheduleAction::Fence {
                placement_id,
                controller_epoch,
            },
            actor,
        )?;
    }
    Ok(())
}

fn service_revision_observation(
    transaction: &mut Transaction<'_>,
    service_id: &str,
    revision_id: &str,
) -> Result<(bool, bool), PostgresOperationError> {
    let row = transaction
        .query_opt(
            "SELECT body FROM control_resources WHERE resource_id=$1 AND resource_kind='service'",
            &[&service_id],
        )?
        .ok_or(StoreError::NotFound)?;
    let service: Service =
        serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
    let counts = transaction.query_one(
        "SELECT count(*),count(*) FILTER (WHERE p.body->>'revision_id'=$2 AND r.state='ready' AND r.placement_generation=(p.body->>'placement_generation')::bigint AND r.session_epoch=(p.body->>'node_session_epoch')::bigint),count(*) FILTER (WHERE p.body->>'revision_id'=$2 AND r.state='failed') FROM placements p LEFT JOIN placement_reports r ON r.placement_id=p.placement_id WHERE p.service_id=$1",
        &[&service_id, &revision_id],
    )?;
    let total: i64 = counts.get(0);
    let ready: i64 = counts.get(1);
    let failed: i64 = counts.get(2);
    Ok((
        u32::try_from(total).map_err(|_| StoreError::CorruptSnapshot)? == service.spec.replicas
            && total == ready,
        failed > 0,
    ))
}

fn decode_command_result(
    request_id: &str,
    payload_fingerprint: &str,
    row: &postgres::Row,
) -> Result<DurableCommandResult, StoreError> {
    let state = match row.get::<_, String>(1).as_str() {
        "pending" | "accepted" => DurableCommandState::Accepted,
        "reconciling" => DurableCommandState::Reconciling,
        "completed" | "succeeded" => DurableCommandState::Succeeded,
        "failed" => DurableCommandState::Failed,
        "cancelled" => DurableCommandState::Cancelled,
        _ => return Err(StoreError::CorruptSnapshot),
    };
    let result = row.get(3);
    validate_operation_result(&result)?;
    Ok(DurableCommandResult {
        request_id: request_id.to_owned(),
        operation_id: request_id.to_owned(),
        actor: row.get(4),
        project_id: row.get(5),
        payload_fingerprint: payload_fingerprint.to_owned(),
        state,
        controller_epoch: u64::try_from(row.get::<_, i64>(2))
            .map_err(|_| StoreError::CorruptSnapshot)?,
        result,
    })
}

fn validate_operation_result(result: &serde_json::Value) -> Result<(), StoreError> {
    let encoded = serde_json::to_vec(result).map_err(|_| StoreError::CorruptSnapshot)?;
    if encoded.len() > MAX_OPERATION_RESULT_BYTES {
        return Err(StoreError::InvalidInput);
    }
    Ok(())
}

fn resolve_command_project(
    transaction: &mut Transaction<'_>,
    command: &DurableControlCommand,
) -> Result<Option<String>, PostgresOperationError> {
    let resource = match command {
        DurableControlCommand::Rollout { service, .. }
        | DurableControlCommand::Rollback { service, .. } => Some((service.as_str(), "service")),
        DurableControlCommand::Invoke { function, .. } => Some((function.as_str(), "function")),
        DurableControlCommand::CapacityDemand { project_id, .. } => {
            return Ok(Some(project_id.clone()));
        }
        _ => None,
    };
    let Some((resource_id, resource_kind)) = resource else {
        return Ok(None);
    };
    transaction
        .query_opt(
            "SELECT project_id FROM control_resources WHERE resource_id=$1 AND resource_kind=$2",
            &[&resource_id, &resource_kind],
        )?
        .map(|row| row.get(0))
        .ok_or(StoreError::NotFound.into())
        .map(Some)
}

fn cancel_pending_intent(
    transaction: &mut Transaction<'_>,
    resource_version: i64,
) -> Result<(), PostgresOperationError> {
    let mut cancelled = 0_u64;
    for table in [
        "acceptance_intents",
        "function_invocation_intents",
        "function_dead_letter_intents",
        "function_capacity_demands",
    ] {
        cancelled = cancelled
            .checked_add(transaction.execute(
                &format!(
                    "UPDATE {table} SET state='cancelled',completed_at=clock_timestamp() WHERE resource_version=$1 AND state='pending'"
                ),
                &[&resource_version],
            )?)
            .ok_or(StoreError::Exhausted)?;
    }
    if cancelled == 1 {
        Ok(())
    } else {
        Err(StoreError::Conflict.into())
    }
}

enum PostgresOperationError {
    Store(StoreError),
    Database(postgres::Error),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ServiceQuotaUsage {
    services: u64,
    replicas: u64,
    cpu_request_millis: u64,
    memory_request_bytes: u64,
    ports: u64,
    concurrent_rollouts: u64,
}

impl ServiceQuotaUsage {
    fn for_service(service: &Service) -> Result<Self, StoreError> {
        let replicas = u64::from(service.spec.replicas);
        Ok(Self {
            services: 1,
            replicas,
            cpu_request_millis: service
                .spec
                .resources
                .cpu_request_millis
                .checked_mul(replicas)
                .ok_or(StoreError::Exhausted)?,
            memory_request_bytes: service
                .spec
                .resources
                .memory_request_bytes
                .checked_mul(replicas)
                .ok_or(StoreError::Exhausted)?,
            ports: u64::try_from(service.spec.ports.len()).map_err(|_| StoreError::Exhausted)?,
            concurrent_rollouts: u64::from(service_has_active_rollout(service)),
        })
    }

    fn checked_add(self, other: Self) -> Result<Self, StoreError> {
        Ok(Self {
            services: self
                .services
                .checked_add(other.services)
                .ok_or(StoreError::Exhausted)?,
            replicas: self
                .replicas
                .checked_add(other.replicas)
                .ok_or(StoreError::Exhausted)?,
            cpu_request_millis: self
                .cpu_request_millis
                .checked_add(other.cpu_request_millis)
                .ok_or(StoreError::Exhausted)?,
            memory_request_bytes: self
                .memory_request_bytes
                .checked_add(other.memory_request_bytes)
                .ok_or(StoreError::Exhausted)?,
            ports: self
                .ports
                .checked_add(other.ports)
                .ok_or(StoreError::Exhausted)?,
            concurrent_rollouts: self
                .concurrent_rollouts
                .checked_add(other.concurrent_rollouts)
                .ok_or(StoreError::Exhausted)?,
        })
    }

    const fn fits(self, quota: ProjectServiceQuota) -> bool {
        self.services <= quota.services
            && self.replicas <= quota.replicas
            && self.cpu_request_millis <= quota.cpu_request_millis
            && self.memory_request_bytes <= quota.memory_request_bytes
            && self.ports <= quota.ports
            && self.concurrent_rollouts <= quota.concurrent_rollouts
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ArtifactQuotaUsage {
    artifacts: u64,
    cache_bytes: u64,
}

impl ArtifactQuotaUsage {
    const fn fits(self, quota: ProjectArtifactQuota) -> bool {
        self.artifacts <= quota.artifacts && self.cache_bytes <= quota.cache_bytes
    }
}

fn enforce_artifact_quota<'a>(
    project: &Project,
    artifacts: impl IntoIterator<Item = (&'a str, u64)>,
) -> Result<(), StoreError> {
    let Some(quota) = project.spec.artifact_quota else {
        return Ok(());
    };
    let mut distinct = BTreeMap::new();
    let mut usage = ArtifactQuotaUsage::default();
    for (digest, size) in artifacts {
        if size == 0 || !valid_sha256(digest) {
            return Err(StoreError::CorruptSnapshot);
        }
        match distinct.get(digest) {
            Some(existing) if *existing != size => return Err(StoreError::InvalidInput),
            Some(_) => continue,
            None => {
                distinct.insert(digest, size);
                usage.artifacts = usage
                    .artifacts
                    .checked_add(1)
                    .ok_or(StoreError::Exhausted)?;
                usage.cache_bytes = usage
                    .cache_bytes
                    .checked_add(size)
                    .ok_or(StoreError::Exhausted)?;
                if !usage.fits(quota) {
                    return Err(StoreError::QuotaExceeded);
                }
            }
        }
    }
    Ok(())
}

fn enforce_memory_artifact_quota(
    repository: &MemoryRepository,
    project: &Project,
    candidate: Option<(&str, u64)>,
) -> Result<(), StoreError> {
    let service_artifacts = repository.revisions.values().filter_map(|revision| {
        repository
            .services
            .get(&ResourceId(revision.service_id.0.clone()))
            .filter(|service| service.spec.project.0 == project.metadata.id.0)
            .map(|_| {
                (
                    revision.artifact_digest.as_str(),
                    revision.artifact_size_bytes,
                )
            })
    });
    let function_artifacts = repository
        .function_revisions
        .values()
        .filter_map(|revision| {
            repository
                .functions
                .get(&revision.function_id)
                .filter(|function| function.spec.project_id.0 == project.metadata.id.0)
                .map(|_| {
                    (
                        revision.release_digest.as_str(),
                        revision.artifact_size_bytes,
                    )
                })
        });
    enforce_artifact_quota(
        project,
        service_artifacts.chain(function_artifacts).chain(candidate),
    )
}

fn service_has_active_rollout(service: &Service) -> bool {
    match service
        .status
        .rollout
        .as_ref()
        .map(|rollout| &rollout.state)
    {
        Some(RolloutState::Stable { revision }) => revision != &service.spec.revision,
        Some(
            RolloutState::Updating { .. }
            | RolloutState::RollingBack { .. }
            | RolloutState::Paused { .. },
        ) => true,
        None => service.metadata.generation > service.status.observed_generation,
    }
}

fn enforce_service_quota<'a>(
    project: &Project,
    services: impl IntoIterator<Item = &'a Service>,
) -> Result<(), StoreError> {
    let Some(quota) = project.spec.service_quota else {
        return Ok(());
    };
    let usage = services
        .into_iter()
        .try_fold(ServiceQuotaUsage::default(), |usage, service| {
            usage.checked_add(ServiceQuotaUsage::for_service(service)?)
        })?;
    if usage.fits(quota) {
        Ok(())
    } else {
        Err(StoreError::QuotaExceeded)
    }
}

fn enforce_postgres_project_quota(
    transaction: &mut Transaction<'_>,
    project: &Project,
) -> Result<(), PostgresOperationError> {
    let rows = transaction.query(
        "SELECT body FROM control_resources WHERE project_id=$1 AND resource_kind='service'",
        &[&project.metadata.id.0],
    )?;
    let services = rows
        .into_iter()
        .map(|row| serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot))
        .collect::<Result<Vec<Service>, StoreError>>()?;
    enforce_service_quota(project, &services)?;
    enforce_postgres_artifact_quota_for_project(transaction, project, None)?;
    Ok(())
}

fn enforce_postgres_artifact_quota_for_project(
    transaction: &mut Transaction<'_>,
    project: &Project,
    candidate: Option<(&str, u64)>,
) -> Result<(), PostgresOperationError> {
    let Some(quota) = project.spec.artifact_quota else {
        return Ok(());
    };
    let candidate_digest = candidate.map(|(digest, _)| digest);
    let candidate_size = candidate.map(|(_, size)| size.to_string());
    let row = transaction.query_one(
        "WITH claims(digest,size_bytes) AS (\
             SELECT body->>'artifact_digest',(body->>'artifact_size_bytes')::numeric FROM control_resources WHERE project_id=$1 AND resource_kind='revision' \
             UNION ALL \
             SELECT body->>'release_digest',(body->>'artifact_size_bytes')::numeric FROM control_resources WHERE project_id=$1 AND resource_kind='function_revision' \
             UNION ALL \
             SELECT $2::text,$3::text::numeric WHERE $2::text IS NOT NULL\
         ), distinct_artifacts AS (\
             SELECT digest,MIN(size_bytes) AS minimum_size,MAX(size_bytes) AS maximum_size FROM claims GROUP BY digest\
         ) \
         SELECT COUNT(*)::text,COALESCE(SUM(maximum_size),0)::text,COALESCE(BOOL_AND(minimum_size=maximum_size),true) FROM distinct_artifacts",
        &[&project.metadata.id.0, &candidate_digest, &candidate_size],
    )?;
    if !row.get::<_, bool>(2) {
        return Err(StoreError::InvalidInput.into());
    }
    let usage = ArtifactQuotaUsage {
        artifacts: row
            .get::<_, String>(0)
            .parse()
            .map_err(|_| StoreError::Exhausted)?,
        cache_bytes: row
            .get::<_, String>(1)
            .parse()
            .map_err(|_| StoreError::Exhausted)?,
    };
    if usage.fits(quota) {
        Ok(())
    } else {
        Err(StoreError::QuotaExceeded.into())
    }
}

fn enforce_postgres_artifact_quota(
    transaction: &mut Transaction<'_>,
    project_id: &str,
    candidate: (&str, u64),
) -> Result<(), PostgresOperationError> {
    let Some(row) = transaction.query_opt(
        "SELECT body FROM control_resources WHERE resource_id=$1 AND project_id=$1 AND resource_kind='project' FOR UPDATE",
        &[&project_id],
    )? else {
        return Ok(());
    };
    let project: Project =
        serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
    enforce_postgres_artifact_quota_for_project(transaction, &project, Some(candidate))
}

fn enforce_postgres_service_quota(
    transaction: &mut Transaction<'_>,
    candidate: &Service,
    replaced: Option<&ResourceId>,
) -> Result<(), PostgresOperationError> {
    let Some(row) = transaction.query_opt(
        "SELECT body FROM control_resources WHERE resource_id=$1 AND project_id=$1 AND resource_kind='project' FOR UPDATE",
        &[&candidate.spec.project.0],
    )? else {
        return Ok(());
    };
    let project: Project =
        serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
    let rows = transaction.query(
        "SELECT body FROM control_resources WHERE project_id=$1 AND resource_kind='service' AND ($2::text IS NULL OR resource_id<>$2)",
        &[&candidate.spec.project.0, &replaced.map(|id| id.0.as_str())],
    )?;
    let mut services = rows
        .into_iter()
        .map(|row| serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot))
        .collect::<Result<Vec<Service>, StoreError>>()?;
    services.push(candidate.clone());
    enforce_service_quota(&project, &services)?;
    Ok(())
}

impl From<StoreError> for PostgresOperationError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

impl From<postgres::Error> for PostgresOperationError {
    fn from(value: postgres::Error) -> Self {
        Self::Database(value)
    }
}

impl ControlRepository for PostgresRepository {
    fn create_function_with_revision(
        &mut self,
        function: Function,
        revision: FunctionRevision,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<(Function, FunctionRevision), StoreError> {
        check_key(idempotency_key)?;
        validate_function_bootstrap(&function, &revision)?;
        check_actor(actor)?;
        let fingerprint = function_bootstrap_fingerprint(&function, &revision)?;
        self.serializable(|transaction| {
            if let Some(row) = transaction.query_opt(
                "SELECT i.request_fingerprint,r.body FROM idempotency_results i JOIN control_resources r ON r.resource_id=i.resource_id WHERE i.idempotency_key=$1",
                &[&idempotency_key],
            )? {
                if row.get::<_, String>(0) != fingerprint {
                    return Err(StoreError::IdempotencyMismatch.into());
                }
                let stored: Function = serde_json::from_value(row.get(1))
                    .map_err(|_| StoreError::CorruptSnapshot)?;
                let revision_row = transaction.query_opt(
                    "SELECT body FROM control_resources WHERE resource_kind='function_revision' AND resource_id=$1",
                    &[&stored.spec.revision_id.0],
                )?.ok_or(StoreError::CorruptSnapshot)?;
                let stored_revision = serde_json::from_value(revision_row.get(0))
                    .map_err(|_| StoreError::CorruptSnapshot)?;
                return Ok((stored, stored_revision));
            }
            if transaction.query_opt(
                "SELECT 1 FROM control_resources WHERE resource_id=$1 AND project_id=$1 AND resource_kind='project'",
                &[&function.spec.project_id.0],
            )?.is_none() {
                return Err(StoreError::NotFound.into());
            }
            let function_number: i64 = transaction.query_one("SELECT nextval('resource_id_seq')", &[])?.get(0);
            let revision_number: i64 = transaction.query_one("SELECT nextval('resource_id_seq')", &[])?.get(0);
            let function_version: i64 = transaction.query_one("SELECT nextval('resource_version_seq')", &[])?.get(0);
            let revision_version: i64 = transaction.query_one("SELECT nextval('resource_version_seq')", &[])?.get(0);
            let mut created = function.clone();
            let mut created_revision = revision.clone();
            created.metadata.id = ResourceId(format!("function-{function_number:016x}"));
            created_revision.metadata.id = ResourceId(format!("function-revision-{revision_number:016x}"));
            created.spec.revision_id = FunctionRevisionId(created_revision.metadata.id.0.clone());
            created_revision.function_id = FunctionId(created.metadata.id.0.clone());
            created.metadata.resource_version = ResourceVersion(u64::try_from(function_version).map_err(|_| StoreError::Exhausted)?);
            created_revision.metadata.resource_version = ResourceVersion(u64::try_from(revision_version).map_err(|_| StoreError::Exhausted)?);
            created.metadata.generation = 1;
            created_revision.metadata.generation = 1;
            enforce_postgres_artifact_quota(
                transaction,
                &created.spec.project_id.0,
                (&created_revision.release_digest, created_revision.artifact_size_bytes),
            )?;
            let function_body = serde_json::to_value(&created).map_err(|_| StoreError::InvalidInput)?;
            let revision_body = serde_json::to_value(&created_revision).map_err(|_| StoreError::InvalidInput)?;
            transaction.execute(
                "INSERT INTO control_resources(resource_id,project_id,resource_kind,name,resource_version,body) VALUES($1,$2,'function',$3,$4,$5)",
                &[&created.metadata.id.0, &created.spec.project_id.0, &created.metadata.name, &function_version, &function_body],
            )?;
            transaction.execute(
                "INSERT INTO control_resources(resource_id,project_id,resource_kind,name,resource_version,body) VALUES($1,$2,'function_revision',$3,$4,$5)",
                &[&created_revision.metadata.id.0, &created.spec.project_id.0, &created_revision.metadata.name, &revision_version, &revision_body],
            )?;
            write_postgres_event(transaction, &created.metadata.id, created.metadata.resource_version, "function.created", actor, &function_body)?;
            write_postgres_event(transaction, &created_revision.metadata.id, created_revision.metadata.resource_version, "function_revision.created", actor, &revision_body)?;
            transaction.execute(
                "INSERT INTO idempotency_results(idempotency_key,request_fingerprint,resource_id,resource_version) VALUES($1,$2,$3,$4)",
                &[&idempotency_key, &fingerprint, &created.metadata.id.0, &function_version],
            )?;
            Ok((created, created_revision))
        })
    }

    fn create_function_revision_idempotent(
        &mut self,
        revision: FunctionRevision,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<FunctionRevision, StoreError> {
        check_key(idempotency_key)?;
        validate_function_revision_create(&revision)?;
        check_actor(actor)?;
        let fingerprint = function_revision_fingerprint(&revision)?;
        self.serializable(|transaction| {
            if let Some(row) = transaction.query_opt(
                "SELECT i.request_fingerprint,r.body FROM idempotency_results i JOIN control_resources r ON r.resource_id=i.resource_id WHERE i.idempotency_key=$1",
                &[&idempotency_key],
            )? {
                if row.get::<_, String>(0) != fingerprint {
                    return Err(StoreError::IdempotencyMismatch.into());
                }
                return serde_json::from_value(row.get(1))
                    .map_err(|_| StoreError::CorruptSnapshot.into());
            }
            let parent = transaction.query_opt(
                "SELECT project_id FROM control_resources WHERE resource_id=$1 AND resource_kind='function'",
                &[&revision.function_id.0],
            )?.ok_or(StoreError::NotFound)?;
            let project: String = parent.get(0);
            let number: i64 = transaction.query_one("SELECT nextval('resource_id_seq')", &[])?.get(0);
            let version: i64 = transaction.query_one("SELECT nextval('resource_version_seq')", &[])?.get(0);
            let mut created = revision.clone();
            created.metadata.id = ResourceId(format!("function-revision-{number:016x}"));
            created.metadata.resource_version = ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?);
            created.metadata.generation = 1;
            enforce_postgres_artifact_quota(
                transaction,
                &project,
                (&created.release_digest, created.artifact_size_bytes),
            )?;
            let body = serde_json::to_value(&created).map_err(|_| StoreError::InvalidInput)?;
            transaction.execute(
                "INSERT INTO control_resources(resource_id,project_id,resource_kind,name,resource_version,body) VALUES($1,$2,'function_revision',$3,$4,$5)",
                &[&created.metadata.id.0, &project, &created.metadata.name, &version, &body],
            )?;
            write_postgres_event(transaction, &created.metadata.id, created.metadata.resource_version, "function_revision.created", actor, &body)?;
            transaction.execute(
                "INSERT INTO idempotency_results(idempotency_key,request_fingerprint,resource_id,resource_version) VALUES($1,$2,$3,$4)",
                &[&idempotency_key, &fingerprint, &created.metadata.id.0, &version],
            )?;
            Ok(created)
        })
    }

    fn update_function(
        &mut self,
        function: Function,
        expected: ResourceVersion,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Function, StoreError> {
        check_key(idempotency_key)?;
        validate_function_update(&function)?;
        check_actor(actor)?;
        let fingerprint = function_fingerprint(&function)?;
        self.serializable(|transaction| {
            if let Some(row) = transaction.query_opt(
                "SELECT i.request_fingerprint,r.body FROM idempotency_results i JOIN control_resources r ON r.resource_id=i.resource_id WHERE i.idempotency_key=$1",
                &[&idempotency_key],
            )? {
                if row.get::<_, String>(0) != fingerprint {
                    return Err(StoreError::IdempotencyMismatch.into());
                }
                return serde_json::from_value(row.get(1))
                    .map_err(|_| StoreError::CorruptSnapshot.into());
            }
            let row = transaction.query_opt(
                "SELECT body,resource_version,project_id FROM control_resources WHERE resource_id=$1 AND resource_kind='function' FOR UPDATE",
                &[&function.metadata.id.0],
            )?.ok_or(StoreError::NotFound)?;
            let current: Function = serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
            let current_version = u64::try_from(row.get::<_, i64>(1)).map_err(|_| StoreError::CorruptSnapshot)?;
            let row_project: String = row.get(2);
            if current_version != expected.0 {
                return Err(StoreError::Conflict.into());
            }
            if current.metadata.name != function.metadata.name
                || current.spec.project_id != function.spec.project_id
                || current.status != function.status
                || row_project != function.spec.project_id.0
            {
                return Err(StoreError::ImmutableField.into());
            }
            let linked = transaction.query_opt(
                "SELECT 1 FROM control_resources WHERE resource_id=$1 AND resource_kind='function_revision' AND project_id=$2 AND body->>'function_id'=$3",
                &[&function.spec.revision_id.0, &function.spec.project_id.0, &function.metadata.id.0],
            )?;
            if linked.is_none() {
                return Err(StoreError::NotFound.into());
            }
            let version: i64 = transaction.query_one("SELECT nextval('resource_version_seq')", &[])?.get(0);
            let mut updated = function.clone();
            updated.metadata.resource_version = ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?);
            updated.metadata.generation = current.metadata.generation.checked_add(1).ok_or(StoreError::Exhausted)?;
            let body = serde_json::to_value(&updated).map_err(|_| StoreError::InvalidInput)?;
            transaction.execute(
                "UPDATE control_resources SET resource_version=$2,body=$3 WHERE resource_id=$1",
                &[&updated.metadata.id.0, &version, &body],
            )?;
            write_postgres_event(transaction, &updated.metadata.id, updated.metadata.resource_version, "function.updated", actor, &body)?;
            transaction.execute(
                "INSERT INTO idempotency_results(idempotency_key,request_fingerprint,resource_id,resource_version) VALUES($1,$2,$3,$4)",
                &[&idempotency_key, &fingerprint, &updated.metadata.id.0, &version],
            )?;
            Ok(updated)
        })
    }

    fn function(&self, id: &ResourceId) -> Result<Option<Function>, StoreError> {
        let mut client = self.client()?;
        client.query_opt(
            "SELECT body FROM control_resources WHERE resource_id=$1 AND resource_kind='function'",
            &[&id.0],
        ).map_err(map_database_error)?.map(|row| {
            serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)
        }).transpose()
    }

    fn list_functions(
        &self,
        project: &ProjectId,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<Function>, StoreError> {
        if !(1..=1_000).contains(&limit) {
            return Err(StoreError::InvalidInput);
        }
        let after = after.map_or("", |id| id.0.as_str());
        let limit = i64::try_from(limit).map_err(|_| StoreError::Exhausted)?;
        let mut client = self.client()?;
        client.query(
            "SELECT body FROM control_resources WHERE project_id=$1 AND resource_kind='function' AND resource_id>$2 ORDER BY resource_id LIMIT $3",
            &[&project.0, &after, &limit],
        ).map_err(map_database_error)?.into_iter().map(|row| {
            serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)
        }).collect()
    }

    fn function_revision(&self, id: &ResourceId) -> Result<Option<FunctionRevision>, StoreError> {
        let mut client = self.client()?;
        client.query_opt(
            "SELECT body FROM control_resources WHERE resource_id=$1 AND resource_kind='function_revision'",
            &[&id.0],
        ).map_err(map_database_error)?.map(|row| {
            serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)
        }).transpose()
    }

    fn list_function_revisions(
        &self,
        project: &ProjectId,
        function: Option<&FunctionId>,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<FunctionRevision>, StoreError> {
        if !(1..=1_000).contains(&limit) {
            return Err(StoreError::InvalidInput);
        }
        let after = after.map_or("", |id| id.0.as_str());
        let limit = i64::try_from(limit).map_err(|_| StoreError::Exhausted)?;
        let mut client = self.client()?;
        let rows = match function {
            Some(function) => client.query(
                "SELECT body FROM control_resources WHERE project_id=$1 AND resource_kind='function_revision' AND body->>'function_id'=$2 AND resource_id>$3 ORDER BY resource_id LIMIT $4",
                &[&project.0, &function.0, &after, &limit],
            ),
            None => client.query(
                "SELECT body FROM control_resources WHERE project_id=$1 AND resource_kind='function_revision' AND resource_id>$2 ORDER BY resource_id LIMIT $3",
                &[&project.0, &after, &limit],
            ),
        }.map_err(map_database_error)?;
        rows.into_iter()
            .map(|row| serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot))
            .collect()
    }

    fn create_service_with_revision(
        &mut self,
        service: Service,
        revision: Revision,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<(Service, Revision), StoreError> {
        check_key(idempotency_key)?;
        validate_service_revision_bootstrap(&service, &revision)?;
        check_actor(actor)?;
        let fingerprint = bootstrap_fingerprint(&service, &revision)?;
        self.serializable(|transaction| {
            if let Some(row) = transaction.query_opt("SELECT i.request_fingerprint,r.body FROM idempotency_results i JOIN control_resources r ON r.resource_id=i.resource_id WHERE i.idempotency_key=$1", &[&idempotency_key])? {
                if row.get::<_, String>(0) != fingerprint { return Err(StoreError::IdempotencyMismatch.into()); }
                let stored_service: Service = serde_json::from_value(row.get(1)).map_err(|_| StoreError::CorruptSnapshot)?;
                let revision_row = transaction.query_opt("SELECT body FROM control_resources WHERE resource_kind='revision' AND resource_id=$1", &[&stored_service.spec.revision.0])?.ok_or(StoreError::CorruptSnapshot)?;
                let stored_revision = serde_json::from_value(revision_row.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
                return Ok((stored_service, stored_revision));
            }
            if transaction.query_opt("SELECT 1 FROM control_resources WHERE resource_id=$1 AND project_id=$1 AND resource_kind='project'", &[&service.spec.project.0])?.is_none() { return Err(StoreError::NotFound.into()); }
            let service_number: i64 = transaction.query_one("SELECT nextval('resource_id_seq')", &[])?.get(0);
            let revision_number: i64 = transaction.query_one("SELECT nextval('resource_id_seq')", &[])?.get(0);
            let service_version: i64 = transaction.query_one("SELECT nextval('resource_version_seq')", &[])?.get(0);
            let revision_version: i64 = transaction.query_one("SELECT nextval('resource_version_seq')", &[])?.get(0);
            let mut created_service = service.clone();
            let mut created_revision = revision.clone();
            created_service.metadata.id = ResourceId(format!("service-{service_number:016x}"));
            created_revision.metadata.id = ResourceId(format!("revision-{revision_number:016x}"));
            created_service.spec.revision = RevisionId(created_revision.metadata.id.0.clone());
            created_revision.service_id = ServiceId(created_service.metadata.id.0.clone());
            created_service.metadata.resource_version = ResourceVersion(u64::try_from(service_version).map_err(|_| StoreError::Exhausted)?);
            created_revision.metadata.resource_version = ResourceVersion(u64::try_from(revision_version).map_err(|_| StoreError::Exhausted)?);
            created_service.metadata.generation = 1;
            created_revision.metadata.generation = 1;
            enforce_postgres_service_quota(transaction, &created_service, None)?;
            enforce_postgres_artifact_quota(
                transaction,
                &created_service.spec.project.0,
                (&created_revision.artifact_digest, created_revision.artifact_size_bytes),
            )?;
            let service_body = serde_json::to_value(&created_service).map_err(|_| StoreError::InvalidInput)?;
            let revision_body = serde_json::to_value(&created_revision).map_err(|_| StoreError::InvalidInput)?;
            transaction.execute("INSERT INTO control_resources(resource_id,project_id,resource_kind,name,resource_version,body) VALUES($1,$2,'service',$3,$4,$5)", &[&created_service.metadata.id.0, &created_service.spec.project.0, &created_service.metadata.name, &service_version, &service_body])?;
            transaction.execute("INSERT INTO control_resources(resource_id,project_id,resource_kind,name,resource_version,body) VALUES($1,$2,'revision',$3,$4,$5)", &[&created_revision.metadata.id.0, &created_service.spec.project.0, &created_revision.metadata.name, &revision_version, &revision_body])?;
            write_postgres_event(transaction, &created_service.metadata.id, created_service.metadata.resource_version, "service.created", actor, &service_body)?;
            write_postgres_event(transaction, &created_revision.metadata.id, created_revision.metadata.resource_version, "revision.created", actor, &revision_body)?;
            transaction.execute("INSERT INTO idempotency_results(idempotency_key,request_fingerprint,resource_id,resource_version) VALUES($1,$2,$3,$4)", &[&idempotency_key, &fingerprint, &created_service.metadata.id.0, &service_version])?;
            Ok((created_service, created_revision))
        })
    }

    fn create_project(
        &mut self,
        project: Project,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Project, StoreError> {
        check_key(idempotency_key)?;
        validate_project_create(&project)?;
        check_actor(actor)?;
        let fingerprint = project_fingerprint(&project)?;
        self.serializable(|transaction| {
            if let Some(row) = transaction.query_opt(
                "SELECT i.request_fingerprint,r.body FROM idempotency_results i JOIN control_resources r ON r.resource_id=i.resource_id WHERE i.idempotency_key=$1",
                &[&idempotency_key],
            )? {
                if row.get::<_, String>(0) != fingerprint {
                    return Err(StoreError::IdempotencyMismatch.into());
                }
                return serde_json::from_value(row.get(1))
                    .map_err(|_| StoreError::CorruptSnapshot.into());
            }
            let id_number: i64 = transaction
                .query_one("SELECT nextval('resource_id_seq')", &[])?
                .get(0);
            let version: i64 = transaction
                .query_one("SELECT nextval('resource_version_seq')", &[])?
                .get(0);
            let mut created = project.clone();
            created.metadata.id = ResourceId(format!("project-{id_number:016x}"));
            created.metadata.resource_version = ResourceVersion(
                u64::try_from(version).map_err(|_| StoreError::Exhausted)?,
            );
            created.metadata.generation = 1;
            let project_id = ProjectId(created.metadata.id.0.clone());
            let body = serde_json::to_value(&created).map_err(|_| StoreError::InvalidInput)?;
            transaction.execute(
                "INSERT INTO control_resources(resource_id,project_id,resource_kind,name,resource_version,body) VALUES($1,$1,'project',$2,$3,$4)",
                &[&project_id.0, &created.metadata.name, &version, &body],
            )?;
            write_postgres_event(transaction, &created.metadata.id, created.metadata.resource_version, "project.created", actor, &body)?;
            transaction.execute(
                "INSERT INTO idempotency_results(idempotency_key,request_fingerprint,resource_id,resource_version) VALUES($1,$2,$3,$4)",
                &[&idempotency_key, &fingerprint, &created.metadata.id.0, &version],
            )?;
            Ok(created)
        })
    }

    fn update_project(
        &mut self,
        project: Project,
        expected: ResourceVersion,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Project, StoreError> {
        check_key(idempotency_key)?;
        validate_project_update(&project)?;
        check_actor(actor)?;
        let fingerprint = project_fingerprint(&project)?;
        self.serializable(|transaction| {
            if let Some(row) = transaction.query_opt("SELECT i.request_fingerprint,r.body FROM idempotency_results i JOIN control_resources r ON r.resource_id=i.resource_id WHERE i.idempotency_key=$1", &[&idempotency_key])? {
                if row.get::<_, String>(0) != fingerprint { return Err(StoreError::IdempotencyMismatch.into()); }
                return serde_json::from_value(row.get(1)).map_err(|_| StoreError::CorruptSnapshot.into());
            }
            let row = transaction.query_opt("SELECT body,resource_version FROM control_resources WHERE resource_id=$1 AND project_id=$1 AND resource_kind='project' FOR UPDATE", &[&project.metadata.id.0])?.ok_or(StoreError::NotFound)?;
            let current: Project = serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
            if u64::try_from(row.get::<_, i64>(1)).map_err(|_| StoreError::CorruptSnapshot)? != expected.0 { return Err(StoreError::Conflict.into()); }
            if current.metadata.name != project.metadata.name || current.status != project.status { return Err(StoreError::ImmutableField.into()); }
            let version: i64 = transaction.query_one("SELECT nextval('resource_version_seq')", &[])?.get(0);
            let mut updated = project.clone();
            updated.metadata.resource_version = ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?);
            updated.metadata.generation = current.metadata.generation.checked_add(1).ok_or(StoreError::Exhausted)?;
            enforce_postgres_project_quota(transaction, &updated)?;
            let body = serde_json::to_value(&updated).map_err(|_| StoreError::InvalidInput)?;
            transaction.execute("UPDATE control_resources SET resource_version=$2,body=$3 WHERE resource_id=$1", &[&updated.metadata.id.0, &version, &body])?;
            write_postgres_event(transaction, &updated.metadata.id, updated.metadata.resource_version, "project.updated", actor, &body)?;
            transaction.execute("INSERT INTO idempotency_results(idempotency_key,request_fingerprint,resource_id,resource_version) VALUES($1,$2,$3,$4)", &[&idempotency_key, &fingerprint, &updated.metadata.id.0, &version])?;
            Ok(updated)
        })
    }

    fn project(&self, id: &ResourceId) -> Result<Option<Project>, StoreError> {
        let mut client = self.client()?;
        client.query_opt("SELECT body FROM control_resources WHERE resource_id=$1 AND project_id=$1 AND resource_kind='project'", &[&id.0]).map_err(map_database_error)?.map(|row| serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)).transpose()
    }

    fn list_projects(
        &self,
        visible: Option<&BTreeSet<ProjectId>>,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<Project>, StoreError> {
        if !(1..=1_000).contains(&limit) {
            return Err(StoreError::InvalidInput);
        }
        if visible.is_some_and(BTreeSet::is_empty) {
            return Ok(Vec::new());
        }
        let after = after.map_or("", |id| id.0.as_str());
        let limit = i64::try_from(limit).map_err(|_| StoreError::Exhausted)?;
        let visible = visible.map(|ids| ids.iter().map(|id| id.0.clone()).collect::<Vec<_>>());
        let mut client = self.client()?;
        let rows = match visible.as_ref() {
            Some(ids) => client.query("SELECT body FROM control_resources WHERE resource_kind='project' AND resource_id>$1 AND project_id=ANY($2) ORDER BY resource_id LIMIT $3", &[&after, ids, &limit]),
            None => client.query("SELECT body FROM control_resources WHERE resource_kind='project' AND resource_id>$1 ORDER BY resource_id LIMIT $2", &[&after, &limit]),
        }.map_err(map_database_error)?;
        rows.into_iter()
            .map(|row| serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot))
            .collect()
    }

    fn create_revision_idempotent(
        &mut self,
        revision: Revision,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Revision, StoreError> {
        check_key(idempotency_key)?;
        validate_revision_create(&revision)?;
        check_actor(actor)?;
        let fingerprint = revision_fingerprint(&revision)?;
        self.serializable(|transaction| {
            if let Some(row) = transaction.query_opt("SELECT i.request_fingerprint,r.body FROM idempotency_results i JOIN control_resources r ON r.resource_id=i.resource_id WHERE i.idempotency_key=$1", &[&idempotency_key])? {
                if row.get::<_, String>(0) != fingerprint { return Err(StoreError::IdempotencyMismatch.into()); }
                return serde_json::from_value(row.get(1)).map_err(|_| StoreError::CorruptSnapshot.into());
            }
            let service = transaction.query_opt("SELECT project_id FROM control_resources WHERE resource_id=$1 AND resource_kind='service'", &[&revision.service_id.0])?.ok_or(StoreError::NotFound)?;
            let version: i64 = transaction.query_one("SELECT nextval('resource_version_seq')", &[])?.get(0);
            let mut created = revision.clone();
            created.metadata.id = ResourceId(format!("revision-{version:016x}"));
            created.metadata.resource_version = ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?);
            created.metadata.generation = 1;
            let project: String = service.get(0);
            enforce_postgres_artifact_quota(
                transaction,
                &project,
                (&created.artifact_digest, created.artifact_size_bytes),
            )?;
            let body = serde_json::to_value(&created).map_err(|_| StoreError::InvalidInput)?;
            transaction.execute("INSERT INTO control_resources(resource_id,project_id,resource_kind,name,resource_version,body) VALUES($1,$2,'revision',$3,$4,$5)", &[&created.metadata.id.0, &project, &created.metadata.name, &version, &body])?;
            write_postgres_event(transaction, &created.metadata.id, created.metadata.resource_version, "revision.created", actor, &body)?;
            transaction.execute("INSERT INTO idempotency_results(idempotency_key,request_fingerprint,resource_id,resource_version) VALUES($1,$2,$3,$4)", &[&idempotency_key, &fingerprint, &created.metadata.id.0, &version])?;
            Ok(created)
        })
    }

    fn revision(&self, id: &ResourceId) -> Result<Option<Revision>, StoreError> {
        let mut client = self.client()?;
        client.query_opt("SELECT body FROM control_resources WHERE resource_id=$1 AND resource_kind='revision'", &[&id.0]).map_err(map_database_error)?.map(|row| serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)).transpose()
    }

    fn list_revisions(
        &self,
        project: &ProjectId,
        service: Option<&ServiceId>,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<Revision>, StoreError> {
        if !(1..=1_000).contains(&limit) {
            return Err(StoreError::InvalidInput);
        }
        let after = after.map_or("", |id| id.0.as_str());
        let limit = i64::try_from(limit).map_err(|_| StoreError::Exhausted)?;
        let mut client = self.client()?;
        let rows = match service {
            Some(service) => client.query("SELECT body FROM control_resources WHERE project_id=$1 AND resource_kind='revision' AND body->>'service_id'=$2 AND resource_id>$3 ORDER BY resource_id LIMIT $4", &[&project.0, &service.0, &after, &limit]),
            None => client.query("SELECT body FROM control_resources WHERE project_id=$1 AND resource_kind='revision' AND resource_id>$2 ORDER BY resource_id LIMIT $3", &[&project.0, &after, &limit]),
        }.map_err(map_database_error)?;
        rows.into_iter()
            .map(|row| serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot))
            .collect()
    }

    fn service(&self, id: &ResourceId) -> Result<Option<Service>, StoreError> {
        let mut client = self.client()?;
        client
            .query_opt(
                "SELECT body FROM control_resources WHERE resource_id=$1 AND resource_kind='service'",
                &[&id.0],
            )
            .map_err(map_database_error)?
            .map(|row| {
                serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)
            })
            .transpose()
    }

    fn list_services(
        &self,
        project: &ProjectId,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<Service>, StoreError> {
        if !(1..=1_000).contains(&limit) {
            return Err(StoreError::InvalidInput);
        }
        let after = after.map_or("", |id| id.0.as_str());
        let limit = i64::try_from(limit).map_err(|_| StoreError::Exhausted)?;
        let mut client = self.client()?;
        client
            .query(
                "SELECT body FROM control_resources WHERE project_id=$1 AND resource_kind='service' AND resource_id>$2 ORDER BY resource_id LIMIT $3",
                &[&project.0, &after, &limit],
            )
            .map_err(map_database_error)?
            .into_iter()
            .map(|row| {
                serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)
            })
            .collect()
    }

    fn watch_project(
        &self,
        project: &ProjectId,
        after_sequence: u64,
        limit: usize,
    ) -> Result<WatchBatch, StoreError> {
        if !(1..=1_000).contains(&limit) {
            return Err(StoreError::InvalidInput);
        }
        let after = i64::try_from(after_sequence).map_err(|_| StoreError::Exhausted)?;
        let limit = i64::try_from(limit).map_err(|_| StoreError::Exhausted)?;
        let mut client = self.client()?;
        let range = client
            .query_one(
                "SELECT min(sequence),COALESCE(max(sequence),0) FROM outbox",
                &[],
            )
            .map_err(map_database_error)?;
        let oldest: Option<i64> = range.get(0);
        let current: i64 = range.get(1);
        if oldest.is_some_and(|value| after.saturating_add(1) < value) {
            return Ok(WatchBatch::SnapshotRequired {
                oldest_available: u64::try_from(oldest.unwrap_or(0))
                    .map_err(|_| StoreError::CorruptSnapshot)?,
                current: u64::try_from(current).map_err(|_| StoreError::CorruptSnapshot)?,
            });
        }
        let rows = client
            .query(
                "SELECT o.sequence,o.resource_id,o.resource_version,o.event_kind FROM outbox o JOIN control_resources r ON r.resource_id=o.resource_id WHERE r.project_id=$1 AND o.sequence>$2 ORDER BY o.sequence LIMIT $3",
                &[&project.0, &after, &limit],
            )
            .map_err(map_database_error)?;
        rows.into_iter()
            .map(|row| {
                Ok(OutboxEvent {
                    sequence: u64::try_from(row.get::<_, i64>(0))
                        .map_err(|_| StoreError::CorruptSnapshot)?,
                    resource_id: ResourceId(row.get(1)),
                    resource_version: ResourceVersion(
                        u64::try_from(row.get::<_, i64>(2))
                            .map_err(|_| StoreError::CorruptSnapshot)?,
                    ),
                    kind: row.get(3),
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()
            .map(WatchBatch::Events)
    }

    fn create_service(
        &mut self,
        service: Service,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Service, StoreError> {
        check_key(idempotency_key)?;
        service
            .spec
            .validate()
            .map_err(|_| StoreError::InvalidInput)?;
        if service.status != DeploymentStatus::default() {
            return Err(StoreError::InvalidInput);
        }
        check_actor(actor)?;
        let fingerprint = service_fingerprint(&service)?;
        self.serializable(|transaction| {
            if let Some(row) = transaction.query_opt(
                "SELECT i.request_fingerprint, r.body FROM idempotency_results i JOIN control_resources r ON r.resource_id = i.resource_id WHERE i.idempotency_key = $1",
                &[&idempotency_key],
            )? {
                let previous: String = row.get(0);
                if previous != fingerprint { return Err(StoreError::IdempotencyMismatch.into()); }
                return serde_json::from_value(row.get(1)).map_err(|_| StoreError::CorruptSnapshot.into());
            }
            let id_number: i64 = transaction.query_one("SELECT nextval('resource_id_seq')", &[])?.get(0);
            let version: i64 = transaction.query_one("SELECT nextval('resource_version_seq')", &[])?.get(0);
            let mut created = service.clone();
            created.metadata.id = ResourceId(format!("service-{id_number:016x}"));
            created.metadata.resource_version = ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?);
            created.metadata.generation = 1;
            enforce_postgres_service_quota(transaction, &created, None)?;
            let body = serde_json::to_value(&created).map_err(|_| StoreError::InvalidInput)?;
            let version = i64::try_from(created.metadata.resource_version.0).map_err(|_| StoreError::Exhausted)?;
            transaction.execute(
                "INSERT INTO control_resources(resource_id, project_id, resource_kind, name, resource_version, body) VALUES ($1,$2,'service',$3,$4,$5)",
                &[&created.metadata.id.0, &created.spec.project.0, &created.metadata.name, &version, &body],
            )?;
            write_postgres_event(transaction, &created.metadata.id, created.metadata.resource_version, "service.created", actor, &body)?;
            transaction.execute(
                "INSERT INTO idempotency_results(idempotency_key, request_fingerprint, resource_id, resource_version) VALUES ($1,$2,$3,$4)",
                &[&idempotency_key, &fingerprint, &created.metadata.id.0, &version],
            )?;
            Ok(created)
        })
    }

    fn update_service(
        &mut self,
        service: Service,
        expected: ResourceVersion,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Service, StoreError> {
        check_key(idempotency_key)?;
        service
            .spec
            .validate()
            .map_err(|_| StoreError::InvalidInput)?;
        check_actor(actor)?;
        let fingerprint = service_fingerprint(&service)?;
        self.serializable(|transaction| {
            if let Some(row) = transaction.query_opt(
                "SELECT i.request_fingerprint, r.body FROM idempotency_results i JOIN control_resources r ON r.resource_id = i.resource_id WHERE i.idempotency_key = $1",
                &[&idempotency_key],
            )? {
                if row.get::<_, String>(0) != fingerprint { return Err(StoreError::IdempotencyMismatch.into()); }
                return serde_json::from_value(row.get(1)).map_err(|_| StoreError::CorruptSnapshot.into());
            }
            let row = transaction.query_opt(
                "SELECT body, resource_version FROM control_resources WHERE resource_id = $1 AND resource_kind = 'service' FOR UPDATE",
                &[&service.metadata.id.0],
            )?.ok_or(StoreError::NotFound)?;
            let current: Service = serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
            let current_version: i64 = row.get(1);
            if u64::try_from(current_version).map_err(|_| StoreError::CorruptSnapshot)? != expected.0 { return Err(StoreError::Conflict.into()); }
            if current.spec.project != service.spec.project || current.metadata.name != service.metadata.name || current.status != service.status { return Err(StoreError::ImmutableField.into()); }
            let version: i64 = transaction.query_one("SELECT nextval('resource_version_seq')", &[])?.get(0);
            let mut updated = service.clone();
            updated.metadata.resource_version = ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?);
            updated.metadata.generation = current.metadata.generation.checked_add(1).ok_or(StoreError::Exhausted)?;
            enforce_postgres_service_quota(transaction, &updated, Some(&updated.metadata.id))?;
            let body = serde_json::to_value(&updated).map_err(|_| StoreError::InvalidInput)?;
            transaction.execute("UPDATE control_resources SET resource_version=$2, body=$3 WHERE resource_id=$1", &[&updated.metadata.id.0, &version, &body])?;
            write_postgres_event(transaction, &updated.metadata.id, updated.metadata.resource_version, "service.updated", actor, &body)?;
            transaction.execute("INSERT INTO idempotency_results(idempotency_key, request_fingerprint, resource_id, resource_version) VALUES ($1,$2,$3,$4)", &[&idempotency_key, &fingerprint, &updated.metadata.id.0, &version])?;
            Ok(updated)
        })
    }

    fn update_service_status(
        &mut self,
        id: &ResourceId,
        status: DeploymentStatus,
        expected: ResourceVersion,
        controller_epoch: u64,
        _now_ms: u64,
        actor: &str,
    ) -> Result<Service, StoreError> {
        check_actor(actor)?;
        self.serializable(|transaction| {
            require_postgres_epoch(transaction, controller_epoch)?;
            let row = transaction.query_opt("SELECT body, resource_version FROM control_resources WHERE resource_id=$1 AND resource_kind='service' FOR UPDATE", &[&id.0])?.ok_or(StoreError::NotFound)?;
            let mut updated: Service = serde_json::from_value(row.get(0)).map_err(|_| StoreError::CorruptSnapshot)?;
            let current_version: i64 = row.get(1);
            if u64::try_from(current_version).map_err(|_| StoreError::CorruptSnapshot)? != expected.0 { return Err(StoreError::Conflict.into()); }
            if status.observed_generation > updated.metadata.generation { return Err(StoreError::InvalidInput.into()); }
            let version: i64 = transaction.query_one("SELECT nextval('resource_version_seq')", &[])?.get(0);
            updated.metadata.resource_version = ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?);
            updated.status = status.clone();
            let body = serde_json::to_value(&updated).map_err(|_| StoreError::InvalidInput)?;
            transaction.execute("UPDATE control_resources SET resource_version=$2, body=$3 WHERE resource_id=$1", &[&id.0, &version, &body])?;
            write_postgres_event(transaction, id, updated.metadata.resource_version, "service.status.updated", actor, &body)?;
            Ok(updated)
        })
    }

    fn acquire_leader(
        &mut self,
        holder: &str,
        _now_ms: u64,
        lease_ms: u64,
    ) -> Result<LeaderLease, StoreError> {
        if !valid_simple(holder) || lease_ms == 0 || lease_ms > i64::MAX as u64 {
            return Err(StoreError::InvalidInput);
        }
        let lease_ms = i64::try_from(lease_ms).map_err(|_| StoreError::InvalidInput)?;
        self.serializable(|transaction| {
            let cluster_incarnation = postgres_cluster_incarnation(transaction)?;
            let current = transaction.query_opt("SELECT holder, fencing_epoch, expires_at > clock_timestamp(), cluster_incarnation FROM leader_lease WHERE singleton=true FOR UPDATE", &[])?;
            let (epoch, acquired_new_epoch) = if let Some(row) = current {
                let current_holder: String = row.get(0);
                let current_epoch: i64 = row.get(1);
                let active: bool = row.get::<_, bool>(2)
                    && row.get::<_, String>(3) == cluster_incarnation;
                if active && current_holder != holder { return Err(StoreError::LeaseHeld.into()); }
                if active { (current_epoch, false) } else { (current_epoch.checked_add(1).ok_or(StoreError::Exhausted)?, true) }
            } else { (1, true) };
            let row = transaction.query_one(
                "INSERT INTO leader_lease(singleton,holder,fencing_epoch,expires_at,cluster_incarnation) VALUES(true,$1,$2,clock_timestamp()+$3::bigint*interval '1 millisecond',$4) ON CONFLICT(singleton) DO UPDATE SET holder=EXCLUDED.holder,fencing_epoch=EXCLUDED.fencing_epoch,expires_at=EXCLUDED.expires_at,cluster_incarnation=EXCLUDED.cluster_incarnation RETURNING floor(extract(epoch FROM expires_at)*1000)::bigint",
                &[&holder, &epoch, &lease_ms, &cluster_incarnation],
            )?;
            transaction.execute(
                "INSERT INTO controller_members(controller_id,software_version,controller_epoch,last_seen_at) VALUES($1,$2,$3,clock_timestamp()) ON CONFLICT(controller_id) DO UPDATE SET software_version=EXCLUDED.software_version,controller_epoch=EXCLUDED.controller_epoch,last_seen_at=EXCLUDED.last_seen_at",
                &[&holder, &env!("CARGO_PKG_VERSION"), &epoch],
            )?;
            if acquired_new_epoch {
                let version: i64 = transaction.query_one("SELECT nextval('resource_version_seq')", &[])?.get(0);
                let resource_version = ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?);
                write_postgres_event(transaction, &ResourceId("controller-leadership".into()), resource_version, "controller.leader_acquired", holder, &serde_json::json!({"controller_epoch": epoch}))?;
            }
            Ok(LeaderLease { holder: holder.to_owned(), fencing_epoch: u64::try_from(epoch).map_err(|_| StoreError::CorruptSnapshot)?, expires_at_ms: u64::try_from(row.get::<_, i64>(0)).map_err(|_| StoreError::CorruptSnapshot)? })
        })
    }

    fn create_placement(
        &mut self,
        placement: Placement,
        actor: &str,
        _now_ms: u64,
    ) -> Result<(), StoreError> {
        check_actor(actor)?;
        self.serializable(|transaction| {
            require_postgres_epoch(transaction, placement.controller_epoch)?;
            let version: i64 = transaction.query_one("SELECT nextval('resource_version_seq')", &[])?.get(0);
            let body = serde_json::to_value(&placement).map_err(|_| StoreError::InvalidInput)?;
            transaction.execute(
                "INSERT INTO placements(placement_id,service_id,replica_ordinal,node_id,controller_epoch,body) VALUES($1,$2,$3,$4,$5,$6)",
                &[&placement.id.0, &placement.service_id.0, &i32::try_from(placement.replica_ordinal).map_err(|_| StoreError::Exhausted)?, &placement.node_id.0, &i64::try_from(placement.controller_epoch).map_err(|_| StoreError::Exhausted)?, &body],
            ).map_err(map_placement_database_error)?;
            for port in placement.ports.values() {
                transaction.execute("INSERT INTO port_reservations(node_id,host_port,placement_id) VALUES($1,$2,$3)", &[&placement.node_id.0, &i32::from(*port), &placement.id.0]).map_err(map_placement_database_error)?;
            }
            let resource_version = ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?);
            write_postgres_event(transaction, &ResourceId(placement.id.0.clone()), resource_version, "placement.created", actor, &body)?;
            Ok(())
        })
    }

    fn watch(&self, after_sequence: u64, limit: usize) -> Result<WatchBatch, StoreError> {
        if limit == 0 || limit > 10_000 {
            return Err(StoreError::InvalidInput);
        }
        let after = i64::try_from(after_sequence).map_err(|_| StoreError::Exhausted)?;
        let limit = i64::try_from(limit).map_err(|_| StoreError::Exhausted)?;
        let mut client = self.client()?;
        let range = client
            .query_one(
                "SELECT min(sequence), COALESCE(max(sequence),0) FROM outbox",
                &[],
            )
            .map_err(map_database_error)?;
        let oldest: Option<i64> = range.get(0);
        let current: i64 = range.get(1);
        if oldest.is_some_and(|value| after.saturating_add(1) < value) {
            return Ok(WatchBatch::SnapshotRequired {
                oldest_available: u64::try_from(oldest.unwrap_or(0))
                    .map_err(|_| StoreError::CorruptSnapshot)?,
                current: u64::try_from(current).map_err(|_| StoreError::CorruptSnapshot)?,
            });
        }
        let rows = client.query("SELECT sequence,resource_id,resource_version,event_kind FROM outbox WHERE sequence>$1 ORDER BY sequence LIMIT $2", &[&after, &limit]).map_err(map_database_error)?;
        let mut events = Vec::with_capacity(rows.len());
        let mut expected_sequence = after.saturating_add(1);
        for row in rows {
            let sequence: i64 = row.get(0);
            if sequence != expected_sequence {
                return Ok(WatchBatch::SnapshotRequired {
                    oldest_available: u64::try_from(oldest.unwrap_or(0))
                        .map_err(|_| StoreError::CorruptSnapshot)?,
                    current: u64::try_from(current).map_err(|_| StoreError::CorruptSnapshot)?,
                });
            }
            events.push(OutboxEvent {
                sequence: u64::try_from(sequence).map_err(|_| StoreError::CorruptSnapshot)?,
                resource_id: ResourceId(row.get(1)),
                resource_version: ResourceVersion(
                    u64::try_from(row.get::<_, i64>(2)).map_err(|_| StoreError::CorruptSnapshot)?,
                ),
                kind: row.get(3),
            });
            expected_sequence = expected_sequence.saturating_add(1);
        }
        Ok(WatchBatch::Events(events))
    }
}

impl NodeRepository for PostgresRepository {
    fn enroll_node(
        &mut self,
        holder: &str,
        peer: &AuthenticatedNodePeer,
        request: &NodeEnrollRequest,
        _now_ms: u64,
    ) -> Result<NodeEnrollResponse, StoreError> {
        request.validate()?;
        validate_peer(peer)?;
        check_actor(holder)?;
        let fingerprint = node_request_fingerprint("enroll", request)?;
        self.serializable(|transaction| {
            let controller_epoch = require_postgres_holder(transaction, holder)?;
            let cluster_incarnation = postgres_cluster_incarnation(transaction)?;
            let current = transaction.query_opt(
                "SELECT i.certificate_sha256,s.session_epoch FROM node_identities i LEFT JOIN node_sessions s ON s.node_id=i.node_id WHERE i.node_id=$1 FOR UPDATE OF i",
                &[&request.node_id.0],
            )?;
            if current
                .as_ref()
                .is_some_and(|row| row.get::<_, String>(0) != peer.certificate_sha256)
            {
                return Err(StoreError::Unauthenticated.into());
            }
            if let Some(response) = replay_postgres_node_request::<NodeEnrollResponse>(
                transaction,
                &request.request_id,
                &fingerprint,
            )? {
                return Ok(response);
            }
            let session_epoch = if let Some(row) = current {
                row.get::<_, Option<i64>>(1)
                    .unwrap_or(0)
                    .checked_add(1)
                    .ok_or(StoreError::Exhausted)?
            } else {
                transaction.execute(
                    "INSERT INTO node_identities(node_id,certificate_sha256) VALUES($1,$2)",
                    &[&request.node_id.0, &peer.certificate_sha256],
                )?;
                1
            };
            let capacity = serde_json::to_value(request.capacity)
                .map_err(|_| StoreError::InvalidInput)?;
            let allocatable = serde_json::to_value(request.allocatable)
                .map_err(|_| StoreError::InvalidInput)?;
            let labels = serde_json::to_value(&request.labels)
                .map_err(|_| StoreError::InvalidInput)?;
            let conditions = serde_json::json!([]);
            let advertise_address = request.advertise_address.to_string();
            transaction.execute(
                "INSERT INTO node_sessions(node_id,session_epoch,controller_epoch,boot_id,agent_incarnation,protocol_major,protocol_minor,state,observed_revision,capacity,allocatable,labels,conditions,advertise_address,agent_version,platform_version,cluster_incarnation) VALUES($1,$2,$3,$4,$5,$6,$7,'ready',0,$8,$9,$10,$11,$12::text::inet,$13,$14,$15) ON CONFLICT(node_id) DO UPDATE SET session_epoch=EXCLUDED.session_epoch,controller_epoch=EXCLUDED.controller_epoch,boot_id=EXCLUDED.boot_id,agent_incarnation=EXCLUDED.agent_incarnation,protocol_major=EXCLUDED.protocol_major,protocol_minor=EXCLUDED.protocol_minor,state='ready',last_heartbeat_at=clock_timestamp(),observed_revision=0,capacity=EXCLUDED.capacity,allocatable=EXCLUDED.allocatable,labels=EXCLUDED.labels,conditions=EXCLUDED.conditions,advertise_address=EXCLUDED.advertise_address,agent_version=COALESCE(EXCLUDED.agent_version,node_sessions.agent_version),platform_version=COALESCE(EXCLUDED.platform_version,node_sessions.platform_version),cluster_incarnation=EXCLUDED.cluster_incarnation",
                &[&request.node_id.0, &session_epoch, &controller_epoch, &request.boot_id, &request.agent_incarnation, &i32::from(request.protocol_major), &i32::from(request.protocol_minor), &capacity, &allocatable, &labels, &conditions, &advertise_address, &request.agent_version, &request.platform_version, &cluster_incarnation],
            )?;
            let assignment_revision = postgres_assignment_revision(transaction)?;
            let response = NodeEnrollResponse {
                schema_version: 1,
                request_id: request.request_id.clone(),
                node_id: request.node_id.clone(),
                session_epoch: u64::try_from(session_epoch).map_err(|_| StoreError::CorruptSnapshot)?,
                controller_epoch: u64::try_from(controller_epoch).map_err(|_| StoreError::CorruptSnapshot)?,
                cluster_incarnation,
                heartbeat_interval_ms: 5_000,
                assignment_revision,
            };
            remember_postgres_node_request(transaction, &request.request_id, &request.node_id, &fingerprint, &response)?;
            Ok(response)
        })
    }

    fn heartbeat_node(
        &mut self,
        holder: &str,
        peer: &AuthenticatedNodePeer,
        request: &NodeHeartbeatRequest,
        _now_ms: u64,
    ) -> Result<NodeHeartbeatResponse, StoreError> {
        request.validate()?;
        validate_peer(peer)?;
        check_actor(holder)?;
        let fingerprint = node_request_fingerprint("heartbeat", request)?;
        self.serializable(|transaction| {
            let controller_epoch = require_postgres_holder(transaction, holder)?;
            if u64::try_from(controller_epoch).map_err(|_| StoreError::CorruptSnapshot)?
                != request.controller_epoch
            {
                return Err(StoreError::Fenced.into());
            }
            let state = require_postgres_node_session(
                transaction,
                peer,
                &request.node_id,
                request.session_epoch,
                request.controller_epoch,
                &request.cluster_incarnation,
                Some((&request.boot_id, &request.agent_incarnation)),
            )?;
            if let Some(response) = replay_postgres_node_request::<NodeHeartbeatResponse>(
                transaction,
                &request.request_id,
                &fingerprint,
            )? {
                return Ok(response);
            }
            let capacity = serde_json::to_value(request.capacity)
                .map_err(|_| StoreError::InvalidInput)?;
            let allocatable = serde_json::to_value(request.allocatable)
                .map_err(|_| StoreError::InvalidInput)?;
            let labels = serde_json::to_value(&request.labels)
                .map_err(|_| StoreError::InvalidInput)?;
            let conditions = serde_json::to_value(&request.conditions)
                .map_err(|_| StoreError::InvalidInput)?;
            let advertise_address = request.advertise_address.to_string();
            let state = if matches!(state, NodeState::Draining | NodeState::Deleted) {
                state
            } else {
                NodeState::Ready
            };
            transaction.execute(
                "UPDATE node_sessions SET state=$2,last_heartbeat_at=clock_timestamp(),observed_revision=$3,capacity=$4,allocatable=$5,labels=$6,conditions=$7,advertise_address=$8::text::inet,agent_version=COALESCE($9,agent_version),platform_version=COALESCE($10,platform_version) WHERE node_id=$1",
                &[&request.node_id.0, &node_state_name(state), &i64::try_from(request.observed_revision).map_err(|_| StoreError::Exhausted)?, &capacity, &allocatable, &labels, &conditions, &advertise_address, &request.agent_version, &request.platform_version],
            )?;
            let version: i64 = transaction
                .query_one("SELECT nextval('resource_version_seq')", &[])?
                .get(0);
            write_postgres_event(
                transaction,
                &ResourceId(request.node_id.0.clone()),
                ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?),
                "endpoint.heartbeat",
                holder,
                &serde_json::json!({
                    "state": node_state_name(state),
                    "advertise_address": advertise_address,
                    "node_session_epoch": request.session_epoch,
                }),
            )?;
            let response = NodeHeartbeatResponse {
                schema_version: 1,
                request_id: request.request_id.clone(),
                node_id: request.node_id.clone(),
                session_epoch: request.session_epoch,
                controller_epoch: request.controller_epoch,
                cluster_incarnation: postgres_cluster_incarnation(transaction)?,
                state,
                assignment_revision: postgres_assignment_revision(transaction)?,
            };
            remember_postgres_node_request(transaction, &request.request_id, &request.node_id, &fingerprint, &response)?;
            Ok(response)
        })
    }

    fn watch_node_assignments(
        &mut self,
        holder: &str,
        peer: &AuthenticatedNodePeer,
        request: &AssignmentWatchRequest,
        providers: &NodeProviderEndpoints,
        _now_ms: u64,
    ) -> Result<AssignmentWatchResponse, StoreError> {
        request.validate()?;
        validate_peer(peer)?;
        check_actor(holder)?;
        self.serializable(|transaction| {
            let epoch = require_postgres_holder(transaction, holder)?;
            if u64::try_from(epoch).map_err(|_| StoreError::CorruptSnapshot)?
                != request.controller_epoch
            {
                return Err(StoreError::Fenced.into());
            }
            require_postgres_node_session(
                transaction,
                peer,
                &request.node_id,
                request.session_epoch,
                request.controller_epoch,
                &request.cluster_incarnation,
                None,
            )?;
            let revision = postgres_assignment_revision(transaction)?;
            let changed = request.after_revision != revision;
            let assignments = if changed {
                validate_provider_endpoints(providers)?;
                let rows = transaction.query(
                    "SELECT p.body,s.body,r.body FROM placements p LEFT JOIN control_resources s ON s.resource_id=p.service_id AND s.resource_kind='service' LEFT JOIN control_resources r ON r.resource_id=(p.body->>'revision_id') AND r.resource_kind='revision' WHERE p.node_id=$1 AND p.controller_epoch=$2 AND (p.body->>'node_session_epoch')::bigint=$3 ORDER BY p.placement_id LIMIT $4",
                    &[&request.node_id.0, &i64::try_from(request.controller_epoch).map_err(|_| StoreError::Exhausted)?, &i64::try_from(request.session_epoch).map_err(|_| StoreError::Exhausted)?, &i64::try_from(request.limit).map_err(|_| StoreError::Exhausted)?],
                )?;
                rows.into_iter()
                    .map(|row| {
                        let placement: Placement = serde_json::from_value(row.get(0))
                            .map_err(|_| StoreError::CorruptSnapshot)?;
                        let service: Service = serde_json::from_value(
                            row.get::<_, Option<serde_json::Value>>(1)
                                .ok_or(StoreError::CorruptSnapshot)?,
                        ).map_err(|_| StoreError::CorruptSnapshot)?;
                        let revision: Revision = serde_json::from_value(
                            row.get::<_, Option<serde_json::Value>>(2)
                                .ok_or(StoreError::CorruptSnapshot)?,
                        ).map_err(|_| StoreError::CorruptSnapshot)?;
                        executable_assignment(placement, &service, revision, providers)
                            .map_err(Into::into)
                    })
                    .collect::<Result<Vec<ExecutableAssignment>, PostgresOperationError>>()?
            } else {
                Vec::new()
            };
            Ok(AssignmentWatchResponse {
                schema_version: 1,
                request_id: request.request_id.clone(),
                node_id: request.node_id.clone(),
                session_epoch: request.session_epoch,
                controller_epoch: request.controller_epoch,
                cluster_incarnation: postgres_cluster_incarnation(transaction)?,
                mode: if changed { AssignmentWatchMode::Snapshot } else { AssignmentWatchMode::Unchanged },
                revision,
                assignments,
            })
        })
    }

    fn report_node_assignments(
        &mut self,
        holder: &str,
        peer: &AuthenticatedNodePeer,
        request: &AssignmentReportRequest,
        _now_ms: u64,
    ) -> Result<AssignmentReportResponse, StoreError> {
        request.validate()?;
        validate_peer(peer)?;
        check_actor(holder)?;
        let fingerprint = node_request_fingerprint("report", request)?;
        self.serializable(|transaction| {
            let epoch = require_postgres_holder(transaction, holder)?;
            if u64::try_from(epoch).map_err(|_| StoreError::CorruptSnapshot)?
                != request.controller_epoch
            {
                return Err(StoreError::Fenced.into());
            }
            require_postgres_node_session(
                transaction,
                peer,
                &request.node_id,
                request.session_epoch,
                request.controller_epoch,
                &request.cluster_incarnation,
                None,
            )?;
            if let Some(response) = replay_postgres_node_request::<AssignmentReportResponse>(
                transaction,
                &request.request_id,
                &fingerprint,
            )? {
                return Ok(response);
            }
            for report in &request.reports {
                let row = transaction.query_opt(
                    "SELECT node_id,controller_epoch,(body->>'node_session_epoch')::bigint,(body->>'placement_generation')::bigint FROM placements WHERE placement_id=$1 FOR UPDATE",
                    &[&report.placement_id],
                )?.ok_or(StoreError::NotFound)?;
                if row.get::<_, String>(0) != request.node_id.0
                    || u64::try_from(row.get::<_, i64>(1)).map_err(|_| StoreError::CorruptSnapshot)? != request.controller_epoch
                    || u64::try_from(row.get::<_, i64>(2)).map_err(|_| StoreError::CorruptSnapshot)? != request.session_epoch
                    || u64::try_from(row.get::<_, i64>(3)).map_err(|_| StoreError::CorruptSnapshot)? != report.placement_generation
                {
                    return Err(StoreError::Fenced.into());
                }
            }
            for report in &request.reports {
                transaction.execute(
                    "INSERT INTO placement_reports(placement_id,node_id,placement_generation,state,detail_code,session_epoch,ready_since_at) VALUES($1,$2,$3,$4,$5,$6,CASE WHEN $4='ready' THEN clock_timestamp() ELSE NULL END) ON CONFLICT(placement_id) DO UPDATE SET node_id=EXCLUDED.node_id,placement_generation=EXCLUDED.placement_generation,state=EXCLUDED.state,detail_code=EXCLUDED.detail_code,session_epoch=EXCLUDED.session_epoch,reported_at=clock_timestamp(),ready_since_at=CASE WHEN EXCLUDED.state<>'ready' THEN NULL WHEN placement_reports.state='ready' AND placement_reports.node_id=EXCLUDED.node_id AND placement_reports.placement_generation=EXCLUDED.placement_generation AND placement_reports.session_epoch=EXCLUDED.session_epoch THEN placement_reports.ready_since_at ELSE clock_timestamp() END",
                    &[&report.placement_id, &request.node_id.0, &i64::try_from(report.placement_generation).map_err(|_| StoreError::Exhausted)?, &assignment_report_state_name(report.state), &report.detail_code, &i64::try_from(request.session_epoch).map_err(|_| StoreError::Exhausted)?],
                )?;
                let version: i64 = transaction
                    .query_one("SELECT nextval('resource_version_seq')", &[])?
                    .get(0);
                write_postgres_event(
                    transaction,
                    &ResourceId(report.placement_id.clone()),
                    ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?),
                    "endpoint.reported",
                    holder,
                    &serde_json::json!({
                        "state": assignment_report_state_name(report.state),
                        "placement_generation": report.placement_generation,
                        "node_session_epoch": request.session_epoch,
                    }),
                )?;
            }
            let response = AssignmentReportResponse {
                schema_version: 1,
                request_id: request.request_id.clone(),
                node_id: request.node_id.clone(),
                session_epoch: request.session_epoch,
                controller_epoch: request.controller_epoch,
                cluster_incarnation: postgres_cluster_incarnation(transaction)?,
                accepted: request.reports.len(),
                assignment_revision: postgres_assignment_revision(transaction)?,
            };
            remember_postgres_node_request(transaction, &request.request_id, &request.node_id, &fingerprint, &response)?;
            Ok(response)
        })
    }

    fn watch_ready_endpoints(
        &mut self,
        holder: &str,
        projects: &BTreeSet<ProjectId>,
        request: &EndpointWatchRequest,
        _now_ms: u64,
    ) -> Result<EndpointWatchResponse, StoreError> {
        request.validate()?;
        check_actor(holder)?;
        if projects.is_empty() || projects.iter().any(|project| !valid_simple(&project.0)) {
            return Err(StoreError::InvalidInput);
        }
        self.serializable(|transaction| {
            let controller_epoch = u64::try_from(require_postgres_holder(transaction, holder)?)
                .map_err(|_| StoreError::CorruptSnapshot)?;
            let revision = postgres_endpoint_revision(transaction)?;
            if request.snapshot_revision.is_some_and(|value| value != revision) {
                return Err(StoreError::Conflict.into());
            }
            if request.snapshot_revision.is_none()
                && request.quota_page_after.is_none()
                && request.function_page_after.is_none()
                && request.page_after.is_none()
                && request.after_revision == revision
            {
                return Ok(EndpointWatchResponse {
                    schema_version: 1,
                    request_id: request.request_id.clone(),
                    mode: AssignmentWatchMode::Unchanged,
                    revision,
                    controller_epoch,
                    quotas: Vec::new(),
                    functions: Vec::new(),
                    endpoints: Vec::new(),
                    next_quota_page_after: None,
                    next_function_page_after: None,
                    next_page_after: None,
                });
            }
            let after = request.page_after.as_deref().unwrap_or("");
            let quota_after = request.quota_page_after.as_deref().unwrap_or("");
            let function_after = request.function_page_after.as_deref().unwrap_or("");
            let fetch_limit = request.limit.checked_add(1).ok_or(StoreError::Exhausted)?;
            let project_ids = projects.iter().map(|project| project.0.as_str()).collect::<Vec<_>>();
            let (quotas, next_quota_page_after) = if request.function_page_after.is_none()
                && request.page_after.is_none()
            {
                let mut rows = transaction
                    .query(
                        "SELECT resource_id,body FROM control_resources WHERE resource_kind='project' AND project_id=ANY($1) AND resource_id>$2 ORDER BY resource_id LIMIT $3",
                        &[&project_ids, &quota_after, &i64::try_from(fetch_limit).map_err(|_| StoreError::Exhausted)?],
                    )?;
                let next_quota_page_after = if rows.len() > request.limit {
                    rows.truncate(request.limit);
                    rows.last().map(|row| row.get::<_, String>(0))
                } else {
                    None
                };
                let quotas = rows
                    .into_iter()
                    .map(|row| {
                        serde_json::from_value::<Project>(row.get(1))
                            .map_err(|_| StoreError::CorruptSnapshot)
                    })
                    .collect::<Result<Vec<_>, StoreError>>()?
                    .into_iter()
                    .filter_map(project_ready_quota)
                    .collect();
                (quotas, next_quota_page_after)
            } else {
                (Vec::new(), None)
            };
            let (functions, next_function_page_after) = if next_quota_page_after.is_none()
                && request.page_after.is_none()
            {
                let mut rows = transaction.query(
                    "SELECT f.resource_id,f.body,r.body FROM control_resources f LEFT JOIN control_resources r ON r.resource_kind='function_revision' AND r.resource_id=f.body#>>'{spec,revision_id}' WHERE f.resource_kind='function' AND f.project_id=ANY($1) AND f.resource_id>$2 ORDER BY f.resource_id LIMIT $3",
                    &[&project_ids, &function_after, &i64::try_from(fetch_limit).map_err(|_| StoreError::Exhausted)?],
                )?;
                let next = if rows.len() > request.limit {
                    rows.truncate(request.limit);
                    rows.last().map(|row| row.get::<_, String>(0))
                } else {
                    None
                };
                let functions = rows
                    .into_iter()
                    .map(|row| {
                        let function = serde_json::from_value::<Function>(row.get(1))
                            .map_err(|_| StoreError::CorruptSnapshot)?;
                        let revision = serde_json::from_value::<FunctionRevision>(
                            row.get::<_, Option<serde_json::Value>>(2)
                                .ok_or(StoreError::CorruptSnapshot)?,
                        )
                            .map_err(|_| StoreError::CorruptSnapshot)?;
                        if revision.function_id.0 != function.metadata.id.0
                            || revision.metadata.id.0 != function.spec.revision_id.0
                        {
                            return Err(StoreError::CorruptSnapshot);
                        }
                        Ok(ReadyFunction { function, revision })
                    })
                    .collect::<Result<Vec<_>, StoreError>>()?;
                (functions, next)
            } else {
                (Vec::new(), None)
            };
            let rows = if next_quota_page_after.is_none()
                && next_function_page_after.is_none()
            {
                transaction.query(
                    "SELECT p.body,host(n.advertise_address) FROM placements p JOIN placement_reports r ON r.placement_id=p.placement_id JOIN node_sessions n ON n.node_id=p.node_id JOIN control_resources s ON s.resource_id=p.service_id AND s.resource_kind='service' WHERE p.placement_id>$1 AND s.project_id=ANY($2) AND r.state='ready' AND r.placement_generation=(p.body->>'placement_generation')::bigint AND r.session_epoch=(p.body->>'node_session_epoch')::bigint AND n.state='ready' AND n.session_epoch=(p.body->>'node_session_epoch')::bigint AND n.controller_epoch=p.controller_epoch AND p.controller_epoch=$4 ORDER BY p.placement_id LIMIT $3",
                    &[&after, &project_ids, &i64::try_from(fetch_limit).map_err(|_| StoreError::Exhausted)?, &i64::try_from(controller_epoch).map_err(|_| StoreError::Exhausted)?],
                )?
            } else {
                Vec::new()
            };
            let mut endpoints = rows
                .into_iter()
                .map(|row| {
                    let placement: Placement = serde_json::from_value(row.get(0))
                        .map_err(|_| StoreError::CorruptSnapshot)?;
                    let address = row
                        .get::<_, String>(1)
                        .parse()
                        .map_err(|_| StoreError::CorruptSnapshot)?;
                    Ok(ready_endpoint(placement, address, revision))
                })
                .collect::<Result<Vec<_>, StoreError>>()?;
            let next_page_after = if endpoints.len() > request.limit {
                endpoints.truncate(request.limit);
                endpoints.last().map(|endpoint| endpoint.placement_id.clone())
            } else {
                None
            };
            Ok(EndpointWatchResponse {
                schema_version: 1,
                request_id: request.request_id.clone(),
                mode: AssignmentWatchMode::Snapshot,
                revision,
                controller_epoch,
                quotas,
                functions,
                endpoints,
                next_quota_page_after,
                next_function_page_after,
                next_page_after,
            })
        })
    }
}

struct RolloutDecision {
    service: Service,
    actions: Vec<RolloutAction>,
    active: bool,
    changed: bool,
}

fn reconcile_service_rollout(
    service: &Service,
    observations: &[ReplicaObservation],
    now_ms: u64,
) -> Result<RolloutDecision, StoreError> {
    let policy =
        RolloutPolicy::from_service(&service.spec).map_err(|_| StoreError::InvalidInput)?;
    let previous_status = service.status.clone();
    let mut updated = service.clone();
    let desired_revision = service.spec.revision.clone();
    let mut durable = service.status.rollout.clone().unwrap_or_else(|| {
        let stable_revision = observations
            .iter()
            .filter(|item| item.lifecycle != ReplicaLifecycle::Terminal)
            .map(|item| item.revision_id.clone())
            .filter(|revision| revision != &desired_revision)
            .min()
            .unwrap_or_else(|| desired_revision.clone());
        let spec_generation = if stable_revision == desired_revision {
            service.metadata.generation
        } else {
            service.metadata.generation.saturating_sub(1)
        };
        DurableRollout::stable(stable_revision, spec_generation, now_ms)
    });
    if durable.spec_generation > service.metadata.generation {
        return Err(StoreError::CorruptSnapshot);
    }
    while durable.spec_generation < service.metadata.generation {
        let expected = durable.spec_generation;
        RolloutController::update(
            &mut durable,
            expected,
            desired_revision.clone(),
            UpdateMode::Supersede,
            now_ms,
        )
        .map_err(|_| StoreError::Conflict)?;
    }
    let actions = RolloutController::reconcile(&mut durable, policy, observations, now_ms)
        .map_err(|_| StoreError::InvalidInput)?;
    let availability = RolloutController::availability(policy, observations, now_ms)
        .map_err(|_| StoreError::InvalidInput)?;
    updated.status.observed_generation = durable.spec_generation;
    updated.status.desired_replicas = service.spec.replicas;
    updated.status.assigned_replicas = availability.total_replicas;
    updated.status.ready_replicas = availability.total_available;
    updated.status.rollout = Some(durable);
    let active = !matches!(
        updated
            .status
            .rollout
            .as_ref()
            .map(|rollout| &rollout.state),
        Some(RolloutState::Stable { .. })
    );
    Ok(RolloutDecision {
        changed: updated.status != previous_status,
        service: updated,
        actions,
        active,
    })
}

fn rollout_action_key(service: &Service, action: &RolloutAction) -> Result<String, StoreError> {
    let key = match action {
        RolloutAction::Start { key, .. }
        | RolloutAction::Stop { key, .. }
        | RolloutAction::RecordRollback { key, .. } => key,
    };
    serde_json::to_string(&(&service.metadata.id, key)).map_err(|_| StoreError::InvalidInput)
}

const fn rollout_action_kind(action: &RolloutAction) -> &'static str {
    match action {
        RolloutAction::Start { .. } => "start",
        RolloutAction::Stop { .. } => "stop",
        RolloutAction::RecordRollback { .. } => "record_rollback",
    }
}

fn persist_postgres_rollout_status(
    transaction: &mut Transaction<'_>,
    service: &Service,
    actor: &str,
) -> Result<(), PostgresOperationError> {
    let expected =
        i64::try_from(service.metadata.resource_version.0).map_err(|_| StoreError::Exhausted)?;
    let version: i64 = transaction
        .query_one("SELECT nextval('resource_version_seq')", &[])?
        .get(0);
    let mut stored = service.clone();
    stored.metadata.resource_version =
        ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?);
    let body = serde_json::to_value(&stored).map_err(|_| StoreError::InvalidInput)?;
    let updated = transaction.execute(
        "UPDATE control_resources SET resource_version=$2,body=$3 WHERE resource_id=$1 AND resource_kind='service' AND resource_version=$4",
        &[&service.metadata.id.0, &version, &body, &expected],
    )?;
    if updated != 1 {
        return Err(StoreError::Conflict.into());
    }
    write_postgres_event(
        transaction,
        &service.metadata.id,
        stored.metadata.resource_version,
        "service.rollout.checkpointed",
        actor,
        &body,
    )
}

fn reserve_postgres_rollout_action(
    transaction: &mut Transaction<'_>,
    service: &Service,
    action: &RolloutAction,
    controller_epoch: u64,
) -> Result<bool, PostgresOperationError> {
    require_postgres_epoch(transaction, controller_epoch)?;
    let key = rollout_action_key(service, action)?;
    let epoch = i64::try_from(controller_epoch).map_err(|_| StoreError::Exhausted)?;
    transaction
        .execute(
            "INSERT INTO rollout_action_keys(action_key,service_id,action_kind,controller_epoch) VALUES($1,$2,$3,$4) ON CONFLICT(action_key) DO NOTHING",
            &[&key, &service.metadata.id.0, &rollout_action_kind(action), &epoch],
        )
        .map(|rows| rows == 1)
        .map_err(Into::into)
}

fn write_postgres_rollout_evidence(
    transaction: &mut Transaction<'_>,
    service: &Service,
    evidence: &crate::rollout::RolloutEvidence,
    actor: &str,
) -> Result<(), PostgresOperationError> {
    let version: i64 = transaction
        .query_one(
            "SELECT resource_version FROM control_resources WHERE resource_id=$1 AND resource_kind='service'",
            &[&service.metadata.id.0],
        )?
        .get(0);
    let body = serde_json::to_value(evidence).map_err(|_| StoreError::InvalidInput)?;
    write_postgres_event(
        transaction,
        &service.metadata.id,
        ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?),
        "service.rollout.rollback",
        actor,
        &body,
    )
}

fn require_postgres_holder(
    transaction: &mut Transaction<'_>,
    holder: &str,
) -> Result<i64, PostgresOperationError> {
    transaction
        .query_opt(
            "SELECT l.fencing_epoch FROM leader_lease l JOIN cluster_state c ON c.singleton=l.singleton AND c.incarnation=l.cluster_incarnation WHERE l.singleton=true AND l.holder=$1 AND l.expires_at>clock_timestamp() FOR UPDATE OF l",
            &[&holder],
        )?
        .map(|row| row.get(0))
        .ok_or_else(|| StoreError::Fenced.into())
}

fn postgres_cluster_incarnation(
    transaction: &mut Transaction<'_>,
) -> Result<String, PostgresOperationError> {
    transaction
        .query_opt(
            "SELECT incarnation FROM cluster_state WHERE singleton=true FOR SHARE",
            &[],
        )?
        .map(|row| row.get(0))
        .ok_or_else(|| StoreError::CorruptSnapshot.into())
}

fn checked_capacity_add(
    total: Capacity,
    placement: &ObservedPlacement,
) -> Result<Capacity, StoreError> {
    Ok(Capacity {
        cpu_millis: total
            .cpu_millis
            .checked_add(placement.requested.cpu_millis)
            .ok_or(StoreError::Exhausted)?,
        memory_bytes: total
            .memory_bytes
            .checked_add(placement.requested.memory_bytes)
            .ok_or(StoreError::Exhausted)?,
        tasks: total
            .tasks
            .checked_add(placement.requested.tasks)
            .ok_or(StoreError::Exhausted)?,
    })
}

fn apply_schedule_action(
    transaction: &mut Transaction<'_>,
    action: &ScheduleAction,
    actor: &str,
) -> Result<(), PostgresOperationError> {
    match action {
        ScheduleAction::Create(placement) => {
            require_postgres_epoch(transaction, placement.controller_epoch)?;
            let version: i64 = transaction
                .query_one("SELECT nextval('resource_version_seq')", &[])?
                .get(0);
            let body = serde_json::to_value(placement).map_err(|_| StoreError::InvalidInput)?;
            transaction.execute(
                "INSERT INTO placements(placement_id,service_id,replica_ordinal,node_id,controller_epoch,body) VALUES($1,$2,$3,$4,$5,$6)",
                &[&placement.id.0, &placement.service_id.0, &i32::try_from(placement.replica_ordinal).map_err(|_| StoreError::Exhausted)?, &placement.node_id.0, &i64::try_from(placement.controller_epoch).map_err(|_| StoreError::Exhausted)?, &body],
            ).map_err(map_placement_database_error)?;
            for port in placement.ports.values() {
                transaction.execute(
                    "INSERT INTO port_reservations(node_id,host_port,placement_id) VALUES($1,$2,$3)",
                    &[&placement.node_id.0, &i32::from(*port), &placement.id.0],
                ).map_err(map_placement_database_error)?;
            }
            write_postgres_event(
                transaction,
                &ResourceId(placement.id.0.clone()),
                ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?),
                "placement.created",
                actor,
                &body,
            )
        }
        ScheduleAction::Fence {
            placement_id,
            controller_epoch,
        }
        | ScheduleAction::Evict {
            placement_id,
            controller_epoch,
            ..
        } => {
            require_postgres_epoch(transaction, *controller_epoch)?;
            let row = transaction.query_opt(
                "SELECT body FROM placements WHERE placement_id=$1 AND controller_epoch<=$2 FOR UPDATE",
                &[&placement_id.0, &i64::try_from(*controller_epoch).map_err(|_| StoreError::Exhausted)?],
            )?.ok_or(StoreError::NotFound)?;
            let body: serde_json::Value = row.get(0);
            transaction.execute(
                "DELETE FROM placement_reports WHERE placement_id=$1",
                &[&placement_id.0],
            )?;
            transaction.execute(
                "DELETE FROM port_reservations WHERE placement_id=$1",
                &[&placement_id.0],
            )?;
            transaction.execute(
                "DELETE FROM placements WHERE placement_id=$1",
                &[&placement_id.0],
            )?;
            let version: i64 = transaction
                .query_one("SELECT nextval('resource_version_seq')", &[])?
                .get(0);
            let kind = if matches!(action, ScheduleAction::Fence { .. }) {
                "placement.fenced"
            } else {
                "placement.evicted"
            };
            write_postgres_event(
                transaction,
                &ResourceId(placement_id.0.clone()),
                ResourceVersion(u64::try_from(version).map_err(|_| StoreError::Exhausted)?),
                kind,
                actor,
                &body,
            )
        }
    }
}

fn require_postgres_node_session(
    transaction: &mut Transaction<'_>,
    peer: &AuthenticatedNodePeer,
    node_id: &NodeId,
    session_epoch: u64,
    controller_epoch: u64,
    cluster_incarnation: &str,
    incarnation: Option<(&str, &str)>,
) -> Result<NodeState, PostgresOperationError> {
    let row = transaction.query_opt(
        "SELECT i.certificate_sha256,s.session_epoch,s.controller_epoch,s.boot_id,s.agent_incarnation,s.state,s.cluster_incarnation FROM node_identities i JOIN node_sessions s ON s.node_id=i.node_id JOIN cluster_state c ON c.singleton=true AND c.incarnation=s.cluster_incarnation WHERE i.node_id=$1 FOR UPDATE OF s",
        &[&node_id.0],
    )?.ok_or(StoreError::NotFound)?;
    if row.get::<_, String>(0) != peer.certificate_sha256 {
        return Err(StoreError::Unauthenticated.into());
    }
    if u64::try_from(row.get::<_, i64>(1)).map_err(|_| StoreError::CorruptSnapshot)?
        != session_epoch
        || u64::try_from(row.get::<_, i64>(2)).map_err(|_| StoreError::CorruptSnapshot)?
            != controller_epoch
        || row.get::<_, String>(6) != cluster_incarnation
        || incarnation.is_some_and(|(boot, agent)| {
            row.get::<_, String>(3) != boot || row.get::<_, String>(4) != agent
        })
    {
        return Err(StoreError::Fenced.into());
    }
    parse_node_state(&row.get::<_, String>(5)).ok_or_else(|| StoreError::CorruptSnapshot.into())
}

fn replay_postgres_node_request<T: serde::de::DeserializeOwned>(
    transaction: &mut Transaction<'_>,
    request_id: &str,
    fingerprint: &str,
) -> Result<Option<T>, PostgresOperationError> {
    let Some(row) = transaction.query_opt(
        "SELECT r.request_fingerprint,r.response FROM node_api_requests r JOIN cluster_state c ON c.singleton=true AND c.incarnation=r.cluster_incarnation WHERE r.request_id=$1",
        &[&request_id],
    )?
    else {
        return Ok(None);
    };
    if row.get::<_, String>(0) != fingerprint {
        return Err(StoreError::IdempotencyMismatch.into());
    }
    serde_json::from_value(row.get(1))
        .map(Some)
        .map_err(|_| StoreError::CorruptSnapshot.into())
}

fn remember_postgres_node_request<T: Serialize>(
    transaction: &mut Transaction<'_>,
    request_id: &str,
    node_id: &NodeId,
    fingerprint: &str,
    response: &T,
) -> Result<(), PostgresOperationError> {
    let response = serde_json::to_value(response).map_err(|_| StoreError::InvalidInput)?;
    transaction.execute(
        "INSERT INTO node_api_requests(request_id,node_id,request_fingerprint,response,cluster_incarnation) SELECT $1,$2,$3,$4,incarnation FROM cluster_state WHERE singleton=true ON CONFLICT(request_id) DO UPDATE SET node_id=EXCLUDED.node_id,request_fingerprint=EXCLUDED.request_fingerprint,response=EXCLUDED.response,created_at=clock_timestamp(),cluster_incarnation=EXCLUDED.cluster_incarnation WHERE node_api_requests.cluster_incarnation<>EXCLUDED.cluster_incarnation",
        &[&request_id, &node_id.0, &fingerprint, &response],
    )?;
    Ok(())
}

fn postgres_assignment_revision(
    transaction: &mut Transaction<'_>,
) -> Result<u64, PostgresOperationError> {
    let revision: i64 = transaction
        .query_one(
            "SELECT COALESCE(max(sequence),0) FROM outbox WHERE event_kind LIKE 'placement.%'",
            &[],
        )?
        .get(0);
    u64::try_from(revision).map_err(|_| StoreError::CorruptSnapshot.into())
}

fn postgres_endpoint_revision(
    transaction: &mut Transaction<'_>,
) -> Result<u64, PostgresOperationError> {
    let revision: i64 = transaction
        .query_one(
            "SELECT COALESCE(max(sequence),0) FROM outbox WHERE event_kind LIKE 'placement.%' OR event_kind LIKE 'endpoint.%' OR event_kind LIKE 'project.%' OR event_kind LIKE 'function.%' OR event_kind LIKE 'function_revision.%' OR event_kind LIKE 'controller.%'",
            &[],
        )?
        .get(0);
    u64::try_from(revision).map_err(|_| StoreError::CorruptSnapshot.into())
}

fn ready_endpoint(
    placement: Placement,
    address: std::net::IpAddr,
    resource_version: u64,
) -> ReadyEndpoint {
    ReadyEndpoint {
        placement_id: placement.id.0,
        service_id: placement.service_id.0,
        revision_id: placement.revision_id.0,
        node_id: placement.node_id.0,
        address,
        ports: placement.ports,
        controller_epoch: placement.controller_epoch,
        node_session_epoch: placement.node_session_epoch,
        placement_generation: placement.placement_generation,
        resource_version,
    }
}

fn project_ready_quota(project: Project) -> Option<ReadyProjectQuota> {
    let quota = project.spec.invocation_quota?;
    Some(ReadyProjectQuota {
        project_id: ProjectId(project.metadata.id.0),
        project_resource_version: project.metadata.resource_version.0,
        invocations_per_window: quota.invocations_per_window,
        window_ms: quota.window_ms,
        queued_limit: quota.queued_limit,
        in_flight_limit: quota.in_flight_limit,
    })
}

const fn node_state_name(state: NodeState) -> &'static str {
    match state {
        NodeState::Ready => "ready",
        NodeState::Suspect => "suspect",
        NodeState::NotReady => "not_ready",
        NodeState::Draining => "draining",
        NodeState::Deleted => "deleted",
    }
}

fn parse_node_state(value: &str) -> Option<NodeState> {
    match value {
        "ready" => Some(NodeState::Ready),
        "suspect" => Some(NodeState::Suspect),
        "not_ready" => Some(NodeState::NotReady),
        "draining" => Some(NodeState::Draining),
        "deleted" => Some(NodeState::Deleted),
        _ => None,
    }
}

const fn assignment_report_state_name(
    state: crate::node_api::AssignmentReportState,
) -> &'static str {
    match state {
        crate::node_api::AssignmentReportState::Starting => "starting",
        crate::node_api::AssignmentReportState::Ready => "ready",
        crate::node_api::AssignmentReportState::Stopped => "stopped",
        crate::node_api::AssignmentReportState::Failed => "failed",
    }
}

fn write_postgres_event(
    transaction: &mut Transaction<'_>,
    id: &ResourceId,
    version: ResourceVersion,
    action: &str,
    actor: &str,
    body: &serde_json::Value,
) -> Result<(), PostgresOperationError> {
    let version = i64::try_from(version.0).map_err(|_| StoreError::Exhausted)?;
    transaction.execute(
        "INSERT INTO audit_records(resource_id,resource_version,action,actor) VALUES($1,$2,$3,$4)",
        &[&id.0, &version, &action, &actor],
    )?;
    transaction.execute(
        "INSERT INTO outbox(resource_id,resource_version,event_kind,body) VALUES($1,$2,$3,$4)",
        &[&id.0, &version, &action, body],
    )?;
    Ok(())
}

fn require_postgres_epoch(
    transaction: &mut Transaction<'_>,
    epoch: u64,
) -> Result<(), PostgresOperationError> {
    let epoch = i64::try_from(epoch).map_err(|_| StoreError::Exhausted)?;
    if transaction.query_opt("SELECT l.fencing_epoch FROM leader_lease l JOIN cluster_state c ON c.singleton=l.singleton AND c.incarnation=l.cluster_incarnation WHERE l.singleton=true AND l.fencing_epoch=$1 AND l.expires_at>clock_timestamp() FOR UPDATE OF l", &[&epoch])?.is_none() {
        return Err(StoreError::Fenced.into());
    }
    Ok(())
}

fn map_placement_database_error(error: postgres::Error) -> PostgresOperationError {
    let mapped = error.as_db_error().and_then(|db| db.constraint()).map_or(
        StoreError::Unavailable,
        |constraint| {
            if constraint.contains("port_reservations") {
                StoreError::PortConflict
            } else {
                StoreError::AlreadyExists
            }
        },
    );
    if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
        PostgresOperationError::Store(mapped)
    } else {
        PostgresOperationError::Database(error)
    }
}

fn is_retryable(error: &postgres::Error) -> bool {
    matches!(error.code(), Some(code) if code == &SqlState::T_R_SERIALIZATION_FAILURE || code == &SqlState::T_R_DEADLOCK_DETECTED)
}

fn is_transport_error(error: &postgres::Error) -> bool {
    let mut source = error.source();
    while let Some(cause) = source {
        if cause.downcast_ref::<std::io::Error>().is_some() {
            return true;
        }
        source = cause.source();
    }
    false
}

fn trace_database_failure(stage: &'static str, error: &postgres::Error) {
    let sqlstate = error.code().map_or("none", |code| code.code());
    let category = if error.code().is_some() {
        "database"
    } else if is_transport_error(error) {
        "transport"
    } else {
        "client"
    };
    tracing::warn!(stage, category, sqlstate, "database operation failed");
}

fn map_database_error(error: postgres::Error) -> StoreError {
    match error.code() {
        Some(code) if code == &SqlState::UNIQUE_VIOLATION => StoreError::AlreadyExists,
        Some(code)
            if code == &SqlState::T_R_SERIALIZATION_FAILURE
                || code == &SqlState::T_R_DEADLOCK_DETECTED =>
        {
            StoreError::RetryLimit
        }
        _ => StoreError::Unavailable,
    }
}

/// Deterministic serializable repository for controller and migration tests.
#[derive(Clone, Debug)]
pub struct MemoryRepository {
    bounds: StoreBounds,
    projects: BTreeMap<ProjectId, Project>,
    services: BTreeMap<ResourceId, Service>,
    names: BTreeMap<(ProjectId, String), ResourceId>,
    placements: BTreeMap<crate::model::PlacementId, Placement>,
    ordinals: BTreeSet<(crate::model::ServiceId, u32)>,
    ports: BTreeSet<(crate::model::NodeId, u16)>,
    idempotency: BTreeMap<String, IdempotencyResult>,
    leader: Option<LeaderLease>,
    leader_incarnation: Option<String>,
    cluster_incarnation: String,
    audit: Vec<AuditRecord>,
    outbox: Vec<OutboxEvent>,
    next_resource_version: u64,
    next_sequence: u64,
    oldest_retained_sequence: u64,
    available: bool,
    next_resource_id: u64,
    nodes: BTreeMap<NodeId, StoredNodeSession>,
    node_requests: BTreeMap<String, StoredNodeRequest>,
    placement_reports: BTreeMap<PlacementId, StoredPlacementReport>,
    revisions: BTreeMap<RevisionId, Revision>,
    project_idempotency: BTreeMap<String, ProjectIdempotencyResult>,
    revision_idempotency: BTreeMap<String, RevisionIdempotencyResult>,
    bootstrap_idempotency: BTreeMap<String, BootstrapIdempotencyResult>,
    rollout_action_keys: BTreeSet<String>,
    functions: BTreeMap<FunctionId, Function>,
    function_names: BTreeMap<(ProjectId, String), FunctionId>,
    function_revisions: BTreeMap<FunctionRevisionId, FunctionRevision>,
    function_idempotency: BTreeMap<String, FunctionIdempotencyResult>,
    function_revision_idempotency: BTreeMap<String, FunctionRevisionIdempotencyResult>,
    function_bootstrap_idempotency: BTreeMap<String, FunctionBootstrapIdempotencyResult>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StoredNodeSession {
    certificate_sha256: String,
    session_epoch: u64,
    controller_epoch: u64,
    cluster_incarnation: String,
    boot_id: String,
    agent_incarnation: String,
    advertise_address: std::net::IpAddr,
    agent_version: Option<String>,
    platform_version: Option<String>,
    protocol_major: u16,
    protocol_minor: u16,
    state: NodeState,
    last_heartbeat_ms: u64,
    observed_revision: u64,
    capacity: Capacity,
    allocatable: Capacity,
    labels: BTreeMap<String, String>,
    conditions: BTreeSet<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StoredNodeRequest {
    fingerprint: String,
    response: serde_json::Value,
    cluster_incarnation: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StoredPlacementReport {
    node_id: NodeId,
    placement_generation: u64,
    state: crate::node_api::AssignmentReportState,
    detail_code: Option<String>,
    session_epoch: u64,
    reported_at_ms: u64,
    ready_since_ms: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct IdempotencyResult {
    fingerprint: String,
    service: Service,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ProjectIdempotencyResult {
    fingerprint: String,
    project: Project,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RevisionIdempotencyResult {
    fingerprint: String,
    revision: Revision,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct BootstrapIdempotencyResult {
    fingerprint: String,
    service: Service,
    revision: Revision,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FunctionIdempotencyResult {
    fingerprint: String,
    function: Function,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FunctionRevisionIdempotencyResult {
    fingerprint: String,
    revision: FunctionRevision,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FunctionBootstrapIdempotencyResult {
    fingerprint: String,
    function: Function,
    revision: FunctionRevision,
}

impl MemoryRepository {
    /// Creates an empty repository.
    pub fn new(bounds: StoreBounds) -> Self {
        Self {
            bounds,
            projects: BTreeMap::new(),
            services: BTreeMap::new(),
            names: BTreeMap::new(),
            placements: BTreeMap::new(),
            ordinals: BTreeSet::new(),
            ports: BTreeSet::new(),
            idempotency: BTreeMap::new(),
            leader: None,
            leader_incarnation: None,
            cluster_incarnation: MEMORY_CLUSTER_INCARNATION.to_owned(),
            audit: Vec::new(),
            outbox: Vec::new(),
            next_resource_version: 1,
            next_sequence: 1,
            oldest_retained_sequence: 1,
            available: true,
            next_resource_id: 1,
            nodes: BTreeMap::new(),
            node_requests: BTreeMap::new(),
            placement_reports: BTreeMap::new(),
            revisions: BTreeMap::new(),
            project_idempotency: BTreeMap::new(),
            revision_idempotency: BTreeMap::new(),
            bootstrap_idempotency: BTreeMap::new(),
            rollout_action_keys: BTreeSet::new(),
            functions: BTreeMap::new(),
            function_names: BTreeMap::new(),
            function_revisions: BTreeMap::new(),
            function_idempotency: BTreeMap::new(),
            function_revision_idempotency: BTreeMap::new(),
            function_bootstrap_idempotency: BTreeMap::new(),
        }
    }

    /// Returns configured operational bounds.
    #[must_use]
    pub const fn bounds(&self) -> StoreBounds {
        self.bounds
    }

    /// Persists an immutable revision used to resolve executable assignments.
    pub fn create_revision(
        &mut self,
        mut revision: Revision,
        actor: &str,
    ) -> Result<Revision, StoreError> {
        self.check_available()?;
        validate_revision(&revision)?;
        check_actor(actor)?;
        let project_id = self
            .services
            .get(&ResourceId(revision.service_id.0.clone()))
            .ok_or(StoreError::NotFound)?
            .spec
            .project
            .clone();
        if let Some(project) = self.projects.get(&project_id).cloned() {
            enforce_memory_artifact_quota(
                self,
                &project,
                Some((&revision.artifact_digest, revision.artifact_size_bytes)),
            )?;
        }
        let id = RevisionId(revision.metadata.id.0.clone());
        if self.revisions.contains_key(&id) {
            return Err(StoreError::AlreadyExists);
        }
        revision.metadata.resource_version = self.allocate_version()?;
        revision.metadata.generation = 1;
        self.commit_resource_event(
            revision.metadata.id.clone(),
            revision.metadata.resource_version,
            "revision.created",
            actor,
        )?;
        self.revisions.insert(id, revision.clone());
        Ok(revision)
    }

    /// Returns committed audit entries.
    #[must_use]
    pub fn audit(&self) -> &[AuditRecord] {
        &self.audit
    }

    /// Returns committed placements.
    pub fn placements(&self) -> impl Iterator<Item = &Placement> {
        self.placements.values()
    }

    /// Enables deterministic database-disconnect and recovery tests.
    pub fn set_available(&mut self, available: bool) {
        self.available = available;
    }

    /// Discards an old prefix to model bounded outbox retention.
    pub fn compact_outbox_through(&mut self, sequence: u64) {
        self.outbox.retain(|event| event.sequence > sequence);
        self.oldest_retained_sequence = sequence.saturating_add(1).min(self.next_sequence);
    }

    /// Creates a complete backup snapshot.
    #[must_use]
    pub fn snapshot(&self) -> StoreSnapshot {
        StoreSnapshot {
            projects: self.projects.clone(),
            services: self.services.clone(),
            placements: self.placements.clone(),
            leader: self.leader.clone(),
            leader_incarnation: self.leader_incarnation.clone(),
            cluster_incarnation: self.cluster_incarnation.clone(),
            audit: self.audit.clone(),
            outbox: self.outbox.clone(),
            next_resource_version: self.next_resource_version,
            next_sequence: self.next_sequence,
            idempotency: self.idempotency.clone(),
            oldest_retained_sequence: self.oldest_retained_sequence,
            next_resource_id: self.next_resource_id,
            nodes: self.nodes.clone(),
            node_requests: self.node_requests.clone(),
            placement_reports: self.placement_reports.clone(),
            revisions: self.revisions.clone(),
            project_idempotency: self.project_idempotency.clone(),
            revision_idempotency: self.revision_idempotency.clone(),
            bootstrap_idempotency: self.bootstrap_idempotency.clone(),
            rollout_action_keys: self.rollout_action_keys.clone(),
            functions: self.functions.clone(),
            function_revisions: self.function_revisions.clone(),
            function_idempotency: self.function_idempotency.clone(),
            function_revision_idempotency: self.function_revision_idempotency.clone(),
            function_bootstrap_idempotency: self.function_bootstrap_idempotency.clone(),
        }
    }

    /// Restores a snapshot into an empty repository and rebuilds unique indexes.
    pub fn restore(bounds: StoreBounds, snapshot: StoreSnapshot) -> Result<Self, StoreError> {
        let mut restored = Self::new(bounds);
        restored.projects = snapshot.projects;
        restored.services = snapshot.services;
        restored.placements = snapshot.placements;
        restored.leader = snapshot.leader;
        restored.leader_incarnation = snapshot.leader_incarnation;
        restored.cluster_incarnation = snapshot.cluster_incarnation;
        restored.audit = snapshot.audit;
        restored.outbox = snapshot.outbox;
        restored.next_resource_version = snapshot.next_resource_version;
        restored.next_sequence = snapshot.next_sequence;
        restored.idempotency = snapshot.idempotency;
        restored.oldest_retained_sequence = snapshot.oldest_retained_sequence;
        restored.next_resource_id = snapshot.next_resource_id;
        restored.nodes = snapshot.nodes;
        restored.node_requests = snapshot.node_requests;
        restored.placement_reports = snapshot.placement_reports;
        restored.revisions = snapshot.revisions;
        restored.project_idempotency = snapshot.project_idempotency;
        restored.revision_idempotency = snapshot.revision_idempotency;
        restored.bootstrap_idempotency = snapshot.bootstrap_idempotency;
        restored.rollout_action_keys = snapshot.rollout_action_keys;
        restored.functions = snapshot.functions;
        restored.function_revisions = snapshot.function_revisions;
        restored.function_idempotency = snapshot.function_idempotency;
        restored.function_revision_idempotency = snapshot.function_revision_idempotency;
        restored.function_bootstrap_idempotency = snapshot.function_bootstrap_idempotency;
        for service in restored.services.values() {
            let key = (service.spec.project.clone(), service.metadata.name.clone());
            if restored
                .names
                .insert(key, service.metadata.id.clone())
                .is_some()
            {
                return Err(StoreError::CorruptSnapshot);
            }
        }
        for placement in restored.placements.values() {
            if !restored
                .ordinals
                .insert((placement.service_id.clone(), placement.replica_ordinal))
            {
                return Err(StoreError::CorruptSnapshot);
            }
            for port in placement.ports.values() {
                if !restored.ports.insert((placement.node_id.clone(), *port)) {
                    return Err(StoreError::CorruptSnapshot);
                }
            }
        }
        for function in restored.functions.values() {
            let key = (
                function.spec.project_id.clone(),
                function.metadata.name.clone(),
            );
            let id = FunctionId(function.metadata.id.0.clone());
            if restored.function_names.insert(key, id).is_some() {
                return Err(StoreError::CorruptSnapshot);
            }
        }
        Ok(restored)
    }

    /// Restores a snapshot under a fresh externally generated cluster incarnation.
    ///
    /// Every authority-bearing session from the snapshot is revoked before the
    /// returned repository can accept work.
    pub fn restore_with_incarnation(
        bounds: StoreBounds,
        snapshot: StoreSnapshot,
        incarnation: &str,
    ) -> Result<Self, StoreError> {
        let mut restored = Self::restore(bounds, snapshot)?;
        restored.rotate_cluster_incarnation(incarnation)?;
        Ok(restored)
    }

    /// Returns the durable cluster incarnation used to qualify local authority.
    #[must_use]
    pub fn cluster_incarnation(&self) -> &str {
        &self.cluster_incarnation
    }

    fn rotate_cluster_incarnation(&mut self, incarnation: &str) -> Result<(), StoreError> {
        if !valid_simple(incarnation) || incarnation == self.cluster_incarnation {
            return Err(StoreError::InvalidInput);
        }
        self.cluster_incarnation = incarnation.to_owned();
        self.leader = None;
        self.leader_incarnation = None;
        for session in self.nodes.values_mut() {
            session.state = NodeState::Deleted;
        }
        for report in self.placement_reports.values_mut() {
            report.state = crate::node_api::AssignmentReportState::Stopped;
            report.detail_code = Some("restore_reenrollment_required".to_owned());
            report.ready_since_ms = None;
        }
        Ok(())
    }

    fn check_available(&self) -> Result<(), StoreError> {
        if self.available {
            Ok(())
        } else {
            Err(StoreError::Unavailable)
        }
    }

    fn check_epoch(&self, epoch: u64, now_ms: u64) -> Result<(), StoreError> {
        match &self.leader {
            Some(lease)
                if lease.fencing_epoch == epoch
                    && lease.expires_at_ms > now_ms
                    && self.leader_incarnation.as_deref()
                        == Some(self.cluster_incarnation.as_str()) =>
            {
                Ok(())
            }
            _ => Err(StoreError::Fenced),
        }
    }

    fn leader_epoch(&self, holder: &str, now_ms: u64) -> Result<u64, StoreError> {
        match &self.leader {
            Some(lease)
                if lease.holder == holder
                    && lease.expires_at_ms > now_ms
                    && self.leader_incarnation.as_deref()
                        == Some(self.cluster_incarnation.as_str()) =>
            {
                Ok(lease.fencing_epoch)
            }
            _ => Err(StoreError::Fenced),
        }
    }

    fn commit_resource_event(
        &mut self,
        id: ResourceId,
        version: ResourceVersion,
        action: &str,
        actor: &str,
    ) -> Result<(), StoreError> {
        let sequence = self.next_sequence;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(StoreError::Exhausted)?;
        self.audit.push(AuditRecord {
            sequence,
            resource_id: id.clone(),
            resource_version: version,
            action: action.to_owned(),
            actor: actor.to_owned(),
        });
        self.outbox.push(OutboxEvent {
            sequence,
            resource_id: id,
            resource_version: version,
            kind: action.to_owned(),
        });
        Ok(())
    }

    fn allocate_version(&mut self) -> Result<ResourceVersion, StoreError> {
        let version = ResourceVersion(self.next_resource_version);
        self.next_resource_version = self
            .next_resource_version
            .checked_add(1)
            .ok_or(StoreError::Exhausted)?;
        Ok(version)
    }
}

impl ControlRepository for MemoryRepository {
    fn create_function_with_revision(
        &mut self,
        mut function: Function,
        mut revision: FunctionRevision,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<(Function, FunctionRevision), StoreError> {
        self.check_available()?;
        check_key(idempotency_key)?;
        validate_function_bootstrap(&function, &revision)?;
        check_actor(actor)?;
        let fingerprint = function_bootstrap_fingerprint(&function, &revision)?;
        if let Some(previous) = self.function_bootstrap_idempotency.get(idempotency_key) {
            return if previous.fingerprint == fingerprint {
                Ok((previous.function.clone(), previous.revision.clone()))
            } else {
                Err(StoreError::IdempotencyMismatch)
            };
        }
        let project = self
            .projects
            .get(&function.spec.project_id)
            .cloned()
            .ok_or(StoreError::NotFound)?;
        enforce_memory_artifact_quota(
            self,
            &project,
            Some((&revision.release_digest, revision.artifact_size_bytes)),
        )?;
        let name_key = (
            function.spec.project_id.clone(),
            function.metadata.name.clone(),
        );
        if self.function_names.contains_key(&name_key) {
            return Err(StoreError::AlreadyExists);
        }
        let function_id = FunctionId(format!("function-{:016x}", self.next_resource_id));
        self.next_resource_id = self
            .next_resource_id
            .checked_add(1)
            .ok_or(StoreError::Exhausted)?;
        let revision_id =
            FunctionRevisionId(format!("function-revision-{:016x}", self.next_resource_id));
        self.next_resource_id = self
            .next_resource_id
            .checked_add(1)
            .ok_or(StoreError::Exhausted)?;
        function.metadata.id = ResourceId(function_id.0.clone());
        revision.metadata.id = ResourceId(revision_id.0.clone());
        function.spec.revision_id = revision_id.clone();
        revision.function_id = function_id.clone();
        function.metadata.resource_version = self.allocate_version()?;
        revision.metadata.resource_version = self.allocate_version()?;
        function.metadata.generation = 1;
        revision.metadata.generation = 1;
        self.commit_resource_event(
            function.metadata.id.clone(),
            function.metadata.resource_version,
            "function.created",
            actor,
        )?;
        self.commit_resource_event(
            revision.metadata.id.clone(),
            revision.metadata.resource_version,
            "function_revision.created",
            actor,
        )?;
        self.function_names.insert(name_key, function_id.clone());
        self.functions.insert(function_id, function.clone());
        self.function_revisions
            .insert(revision_id, revision.clone());
        self.function_bootstrap_idempotency.insert(
            idempotency_key.to_owned(),
            FunctionBootstrapIdempotencyResult {
                fingerprint,
                function: function.clone(),
                revision: revision.clone(),
            },
        );
        Ok((function, revision))
    }

    fn create_function_revision_idempotent(
        &mut self,
        mut revision: FunctionRevision,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<FunctionRevision, StoreError> {
        self.check_available()?;
        check_key(idempotency_key)?;
        validate_function_revision_create(&revision)?;
        check_actor(actor)?;
        let fingerprint = function_revision_fingerprint(&revision)?;
        if let Some(previous) = self.function_revision_idempotency.get(idempotency_key) {
            return if previous.fingerprint == fingerprint {
                Ok(previous.revision.clone())
            } else {
                Err(StoreError::IdempotencyMismatch)
            };
        }
        let project_id = self
            .functions
            .get(&revision.function_id)
            .ok_or(StoreError::NotFound)?
            .spec
            .project_id
            .clone();
        let project = self
            .projects
            .get(&project_id)
            .cloned()
            .ok_or(StoreError::NotFound)?;
        enforce_memory_artifact_quota(
            self,
            &project,
            Some((&revision.release_digest, revision.artifact_size_bytes)),
        )?;
        revision.metadata.id =
            ResourceId(format!("function-revision-{:016x}", self.next_resource_id));
        self.next_resource_id = self
            .next_resource_id
            .checked_add(1)
            .ok_or(StoreError::Exhausted)?;
        revision.metadata.resource_version = self.allocate_version()?;
        revision.metadata.generation = 1;
        self.commit_resource_event(
            revision.metadata.id.clone(),
            revision.metadata.resource_version,
            "function_revision.created",
            actor,
        )?;
        let id = FunctionRevisionId(revision.metadata.id.0.clone());
        self.function_revisions.insert(id, revision.clone());
        self.function_revision_idempotency.insert(
            idempotency_key.to_owned(),
            FunctionRevisionIdempotencyResult {
                fingerprint,
                revision: revision.clone(),
            },
        );
        Ok(revision)
    }

    fn update_function(
        &mut self,
        mut function: Function,
        expected: ResourceVersion,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Function, StoreError> {
        self.check_available()?;
        check_key(idempotency_key)?;
        validate_function_update(&function)?;
        check_actor(actor)?;
        let fingerprint = function_fingerprint(&function)?;
        if let Some(previous) = self.function_idempotency.get(idempotency_key) {
            return if previous.fingerprint == fingerprint {
                Ok(previous.function.clone())
            } else {
                Err(StoreError::IdempotencyMismatch)
            };
        }
        let id = FunctionId(function.metadata.id.0.clone());
        let current = self.functions.get(&id).ok_or(StoreError::NotFound)?;
        if current.metadata.resource_version != expected {
            return Err(StoreError::Conflict);
        }
        if current.metadata.name != function.metadata.name
            || current.spec.project_id != function.spec.project_id
            || current.status != function.status
        {
            return Err(StoreError::ImmutableField);
        }
        let revision = self
            .function_revisions
            .get(&function.spec.revision_id)
            .ok_or(StoreError::NotFound)?;
        if revision.function_id != id {
            return Err(StoreError::NotFound);
        }
        function.metadata.generation = current
            .metadata
            .generation
            .checked_add(1)
            .ok_or(StoreError::Exhausted)?;
        function.metadata.resource_version = self.allocate_version()?;
        self.commit_resource_event(
            function.metadata.id.clone(),
            function.metadata.resource_version,
            "function.updated",
            actor,
        )?;
        self.functions.insert(id, function.clone());
        self.function_idempotency.insert(
            idempotency_key.to_owned(),
            FunctionIdempotencyResult {
                fingerprint,
                function: function.clone(),
            },
        );
        Ok(function)
    }

    fn function(&self, id: &ResourceId) -> Result<Option<Function>, StoreError> {
        self.check_available()?;
        Ok(self.functions.get(&FunctionId(id.0.clone())).cloned())
    }

    fn list_functions(
        &self,
        project: &ProjectId,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<Function>, StoreError> {
        self.check_available()?;
        if !(1..=1_000).contains(&limit) {
            return Err(StoreError::InvalidInput);
        }
        Ok(self
            .functions
            .iter()
            .filter(|(id, function)| {
                function.spec.project_id == *project && after.is_none_or(|cursor| id.0 > cursor.0)
            })
            .take(limit)
            .map(|(_, function)| function.clone())
            .collect())
    }

    fn function_revision(&self, id: &ResourceId) -> Result<Option<FunctionRevision>, StoreError> {
        self.check_available()?;
        Ok(self
            .function_revisions
            .get(&FunctionRevisionId(id.0.clone()))
            .cloned())
    }

    fn list_function_revisions(
        &self,
        project: &ProjectId,
        function: Option<&FunctionId>,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<FunctionRevision>, StoreError> {
        self.check_available()?;
        if !(1..=1_000).contains(&limit) {
            return Err(StoreError::InvalidInput);
        }
        Ok(self
            .function_revisions
            .iter()
            .filter(|(id, revision)| {
                after.is_none_or(|cursor| id.0 > cursor.0)
                    && function.is_none_or(|function| revision.function_id == *function)
                    && self
                        .functions
                        .get(&revision.function_id)
                        .is_some_and(|parent| parent.spec.project_id == *project)
            })
            .take(limit)
            .map(|(_, revision)| revision.clone())
            .collect())
    }

    fn create_service_with_revision(
        &mut self,
        mut service: Service,
        mut revision: Revision,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<(Service, Revision), StoreError> {
        self.check_available()?;
        check_key(idempotency_key)?;
        validate_service_revision_bootstrap(&service, &revision)?;
        check_actor(actor)?;
        let fingerprint = bootstrap_fingerprint(&service, &revision)?;
        if let Some(previous) = self.bootstrap_idempotency.get(idempotency_key) {
            return if previous.fingerprint == fingerprint {
                Ok((previous.service.clone(), previous.revision.clone()))
            } else {
                Err(StoreError::IdempotencyMismatch)
            };
        }
        if !self.projects.contains_key(&service.spec.project) {
            return Err(StoreError::NotFound);
        }
        let name_key = (service.spec.project.clone(), service.metadata.name.clone());
        if self.names.contains_key(&name_key) {
            return Err(StoreError::AlreadyExists);
        }
        let project = self
            .projects
            .get(&service.spec.project)
            .cloned()
            .ok_or(StoreError::NotFound)?;
        enforce_service_quota(
            &project,
            self.services
                .values()
                .filter(|existing| existing.spec.project == service.spec.project)
                .chain(std::iter::once(&service)),
        )?;
        enforce_memory_artifact_quota(
            self,
            &project,
            Some((&revision.artifact_digest, revision.artifact_size_bytes)),
        )?;
        let service_id = ResourceId(format!("service-{:016x}", self.next_resource_id));
        self.next_resource_id = self
            .next_resource_id
            .checked_add(1)
            .ok_or(StoreError::Exhausted)?;
        let revision_id = ResourceId(format!("revision-{:016x}", self.next_resource_id));
        self.next_resource_id = self
            .next_resource_id
            .checked_add(1)
            .ok_or(StoreError::Exhausted)?;
        service.metadata.id = service_id.clone();
        revision.metadata.id = revision_id.clone();
        service.spec.revision = RevisionId(revision_id.0.clone());
        revision.service_id = ServiceId(service_id.0.clone());
        service.metadata.resource_version = self.allocate_version()?;
        revision.metadata.resource_version = self.allocate_version()?;
        service.metadata.generation = 1;
        revision.metadata.generation = 1;
        self.commit_resource_event(
            service_id.clone(),
            service.metadata.resource_version,
            "service.created",
            actor,
        )?;
        self.commit_resource_event(
            revision_id.clone(),
            revision.metadata.resource_version,
            "revision.created",
            actor,
        )?;
        self.names.insert(name_key, service_id.clone());
        self.services.insert(service_id, service.clone());
        self.revisions
            .insert(RevisionId(revision_id.0), revision.clone());
        self.bootstrap_idempotency.insert(
            idempotency_key.to_owned(),
            BootstrapIdempotencyResult {
                fingerprint,
                service: service.clone(),
                revision: revision.clone(),
            },
        );
        Ok((service, revision))
    }

    fn create_project(
        &mut self,
        mut project: Project,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Project, StoreError> {
        self.check_available()?;
        check_key(idempotency_key)?;
        validate_project_create(&project)?;
        check_actor(actor)?;
        let fingerprint = project_fingerprint(&project)?;
        if let Some(previous) = self.project_idempotency.get(idempotency_key) {
            return if previous.fingerprint == fingerprint {
                Ok(previous.project.clone())
            } else {
                Err(StoreError::IdempotencyMismatch)
            };
        }
        let id = ProjectId(format!("project-{:016x}", self.next_resource_id));
        self.next_resource_id = self
            .next_resource_id
            .checked_add(1)
            .ok_or(StoreError::Exhausted)?;
        project.metadata.id = ResourceId(id.0.clone());
        project.metadata.resource_version = self.allocate_version()?;
        project.metadata.generation = 1;
        self.commit_resource_event(
            project.metadata.id.clone(),
            project.metadata.resource_version,
            "project.created",
            actor,
        )?;
        self.projects.insert(id, project.clone());
        self.project_idempotency.insert(
            idempotency_key.to_owned(),
            ProjectIdempotencyResult {
                fingerprint,
                project: project.clone(),
            },
        );
        Ok(project)
    }

    fn update_project(
        &mut self,
        mut project: Project,
        expected: ResourceVersion,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Project, StoreError> {
        self.check_available()?;
        check_key(idempotency_key)?;
        validate_project_update(&project)?;
        check_actor(actor)?;
        let fingerprint = project_fingerprint(&project)?;
        if let Some(previous) = self.project_idempotency.get(idempotency_key) {
            return if previous.fingerprint == fingerprint {
                Ok(previous.project.clone())
            } else {
                Err(StoreError::IdempotencyMismatch)
            };
        }
        let id = ProjectId(project.metadata.id.0.clone());
        let current = self.projects.get(&id).ok_or(StoreError::NotFound)?;
        if current.metadata.resource_version != expected {
            return Err(StoreError::Conflict);
        }
        if current.metadata.name != project.metadata.name || current.status != project.status {
            return Err(StoreError::ImmutableField);
        }
        enforce_service_quota(
            &project,
            self.services
                .values()
                .filter(|service| service.spec.project.0 == project.metadata.id.0),
        )?;
        enforce_memory_artifact_quota(self, &project, None)?;
        project.metadata.generation = current
            .metadata
            .generation
            .checked_add(1)
            .ok_or(StoreError::Exhausted)?;
        project.metadata.resource_version = self.allocate_version()?;
        self.commit_resource_event(
            project.metadata.id.clone(),
            project.metadata.resource_version,
            "project.updated",
            actor,
        )?;
        self.projects.insert(id, project.clone());
        self.project_idempotency.insert(
            idempotency_key.to_owned(),
            ProjectIdempotencyResult {
                fingerprint,
                project: project.clone(),
            },
        );
        Ok(project)
    }

    fn project(&self, id: &ResourceId) -> Result<Option<Project>, StoreError> {
        self.check_available()?;
        Ok(self.projects.get(&ProjectId(id.0.clone())).cloned())
    }

    fn list_projects(
        &self,
        visible: Option<&BTreeSet<ProjectId>>,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<Project>, StoreError> {
        self.check_available()?;
        if !(1..=1_000).contains(&limit) {
            return Err(StoreError::InvalidInput);
        }
        Ok(self
            .projects
            .iter()
            .filter(|(id, _)| {
                visible.is_none_or(|allowed| allowed.contains(*id))
                    && after.is_none_or(|cursor| id.0 > cursor.0)
            })
            .take(limit)
            .map(|(_, project)| project.clone())
            .collect())
    }

    fn create_revision_idempotent(
        &mut self,
        mut revision: Revision,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Revision, StoreError> {
        self.check_available()?;
        check_key(idempotency_key)?;
        validate_revision_create(&revision)?;
        check_actor(actor)?;
        let fingerprint = revision_fingerprint(&revision)?;
        if let Some(previous) = self.revision_idempotency.get(idempotency_key) {
            return if previous.fingerprint == fingerprint {
                Ok(previous.revision.clone())
            } else {
                Err(StoreError::IdempotencyMismatch)
            };
        }
        let project_id = self
            .services
            .get(&ResourceId(revision.service_id.0.clone()))
            .ok_or(StoreError::NotFound)?
            .spec
            .project
            .clone();
        if !self.projects.is_empty() {
            let project = self
                .projects
                .get(&project_id)
                .cloned()
                .ok_or(StoreError::NotFound)?;
            enforce_memory_artifact_quota(
                self,
                &project,
                Some((&revision.artifact_digest, revision.artifact_size_bytes)),
            )?;
        }
        let version = self.allocate_version()?;
        revision.metadata.id = ResourceId(format!("revision-{:016x}", version.0));
        revision.metadata.resource_version = version;
        revision.metadata.generation = 1;
        self.commit_resource_event(
            revision.metadata.id.clone(),
            revision.metadata.resource_version,
            "revision.created",
            actor,
        )?;
        let id = RevisionId(revision.metadata.id.0.clone());
        self.revisions.insert(id, revision.clone());
        self.revision_idempotency.insert(
            idempotency_key.to_owned(),
            RevisionIdempotencyResult {
                fingerprint,
                revision: revision.clone(),
            },
        );
        Ok(revision)
    }

    fn revision(&self, id: &ResourceId) -> Result<Option<Revision>, StoreError> {
        self.check_available()?;
        Ok(self.revisions.get(&RevisionId(id.0.clone())).cloned())
    }

    fn list_revisions(
        &self,
        project: &ProjectId,
        service: Option<&ServiceId>,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<Revision>, StoreError> {
        self.check_available()?;
        if !(1..=1_000).contains(&limit) {
            return Err(StoreError::InvalidInput);
        }
        Ok(self
            .revisions
            .values()
            .filter(|revision| {
                let owner = self
                    .services
                    .get(&ResourceId(revision.service_id.0.clone()));
                owner.is_some_and(|owner| owner.spec.project == *project)
                    && service.is_none_or(|id| revision.service_id == *id)
                    && after.is_none_or(|cursor| revision.metadata.id > *cursor)
            })
            .take(limit)
            .cloned()
            .collect())
    }

    fn service(&self, id: &ResourceId) -> Result<Option<Service>, StoreError> {
        self.check_available()?;
        Ok(self.services.get(id).cloned())
    }

    fn list_services(
        &self,
        project: &ProjectId,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<Service>, StoreError> {
        self.check_available()?;
        if !(1..=1_000).contains(&limit) {
            return Err(StoreError::InvalidInput);
        }
        Ok(self
            .services
            .iter()
            .filter(|(id, service)| {
                service.spec.project == *project && after.is_none_or(|cursor| *id > cursor)
            })
            .take(limit)
            .map(|(_, service)| service.clone())
            .collect())
    }

    fn watch_project(
        &self,
        project: &ProjectId,
        after_sequence: u64,
        limit: usize,
    ) -> Result<WatchBatch, StoreError> {
        self.check_available()?;
        if !(1..=1_000).contains(&limit) {
            return Err(StoreError::InvalidInput);
        }
        if after_sequence.saturating_add(1) < self.oldest_retained_sequence {
            return Ok(WatchBatch::SnapshotRequired {
                oldest_available: self.oldest_retained_sequence,
                current: self.next_sequence.saturating_sub(1),
            });
        }
        let project_events = self.outbox.iter().filter(|event| {
            self.projects
                .get(&ProjectId(event.resource_id.0.clone()))
                .is_some_and(|stored| stored.metadata.id.0 == project.0)
                || self
                    .services
                    .get(&event.resource_id)
                    .is_some_and(|service| service.spec.project == *project)
                || self
                    .revisions
                    .get(&RevisionId(event.resource_id.0.clone()))
                    .and_then(|revision| {
                        self.services
                            .get(&ResourceId(revision.service_id.0.clone()))
                    })
                    .is_some_and(|service| service.spec.project == *project)
                || self
                    .functions
                    .get(&FunctionId(event.resource_id.0.clone()))
                    .is_some_and(|function| function.spec.project_id == *project)
                || self
                    .function_revisions
                    .get(&FunctionRevisionId(event.resource_id.0.clone()))
                    .and_then(|revision| self.functions.get(&revision.function_id))
                    .is_some_and(|function| function.spec.project_id == *project)
        });
        Ok(WatchBatch::Events(
            project_events
                .filter(|event| event.sequence > after_sequence)
                .take(limit)
                .cloned()
                .collect(),
        ))
    }

    fn create_service(
        &mut self,
        mut service: Service,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Service, StoreError> {
        self.check_available()?;
        check_key(idempotency_key)?;
        service
            .spec
            .validate()
            .map_err(|_| StoreError::InvalidInput)?;
        if service.status != DeploymentStatus::default() {
            return Err(StoreError::InvalidInput);
        }
        let fingerprint = service_fingerprint(&service)?;
        if let Some(previous) = self.idempotency.get(idempotency_key) {
            return if previous.fingerprint == fingerprint {
                Ok(previous.service.clone())
            } else {
                Err(StoreError::IdempotencyMismatch)
            };
        }
        let name_key = (service.spec.project.clone(), service.metadata.name.clone());
        if self.names.contains_key(&name_key) {
            return Err(StoreError::AlreadyExists);
        }
        service.metadata.generation = 1;
        if let Some(project) = self.projects.get(&service.spec.project) {
            enforce_service_quota(
                project,
                self.services
                    .values()
                    .filter(|existing| existing.spec.project == service.spec.project)
                    .chain(std::iter::once(&service)),
            )?;
        }
        service.metadata.id = ResourceId(format!("service-{:016x}", self.next_resource_id));
        self.next_resource_id = self
            .next_resource_id
            .checked_add(1)
            .ok_or(StoreError::Exhausted)?;
        service.metadata.resource_version = self.allocate_version()?;
        let result = service.clone();
        self.commit_resource_event(
            service.metadata.id.clone(),
            service.metadata.resource_version,
            "service.created",
            actor,
        )?;
        self.names.insert(name_key, service.metadata.id.clone());
        self.services.insert(service.metadata.id.clone(), service);
        self.idempotency.insert(
            idempotency_key.to_owned(),
            IdempotencyResult {
                fingerprint,
                service: result.clone(),
            },
        );
        Ok(result)
    }

    fn update_service(
        &mut self,
        mut service: Service,
        expected: ResourceVersion,
        idempotency_key: &str,
        actor: &str,
    ) -> Result<Service, StoreError> {
        self.check_available()?;
        check_key(idempotency_key)?;
        service
            .spec
            .validate()
            .map_err(|_| StoreError::InvalidInput)?;
        let fingerprint = service_fingerprint(&service)?;
        if let Some(previous) = self.idempotency.get(idempotency_key) {
            return if previous.fingerprint == fingerprint {
                Ok(previous.service.clone())
            } else {
                Err(StoreError::IdempotencyMismatch)
            };
        }
        let current = self
            .services
            .get(&service.metadata.id)
            .ok_or(StoreError::NotFound)?;
        if current.metadata.resource_version != expected {
            return Err(StoreError::Conflict);
        }
        if current.spec.project != service.spec.project
            || current.metadata.name != service.metadata.name
            || current.status != service.status
        {
            return Err(StoreError::ImmutableField);
        }
        service.metadata.generation = current
            .metadata
            .generation
            .checked_add(1)
            .ok_or(StoreError::Exhausted)?;
        if let Some(project) = self.projects.get(&service.spec.project) {
            enforce_service_quota(
                project,
                self.services
                    .iter()
                    .filter(|(id, existing)| {
                        *id != &service.metadata.id && existing.spec.project == service.spec.project
                    })
                    .map(|(_, existing)| existing)
                    .chain(std::iter::once(&service)),
            )?;
        }
        service.metadata.resource_version = self.allocate_version()?;
        let result = service.clone();
        self.commit_resource_event(
            service.metadata.id.clone(),
            service.metadata.resource_version,
            "service.updated",
            actor,
        )?;
        self.services.insert(service.metadata.id.clone(), service);
        self.idempotency.insert(
            idempotency_key.to_owned(),
            IdempotencyResult {
                fingerprint,
                service: result.clone(),
            },
        );
        Ok(result)
    }

    fn update_service_status(
        &mut self,
        id: &ResourceId,
        status: DeploymentStatus,
        expected: ResourceVersion,
        controller_epoch: u64,
        now_ms: u64,
        actor: &str,
    ) -> Result<Service, StoreError> {
        self.check_available()?;
        self.check_epoch(controller_epoch, now_ms)?;
        let current = self.services.get(id).ok_or(StoreError::NotFound)?;
        if current.metadata.resource_version != expected {
            return Err(StoreError::Conflict);
        }
        if status.observed_generation > current.metadata.generation {
            return Err(StoreError::InvalidInput);
        }
        let mut updated = current.clone();
        updated.status = status;
        updated.metadata.resource_version = self.allocate_version()?;
        self.commit_resource_event(
            updated.metadata.id.clone(),
            updated.metadata.resource_version,
            "service.status.updated",
            actor,
        )?;
        self.services.insert(id.clone(), updated.clone());
        Ok(updated)
    }

    fn acquire_leader(
        &mut self,
        holder: &str,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<LeaderLease, StoreError> {
        self.check_available()?;
        if !valid_simple(holder) || lease_ms == 0 {
            return Err(StoreError::InvalidInput);
        }
        if let Some(current) = &self.leader
            && current.holder != holder
            && current.expires_at_ms > now_ms
            && self.leader_incarnation.as_deref() == Some(self.cluster_incarnation.as_str())
        {
            return Err(StoreError::LeaseHeld);
        }
        let previous_epoch = self.leader.as_ref().map(|lease| lease.fencing_epoch);
        let epoch = match &self.leader {
            Some(current)
                if current.holder == holder
                    && current.expires_at_ms > now_ms
                    && self.leader_incarnation.as_deref()
                        == Some(self.cluster_incarnation.as_str()) =>
            {
                current.fencing_epoch
            }
            Some(current) => current
                .fencing_epoch
                .checked_add(1)
                .ok_or(StoreError::Exhausted)?,
            None => 1,
        };
        let lease = LeaderLease {
            holder: holder.to_owned(),
            fencing_epoch: epoch,
            expires_at_ms: now_ms.checked_add(lease_ms).ok_or(StoreError::Exhausted)?,
        };
        if previous_epoch != Some(epoch) {
            let version = self.allocate_version()?;
            self.commit_resource_event(
                ResourceId("controller-leadership".into()),
                version,
                "controller.leader_acquired",
                holder,
            )?;
        }
        self.leader_incarnation = Some(self.cluster_incarnation.clone());
        self.leader = Some(lease.clone());
        Ok(lease)
    }

    fn create_placement(
        &mut self,
        placement: Placement,
        actor: &str,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        self.check_available()?;
        self.check_epoch(placement.controller_epoch, now_ms)?;
        if self.placements.contains_key(&placement.id)
            || self
                .ordinals
                .contains(&(placement.service_id.clone(), placement.replica_ordinal))
        {
            return Err(StoreError::AlreadyExists);
        }
        let port_keys: Vec<_> = placement
            .ports
            .values()
            .map(|port| (placement.node_id.clone(), *port))
            .collect();
        if port_keys.iter().any(|key| self.ports.contains(key))
            || port_keys.iter().collect::<BTreeSet<_>>().len() != port_keys.len()
        {
            return Err(StoreError::PortConflict);
        }
        let version = self.allocate_version()?;
        self.commit_resource_event(
            ResourceId(placement.id.0.clone()),
            version,
            "placement.created",
            actor,
        )?;
        self.ordinals
            .insert((placement.service_id.clone(), placement.replica_ordinal));
        self.ports.extend(port_keys);
        self.placements.insert(placement.id.clone(), placement);
        Ok(())
    }

    fn watch(&self, after_sequence: u64, limit: usize) -> Result<WatchBatch, StoreError> {
        self.check_available()?;
        if limit == 0 || limit > 10_000 {
            return Err(StoreError::InvalidInput);
        }
        if after_sequence.saturating_add(1) < self.oldest_retained_sequence {
            return Ok(WatchBatch::SnapshotRequired {
                oldest_available: self.oldest_retained_sequence,
                current: self.next_sequence.saturating_sub(1),
            });
        }
        Ok(WatchBatch::Events(
            self.outbox
                .iter()
                .filter(|event| event.sequence > after_sequence)
                .take(limit)
                .cloned()
                .collect(),
        ))
    }
}

impl MemoryRepository {
    /// Returns the durable health state for a registered node.
    #[must_use]
    pub fn node_state(&self, node_id: &NodeId) -> Option<NodeState> {
        self.nodes.get(node_id).map(|session| session.state)
    }

    /// Advances persisted heartbeat health without assuming immediate workload death.
    pub fn detect_node_health(
        &mut self,
        holder: &str,
        now_ms: u64,
        suspect_after_ms: u64,
        not_ready_after_ms: u64,
    ) -> Result<(), StoreError> {
        self.check_available()?;
        self.leader_epoch(holder, now_ms)?;
        if suspect_after_ms == 0 || not_ready_after_ms <= suspect_after_ms {
            return Err(StoreError::InvalidInput);
        }
        let mut transitions = Vec::new();
        for (node_id, session) in &mut self.nodes {
            if matches!(session.state, NodeState::Draining | NodeState::Deleted) {
                continue;
            }
            let elapsed = now_ms.saturating_sub(session.last_heartbeat_ms);
            let next_state = if elapsed >= not_ready_after_ms {
                NodeState::NotReady
            } else if elapsed >= suspect_after_ms {
                NodeState::Suspect
            } else {
                NodeState::Ready
            };
            if session.state != next_state {
                session.state = next_state;
                transitions.push((node_id.clone(), next_state));
            }
        }
        for (node_id, _) in transitions {
            let version = self.allocate_version()?;
            self.commit_resource_event(
                ResourceId(node_id.0),
                version,
                "endpoint.node_health.changed",
                holder,
            )?;
        }
        Ok(())
    }

    /// Runs the deterministic scheduler and commits its leader-fenced actions.
    pub fn reconcile_once(
        &mut self,
        holder: &str,
        now_ms: u64,
    ) -> Result<ReconcileResult, StoreError> {
        self.check_available()?;
        let controller_epoch = self.leader_epoch(holder, now_ms)?;
        let mut terminal = self
            .placement_reports
            .iter()
            .filter_map(|(id, report)| {
                matches!(
                    report.state,
                    crate::node_api::AssignmentReportState::Stopped
                        | crate::node_api::AssignmentReportState::Failed
                )
                .then_some(id.clone())
            })
            .collect::<Vec<_>>();
        let mut nodes = Vec::with_capacity(self.nodes.len());
        for (node_id, session) in &self.nodes {
            let observed_on_node = self.placements.values().filter(|placement| {
                &placement.node_id == node_id
                    && placement.controller_epoch == controller_epoch
                    && placement.node_session_epoch == session.session_epoch
                    && !self
                        .placement_reports
                        .get(&placement.id)
                        .is_some_and(|report| {
                            matches!(
                                report.state,
                                crate::node_api::AssignmentReportState::Stopped
                                    | crate::node_api::AssignmentReportState::Failed
                            )
                        })
            });
            let allocated =
                observed_on_node
                    .clone()
                    .try_fold(Capacity::default(), |total, placement| {
                        let service = self
                            .services
                            .get(&ResourceId(placement.service_id.0.clone()))
                            .ok_or(StoreError::CorruptSnapshot)?;
                        checked_capacity_add(
                            total,
                            &ObservedPlacement {
                                placement: placement.clone(),
                                state: PlacementState::Assigned,
                                node_lost_since_ms: None,
                                requested: Capacity {
                                    cpu_millis: service.spec.resources.cpu_request_millis,
                                    memory_bytes: service.spec.resources.memory_request_bytes,
                                    tasks: service.spec.resources.tasks_request,
                                },
                            },
                        )
                    })?;
            nodes.push(NodeSnapshot {
                node: Node {
                    metadata: ObjectMeta {
                        id: ResourceId(node_id.0.clone()),
                        resource_version: ResourceVersion(0),
                        generation: 1,
                        name: node_id.0.clone(),
                    },
                    node_id: node_id.clone(),
                    labels: session.labels.clone(),
                    taints: BTreeSet::new(),
                    capacity: session.capacity,
                    allocatable: session.allocatable,
                    state: session.state,
                    session_epoch: session.session_epoch,
                    protocol_major: session.protocol_major,
                    protocol_minor: session.protocol_minor,
                },
                allocated,
                reserved_ports: self
                    .ports
                    .iter()
                    .filter_map(|(id, port)| (id == node_id).then_some(*port))
                    .collect(),
            });
        }
        let mut observed = Vec::with_capacity(self.placements.len());
        for placement in self.placements.values() {
            let service = self
                .services
                .get(&ResourceId(placement.service_id.0.clone()))
                .ok_or(StoreError::CorruptSnapshot)?;
            let current_session = self.nodes.get(&placement.node_id);
            let state = if placement.controller_epoch != controller_epoch
                || current_session
                    .is_none_or(|session| session.session_epoch != placement.node_session_epoch)
            {
                PlacementState::Fenced
            } else {
                self.placement_reports
                    .get(&placement.id)
                    .filter(|report| {
                        report.session_epoch == placement.node_session_epoch
                            && report.placement_generation == placement.placement_generation
                            && report.node_id == placement.node_id
                    })
                    .map_or(PlacementState::Assigned, |report| match report.state {
                        crate::node_api::AssignmentReportState::Starting => PlacementState::Running,
                        crate::node_api::AssignmentReportState::Ready => PlacementState::Ready,
                        crate::node_api::AssignmentReportState::Stopped
                        | crate::node_api::AssignmentReportState::Failed => {
                            PlacementState::Terminal
                        }
                    })
            };
            if state == PlacementState::Fenced && !terminal.contains(&placement.id) {
                terminal.push(placement.id.clone());
            }
            let node_lost_since_ms = self.nodes.get(&placement.node_id).and_then(|session| {
                (session.state == NodeState::NotReady).then_some(session.last_heartbeat_ms)
            });
            observed.push(ObservedPlacement {
                placement: placement.clone(),
                state,
                node_lost_since_ms,
                requested: Capacity {
                    cpu_millis: service.spec.resources.cpu_request_millis,
                    memory_bytes: service.spec.resources.memory_request_bytes,
                    tasks: service.spec.resources.tasks_request,
                },
            });
        }
        let services = self.services.values().cloned().collect::<Vec<_>>();
        let revision_protocols = self
            .revisions
            .iter()
            .map(|(id, revision)| {
                (
                    id.clone(),
                    (revision.protocol_major, revision.minimum_protocol_minor),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let scheduler = Scheduler::new(
            SchedulerPolicy::new(30_000, 20_000, 40_000).map_err(|_| StoreError::InvalidInput)?,
        );
        let mut rollout_observations = BTreeMap::<ServiceId, Vec<ReplicaObservation>>::new();
        for item in &observed {
            let node = self.nodes.get(&item.placement.node_id);
            let report = self.placement_reports.get(&item.placement.id);
            let report_is_current = report.is_some_and(|report| {
                report.node_id == item.placement.node_id
                    && report.session_epoch == item.placement.node_session_epoch
                    && report.placement_generation == item.placement.placement_generation
            });
            let lifecycle = match item.state {
                PlacementState::Assigned | PlacementState::Accepted => ReplicaLifecycle::Pending,
                PlacementState::Running => ReplicaLifecycle::Running,
                PlacementState::Ready => ReplicaLifecycle::Ready,
                PlacementState::Terminal | PlacementState::Fenced => ReplicaLifecycle::Terminal,
            };
            let readiness = report
                .filter(|report| {
                    report_is_current
                        && report.state == crate::node_api::AssignmentReportState::Ready
                        && node.is_some_and(|node| {
                            node.state == NodeState::Ready
                                && node.session_epoch == item.placement.node_session_epoch
                        })
                })
                .and_then(|report| {
                    Some(AuthenticatedReadiness {
                        placement_id: item.placement.id.clone(),
                        node_session_epoch: item.placement.node_session_epoch,
                        ready_since_ms: report.ready_since_ms?,
                        valid_until_ms: report
                            .reported_at_ms
                            .checked_add(READINESS_OBSERVATION_TTL_MS)?,
                    })
                });
            let observation = ReplicaObservation {
                placement_id: item.placement.id.clone(),
                replica_ordinal: item.placement.replica_ordinal,
                placement_generation: item.placement.placement_generation,
                revision_id: item.placement.revision_id.clone(),
                node_session_epoch: item.placement.node_session_epoch,
                lifecycle,
                readiness,
                draining: node.is_some_and(|node| node.state == NodeState::Draining),
            };
            rollout_observations
                .entry(item.placement.service_id.clone())
                .or_default()
                .push(observation);
        }
        let mut reconciled_services = Vec::with_capacity(services.len());
        let mut ordinary_services = Vec::with_capacity(services.len());
        let mut rollout_actions = Vec::new();
        for service in &services {
            let service_id = ServiceId(service.metadata.id.0.clone());
            let service_observations = rollout_observations
                .get(&service_id)
                .map_or(&[][..], Vec::as_slice);
            let mut decision = reconcile_service_rollout(service, service_observations, now_ms)?;
            if decision.changed {
                decision.service.metadata.resource_version = self.allocate_version()?;
                self.commit_resource_event(
                    decision.service.metadata.id.clone(),
                    decision.service.metadata.resource_version,
                    "service.rollout.checkpointed",
                    holder,
                )?;
                self.services.insert(
                    decision.service.metadata.id.clone(),
                    decision.service.clone(),
                );
            }
            if !decision.active {
                ordinary_services.push(decision.service.clone());
            }
            rollout_actions.extend(
                decision
                    .actions
                    .into_iter()
                    .map(|action| (decision.service.metadata.id.clone(), action)),
            );
            reconciled_services.push(decision.service);
        }
        let snapshot = SchedulerSnapshot {
            now_ms,
            controller_epoch,
            services: &reconciled_services,
            nodes: &nodes,
            placements: &observed,
            revision_protocols: &revision_protocols,
        };
        let mut rollout_schedule_action = None;
        let mut rollout_pending = 0_usize;
        let mut completed_actions = 0_usize;
        for (service_id, action) in rollout_actions {
            let service = reconciled_services
                .iter()
                .find(|service| service.metadata.id == service_id)
                .ok_or(StoreError::CorruptSnapshot)?;
            match &action {
                RolloutAction::RecordRollback { .. } => {
                    let key = rollout_action_key(service, &action)?;
                    if !self.rollout_action_keys.contains(&key) {
                        self.commit_resource_event(
                            service.metadata.id.clone(),
                            service.metadata.resource_version,
                            "service.rollout.rollback",
                            holder,
                        )?;
                        self.rollout_action_keys.insert(key);
                        completed_actions = completed_actions.saturating_add(1);
                    }
                }
                RolloutAction::Start { .. } | RolloutAction::Stop { .. }
                    if rollout_schedule_action.is_none() =>
                {
                    match scheduler.materialize_rollout(
                        &snapshot,
                        service,
                        std::slice::from_ref(&action),
                    ) {
                        Ok(mut plan) => {
                            if let Some(schedule_action) = plan.actions.pop() {
                                rollout_schedule_action =
                                    Some((service.clone(), action, schedule_action));
                            }
                        }
                        Err(ScheduleError::RolloutPlacementPending(_)) => {
                            rollout_pending = rollout_pending.saturating_add(1);
                        }
                        Err(_) => return Err(StoreError::InvalidInput),
                    }
                }
                RolloutAction::Start { .. } | RolloutAction::Stop { .. } => {
                    rollout_pending = rollout_pending.saturating_add(1);
                }
            }
        }
        let plan = if rollout_schedule_action.is_none() {
            scheduler
                .plan(&SchedulerSnapshot {
                    now_ms,
                    controller_epoch,
                    services: &ordinary_services,
                    nodes: &nodes,
                    placements: &observed,
                    revision_protocols: &revision_protocols,
                })
                .map_err(|_| StoreError::InvalidInput)?
        } else {
            Default::default()
        };
        if plan.actions.len() > 10_000 {
            return Err(StoreError::InvalidInput);
        }
        for placement_id in terminal {
            self.remove_placement(&placement_id, "placement.completed", holder)?;
            completed_actions = completed_actions.saturating_add(1);
        }
        if let Some((service, rollout_action, schedule_action)) = rollout_schedule_action {
            let key = rollout_action_key(&service, &rollout_action)?;
            if !self.rollout_action_keys.contains(&key) {
                match schedule_action {
                    ScheduleAction::Create(placement) => {
                        self.create_placement(placement, holder, now_ms)?;
                    }
                    ScheduleAction::Fence { placement_id, .. }
                    | ScheduleAction::Evict { placement_id, .. } => {
                        self.remove_placement(&placement_id, "placement.fenced", holder)?;
                    }
                }
                self.rollout_action_keys.insert(key);
                completed_actions = completed_actions.saturating_add(1);
            }
        }
        for action in &plan.actions {
            match action {
                ScheduleAction::Create(placement) => {
                    self.create_placement(placement.clone(), holder, now_ms)?;
                }
                ScheduleAction::Fence { placement_id, .. }
                | ScheduleAction::Evict { placement_id, .. } => {
                    self.remove_placement(
                        placement_id,
                        if matches!(action, ScheduleAction::Fence { .. }) {
                            "placement.fenced"
                        } else {
                            "placement.evicted"
                        },
                        holder,
                    )?;
                }
            }
        }
        Ok(ReconcileResult {
            applied_actions: completed_actions.saturating_add(plan.actions.len()),
            pending_replicas: plan.pending.len().saturating_add(rollout_pending),
        })
    }

    fn remove_placement(
        &mut self,
        placement_id: &PlacementId,
        action: &str,
        actor: &str,
    ) -> Result<(), StoreError> {
        let placement = self
            .placements
            .remove(placement_id)
            .ok_or(StoreError::NotFound)?;
        self.ordinals
            .remove(&(placement.service_id.clone(), placement.replica_ordinal));
        for port in placement.ports.values() {
            self.ports.remove(&(placement.node_id.clone(), *port));
        }
        self.placement_reports.remove(placement_id);
        let version = self.allocate_version()?;
        self.commit_resource_event(ResourceId(placement_id.0.clone()), version, action, actor)
    }

    fn assignment_revision(&self) -> u64 {
        self.outbox
            .iter()
            .rev()
            .find(|event| event.kind.starts_with("placement."))
            .map_or(0, |event| event.sequence)
    }

    fn endpoint_revision(&self) -> u64 {
        self.outbox
            .iter()
            .rev()
            .find(|event| {
                event.kind.starts_with("placement.")
                    || event.kind.starts_with("endpoint.")
                    || event.kind.starts_with("project.")
                    || event.kind.starts_with("function.")
                    || event.kind.starts_with("function_revision.")
                    || event.kind.starts_with("controller.")
            })
            .map_or(0, |event| event.sequence)
    }

    fn replay_node_response<T: serde::de::DeserializeOwned>(
        &self,
        request_id: &str,
        fingerprint: &str,
    ) -> Result<Option<T>, StoreError> {
        let Some(stored) = self.node_requests.get(request_id) else {
            return Ok(None);
        };
        if stored.cluster_incarnation != self.cluster_incarnation {
            return Ok(None);
        }
        if stored.fingerprint != fingerprint {
            return Err(StoreError::IdempotencyMismatch);
        }
        serde_json::from_value(stored.response.clone())
            .map(Some)
            .map_err(|_| StoreError::CorruptSnapshot)
    }

    fn remember_node_response<T: Serialize>(
        &mut self,
        request_id: &str,
        fingerprint: String,
        response: &T,
    ) -> Result<(), StoreError> {
        let response = serde_json::to_value(response).map_err(|_| StoreError::InvalidInput)?;
        self.node_requests.insert(
            request_id.to_owned(),
            StoredNodeRequest {
                fingerprint,
                response,
                cluster_incarnation: self.cluster_incarnation.clone(),
            },
        );
        Ok(())
    }

    fn check_node_session(
        &self,
        peer: &AuthenticatedNodePeer,
        node_id: &NodeId,
        session_epoch: u64,
        controller_epoch: u64,
        cluster_incarnation: &str,
    ) -> Result<&StoredNodeSession, StoreError> {
        let session = self.nodes.get(node_id).ok_or(StoreError::NotFound)?;
        if session.certificate_sha256 != peer.certificate_sha256 {
            return Err(StoreError::Unauthenticated);
        }
        if session.session_epoch != session_epoch
            || session.controller_epoch != controller_epoch
            || session.cluster_incarnation != self.cluster_incarnation
            || cluster_incarnation != self.cluster_incarnation
        {
            return Err(StoreError::Fenced);
        }
        Ok(session)
    }
}

impl NodeRepository for MemoryRepository {
    fn enroll_node(
        &mut self,
        holder: &str,
        peer: &AuthenticatedNodePeer,
        request: &NodeEnrollRequest,
        now_ms: u64,
    ) -> Result<NodeEnrollResponse, StoreError> {
        self.check_available()?;
        request.validate()?;
        validate_peer(peer)?;
        let controller_epoch = self.leader_epoch(holder, now_ms)?;
        let fingerprint = node_request_fingerprint("enroll", request)?;
        if self
            .nodes
            .get(&request.node_id)
            .is_some_and(|session| session.certificate_sha256 != peer.certificate_sha256)
        {
            return Err(StoreError::Unauthenticated);
        }
        if let Some(response) = self.replay_node_response(&request.request_id, &fingerprint)? {
            return Ok(response);
        }
        let session_epoch = match self.nodes.get(&request.node_id) {
            Some(session) if session.certificate_sha256 != peer.certificate_sha256 => {
                return Err(StoreError::Unauthenticated);
            }
            Some(session) => session
                .session_epoch
                .checked_add(1)
                .ok_or(StoreError::Exhausted)?,
            None => 1,
        };
        self.nodes.insert(
            request.node_id.clone(),
            StoredNodeSession {
                certificate_sha256: peer.certificate_sha256.clone(),
                session_epoch,
                controller_epoch,
                cluster_incarnation: self.cluster_incarnation.clone(),
                boot_id: request.boot_id.clone(),
                agent_incarnation: request.agent_incarnation.clone(),
                advertise_address: request.advertise_address,
                agent_version: request.agent_version.clone(),
                platform_version: request.platform_version.clone(),
                protocol_major: request.protocol_major,
                protocol_minor: request.protocol_minor,
                state: NodeState::Ready,
                last_heartbeat_ms: now_ms,
                observed_revision: 0,
                capacity: request.capacity,
                allocatable: request.allocatable,
                labels: request.labels.clone(),
                conditions: BTreeSet::new(),
            },
        );
        let response = NodeEnrollResponse {
            schema_version: 1,
            request_id: request.request_id.clone(),
            node_id: request.node_id.clone(),
            session_epoch,
            controller_epoch,
            cluster_incarnation: self.cluster_incarnation.clone(),
            heartbeat_interval_ms: 5_000,
            assignment_revision: self.assignment_revision(),
        };
        self.remember_node_response(&request.request_id, fingerprint, &response)?;
        Ok(response)
    }

    fn heartbeat_node(
        &mut self,
        holder: &str,
        peer: &AuthenticatedNodePeer,
        request: &NodeHeartbeatRequest,
        now_ms: u64,
    ) -> Result<NodeHeartbeatResponse, StoreError> {
        self.check_available()?;
        request.validate()?;
        validate_peer(peer)?;
        let current_epoch = self.leader_epoch(holder, now_ms)?;
        if current_epoch != request.controller_epoch {
            return Err(StoreError::Fenced);
        }
        let fingerprint = node_request_fingerprint("heartbeat", request)?;
        let assignment_revision = self.assignment_revision();
        let session = self.check_node_session(
            peer,
            &request.node_id,
            request.session_epoch,
            request.controller_epoch,
            &request.cluster_incarnation,
        )?;
        if session.boot_id != request.boot_id
            || session.agent_incarnation != request.agent_incarnation
        {
            return Err(StoreError::Fenced);
        }
        if let Some(response) = self.replay_node_response(&request.request_id, &fingerprint)? {
            return Ok(response);
        }
        let state = {
            let session = self
                .nodes
                .get_mut(&request.node_id)
                .ok_or(StoreError::NotFound)?;
            session.last_heartbeat_ms = now_ms;
            session.observed_revision = request.observed_revision;
            session.advertise_address = request.advertise_address;
            if request.agent_version.is_some() {
                session.agent_version.clone_from(&request.agent_version);
            }
            if request.platform_version.is_some() {
                session
                    .platform_version
                    .clone_from(&request.platform_version);
            }
            session.capacity = request.capacity;
            session.allocatable = request.allocatable;
            session.labels.clone_from(&request.labels);
            session.conditions.clone_from(&request.conditions);
            if !matches!(session.state, NodeState::Draining | NodeState::Deleted) {
                session.state = NodeState::Ready;
            }
            session.state
        };
        let version = self.allocate_version()?;
        self.commit_resource_event(
            ResourceId(request.node_id.0.clone()),
            version,
            "endpoint.heartbeat",
            holder,
        )?;
        let response = NodeHeartbeatResponse {
            schema_version: 1,
            request_id: request.request_id.clone(),
            node_id: request.node_id.clone(),
            session_epoch: request.session_epoch,
            controller_epoch: request.controller_epoch,
            cluster_incarnation: self.cluster_incarnation.clone(),
            state,
            assignment_revision,
        };
        self.remember_node_response(&request.request_id, fingerprint, &response)?;
        Ok(response)
    }

    fn watch_node_assignments(
        &mut self,
        holder: &str,
        peer: &AuthenticatedNodePeer,
        request: &AssignmentWatchRequest,
        providers: &NodeProviderEndpoints,
        now_ms: u64,
    ) -> Result<AssignmentWatchResponse, StoreError> {
        self.check_available()?;
        request.validate()?;
        validate_peer(peer)?;
        if self.leader_epoch(holder, now_ms)? != request.controller_epoch {
            return Err(StoreError::Fenced);
        }
        self.check_node_session(
            peer,
            &request.node_id,
            request.session_epoch,
            request.controller_epoch,
            &request.cluster_incarnation,
        )?;
        let revision = self.assignment_revision();
        let changed = request.after_revision != revision;
        let assignments = if changed {
            self.placements
                .values()
                .filter(|placement| {
                    placement.node_id == request.node_id
                        && placement.node_session_epoch == request.session_epoch
                        && placement.controller_epoch == request.controller_epoch
                })
                .take(request.limit)
                .map(|placement| {
                    let service = self
                        .services
                        .get(&ResourceId(placement.service_id.0.clone()))
                        .ok_or(StoreError::CorruptSnapshot)?;
                    let revision = self
                        .revisions
                        .get(&placement.revision_id)
                        .ok_or(StoreError::CorruptSnapshot)?;
                    executable_assignment(placement.clone(), service, revision.clone(), providers)
                })
                .collect::<Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };
        Ok(AssignmentWatchResponse {
            schema_version: 1,
            request_id: request.request_id.clone(),
            node_id: request.node_id.clone(),
            session_epoch: request.session_epoch,
            controller_epoch: request.controller_epoch,
            cluster_incarnation: self.cluster_incarnation.clone(),
            mode: if changed {
                AssignmentWatchMode::Snapshot
            } else {
                AssignmentWatchMode::Unchanged
            },
            revision,
            assignments,
        })
    }

    fn report_node_assignments(
        &mut self,
        holder: &str,
        peer: &AuthenticatedNodePeer,
        request: &AssignmentReportRequest,
        now_ms: u64,
    ) -> Result<AssignmentReportResponse, StoreError> {
        self.check_available()?;
        request.validate()?;
        validate_peer(peer)?;
        if self.leader_epoch(holder, now_ms)? != request.controller_epoch {
            return Err(StoreError::Fenced);
        }
        let fingerprint = node_request_fingerprint("report", request)?;
        self.check_node_session(
            peer,
            &request.node_id,
            request.session_epoch,
            request.controller_epoch,
            &request.cluster_incarnation,
        )?;
        if let Some(response) = self.replay_node_response(&request.request_id, &fingerprint)? {
            return Ok(response);
        }
        for report in &request.reports {
            let placement = self
                .placements
                .get(&PlacementId(report.placement_id.clone()))
                .ok_or(StoreError::NotFound)?;
            if placement.node_id != request.node_id
                || placement.node_session_epoch != request.session_epoch
                || placement.controller_epoch != request.controller_epoch
                || placement.placement_generation != report.placement_generation
            {
                return Err(StoreError::Fenced);
            }
        }
        for report in &request.reports {
            let ready_since_ms = if report.state == crate::node_api::AssignmentReportState::Ready {
                self.placement_reports
                    .get(&PlacementId(report.placement_id.clone()))
                    .filter(|previous| {
                        previous.state == crate::node_api::AssignmentReportState::Ready
                            && previous.node_id == request.node_id
                            && previous.session_epoch == request.session_epoch
                            && previous.placement_generation == report.placement_generation
                    })
                    .and_then(|previous| previous.ready_since_ms)
                    .or(Some(now_ms))
            } else {
                None
            };
            self.placement_reports.insert(
                PlacementId(report.placement_id.clone()),
                StoredPlacementReport {
                    node_id: request.node_id.clone(),
                    placement_generation: report.placement_generation,
                    state: report.state,
                    detail_code: report.detail_code.clone(),
                    session_epoch: request.session_epoch,
                    reported_at_ms: now_ms,
                    ready_since_ms,
                },
            );
            let version = self.allocate_version()?;
            self.commit_resource_event(
                ResourceId(report.placement_id.clone()),
                version,
                "endpoint.reported",
                holder,
            )?;
        }
        let response = AssignmentReportResponse {
            schema_version: 1,
            request_id: request.request_id.clone(),
            node_id: request.node_id.clone(),
            session_epoch: request.session_epoch,
            controller_epoch: request.controller_epoch,
            cluster_incarnation: self.cluster_incarnation.clone(),
            accepted: request.reports.len(),
            assignment_revision: self.assignment_revision(),
        };
        self.remember_node_response(&request.request_id, fingerprint, &response)?;
        Ok(response)
    }

    fn watch_ready_endpoints(
        &mut self,
        holder: &str,
        projects: &BTreeSet<ProjectId>,
        request: &EndpointWatchRequest,
        now_ms: u64,
    ) -> Result<EndpointWatchResponse, StoreError> {
        self.check_available()?;
        request.validate()?;
        if projects.is_empty() || projects.iter().any(|project| !valid_simple(&project.0)) {
            return Err(StoreError::InvalidInput);
        }
        let controller_epoch = self.leader_epoch(holder, now_ms)?;
        let revision = self.endpoint_revision();
        if request
            .snapshot_revision
            .is_some_and(|value| value != revision)
        {
            return Err(StoreError::Conflict);
        }
        if request.snapshot_revision.is_none()
            && request.quota_page_after.is_none()
            && request.function_page_after.is_none()
            && request.page_after.is_none()
            && request.after_revision == revision
        {
            return Ok(EndpointWatchResponse {
                schema_version: 1,
                request_id: request.request_id.clone(),
                mode: AssignmentWatchMode::Unchanged,
                revision,
                controller_epoch,
                quotas: Vec::new(),
                functions: Vec::new(),
                endpoints: Vec::new(),
                next_quota_page_after: None,
                next_function_page_after: None,
                next_page_after: None,
            });
        }
        let after = request.page_after.as_deref().unwrap_or("");
        let quota_after = request.quota_page_after.as_deref().unwrap_or("");
        let function_after = request.function_page_after.as_deref().unwrap_or("");
        let (quotas, next_quota_page_after) =
            if request.function_page_after.is_none() && request.page_after.is_none() {
                let mut project_page = projects
                    .iter()
                    .filter(|project_id| project_id.0.as_str() > quota_after)
                    .filter_map(|project_id| self.projects.get(project_id).cloned())
                    .take(request.limit.saturating_add(1))
                    .collect::<Vec<_>>();
                let next = if project_page.len() > request.limit {
                    project_page.truncate(request.limit);
                    project_page
                        .last()
                        .map(|project| project.metadata.id.0.clone())
                } else {
                    None
                };
                (
                    project_page
                        .into_iter()
                        .filter_map(project_ready_quota)
                        .collect(),
                    next,
                )
            } else {
                (Vec::new(), None)
            };
        let (functions, next_function_page_after) =
            if next_quota_page_after.is_none() && request.page_after.is_none() {
                let mut page = self
                    .functions
                    .values()
                    .filter(|function| function.metadata.id.0.as_str() > function_after)
                    .filter(|function| projects.contains(&function.spec.project_id))
                    .map(|function| {
                        let revision = self
                            .function_revisions
                            .get(&function.spec.revision_id)
                            .ok_or(StoreError::CorruptSnapshot)?
                            .clone();
                        Ok(ReadyFunction {
                            function: function.clone(),
                            revision,
                        })
                    })
                    .take(request.limit.saturating_add(1))
                    .collect::<Result<Vec<_>, StoreError>>()?;
                let next = if page.len() > request.limit {
                    page.truncate(request.limit);
                    page.last().map(|item| item.function.metadata.id.0.clone())
                } else {
                    None
                };
                (page, next)
            } else {
                (Vec::new(), None)
            };
        let mut endpoints = if next_quota_page_after.is_none() && next_function_page_after.is_none()
        {
            self.placements
                .values()
                .filter(|placement| placement.id.0.as_str() > after)
                .filter(|placement| placement.controller_epoch == controller_epoch)
                .filter(|placement| {
                    self.services
                        .get(&ResourceId(placement.service_id.0.clone()))
                        .is_some_and(|service| projects.contains(&service.spec.project))
                })
                .filter_map(|placement| {
                    let report = self.placement_reports.get(&placement.id)?;
                    let session = self.nodes.get(&placement.node_id)?;
                    (report.state == crate::node_api::AssignmentReportState::Ready
                        && report.placement_generation == placement.placement_generation
                        && report.session_epoch == placement.node_session_epoch
                        && report.node_id == placement.node_id
                        && session.state == NodeState::Ready
                        && session.session_epoch == placement.node_session_epoch
                        && session.controller_epoch == placement.controller_epoch)
                        .then(|| {
                            ready_endpoint(placement.clone(), session.advertise_address, revision)
                        })
                })
                .take(request.limit.saturating_add(1))
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let next_page_after = if endpoints.len() > request.limit {
            endpoints.truncate(request.limit);
            endpoints
                .last()
                .map(|endpoint| endpoint.placement_id.clone())
        } else {
            None
        };
        Ok(EndpointWatchResponse {
            schema_version: 1,
            request_id: request.request_id.clone(),
            mode: AssignmentWatchMode::Snapshot,
            revision,
            controller_epoch,
            quotas,
            functions,
            endpoints,
            next_quota_page_after,
            next_function_page_after,
            next_page_after,
        })
    }
}

fn node_request_fingerprint<T: Serialize>(kind: &str, request: &T) -> Result<String, StoreError> {
    serde_json::to_string(&(1_u8, kind, request)).map_err(|_| StoreError::InvalidInput)
}

fn validate_peer(peer: &AuthenticatedNodePeer) -> Result<(), StoreError> {
    if peer.certificate_sha256.len() == 64
        && peer
            .certificate_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        Ok(())
    } else {
        Err(StoreError::Unauthenticated)
    }
}

fn validate_provider_endpoints(providers: &NodeProviderEndpoints) -> Result<(), StoreError> {
    for endpoint in [&providers.object_provider, &providers.secret_provider] {
        if endpoint.len() > 2_048
            || !endpoint.starts_with("https://")
            || endpoint.contains(['\0', '\n', '\r'])
        {
            return Err(StoreError::InvalidInput);
        }
    }
    if !valid_simple(&providers.artifact_signing_key_id)
        || providers.artifact_signing_key_id.len() > 128
    {
        return Err(StoreError::InvalidInput);
    }
    Ok(())
}

fn executable_assignment(
    placement: Placement,
    service: &Service,
    revision: Revision,
    providers: &NodeProviderEndpoints,
) -> Result<ExecutableAssignment, StoreError> {
    validate_provider_endpoints(providers)?;
    validate_revision(&revision)?;
    if service.metadata.id.0 != placement.service_id.0
        || revision.metadata.id.0 != placement.revision_id.0
        || revision.service_id != placement.service_id
    {
        return Err(StoreError::CorruptSnapshot);
    }
    let artifact_url = format!(
        "{}/v1/artifacts/{}",
        providers.object_provider.trim_end_matches('/'),
        revision.artifact_digest
    );
    let signature_url = format!("{artifact_url}.sig");
    let signed_sha256 = revision.artifact_digest.clone();
    Ok(ExecutableAssignment {
        placement,
        service_generation: service.metadata.generation,
        service_spec: service.spec.clone(),
        revision,
        artifact_url,
        artifact_signature: ArtifactSignature {
            algorithm: "ed25519".into(),
            signature_encoding: "raw-64".into(),
            signed_payload: "sha256-bytes".into(),
            key_id: providers.artifact_signing_key_id.clone(),
            signature_url,
            signed_sha256,
        },
        secret_provider: providers.secret_provider.clone(),
    })
}

fn check_key(key: &str) -> Result<(), StoreError> {
    if valid_simple(key) && key.len() <= 128 {
        Ok(())
    } else {
        Err(StoreError::InvalidInput)
    }
}

fn check_actor(actor: &str) -> Result<(), StoreError> {
    if valid_simple(actor) && actor.len() <= 256 {
        Ok(())
    } else {
        Err(StoreError::InvalidInput)
    }
}

fn validate_project_create(project: &Project) -> Result<(), StoreError> {
    if !project.metadata.id.0.is_empty()
        || project.metadata.resource_version.0 != 0
        || project.metadata.generation > 1
    {
        return Err(StoreError::InvalidInput);
    }
    validate_project_common(project)
}

fn validate_service_revision_bootstrap(
    service: &Service,
    revision: &Revision,
) -> Result<(), StoreError> {
    service
        .spec
        .validate()
        .map_err(|_| StoreError::InvalidInput)?;
    if !service.metadata.id.0.is_empty()
        || service.metadata.resource_version.0 != 0
        || service.metadata.generation > 1
        || service.status != DeploymentStatus::default()
        || !service.spec.revision.0.is_empty()
        || !revision.metadata.id.0.is_empty()
        || revision.metadata.resource_version.0 != 0
        || revision.metadata.generation > 1
        || !revision.service_id.0.is_empty()
    {
        return Err(StoreError::InvalidInput);
    }
    let mut linked = revision.clone();
    linked.service_id = ServiceId("pending-service".into());
    validate_revision_common(&linked)
}

fn validate_project_update(project: &Project) -> Result<(), StoreError> {
    if !valid_simple(&project.metadata.id.0) || project.metadata.resource_version.0 == 0 {
        return Err(StoreError::InvalidInput);
    }
    validate_project_common(project)
}

fn validate_project_common(project: &Project) -> Result<(), StoreError> {
    if project.api_version != crate::model::API_VERSION
        || !valid_simple(&project.metadata.name)
        || project.metadata.name.len() > 128
        || project.spec.fleets.len() > 1_000
        || project
            .spec
            .fleets
            .iter()
            .any(|fleet| !valid_simple(fleet) || fleet.len() > 128)
        || project
            .spec
            .default_execution_policy_ref
            .as_ref()
            .is_some_and(|value| value.is_empty() || value.len() > 256)
        || project.spec.invocation_quota.is_some_and(|quota| {
            quota.invocations_per_window == 0
                || quota.window_ms == 0
                || quota.queued_limit == 0
                || quota.in_flight_limit == 0
        })
        || project
            .spec
            .artifact_quota
            .is_some_and(|quota| quota.artifacts == 0 || quota.cache_bytes == 0)
    {
        Err(StoreError::InvalidInput)
    } else {
        Ok(())
    }
}

fn validate_revision_create(revision: &Revision) -> Result<(), StoreError> {
    if !revision.metadata.id.0.is_empty()
        || revision.metadata.resource_version.0 != 0
        || revision.metadata.generation > 1
    {
        return Err(StoreError::InvalidInput);
    }
    validate_revision_common(revision)
}

fn validate_revision(revision: &Revision) -> Result<(), StoreError> {
    if !valid_simple(&revision.metadata.id.0) {
        return Err(StoreError::InvalidInput);
    }
    validate_revision_common(revision)
}

fn validate_revision_common(revision: &Revision) -> Result<(), StoreError> {
    if !valid_simple(&revision.metadata.name)
        || !valid_simple(&revision.service_id.0)
        || !valid_sha256(&revision.artifact_digest)
        || revision.artifact_size_bytes == 0
        || revision.config_schema.is_empty()
        || revision.config_schema.len() > 256
        || revision.protocol_major == 0
    {
        Err(StoreError::InvalidInput)
    } else {
        Ok(())
    }
}

fn valid_simple(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn service_fingerprint(service: &Service) -> Result<String, StoreError> {
    #[derive(Serialize)]
    struct Fingerprint<'a> {
        encoding_version: u8,
        name: &'a str,
        spec: &'a crate::model::ServiceSpec,
        status: &'a DeploymentStatus,
    }

    serde_json::to_string(&Fingerprint {
        encoding_version: 1,
        name: &service.metadata.name,
        spec: &service.spec,
        status: &service.status,
    })
    .map_err(|_| StoreError::InvalidInput)
}

fn project_fingerprint(project: &Project) -> Result<String, StoreError> {
    serde_json::to_string(&(1_u8, &project.metadata.name, &project.spec, &project.status))
        .map_err(|_| StoreError::InvalidInput)
}

fn revision_fingerprint(revision: &Revision) -> Result<String, StoreError> {
    serde_json::to_string(&(
        1_u8,
        &revision.metadata.name,
        &revision.service_id,
        &revision.artifact_digest,
        &revision.config_schema,
        revision.protocol_major,
        revision.minimum_protocol_minor,
    ))
    .map_err(|_| StoreError::InvalidInput)
}

fn bootstrap_fingerprint(service: &Service, revision: &Revision) -> Result<String, StoreError> {
    serde_json::to_string(&(
        1_u8,
        service_fingerprint(service)?,
        revision_fingerprint(revision)?,
    ))
    .map_err(|_| StoreError::InvalidInput)
}

fn validate_function_bootstrap(
    function: &Function,
    revision: &FunctionRevision,
) -> Result<(), StoreError> {
    if !function.metadata.id.0.is_empty()
        || function.metadata.resource_version.0 != 0
        || function.metadata.generation > 1
        || function.status != Default::default()
        || !function.spec.revision_id.0.is_empty()
        || !revision.metadata.id.0.is_empty()
        || revision.metadata.resource_version.0 != 0
        || revision.metadata.generation > 1
        || !revision.function_id.0.is_empty()
    {
        return Err(StoreError::InvalidInput);
    }
    validate_function_metadata_and_spec(function, false)?;
    let mut linked = revision.clone();
    linked.function_id = FunctionId("pending-function".into());
    validate_function_revision_common(&linked)
}

fn validate_function_update(function: &Function) -> Result<(), StoreError> {
    if !valid_simple(&function.metadata.id.0) || function.metadata.resource_version.0 == 0 {
        return Err(StoreError::InvalidInput);
    }
    validate_function_common(function)
}

fn validate_function_common(function: &Function) -> Result<(), StoreError> {
    validate_function_metadata_and_spec(function, true)
}

fn validate_function_metadata_and_spec(
    function: &Function,
    require_revision: bool,
) -> Result<(), StoreError> {
    if !valid_simple(&function.metadata.name)
        || function.metadata.name.len() > 128
        || !valid_simple(&function.spec.project_id.0)
        || (require_revision && !valid_simple(&function.spec.revision_id.0))
        || (!require_revision && !function.spec.revision_id.0.is_empty())
    {
        return Err(StoreError::InvalidInput);
    }
    function
        .spec
        .validate()
        .map_err(|_| StoreError::InvalidInput)
}

fn validate_function_revision_create(revision: &FunctionRevision) -> Result<(), StoreError> {
    if !revision.metadata.id.0.is_empty()
        || revision.metadata.resource_version.0 != 0
        || revision.metadata.generation > 1
    {
        return Err(StoreError::InvalidInput);
    }
    validate_function_revision_common(revision)
}

fn validate_function_revision_common(revision: &FunctionRevision) -> Result<(), StoreError> {
    if !valid_simple(&revision.metadata.name)
        || revision.metadata.name.len() > 128
        || !valid_simple(&revision.function_id.0)
    {
        return Err(StoreError::InvalidInput);
    }
    revision.validate().map_err(|_| StoreError::InvalidInput)
}

fn function_fingerprint(function: &Function) -> Result<String, StoreError> {
    serde_json::to_string(&(
        1_u8,
        &function.metadata.id,
        &function.metadata.name,
        &function.spec,
        &function.status,
    ))
    .map_err(|_| StoreError::InvalidInput)
}

fn function_revision_fingerprint(revision: &FunctionRevision) -> Result<String, StoreError> {
    serde_json::to_string(&(1_u8, revision)).map_err(|_| StoreError::InvalidInput)
}

fn function_bootstrap_fingerprint(
    function: &Function,
    revision: &FunctionRevision,
) -> Result<String, StoreError> {
    serde_json::to_string(&(
        1_u8,
        function_fingerprint(function)?,
        function_revision_fingerprint(revision)?,
    ))
    .map_err(|_| StoreError::InvalidInput)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_function_targets_are_exact_and_unambiguous() {
        assert_eq!(
            function_service_target("service:service-1@revision-2"),
            Some(FunctionServiceTarget {
                service_id: "service-1".into(),
                revision_id: "revision-2".into(),
            })
        );
        for invalid in [
            "handler",
            "service:",
            "service:service-1",
            "service:@revision-2",
            "service:service-1@",
            "service:service-1@revision-2@extra",
            "service:service/1@revision-2",
        ] {
            assert_eq!(function_service_target(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn idle_capacity_waits_for_hysteresis_and_execution_timeout() {
        assert!(!idle_function_capacity_due(1_099, 1_000, 1, 0, 100, 50));
        assert!(idle_function_capacity_due(1_100, 1_000, 1, 0, 100, 50));
        assert!(!idle_function_capacity_due(1_149, 1_000, 1, 0, 100, 150));
        assert!(idle_function_capacity_due(1_150, 1_000, 1, 0, 100, 150));
        assert!(!idle_function_capacity_due(2_000, 1_000, 1, 1, 100, 50));
    }

    #[test]
    fn durable_operation_states_and_results_are_strict_and_bounded() {
        for (state, wire) in [
            (DurableCommandState::Accepted, "\"accepted\""),
            (DurableCommandState::Reconciling, "\"reconciling\""),
            (DurableCommandState::Succeeded, "\"succeeded\""),
            (DurableCommandState::Failed, "\"failed\""),
            (DurableCommandState::Cancelled, "\"cancelled\""),
        ] {
            assert_eq!(serde_json::to_string(&state).expect("state"), wire);
        }
        assert!(validate_operation_result(&serde_json::json!({"code": "ok"})).is_ok());
        assert!(
            validate_operation_result(&serde_json::json!({
                "detail": "x".repeat(MAX_OPERATION_RESULT_BYTES)
            }))
            .is_err()
        );
    }

    #[test]
    fn function_intents_serialize_without_payload_or_destructive_action() {
        let invoke = DurableControlCommand::Invoke {
            function: "function-1".into(),
            payload_digest: "ab".repeat(32),
            asynchronous: true,
        };
        let encoded = serde_json::to_string(&invoke).expect("serialize invoke");
        assert!(encoded.contains("\"operation\":\"invoke\""));
        assert!(encoded.contains("\"payload_digest\""));
        assert!(!encoded.contains("payload_bytes"));

        let replay = DurableControlCommand::DeadLetter {
            action: DurableDeadLetterAction::Replay,
            invocation: "invocation-1".into(),
        };
        let encoded = serde_json::to_string(&replay).expect("serialize replay");
        assert!(encoded.contains("\"action\":\"replay\""));
        assert!(!encoded.contains("purge"));
    }

    #[test]
    fn acceptance_intents_are_exactly_named_and_bounded() {
        assert!(
            validate_acceptance_intent(
                "bootstrap",
                &BTreeMap::from([
                    (
                        "controller-members".into(),
                        "controller-1,controller-2".into()
                    ),
                    ("node-members".into(), "worker-1,worker-2".into()),
                    ("service-ids".into(), "service-a,service-b".into()),
                    ("store-target".into(), "control-primary".into()),
                ]),
            )
            .is_ok()
        );
        assert!(
            validate_acceptance_intent(
                "drain",
                &BTreeMap::from([
                    ("node".into(), "worker-3".into()),
                    ("respect-disruption-budget".into(), "true".into()),
                ]),
            )
            .is_ok()
        );
        assert!(
            validate_acceptance_intent(
                "platform-upgrade-rollback",
                &BTreeMap::from([
                    ("current-version".into(), "v1".into()),
                    ("target-version".into(), "v2".into()),
                    ("ordered-nodes".into(), "worker-1,worker-2".into()),
                ]),
            )
            .is_ok()
        );
        assert!(
            validate_acceptance_intent(
                "rotate-secret",
                &BTreeMap::from([
                    ("service-ids".into(), "service-a".into()),
                    ("from-secret".into(), "secret-v1".into()),
                    ("to-secret".into(), "secret-v2".into()),
                    ("replicas".into(), "0".into()),
                    ("redact".into(), "true".into()),
                ]),
            )
            .is_err()
        );
        assert!(
            validate_acceptance_intent(
                "controller-upgrade-one-at-a-time",
                &BTreeMap::from([("self-certified".into(), "true".into())]),
            )
            .is_err()
        );
    }

    #[test]
    fn ordered_upgrade_requires_each_observation_and_platform_rollback() {
        let members = vec!["node-a".to_owned(), "node-b".to_owned()];
        let versions = BTreeMap::from([
            ("node-a".to_owned(), "v2".to_owned()),
            ("node-b".to_owned(), "v2".to_owned()),
        ]);
        let Ok(upgraded) = reconcile_ordered_versions(
            &members,
            "v1",
            "v2",
            "upgrade:1",
            "node",
            |id| Ok(versions.get(id).cloned()),
            true,
        ) else {
            panic!("transition failed");
        };
        assert!(matches!(
            upgraded,
            AcceptanceTransition::Pending { ref step, .. } if step == "rollback:0"
        ));

        let restored = BTreeMap::from([
            ("node-a".to_owned(), "v1".to_owned()),
            ("node-b".to_owned(), "v1".to_owned()),
        ]);
        let Ok(restored_transition) = reconcile_ordered_versions(
            &members,
            "v1",
            "v2",
            "rollback:0",
            "node",
            |id| Ok(restored.get(id).cloned()),
            true,
        ) else {
            panic!("transition failed");
        };
        assert!(matches!(
            restored_transition,
            AcceptanceTransition::Completed(_)
        ));
    }

    #[test]
    fn ordered_upgrade_fails_only_after_observed_failure_rollback() {
        let members = vec!["controller-a".to_owned(), "controller-b".to_owned()];
        let divergent = BTreeMap::from([
            ("controller-a".to_owned(), "unexpected".to_owned()),
            ("controller-b".to_owned(), "v1".to_owned()),
        ]);
        let Ok(transition) = reconcile_ordered_versions(
            &members,
            "v1",
            "v2",
            "requested",
            "controller",
            |id| Ok(divergent.get(id).cloned()),
            false,
        ) else {
            panic!("transition failed");
        };
        assert!(matches!(
            transition,
            AcceptanceTransition::Pending { ref step, .. } if step == "failure_rollback:0"
        ));

        let restored = BTreeMap::from([
            ("controller-a".to_owned(), "v1".to_owned()),
            ("controller-b".to_owned(), "v1".to_owned()),
        ]);
        let Ok(restored_transition) = reconcile_ordered_versions(
            &members,
            "v1",
            "v2",
            "failure_rollback:0",
            "controller",
            |id| Ok(restored.get(id).cloned()),
            false,
        ) else {
            panic!("transition failed");
        };
        assert!(matches!(
            restored_transition,
            AcceptanceTransition::Failed(_)
        ));
    }
}
