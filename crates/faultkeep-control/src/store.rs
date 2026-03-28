//! Repository contracts, PostgreSQL schema operations, and a deterministic test store.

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
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

const MEMORY_CLUSTER_INCARNATION: &str = "memory-cluster-incarnation-1";
const READINESS_OBSERVATION_TTL_MS: u64 = 20_000;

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
