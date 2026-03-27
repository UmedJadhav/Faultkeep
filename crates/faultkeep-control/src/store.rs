//! Repository contracts, PostgreSQL schema operations, and a deterministic test store.

use crate::model::{
    DeploymentStatus, Placement, Project, ProjectId, ProjectServiceQuota, ResourceId,
    ResourceVersion, Service,
};
use crate::rollout::RolloutState;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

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
    /// Fetches one service by its stable identity.
    fn service(&self, id: &ResourceId) -> Result<Option<Service>, StoreError>;
    /// Lists one project page in stable resource-identity order.
    fn list_services(
        &self,
        project: &ProjectId,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<Service>, StoreError>;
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
    project_idempotency: BTreeMap<String, ProjectIdempotencyResult>,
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
    project_idempotency: BTreeMap<String, ProjectIdempotencyResult>,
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
            project_idempotency: BTreeMap::new(),
        }
    }

    /// Returns configured operational bounds.
    #[must_use]
    pub const fn bounds(&self) -> StoreBounds {
        self.bounds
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
            project_idempotency: self.project_idempotency.clone(),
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
        restored.project_idempotency = snapshot.project_idempotency;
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
        Ok(restored)
    }

    /// Returns the durable cluster incarnation used to qualify local authority.
    #[must_use]
    pub fn cluster_incarnation(&self) -> &str {
        &self.cluster_incarnation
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

fn valid_simple(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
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
