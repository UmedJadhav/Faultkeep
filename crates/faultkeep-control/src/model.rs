//! Versioned control-plane resources and their semantic validation boundary.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

/// Current wire schema understood by this controller.
pub const API_VERSION: u32 = 1;

macro_rules! string_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl $name {
            /// Creates a validated identifier.
            pub fn parse(value: impl Into<String>) -> Result<Self, ValidationError> {
                let value = value.into();
                if valid_name(&value, 128) {
                    Ok(Self(value))
                } else {
                    Err(ValidationError::InvalidIdentifier)
                }
            }
        }
    };
}

string_id!(ResourceId, "Server-assigned immutable resource identifier.");
string_id!(ProjectId, "Stable project identifier.");
string_id!(ServiceId, "Stable service identifier.");
string_id!(RevisionId, "Stable immutable revision identifier.");
string_id!(NodeId, "Stable enrolled node identifier.");
string_id!(PlacementId, "Stable placement identifier.");

/// Monotonically increasing version assigned by the store.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct ResourceVersion(pub u64);

/// Metadata common to mutable API resources.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectMeta {
    /// Server-assigned ID.
    pub id: ResourceId,
    /// Store-assigned monotonic version.
    pub resource_version: ResourceVersion,
    /// User-visible desired-state generation, incremented only on spec changes.
    #[serde(default = "default_generation")]
    pub generation: u64,
    /// User-visible unique name in its parent scope.
    pub name: String,
}

/// Top-level tenancy boundary.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    /// Schema discriminator.
    pub api_version: u32,
    /// Server-owned metadata.
    pub metadata: ObjectMeta,
    /// User-authored project policy.
    pub spec: ProjectSpec,
    /// Controller-authored aggregate status.
    #[serde(default)]
    pub status: ProjectStatus,
}

/// User-authored project policy.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectSpec {
    /// Fleet names in which nodes may enroll.
    #[serde(default)]
    pub fleets: BTreeSet<String>,
    /// Default process policy for services that explicitly reference it.
    #[serde(default)]
    pub default_execution_policy_ref: Option<String>,
    /// Optional durable ceilings for aggregate service desired state.
    #[serde(default)]
    pub service_quota: Option<ProjectServiceQuota>,
    /// Optional durable ceilings for project function invocations.
    #[serde(default)]
    pub invocation_quota: Option<ProjectInvocationQuota>,
    /// Optional durable ceilings for distinct immutable project artifacts.
    #[serde(default)]
    pub artifact_quota: Option<ProjectArtifactQuota>,
}

/// Aggregate immutable artifact resources admitted within one project.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectArtifactQuota {
    /// Maximum number of distinct content digests.
    pub artifacts: u64,
    /// Maximum declared bytes across distinct content digests.
    pub cache_bytes: u64,
}

/// Aggregate function-invocation resources admitted within one project.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectInvocationQuota {
    /// Maximum admissions in one fixed window.
    pub invocations_per_window: u64,
    /// Fixed-window duration in milliseconds.
    pub window_ms: u64,
    /// Maximum queued invocations across project functions.
    pub queued_limit: u64,
    /// Maximum in-flight invocations across project functions.
    pub in_flight_limit: u64,
}

/// Aggregate service resources admitted within one project.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectServiceQuota {
    /// Maximum number of service resources.
    pub services: u64,
    /// Maximum sum of desired replicas.
    pub replicas: u64,
    /// Maximum requested milli-CPU across desired replicas.
    pub cpu_request_millis: u64,
    /// Maximum requested memory across desired replicas.
    pub memory_request_bytes: u64,
    /// Maximum number of declared service ports.
    pub ports: u64,
    /// Maximum number of services with a pending or non-stable rollout.
    #[serde(default = "unlimited_concurrent_rollouts")]
    pub concurrent_rollouts: u64,
}

const fn unlimited_concurrent_rollouts() -> u64 {
    u64::MAX
}

/// Controller-owned aggregate project status.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectStatus {
    /// Latest generation observed by project reconciliation.
    pub observed_generation: u64,
    /// Number of admitted services.
    pub service_count: u32,
    /// Number of enrolled non-deleted nodes.
    pub node_count: u32,
}

/// Mutation preconditions used for idempotency and compare-and-swap.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MutationPrecondition {
    /// Client-generated request identity.
    pub idempotency_key: String,
    /// Version that the caller observed.
    pub expected_resource_version: ResourceVersion,
}

/// Complete service resource with separately owned specification and status.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    /// Schema discriminator.
    pub api_version: u32,
    /// Server-owned metadata.
    pub metadata: ObjectMeta,
    /// User-authored desired state.
    pub spec: ServiceSpec,
    /// Controller-authored observed state.
    #[serde(default)]
    pub status: DeploymentStatus,
}

/// User-authored desired workload state.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSpec {
    /// Owning project.
    pub project: ProjectId,
    /// Immutable revision to execute.
    pub revision: RevisionId,
    /// Desired replica count.
    pub replicas: u32,
    /// Requested and enforced resources.
    pub resources: ResourceRequirements,
    /// Named network listeners.
    #[serde(default)]
    pub ports: Vec<PortSpec>,
    /// Placement constraints.
    #[serde(default)]
    pub placement: PlacementPolicy,
    /// Reference to process identity and capabilities policy.
    pub execution_policy_ref: String,
    /// Startup, readiness, and liveness probes.
    #[serde(default)]
    pub health: HealthChecks,
    /// Process restart behavior.
    #[serde(default)]
    pub restart: RestartPolicy,
    /// Graceful termination deadline in seconds.
    #[serde(default = "default_grace_seconds")]
    pub graceful_deadline_seconds: u32,
    /// Deployment transition policy.
    #[serde(default)]
    pub rollout: RolloutStrategy,
    /// Non-secret configuration references.
    #[serde(default)]
    pub config_refs: Vec<String>,
    /// Secret references; never secret values.
    #[serde(default)]
    pub secret_refs: Vec<String>,
    /// Node-local data declarations.
    #[serde(default)]
    pub local_data: Vec<LocalData>,
    /// Explicit acknowledgement needed for cross-node local-data replacement.
    #[serde(default)]
    pub acknowledge_local_data_loss: bool,
    /// Endpoint publication policy.
    #[serde(default)]
    pub exposure: Exposure,
    /// Opaque-to-the-scheduler router metadata with bounded string values.
    #[serde(default)]
    pub router_metadata: BTreeMap<String, String>,
}

/// Integer resource vector with separate requests and hard limits.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceRequirements {
    /// Requested milli-CPU used for placement.
    pub cpu_request_millis: u64,
    /// Enforced milli-CPU ceiling.
    pub cpu_limit_millis: u64,
    /// Requested memory bytes used for placement.
    pub memory_request_bytes: u64,
    /// Enforced memory ceiling.
    pub memory_limit_bytes: u64,
    /// Requested task slots used for placement.
    pub tasks_request: u32,
    /// Enforced task ceiling.
    pub tasks_limit: u32,
}

/// Host-port allocation policy.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostPortPolicy {
    /// Allocate a free port transactionally.
    #[default]
    Dynamic,
    /// Require the specified host port.
    Fixed,
}

/// Named TCP or HTTP listener.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PortSpec {
    /// Stable port name.
    pub name: String,
    /// Application port.
    pub target_port: u16,
    /// Optional fixed host port.
    #[serde(default)]
    pub host_port: Option<u16>,
    /// Host allocation policy.
    #[serde(default)]
    pub host_policy: HostPortPolicy,
    /// Protocol understood by endpoint routing.
    pub protocol: PortProtocol,
}

/// Supported endpoint protocols.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PortProtocol {
    /// Byte-stream TCP.
    Tcp,
    /// HTTP/1 or HTTP/2 terminated by the router.
    Http,
}

/// Placement filters and preferences.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementPolicy {
    /// Labels that must match exactly.
    #[serde(default)]
    pub required_labels: BTreeMap<String, String>,
    /// Labels rewarded during scoring.
    #[serde(default)]
    pub preferred_labels: BTreeMap<String, String>,
    /// Node taints tolerated by this service.
    #[serde(default)]
    pub tolerated_taints: BTreeSet<String>,
    /// Label key across which replicas should spread.
    #[serde(default)]
    pub anti_affinity_key: Option<String>,
}

/// Supported health check definition.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HealthCheck {
    /// TCP dial check against a named port.
    Tcp {
        /// Named listener.
        port: String,
        /// Per-check deadline.
        timeout_seconds: u32,
    },
    /// HTTP request against a named HTTP port.
    Http {
        /// Named HTTP listener.
        port: String,
        /// Absolute request path.
        path: String,
        /// Per-check deadline.
        timeout_seconds: u32,
    },
    /// Agent SDK health signal.
    Sdk {
        /// Maximum interval without a report.
        timeout_seconds: u32,
    },
}

/// Startup, readiness, and liveness checks.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthChecks {
    /// Startup gate.
    #[serde(default)]
    pub startup: Option<HealthCheck>,
    /// Endpoint readiness gate.
    #[serde(default)]
    pub readiness: Option<HealthCheck>,
    /// Restart-triggering liveness gate.
    #[serde(default)]
    pub liveness: Option<HealthCheck>,
}

/// Restart behavior for terminal processes.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartPolicy {
    /// Never restart automatically.
    Never,
    /// Restart only on failure.
    #[default]
    OnFailure,
    /// Restart after every terminal outcome.
    Always,
}

/// Rolling deployment controls.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RolloutStrategy {
    /// Extra replicas allowed during a transition.
    pub max_surge: u32,
    /// Replicas allowed to be unavailable.
    pub max_unavailable: u32,
    /// Continuous authenticated readiness required before availability is counted.
    #[serde(default = "default_minimum_readiness_seconds")]
    pub minimum_readiness_seconds: u32,
    /// Maximum time without measurable rollout progress.
    #[serde(default = "default_progress_deadline_seconds")]
    pub progress_deadline_seconds: u32,
    /// Return to the last stable revision after a progress deadline.
    #[serde(default = "default_automatic_rollback")]
    pub automatic_rollback: bool,
}

impl Default for RolloutStrategy {
    fn default() -> Self {
        Self {
            max_surge: 1,
            max_unavailable: 0,
            minimum_readiness_seconds: default_minimum_readiness_seconds(),
            progress_deadline_seconds: default_progress_deadline_seconds(),
            automatic_rollback: true,
        }
    }
}

/// Node-local data used by a workload.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalData {
    /// Stable declaration name.
    pub name: String,
    /// Absolute agent-approved mount reference.
    pub path_ref: String,
}

/// Endpoint publication scope.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    /// Reachable only from the node.
    #[default]
    Node,
    /// Reachable inside the private fleet.
    Fleet,
    /// Published through an authenticated edge router.
    External,
}

/// Controller-authored service status.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentStatus {
    /// Last spec generation reconciled.
    pub observed_generation: u64,
    /// Desired replica count observed.
    pub desired_replicas: u32,
    /// Assigned replicas.
    pub assigned_replicas: u32,
    /// Ready replicas.
    pub ready_replicas: u32,
    /// Structured conditions.
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

/// One status condition.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    /// Machine-readable condition kind.
    pub kind: String,
    /// Whether the condition currently holds.
    pub active: bool,
    /// Machine-readable reason.
    pub reason: String,
    /// Human-readable detail without sensitive values.
    pub message: String,
}

fn default_grace_seconds() -> u32 {
    30
}

const fn default_minimum_readiness_seconds() -> u32 {
    5
}

const fn default_progress_deadline_seconds() -> u32 {
    600
}

const fn default_automatic_rollback() -> bool {
    true
}

fn default_generation() -> u64 {
    1
}

fn valid_name(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/'))
}

/// Semantic validation error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ValidationError {
    /// An ID or reference has invalid syntax.
    InvalidIdentifier,
    /// Requests exceed limits or are zero.
    InvalidResources,
    /// A port declaration is inconsistent or duplicated.
    InvalidPort,
    /// A health check references an invalid port or deadline.
    InvalidHealthCheck,
    /// A bounded field is outside its accepted range.
    OutOfRange,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid control resource: {self:?}")
    }
}

impl Error for ValidationError {}
