//! Versioned control-plane resources and their semantic validation boundary.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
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
