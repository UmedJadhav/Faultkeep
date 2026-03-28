//! Versioned, bounded node session and assignment wire contract.
#![allow(missing_docs)]

use crate::{
    function_model::{Function, FunctionRevision},
    model::{Capacity, NodeId, NodeState, Placement, ProjectId, Revision, ServiceSpec},
    store::StoreError,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Current node wire protocol major.
pub const NODE_PROTOCOL_MAJOR: u16 = 1;
/// Current node wire protocol minor.
pub const NODE_PROTOCOL_MINOR: u16 = 2;
/// Oldest compatible node wire protocol minor.
pub const NODE_MINIMUM_PROTOCOL_MINOR: u16 = 2;
/// Maximum assignment page size.
pub const MAX_ASSIGNMENTS: usize = 1_024;
/// Maximum reports accepted in one request.
pub const MAX_REPORTS: usize = 1_024;

/// Certificate identity established by the TLS verifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedNodePeer {
    /// SHA-256 digest of the complete presented leaf certificate.
    pub certificate_sha256: String,
}

/// Starts a new fenced node session.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NodeEnrollRequest {
    pub schema_version: u16,
    pub request_id: String,
    pub node_id: NodeId,
    pub boot_id: String,
    pub agent_incarnation: String,
    pub advertise_address: IpAddr,
    #[serde(default)]
    pub agent_version: Option<String>,
    #[serde(default)]
    pub platform_version: Option<String>,
    pub protocol_major: u16,
    pub protocol_minor: u16,
    pub capacity: Capacity,
    pub allocatable: Capacity,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// Successful session establishment.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NodeEnrollResponse {
    pub schema_version: u16,
    pub request_id: String,
    pub node_id: NodeId,
    pub session_epoch: u64,
    pub controller_epoch: u64,
    pub cluster_incarnation: String,
    pub heartbeat_interval_ms: u64,
    pub assignment_revision: u64,
}

/// Refreshes health and reconciliation cursors for one exact session.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NodeHeartbeatRequest {
    pub schema_version: u16,
    pub request_id: String,
    pub node_id: NodeId,
    pub session_epoch: u64,
    pub controller_epoch: u64,
    pub cluster_incarnation: String,
    pub boot_id: String,
    pub agent_incarnation: String,
    pub advertise_address: IpAddr,
    #[serde(default)]
    pub agent_version: Option<String>,
    #[serde(default)]
    pub platform_version: Option<String>,
    pub observed_revision: u64,
    #[serde(default)]
    pub observed_assignments: BTreeMap<String, u64>,
    pub capacity: Capacity,
    pub allocatable: Capacity,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub conditions: BTreeSet<String>,
}

/// Successful heartbeat acknowledgement.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NodeHeartbeatResponse {
    pub schema_version: u16,
    pub request_id: String,
    pub node_id: NodeId,
    pub session_epoch: u64,
    pub controller_epoch: u64,
    pub cluster_incarnation: String,
    pub state: NodeState,
    pub assignment_revision: u64,
}

/// Requests an assignment snapshot when the durable revision changed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentWatchRequest {
    pub schema_version: u16,
    pub request_id: String,
    pub node_id: NodeId,
    pub session_epoch: u64,
    pub controller_epoch: u64,
    pub cluster_incarnation: String,
    pub after_revision: u64,
    pub limit: usize,
}

/// Assignment watch result classification.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssignmentWatchMode {
    Unchanged,
    Snapshot,
}

/// Fenced assignment page.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentWatchResponse {
    pub schema_version: u16,
    pub request_id: String,
    pub node_id: NodeId,
    pub session_epoch: u64,
    pub controller_epoch: u64,
    pub cluster_incarnation: String,
    pub mode: AssignmentWatchMode,
    pub revision: u64,
    pub assignments: Vec<ExecutableAssignment>,
}

/// Complete immutable execution input resolved under assignment fences.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutableAssignment {
    pub placement: Placement,
    pub service_generation: u64,
    pub service_spec: ServiceSpec,
    pub revision: Revision,
    pub artifact_url: String,
    pub artifact_signature: ArtifactSignature,
    pub secret_provider: String,
}

/// Detached signature required before an artifact may be activated.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactSignature {
    pub algorithm: String,
    pub signature_encoding: String,
    pub signed_payload: String,
    pub key_id: String,
    pub signature_url: String,
    pub signed_sha256: String,
}

/// Trusted provider endpoints configured on the controller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeProviderEndpoints {
    pub object_provider: String,
    pub secret_provider: String,
    pub artifact_signing_key_id: String,
}

/// Agent-observed assignment lifecycle state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssignmentReportState {
    Starting,
    Ready,
    Stopped,
    Failed,
}

/// One generation-fenced assignment observation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentReport {
    pub placement_id: String,
    pub placement_generation: u64,
    pub state: AssignmentReportState,
    pub detail_code: Option<String>,
}

/// Bounded assignment report batch.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentReportRequest {
    pub schema_version: u16,
    pub request_id: String,
    pub node_id: NodeId,
    pub session_epoch: u64,
    pub controller_epoch: u64,
    pub cluster_incarnation: String,
    pub reports: Vec<AssignmentReport>,
}

/// Durable report acknowledgement.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentReportResponse {
    pub schema_version: u16,
    pub request_id: String,
    pub node_id: NodeId,
    pub session_epoch: u64,
    pub controller_epoch: u64,
    pub cluster_incarnation: String,
    pub accepted: usize,
    pub assignment_revision: u64,
}

/// Snapshot-paged watch request for ready routable endpoints.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointWatchRequest {
    pub schema_version: u16,
    pub request_id: String,
    pub after_revision: u64,
    pub snapshot_revision: Option<u64>,
    pub quota_page_after: Option<String>,
    pub function_page_after: Option<String>,
    pub page_after: Option<String>,
    pub limit: usize,
}

/// One ready endpoint with every assignment fence attached.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReadyEndpoint {
    pub placement_id: String,
    pub service_id: String,
    pub revision_id: String,
    pub node_id: String,
    pub address: IpAddr,
    pub ports: BTreeMap<String, u16>,
    pub controller_epoch: u64,
    pub node_session_epoch: u64,
    pub placement_generation: u64,
    pub resource_version: u64,
}

/// Controller-owned invocation quota for an authorized project.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReadyProjectQuota {
    /// Authorized project identity.
    pub project_id: ProjectId,
    /// Project resource version that produced the limits.
    pub project_resource_version: u64,
    /// Maximum admissions in one fixed window.
    pub invocations_per_window: u64,
    /// Fixed-window duration in milliseconds.
    pub window_ms: u64,
    /// Maximum queued invocations across project functions.
    pub queued_limit: u64,
    /// Maximum in-flight invocations across project functions.
    pub in_flight_limit: u64,
}

/// One current function and its immutable active revision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReadyFunction {
    pub function: Function,
    pub revision: FunctionRevision,
}

/// Stable endpoint snapshot page.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointWatchResponse {
    pub schema_version: u16,
    pub request_id: String,
    pub mode: AssignmentWatchMode,
    pub revision: u64,
    pub controller_epoch: u64,
    pub quotas: Vec<ReadyProjectQuota>,
    pub functions: Vec<ReadyFunction>,
    pub endpoints: Vec<ReadyEndpoint>,
    pub next_quota_page_after: Option<String>,
    pub next_function_page_after: Option<String>,
    pub next_page_after: Option<String>,
}

/// Durable operations required by the authenticated node API.
pub trait NodeRepository {
    fn enroll_node(
        &mut self,
        holder: &str,
        peer: &AuthenticatedNodePeer,
        request: &NodeEnrollRequest,
        now_ms: u64,
    ) -> Result<NodeEnrollResponse, StoreError>;

    fn heartbeat_node(
        &mut self,
        holder: &str,
        peer: &AuthenticatedNodePeer,
        request: &NodeHeartbeatRequest,
        now_ms: u64,
    ) -> Result<NodeHeartbeatResponse, StoreError>;

    fn watch_node_assignments(
        &mut self,
        holder: &str,
        peer: &AuthenticatedNodePeer,
        request: &AssignmentWatchRequest,
        providers: &NodeProviderEndpoints,
        now_ms: u64,
    ) -> Result<AssignmentWatchResponse, StoreError>;

    fn report_node_assignments(
        &mut self,
        holder: &str,
        peer: &AuthenticatedNodePeer,
        request: &AssignmentReportRequest,
        now_ms: u64,
    ) -> Result<AssignmentReportResponse, StoreError>;

    fn watch_ready_endpoints(
        &mut self,
        holder: &str,
        projects: &BTreeSet<ProjectId>,
        request: &EndpointWatchRequest,
        now_ms: u64,
    ) -> Result<EndpointWatchResponse, StoreError>;
}

pub(crate) fn valid_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

pub(crate) fn valid_labels(labels: &BTreeMap<String, String>) -> bool {
    labels.len() <= 128
        && labels.iter().all(|(key, value)| {
            valid_identity(key)
                && !value.is_empty()
                && value.len() <= 256
                && !value.contains(['\0', '\n', '\r'])
        })
}

pub(crate) fn valid_capacity(capacity: Capacity, allocatable: Capacity) -> bool {
    capacity.cpu_millis > 0
        && capacity.memory_bytes > 0
        && capacity.tasks > 0
        && allocatable.cpu_millis <= capacity.cpu_millis
        && allocatable.memory_bytes <= capacity.memory_bytes
        && allocatable.tasks <= capacity.tasks
}

impl NodeEnrollRequest {
    pub(crate) fn validate(&self) -> Result<(), StoreError> {
        if self.schema_version != 1
            || !valid_identity(&self.request_id)
            || !valid_identity(&self.node_id.0)
            || !valid_identity(&self.boot_id)
            || !valid_identity(&self.agent_incarnation)
            || !valid_advertise_address(self.advertise_address)
            || !valid_optional_version(&self.agent_version)
            || !valid_optional_version(&self.platform_version)
            || self.protocol_major != NODE_PROTOCOL_MAJOR
            || !(NODE_MINIMUM_PROTOCOL_MINOR..=NODE_PROTOCOL_MINOR).contains(&self.protocol_minor)
            || !valid_capacity(self.capacity, self.allocatable)
            || !valid_labels(&self.labels)
        {
            return Err(StoreError::InvalidInput);
        }
        Ok(())
    }
}

impl NodeHeartbeatRequest {
    pub(crate) fn validate(&self) -> Result<(), StoreError> {
        if self.schema_version != 1
            || !valid_identity(&self.request_id)
            || !valid_identity(&self.node_id.0)
            || !valid_identity(&self.boot_id)
            || !valid_identity(&self.agent_incarnation)
            || !valid_advertise_address(self.advertise_address)
            || !valid_optional_version(&self.agent_version)
            || !valid_optional_version(&self.platform_version)
            || self.session_epoch == 0
            || self.controller_epoch == 0
            || !valid_identity(&self.cluster_incarnation)
            || !valid_capacity(self.capacity, self.allocatable)
            || !valid_labels(&self.labels)
            || self.observed_assignments.len() > MAX_ASSIGNMENTS
            || self
                .observed_assignments
                .iter()
                .any(|(id, generation)| !valid_identity(id) || *generation == 0)
            || self.conditions.len() > 64
            || self
                .conditions
                .iter()
                .any(|condition| !valid_identity(condition))
        {
            return Err(StoreError::InvalidInput);
        }
        Ok(())
    }
}

fn valid_advertise_address(address: IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_multicast()
        && !matches!(address, IpAddr::V4(value) if value.is_broadcast())
}

fn valid_optional_version(value: &Option<String>) -> bool {
    value
        .as_deref()
        .is_none_or(|value| value.len() <= 128 && valid_identity(value))
}

impl AssignmentWatchRequest {
    pub(crate) fn validate(&self) -> Result<(), StoreError> {
        if self.schema_version != 1
            || !valid_identity(&self.request_id)
            || !valid_identity(&self.node_id.0)
            || self.session_epoch == 0
            || self.controller_epoch == 0
            || !valid_identity(&self.cluster_incarnation)
            || !(1..=MAX_ASSIGNMENTS).contains(&self.limit)
        {
            return Err(StoreError::InvalidInput);
        }
        Ok(())
    }
}

impl AssignmentReportRequest {
    pub(crate) fn validate(&self) -> Result<(), StoreError> {
        if self.schema_version != 1
            || !valid_identity(&self.request_id)
            || !valid_identity(&self.node_id.0)
            || self.session_epoch == 0
            || self.controller_epoch == 0
            || !valid_identity(&self.cluster_incarnation)
            || self.reports.len() > MAX_REPORTS
            || self.reports.iter().any(|report| {
                !valid_identity(&report.placement_id)
                    || report.placement_generation == 0
                    || report
                        .detail_code
                        .as_ref()
                        .is_some_and(|value| !valid_identity(value))
            })
        {
            return Err(StoreError::InvalidInput);
        }
        Ok(())
    }
}

impl EndpointWatchRequest {
    pub(crate) fn validate(&self) -> Result<(), StoreError> {
        if self.schema_version != 1
            || !valid_identity(&self.request_id)
            || !(1..=MAX_ASSIGNMENTS).contains(&self.limit)
            || self
                .quota_page_after
                .as_ref()
                .is_some_and(|value| !valid_identity(value))
            || self
                .function_page_after
                .as_ref()
                .is_some_and(|value| !valid_identity(value))
            || self
                .page_after
                .as_ref()
                .is_some_and(|value| !valid_identity(value))
            || usize::from(self.quota_page_after.is_some())
                + usize::from(self.function_page_after.is_some())
                + usize::from(self.page_after.is_some())
                > 1
            || ((self.quota_page_after.is_some()
                || self.function_page_after.is_some()
                || self.page_after.is_some())
                && self.snapshot_revision.is_none())
        {
            return Err(StoreError::InvalidInput);
        }
        Ok(())
    }
}
