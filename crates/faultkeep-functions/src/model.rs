//! Versioned function resources and bounded payload references.

pub use faultkeep_control::function_model::{
    Function, FunctionId, FunctionResources, FunctionRevision, FunctionRevisionId, FunctionSpec,
    FunctionStatus, ModelError, RetryPolicy,
};
use faultkeep_control::model::{NodeId, ProjectId, ResourceVersion};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

macro_rules! identifier {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
        #[serde(transparent)]
        pub struct $name(pub String);
    };
}

identifier!(
    InvocationId,
    "Stable invocation identity retained across redelivery."
);
identifier!(FunctionEndpointId, "Ready worker endpoint identity.");

/// Digest-bound inline or object-store payload.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "storage", rename_all = "snake_case", deny_unknown_fields)]
pub enum PayloadReference {
    /// Small body stored with the queue row.
    Inline {
        /// SHA-256 digest in lowercase hexadecimal.
        sha256: String,
        /// Body bytes.
        bytes: Vec<u8>,
    },
    /// Large body in the supported object store.
    Object {
        /// SHA-256 digest in lowercase hexadecimal.
        sha256: String,
        /// Provider-neutral object key.
        object_key: String,
        /// Object byte length.
        size_bytes: u64,
    },
    /// Metadata tombstone retained after the body's declared retention elapses.
    Retained {
        /// SHA-256 digest in lowercase hexadecimal.
        sha256: String,
        /// Former body byte length.
        size_bytes: u64,
    },
}

impl fmt::Debug for PayloadReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PayloadReference")
            .field("sha256", &self.digest())
            .field("size_bytes", &self.size_bytes())
            .finish_non_exhaustive()
    }
}

impl PayloadReference {
    /// Declared payload size.
    #[must_use]
    pub fn size_bytes(&self) -> u64 {
        match self {
            Self::Inline { bytes, .. } => u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            Self::Object { size_bytes, .. } | Self::Retained { size_bytes, .. } => *size_bytes,
        }
    }

    /// Digest without exposing body bytes.
    #[must_use]
    pub fn digest(&self) -> &str {
        match self {
            Self::Inline { sha256, .. }
            | Self::Object { sha256, .. }
            | Self::Retained { sha256, .. } => sha256,
        }
    }

    /// Validates digest binding and object reference bounds.
    pub fn validate(&self) -> Result<(), ModelError> {
        let digest = self.digest();
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(ModelError::InvalidDigest);
        }
        match self {
            Self::Inline { sha256, bytes } => {
                use sha2::{Digest, Sha256};
                let actual = format!("{:x}", Sha256::digest(bytes));
                if &actual != sha256 {
                    return Err(ModelError::InvalidDigest);
                }
            }
            Self::Object {
                object_key,
                size_bytes,
                ..
            } => {
                if object_key.is_empty() || object_key.len() > 1024 || *size_bytes == 0 {
                    return Err(ModelError::InvalidPayload);
                }
            }
            Self::Retained { .. } => return Err(ModelError::InvalidPayload),
        }
        Ok(())
    }
}

/// Durable invocation resource.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Invocation {
    /// Stable ID across every attempt.
    pub id: InvocationId,
    /// Owning project.
    pub project_id: ProjectId,
    /// Target function.
    pub function_id: FunctionId,
    /// Immutable target revision.
    pub revision_id: FunctionRevisionId,
    /// Digest-bound request.
    pub payload: PayloadReference,
    /// Creation time on the store clock.
    pub created_at_ms: u64,
    /// Absolute client deadline.
    pub deadline_ms: u64,
    /// Durable delivery state.
    pub state: InvocationState,
}

/// Durable delivery state.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum InvocationState {
    /// Waiting for a dispatcher.
    Queued {
        /// Earliest dispatch timestamp.
        available_at_ms: u64,
        /// Current one-based delivery attempt.
        attempt: u32,
    },
    /// Leased to one dispatcher epoch.
    Leased {
        /// Dispatcher identity.
        owner: String,
        /// Dispatcher restart fence.
        owner_epoch: u64,
        /// Unique issuance fence, changed even for the same dispatcher incarnation.
        lease_token: u64,
        /// Absolute lease expiration.
        lease_until_ms: u64,
        /// Current one-based delivery attempt.
        attempt: u32,
    },
    /// One immutable successful result.
    Succeeded {
        /// Digest-bound result reference.
        result: PayloadReference,
        /// Terminal timestamp.
        completed_at_ms: u64,
    },
    /// One immutable terminal failure.
    Failed {
        /// Bounded failure summary.
        reason: String,
        /// Terminal timestamp.
        completed_at_ms: u64,
    },
    /// Terminal poison item awaiting operator action.
    DeadLettered {
        /// Bounded terminal failure summary.
        reason: String,
        /// Terminal timestamp.
        completed_at_ms: u64,
        /// Total delivery attempts.
        attempts: u32,
    },
}

/// Current ready worker endpoint.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionEndpoint {
    /// Endpoint identity.
    pub id: FunctionEndpointId,
    /// Target function and revision.
    pub function_id: FunctionId,
    /// Served revision.
    pub revision_id: FunctionRevisionId,
    /// Hosting node.
    pub node_id: NodeId,
    /// Worker generation fence.
    pub worker_generation: u64,
    /// Controller epoch fence.
    pub controller_epoch: u64,
    /// Node session fence.
    pub node_session_epoch: u64,
    /// Protocol version.
    pub protocol_major: u16,
    /// Protocol minor.
    pub protocol_minor: u16,
    /// Current admitted reservations.
    pub active_reservations: u32,
    /// Maximum concurrent reservations.
    pub concurrency_limit: u32,
    /// Endpoint readiness.
    pub ready: bool,
    /// Last resource version observed.
    pub resource_version: ResourceVersion,
}

/// Per-project admission limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectQuota {
    /// Maximum admissions in one fixed window.
    pub invocations_per_window: u64,
    /// Window length.
    pub window_ms: u64,
    /// Maximum queued items across functions.
    pub queued_limit: u64,
    /// Maximum in-flight items across functions.
    pub in_flight_limit: u64,
}

/// Correlation fields permitted in logs and traces.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvocationCorrelation {
    /// Project ID.
    pub project_id: ProjectId,
    /// Function ID.
    pub function_id: FunctionId,
    /// Revision ID.
    pub revision_id: FunctionRevisionId,
    /// Invocation ID.
    pub invocation_id: InvocationId,
    /// Non-sensitive caller-provided trace fields.
    pub trace_fields: BTreeMap<String, String>,
}
