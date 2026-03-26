//! Shared desired-state resources for trusted functions.

use crate::model::{ObjectMeta, ProjectId};
use serde::{Deserialize, Serialize};
use std::error::Error;
use std::fmt;

macro_rules! identifier {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
        #[serde(transparent)]
        pub struct $name(pub String);
    };
}

identifier!(FunctionId, "Server-assigned function identity.");
identifier!(FunctionRevisionId, "Immutable function revision identity.");

/// User-authored function and controller status.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Function {
    /// Server metadata.
    pub metadata: ObjectMeta,
    /// User-authored function policy.
    pub spec: FunctionSpec,
    /// Controller-authored state.
    #[serde(default)]
    pub status: FunctionStatus,
}

/// Function scaling and quota policy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionSpec {
    /// Owning project.
    pub project_id: ProjectId,
    /// Current immutable revision.
    pub revision_id: FunctionRevisionId,
    /// Minimum warm workers.
    pub min_instances: u32,
    /// Maximum workers.
    pub max_instances: u32,
    /// Per-worker admitted invocation cap.
    pub max_concurrency_per_instance: u32,
    /// Maximum durable queued invocations.
    pub queue_limit: u32,
    /// Maximum admitted in-flight invocations.
    pub in_flight_limit: u32,
    /// Bounded cold-start wait.
    pub cold_start_timeout_ms: u64,
    /// Scale-down hysteresis.
    pub idle_hysteresis_ms: u64,
}

/// Controller-owned function aggregate state.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionStatus {
    /// Desired generation observed.
    pub observed_generation: u64,
    /// Current warm worker target.
    pub desired_instances: u32,
    /// Ready current-revision endpoints.
    pub ready_instances: u32,
    /// Explainable condition reason.
    pub condition: Option<String>,
}

/// Immutable executable function revision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionRevision {
    /// Server metadata.
    pub metadata: ObjectMeta,
    /// Owning function.
    pub function_id: FunctionId,
    /// Content-addressed immutable release.
    pub release_digest: String,
    /// Exact immutable release byte length used for quota admission.
    pub artifact_size_bytes: u64,
    /// Exported handler name.
    pub handler: String,
    /// Requested resources.
    pub resources: FunctionResources,
    /// Maximum execution time.
    pub timeout_ms: u64,
    /// Per-worker concurrency copied into the worker contract.
    pub max_concurrency: u32,
    /// Asynchronous retry behavior.
    pub retry: RetryPolicy,
    /// Configuration references.
    #[serde(default)]
    pub configuration_refs: Vec<String>,
    /// Secret references, never secret material.
    #[serde(default)]
    pub secret_refs: Vec<String>,
    /// Invocation protocol major.
    pub protocol_major: u16,
    /// Current protocol minor.
    pub protocol_minor: u16,
    /// Oldest compatible protocol minor.
    pub minimum_protocol_minor: u16,
    /// Maximum request bytes.
    pub max_request_bytes: u64,
    /// Maximum response bytes.
    pub max_response_bytes: u64,
    /// Maximum asynchronous item age.
    pub maximum_age_ms: u64,
    /// Terminal result retention.
    pub result_retention_ms: u64,
}

/// Integer scheduling and metering resources.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionResources {
    /// Requested milli-CPU.
    pub cpu_millis: u64,
    /// Requested memory bytes.
    pub memory_bytes: u64,
}

/// Bounded retry schedule.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetryPolicy {
    /// Total delivery attempts including the first.
    pub max_attempts: u32,
    /// Initial delay.
    pub initial_backoff_ms: u64,
    /// Backoff ceiling.
    pub maximum_backoff_ms: u64,
    /// Deterministic jitter range.
    pub jitter_ms: u64,
}

impl FunctionRevision {
    /// Validates revision bounds and protocol compatibility.
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.release_digest.len() != 64
            || !self
                .release_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            || self.artifact_size_bytes == 0
            || self.handler.is_empty()
            || self.handler.len() > 256
            || self.resources.cpu_millis == 0
            || self.resources.memory_bytes == 0
            || self.timeout_ms == 0
            || self.max_concurrency == 0
            || self.max_request_bytes == 0
            || self.max_response_bytes == 0
            || self.maximum_age_ms == 0
            || self.result_retention_ms == 0
            || self.protocol_major == 0
            || self.minimum_protocol_minor > self.protocol_minor
            || self.retry.max_attempts == 0
            || self.retry.initial_backoff_ms == 0
            || self.retry.initial_backoff_ms > self.retry.maximum_backoff_ms
            || self.configuration_refs.len() > 128
            || self.secret_refs.len() > 128
        {
            return Err(ModelError::InvalidRevision);
        }
        Ok(())
    }
}

impl FunctionSpec {
    /// Validates scaling and queue bounds.
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.min_instances > self.max_instances
            || self.max_instances > 100_000
            || self.max_concurrency_per_instance == 0
            || self.queue_limit == 0
            || self.in_flight_limit == 0
            || self.cold_start_timeout_ms == 0
            || self.idle_hysteresis_ms == 0
        {
            return Err(ModelError::InvalidFunction);
        }
        Ok(())
    }
}

/// Function-resource validation error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModelError {
    /// Function metadata or bounds are invalid.
    InvalidFunction,
    /// Immutable revision metadata or bounds are invalid.
    InvalidRevision,
    /// A payload digest is not canonical SHA-256.
    InvalidDigest,
    /// A payload reference or inline body is invalid.
    InvalidPayload,
}

impl fmt::Display for ModelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "function model error: {self:?}")
    }
}

impl Error for ModelError {}
