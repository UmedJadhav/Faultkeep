//! Version and worker fencing for the invocation protocol.

use crate::model::{
    FunctionEndpoint, FunctionId, FunctionRevision, FunctionRevisionId, InvocationId,
};
use std::error::Error;
use std::fmt;

/// Invocation handed to a selected worker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerInvocation {
    /// Stable delivery identity.
    pub invocation_id: InvocationId,
    /// Function identity.
    pub function_id: FunctionId,
    /// Immutable revision.
    pub revision_id: FunctionRevisionId,
    /// Endpoint generation fence.
    pub worker_generation: u64,
    /// Controller fence.
    pub controller_epoch: u64,
    /// Node stream fence.
    pub node_session_epoch: u64,
    /// Negotiated protocol major.
    pub protocol_major: u16,
    /// Negotiated protocol minor.
    pub protocol_minor: u16,
}

/// Worker response carrying every admission fence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerResponse {
    /// Invocation identity.
    pub invocation_id: InvocationId,
    /// Endpoint generation.
    pub worker_generation: u64,
    /// Controller epoch.
    pub controller_epoch: u64,
    /// Node session epoch.
    pub node_session_epoch: u64,
}

/// Selects the highest mutually compatible protocol version.
pub fn negotiate_protocol(
    revision: &FunctionRevision,
    endpoint: &FunctionEndpoint,
) -> Result<(u16, u16), ProtocolError> {
    if endpoint.protocol_major != revision.protocol_major
        || endpoint.protocol_minor < revision.minimum_protocol_minor
    {
        return Err(ProtocolError::IncompatibleVersion);
    }
    Ok((
        revision.protocol_major,
        endpoint.protocol_minor.min(revision.protocol_minor),
    ))
}

/// Ensures a response can complete only its current reservation.
pub fn validate_response(
    invocation: &WorkerInvocation,
    response: &WorkerResponse,
) -> Result<(), ProtocolError> {
    if response.invocation_id != invocation.invocation_id {
        return Err(ProtocolError::WrongInvocation);
    }
    if response.worker_generation != invocation.worker_generation {
        return Err(ProtocolError::StaleWorker);
    }
    if response.controller_epoch != invocation.controller_epoch {
        return Err(ProtocolError::StaleController);
    }
    if response.node_session_epoch != invocation.node_session_epoch {
        return Err(ProtocolError::StaleSession);
    }
    Ok(())
}

/// Protocol compatibility or fencing failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    /// Major differs or endpoint predates the oldest compatible minor.
    IncompatibleVersion,
    /// Response belongs to another invocation.
    WrongInvocation,
    /// Worker generation is stale.
    StaleWorker,
    /// Controller epoch is stale.
    StaleController,
    /// Node stream is stale.
    StaleSession,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invocation protocol error: {self:?}")
    }
}
impl Error for ProtocolError {}
