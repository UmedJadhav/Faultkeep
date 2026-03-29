//! Synchronous admission, reservation, cancellation, and overload shedding.

use crate::model::{
    Function, FunctionEndpoint, FunctionId, FunctionRevision, InvocationId, ProjectQuota,
};
use crate::protocol::{
    ProtocolError, WorkerInvocation, WorkerResponse, negotiate_protocol, validate_response,
};
use faultkeep_control::model::ProjectId;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

/// Synchronous invocation admission request.
pub struct SynchronousRequest<'a> {
    /// Authenticated caller project.
    pub project_id: ProjectId,
    /// Stable request identity.
    pub invocation_id: InvocationId,
    /// Body bytes, never retained by logs or metrics.
    pub body: &'a [u8],
    /// Absolute caller deadline.
    pub deadline_ms: u64,
}

/// Accepted endpoint reservation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reservation {
    /// Worker invocation containing all fences.
    pub invocation: WorkerInvocation,
    /// Endpoint reserved for the request.
    pub endpoint_id: crate::model::FunctionEndpointId,
    /// Admission time.
    pub admitted_at_ms: u64,
    /// Request bytes for metering.
    pub request_bytes: u64,
    /// Owning project for quota release.
    pub project_id: ProjectId,
    /// Absolute client deadline.
    pub deadline_ms: u64,
}

/// Admission result including a coalesced cold-start wait.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Admission {
    /// Warm endpoint reservation.
    Reserved(Reservation),
    /// One shared scale-from-zero request.
    ColdStart {
        /// Stable coalescing ticket.
        ticket: u64,
        /// Absolute end of the cold-start admission wait.
        wait_until_ms: u64,
        /// Number of clients sharing this scale request.
        coalesced_waiters: u32,
    },
}

/// Cancellation handling after admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CancellationAction {
    /// Request ended before worker admission.
    RemovedBeforeAdmission,
    /// Cooperative cancellation sent to the SDK.
    Cooperative {
        /// Worker-generation termination deadline after cooperative cancellation.
        terminate_after_ms: u64,
    },
    /// Request already resolved.
    AlreadyResolved,
}

/// Non-billing-grade invocation meter.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Meter {
    /// Accepted requests.
    pub admitted: u64,
    /// Successful requests.
    pub completed: u64,
    /// Failed or timed-out requests.
    pub failed: u64,
    /// Sum of execution time.
    pub execution_ms: u128,
    /// Requested milli-CPU milliseconds.
    pub cpu_milli_ms: u128,
    /// Requested memory-byte milliseconds.
    pub memory_byte_ms: u128,
    /// Request and response bytes.
    pub bytes: u128,
    /// Admissions requiring a cold start.
    pub cold_starts: u64,
}

#[derive(Clone, Debug)]
struct ProjectWindow {
    starts_at_ms: u64,
    admitted: u64,
    in_flight: u64,
}

#[derive(Clone, Debug)]
struct ColdStart {
    ticket: u64,
    wait_until_ms: u64,
    waiters: u32,
}

/// Single-owner synchronous gateway state.
pub struct InvocationGateway {
    endpoints: BTreeMap<crate::model::FunctionEndpointId, FunctionEndpoint>,
    reservations: BTreeMap<InvocationId, Reservation>,
    resolved: BTreeSet<InvocationId>,
    project_windows: BTreeMap<ProjectId, ProjectWindow>,
    quotas: BTreeMap<ProjectId, ProjectQuota>,
    cold_starts: BTreeMap<FunctionId, ColdStart>,
    /// Aggregate meter.
    pub meter: Meter,
}

impl InvocationGateway {
    /// Creates an empty isolated invocation pool.
    #[must_use]
    pub fn new(quotas: BTreeMap<ProjectId, ProjectQuota>) -> Self {
        Self {
            endpoints: BTreeMap::new(),
            reservations: BTreeMap::new(),
            resolved: BTreeSet::new(),
            project_windows: BTreeMap::new(),
            quotas,
            cold_starts: BTreeMap::new(),
            meter: Meter::default(),
        }
    }

    /// Replaces endpoint state from the current control snapshot.
    pub fn upsert_endpoint(&mut self, endpoint: FunctionEndpoint) {
        self.endpoints.insert(endpoint.id.clone(), endpoint);
    }

    /// Admits or coalesces one bounded synchronous invocation.
    pub fn admit(
        &mut self,
        function: &Function,
        revision: &FunctionRevision,
        request: SynchronousRequest<'_>,
        now_ms: u64,
        controller_epoch: u64,
    ) -> Result<Admission, GatewayError> {
        if function.spec.project_id != request.project_id {
            return Err(GatewayError::Unauthorized);
        }
        if function.spec.revision_id != FunctionRevisionIdExt::from_revision(revision)
            || revision.function_id != FunctionId(function.metadata.id.0.clone())
        {
            return Err(GatewayError::WrongRevision);
        }
        if request.deadline_ms <= now_ms {
            return Err(GatewayError::Deadline);
        }
        if u64::try_from(request.body.len()).map_err(|_| GatewayError::RequestTooLarge)?
            > revision.max_request_bytes
        {
            return Err(GatewayError::RequestTooLarge);
        }
        if self.reservations.contains_key(&request.invocation_id)
            || self.resolved.contains(&request.invocation_id)
        {
            return Err(GatewayError::DuplicateInvocation);
        }
        self.check_quota(&request.project_id, now_ms)?;

        let mut candidates: Vec<_> = self
            .endpoints
            .values()
            .filter(|endpoint| {
                endpoint.ready
                    && endpoint.function_id == revision.function_id
                    && endpoint.revision_id == function.spec.revision_id
                    && endpoint.controller_epoch == controller_epoch
                    && endpoint.active_reservations < endpoint.concurrency_limit
                    && negotiate_protocol(revision, endpoint).is_ok()
            })
            .map(|endpoint| (endpoint.active_reservations, endpoint.id.clone()))
            .collect();
        candidates.sort();
        let Some((_, endpoint_id)) = candidates.into_iter().next() else {
            let has_current = self.endpoints.values().any(|endpoint| {
                endpoint.function_id == revision.function_id
                    && endpoint.revision_id == function.spec.revision_id
            });
            if has_current {
                return Err(GatewayError::Overloaded);
            }
            let wait_until_ms = now_ms
                .checked_add(function.spec.cold_start_timeout_ms)
                .ok_or(GatewayError::Deadline)?;
            let cold = self
                .cold_starts
                .entry(revision.function_id.clone())
                .or_insert_with(|| {
                    self.meter.cold_starts = self.meter.cold_starts.saturating_add(1);
                    ColdStart {
                        ticket: cold_start_capacity_ticket(&request.invocation_id),
                        wait_until_ms,
                        waiters: 0,
                    }
                });
            cold.waiters = cold.waiters.saturating_add(1);
            return Ok(Admission::ColdStart {
                ticket: cold.ticket,
                wait_until_ms: cold.wait_until_ms.min(request.deadline_ms),
                coalesced_waiters: cold.waiters,
            });
        };
        let endpoint = self
            .endpoints
            .get_mut(&endpoint_id)
            .ok_or(GatewayError::NoCapacity)?;
        let (protocol_major, protocol_minor) =
            negotiate_protocol(revision, endpoint).map_err(GatewayError::Protocol)?;
        endpoint.active_reservations = endpoint
            .active_reservations
            .checked_add(1)
            .ok_or(GatewayError::Overloaded)?;
        let invocation = WorkerInvocation {
            invocation_id: request.invocation_id.clone(),
            function_id: revision.function_id.clone(),
            revision_id: function.spec.revision_id.clone(),
            worker_generation: endpoint.worker_generation,
            controller_epoch: endpoint.controller_epoch,
            node_session_epoch: endpoint.node_session_epoch,
            protocol_major,
            protocol_minor,
        };
        let reservation = Reservation {
            invocation,
            endpoint_id,
            admitted_at_ms: now_ms,
            request_bytes: u64::try_from(request.body.len())
                .map_err(|_| GatewayError::RequestTooLarge)?,
            project_id: request.project_id.clone(),
            deadline_ms: request.deadline_ms,
        };
        self.reservations
            .insert(request.invocation_id, reservation.clone());
        let window = self
            .project_windows
            .get_mut(&request.project_id)
            .ok_or(GatewayError::QuotaExceeded)?;
        window.admitted = window.admitted.saturating_add(1);
        window.in_flight = window.in_flight.saturating_add(1);
        self.meter.admitted = self.meter.admitted.saturating_add(1);
        self.meter.bytes = self
            .meter
            .bytes
            .saturating_add(u128::from(reservation.request_bytes));
        self.cold_starts.remove(&revision.function_id);
        Ok(Admission::Reserved(reservation))
    }

    /// Completes a reservation once after validating every worker fence.
    pub fn complete(
        &mut self,
        response: &WorkerResponse,
        response_bytes: u64,
        revision: &FunctionRevision,
        completed_at_ms: u64,
        success: bool,
    ) -> Result<(), GatewayError> {
        if response_bytes > revision.max_response_bytes {
            return Err(GatewayError::ResponseTooLarge);
        }
        let reservation = self
            .reservations
            .get(&response.invocation_id)
            .ok_or(GatewayError::UnknownInvocation)?
            .clone();
        validate_response(&reservation.invocation, response).map_err(GatewayError::Protocol)?;
        if completed_at_ms >= reservation.deadline_ms {
            self.release(&reservation, revision, completed_at_ms, false, 0)?;
            self.resolved.insert(response.invocation_id.clone());
            return Err(GatewayError::Deadline);
        }
        self.release(
            &reservation,
            revision,
            completed_at_ms,
            success,
            response_bytes,
        )?;
        self.resolved.insert(response.invocation_id.clone());
        Ok(())
    }

    /// Propagates caller cancellation before or after worker admission.
    pub fn cancel(
        &mut self,
        id: &InvocationId,
        now_ms: u64,
        cooperative_grace_ms: u64,
    ) -> Result<CancellationAction, GatewayError> {
        if self.resolved.contains(id) {
            return Ok(CancellationAction::AlreadyResolved);
        }
        let Some(reservation) = self.reservations.remove(id) else {
            return Ok(CancellationAction::RemovedBeforeAdmission);
        };
        if let Some(endpoint) = self.endpoints.get_mut(&reservation.endpoint_id) {
            endpoint.active_reservations = endpoint.active_reservations.saturating_sub(1);
        }
        self.release_project(&reservation.project_id);
        self.resolved.insert(id.clone());
        Ok(CancellationAction::Cooperative {
            terminate_after_ms: now_ms
                .checked_add(cooperative_grace_ms)
                .ok_or(GatewayError::Deadline)?,
        })
    }

    fn check_quota(&mut self, project: &ProjectId, now_ms: u64) -> Result<(), GatewayError> {
        let quota = self.quotas.get(project).ok_or(GatewayError::Unauthorized)?;
        let window = self
            .project_windows
            .entry(project.clone())
            .or_insert(ProjectWindow {
                starts_at_ms: now_ms,
                admitted: 0,
                in_flight: 0,
            });
        if now_ms.saturating_sub(window.starts_at_ms) >= quota.window_ms {
            *window = ProjectWindow {
                starts_at_ms: now_ms,
                admitted: 0,
                in_flight: window.in_flight,
            };
        }
        if window.admitted >= quota.invocations_per_window
            || window.in_flight >= quota.in_flight_limit
        {
            return Err(GatewayError::QuotaExceeded);
        }
        Ok(())
    }

    fn release(
        &mut self,
        reservation: &Reservation,
        revision: &FunctionRevision,
        now_ms: u64,
        success: bool,
        response_bytes: u64,
    ) -> Result<(), GatewayError> {
        self.reservations
            .remove(&reservation.invocation.invocation_id);
        if let Some(endpoint) = self.endpoints.get_mut(&reservation.endpoint_id) {
            endpoint.active_reservations = endpoint.active_reservations.saturating_sub(1);
        }
        self.release_project(&reservation.project_id);
        let duration = now_ms.saturating_sub(reservation.admitted_at_ms);
        self.meter.execution_ms = self.meter.execution_ms.saturating_add(u128::from(duration));
        self.meter.cpu_milli_ms = self
            .meter
            .cpu_milli_ms
            .saturating_add(u128::from(duration) * u128::from(revision.resources.cpu_millis));
        self.meter.memory_byte_ms = self
            .meter
            .memory_byte_ms
            .saturating_add(u128::from(duration) * u128::from(revision.resources.memory_bytes));
        self.meter.bytes = self.meter.bytes.saturating_add(u128::from(response_bytes));
        if success {
            self.meter.completed = self.meter.completed.saturating_add(1);
        } else {
            self.meter.failed = self.meter.failed.saturating_add(1);
        }
        Ok(())
    }

    fn release_project(&mut self, project: &ProjectId) {
        if let Some(window) = self.project_windows.get_mut(project) {
            window.in_flight = window.in_flight.saturating_sub(1);
        }
    }
}

/// Returns a restart-stable cold-start ticket within PostgreSQL's signed bigint range.
#[must_use]
pub fn cold_start_capacity_ticket(invocation_id: &InvocationId) -> u64 {
    capacity_ticket(invocation_id, 1)
}

/// Returns a restart-stable warm-activity ticket in a separate durable namespace.
#[must_use]
pub fn activity_capacity_ticket(invocation_id: &InvocationId) -> u64 {
    capacity_ticket(invocation_id, 2)
}

fn capacity_ticket(invocation_id: &InvocationId, namespace: u64) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(namespace.to_be_bytes());
    hasher.update(invocation_id.0.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0_u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    (u64::from_be_bytes(bytes) & ((1_u64 << 61) - 1)) | (namespace << 61)
}

struct FunctionRevisionIdExt;
impl FunctionRevisionIdExt {
    fn from_revision(revision: &FunctionRevision) -> crate::model::FunctionRevisionId {
        crate::model::FunctionRevisionId(revision.metadata.id.0.clone())
    }
}

/// Admission or completion failure.
#[derive(Debug)]
pub enum GatewayError {
    /// The project does not own the requested function.
    Unauthorized,
    /// The function and immutable revision do not match.
    WrongRevision,
    /// The absolute deadline elapsed or cannot be represented.
    Deadline,
    /// Request bytes exceed the revision bound.
    RequestTooLarge,
    /// Response bytes exceed the revision bound.
    ResponseTooLarge,
    /// The stable invocation identity was already admitted.
    DuplicateInvocation,
    /// The project rate quota was exhausted.
    QuotaExceeded,
    /// Bounded admission cannot accept more work.
    Overloaded,
    /// No ready current-revision endpoint is available.
    NoCapacity,
    /// The invocation has no live reservation.
    UnknownInvocation,
    /// Protocol negotiation or response fences failed.
    Protocol(ProtocolError),
}
impl fmt::Display for GatewayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invocation gateway error: {self:?}")
    }
}
impl Error for GatewayError {}
