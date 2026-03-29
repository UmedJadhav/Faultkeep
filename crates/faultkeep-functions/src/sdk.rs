//! First-party Rust worker adapter onto the actor runtime.

use crate::model::InvocationId;
use crate::protocol::WorkerInvocation;
use faultkeep_runtime_kernel::async_actor::{AsyncActorRef, AsyncSendError};
use faultkeep_runtime_kernel::completion_backend::SelectedBackend;
use faultkeep_runtime_kernel::placement::PlacementDecision;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

/// Message delivered to a Rust function actor.
pub enum FunctionActorMessage {
    /// Invoke the handler with bounded body bytes.
    Invoke {
        /// Versioned invocation metadata and fences.
        invocation: WorkerInvocation,
        /// Request body, excluded from debug output.
        payload: Vec<u8>,
        /// Absolute deadline.
        deadline_ms: u64,
    },
    /// Cooperative cancellation for one invocation.
    Cancel {
        /// Stable invocation identity.
        invocation_id: InvocationId,
    },
}

impl fmt::Debug for FunctionActorMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invoke {
                invocation,
                payload,
                deadline_ms,
            } => formatter
                .debug_struct("Invoke")
                .field("invocation", invocation)
                .field("payload_bytes", &payload.len())
                .field("deadline_ms", deadline_ms)
                .finish(),
            Self::Cancel { invocation_id } => formatter
                .debug_struct("Cancel")
                .field("invocation_id", invocation_id)
                .finish(),
        }
    }
}

/// Timeout result for a worker supervisor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkerTimeoutAction {
    /// No deadline elapsed.
    None,
    /// Cooperative actor cancellation was enqueued.
    CancellationRequested,
    /// Grace elapsed; terminate the fenced worker generation.
    TerminateGeneration {
        /// Generation fence that a supervisor may terminate.
        worker_generation: u64,
    },
}

/// Bounded Rust SDK dispatcher retaining runtime backend and placement evidence.
pub struct RuntimeWorkerDispatcher {
    actor: AsyncActorRef<FunctionActorMessage>,
    backend: SelectedBackend,
    placement: PlacementDecision,
    deadlines: BTreeMap<InvocationId, (u64, u64, bool)>,
}

impl RuntimeWorkerDispatcher {
    /// Binds a function actor to already validated runtime policies.
    #[must_use]
    pub fn new(
        actor: AsyncActorRef<FunctionActorMessage>,
        backend: SelectedBackend,
        placement: PlacementDecision,
    ) -> Self {
        Self {
            actor,
            backend,
            placement,
            deadlines: BTreeMap::new(),
        }
    }

    /// Runtime completion backend selected for this worker.
    #[must_use]
    pub const fn backend(&self) -> SelectedBackend {
        self.backend
    }

    /// NUMA/CPU placement decision applied to the workload worker.
    #[must_use]
    pub const fn placement(&self) -> &PlacementDecision {
        &self.placement
    }

    /// Maps a versioned invocation into the bounded actor mailbox.
    pub fn dispatch(
        &mut self,
        invocation: WorkerInvocation,
        payload: Vec<u8>,
        deadline_ms: u64,
        now_ms: u64,
        cancellation_grace_ms: u64,
    ) -> Result<(), SdkDispatchError> {
        if deadline_ms <= now_ms {
            return Err(SdkDispatchError::Deadline);
        }
        let terminate_after = deadline_ms
            .checked_add(cancellation_grace_ms)
            .ok_or(SdkDispatchError::Deadline)?;
        let id = invocation.invocation_id.clone();
        self.actor
            .try_send(FunctionActorMessage::Invoke {
                invocation,
                payload,
                deadline_ms,
            })
            .map_err(map_send)?;
        self.deadlines
            .insert(id, (deadline_ms, terminate_after, false));
        Ok(())
    }

    /// Applies cooperative cancellation, followed by a generation termination decision.
    pub fn enforce_timeout(
        &mut self,
        invocation_id: &InvocationId,
        worker_generation: u64,
        now_ms: u64,
    ) -> Result<WorkerTimeoutAction, SdkDispatchError> {
        let Some((deadline, terminate_after, cancellation_sent)) =
            self.deadlines.get_mut(invocation_id)
        else {
            return Err(SdkDispatchError::UnknownInvocation);
        };
        if now_ms < *deadline {
            return Ok(WorkerTimeoutAction::None);
        }
        if now_ms >= *terminate_after {
            self.deadlines.remove(invocation_id);
            return Ok(WorkerTimeoutAction::TerminateGeneration { worker_generation });
        }
        if !*cancellation_sent {
            self.actor
                .try_send(FunctionActorMessage::Cancel {
                    invocation_id: invocation_id.clone(),
                })
                .map_err(map_send)?;
            *cancellation_sent = true;
        }
        Ok(WorkerTimeoutAction::CancellationRequested)
    }

    /// Clears timeout tracking after a terminal response.
    pub fn complete(&mut self, invocation_id: &InvocationId) -> bool {
        self.deadlines.remove(invocation_id).is_some()
    }
}

fn map_send(error: AsyncSendError<FunctionActorMessage>) -> SdkDispatchError {
    match error {
        AsyncSendError::Full(_) => SdkDispatchError::Overloaded,
        AsyncSendError::Closed(_) => SdkDispatchError::WorkerClosed,
    }
}

/// Actor admission or timeout-tracking failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SdkDispatchError {
    /// The deadline elapsed or cannot be represented.
    Deadline,
    /// The actor mailbox has reached its bound.
    Overloaded,
    /// The actor has stopped accepting messages.
    WorkerClosed,
    /// No timeout state exists for this invocation.
    UnknownInvocation,
}
impl fmt::Display for SdkDispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "function SDK dispatch error: {self:?}")
    }
}
impl Error for SdkDispatchError {}
