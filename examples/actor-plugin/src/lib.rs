//! Example plugin that adapts versioned IPC to a private typed actor.

use faultkeep_plugin_sdk::{
    FailureHealth, OperationError, OperationHandler, PluginOperation, PluginShutdown,
    PluginShutdownStage,
};
use faultkeep_runtime_kernel::actor::{
    ActorId, ActorJoinHandle, ActorRef, Handler, MailboxConfig, StopMode, spawn_actor,
};
use std::{
    error::Error,
    fmt,
    num::NonZeroUsize,
    sync::mpsc::{self, SyncSender},
    time::{Duration, Instant},
};

/// Typed request understood by the private worker actor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArithmeticRequest {
    /// Adds two signed integers using checked arithmetic.
    Add(i64, i64),
    /// Exercises actor panic containment in the example.
    PanicWorker,
}

/// Registered typed IPC operation for the example.
pub struct ArithmeticOperation;

impl PluginOperation for ArithmeticOperation {
    type Request = ArithmeticRequest;
    type Response = i64;
    const TYPE_URL: &'static str = "type.faultkeep.dev/example.arithmetic.v1";

    fn decode_request(payload: &[u8]) -> Result<Self::Request, OperationError> {
        let Some((&kind, body)) = payload.split_first() else {
            return Err(OperationError::InvalidPayload);
        };
        match kind {
            0 if body.len() == 16 => {
                let left = i64::from_be_bytes(
                    body[..8]
                        .try_into()
                        .map_err(|_| OperationError::InvalidPayload)?,
                );
                let right = i64::from_be_bytes(
                    body[8..]
                        .try_into()
                        .map_err(|_| OperationError::InvalidPayload)?,
                );
                Ok(ArithmeticRequest::Add(left, right))
            }
            1 if body.is_empty() => Ok(ArithmeticRequest::PanicWorker),
            _ => Err(OperationError::InvalidPayload),
        }
    }

    fn encode_response(
        response: &Self::Response,
        maximum_bytes: usize,
    ) -> Result<Vec<u8>, OperationError> {
        if maximum_bytes < 8 {
            return Err(OperationError::ResponseTooLarge);
        }
        Ok(response.to_be_bytes().to_vec())
    }
}

enum WorkerMessage {
    Execute(ArithmeticRequest, SyncSender<Result<i64, WorkerError>>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WorkerError {
    Overflow,
}

impl fmt::Display for WorkerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("arithmetic overflow")
    }
}

impl Error for WorkerError {}

struct ArithmeticWorker;

impl Handler<WorkerMessage> for ArithmeticWorker {
    type Error = WorkerError;

    fn handle(&mut self, message: WorkerMessage) -> Result<(), Self::Error> {
        match message {
            WorkerMessage::Execute(ArithmeticRequest::Add(left, right), response) => {
                let result = left.checked_add(right).ok_or(WorkerError::Overflow);
                let _send_result = response.send(result);
                Ok(())
            }
            WorkerMessage::Execute(ArithmeticRequest::PanicWorker, _response) => {
                panic!("injected worker panic")
            }
        }
    }
}

/// Actor-backed plugin state. Actor identities remain private to this process.
pub struct ActorPlugin {
    process_generation: u64,
    next_actor_id: u64,
    actor: ActorRef<WorkerMessage>,
    join: Option<ActorJoinHandle<WorkerError>>,
    health: FailureHealth,
    shutdown: PluginShutdown,
}

impl ActorPlugin {
    /// Starts the example worker with bounded mailbox capacity.
    ///
    /// # Errors
    ///
    /// Returns an error if the actor runtime cannot start the worker.
    pub fn start(
        process_generation: u64,
        failure_threshold: NonZeroUsize,
    ) -> Result<Self, ExampleError> {
        if process_generation == 0 {
            return Err(ExampleError::InvalidGeneration);
        }
        let (actor, join) = start_worker(1)?;
        Ok(Self {
            process_generation,
            next_actor_id: 2,
            actor,
            join: Some(join),
            health: FailureHealth::new(failure_threshold),
            shutdown: PluginShutdown::default(),
        })
    }

    /// Returns the process generation, which internal actor restarts preserve.
    #[must_use]
    pub const fn process_generation(&self) -> u64 {
        self.process_generation
    }

    /// Reports authenticated plugin health including restart intensity.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.health.is_healthy()
    }

    /// Submits one typed request to the private actor topology.
    ///
    /// # Errors
    ///
    /// Returns an operation error for invalid arithmetic, mailbox failure, or
    /// an internal actor failure. A failed actor is replaced before return.
    pub fn handle_request(&mut self, request: ArithmeticRequest) -> Result<i64, OperationError> {
        self.execute(request)
    }

    fn execute(&mut self, request: ArithmeticRequest) -> Result<i64, OperationError> {
        let (sender, receiver) = mpsc::sync_channel(1);
        self.actor
            .send_deadline(
                WorkerMessage::Execute(request, sender),
                Instant::now() + Duration::from_secs(1),
            )
            .map_err(|_| OperationError::RuntimeUnavailable)?;
        match receiver.recv_timeout(Duration::from_secs(1)) {
            Ok(Ok(value)) => {
                self.health.record_success();
                Ok(value)
            }
            Ok(Err(_)) => Err(OperationError::InvalidPayload),
            Err(_) => {
                self.replace_failed_worker()?;
                Err(OperationError::RuntimeUnavailable)
            }
        }
    }

    fn replace_failed_worker(&mut self) -> Result<(), OperationError> {
        if let Some(join) = self.join.take() {
            let _join_result = join.join();
        }
        self.health.record_failure();
        let actor_id = self.next_actor_id;
        self.next_actor_id = self.next_actor_id.saturating_add(1);
        let (actor, join) =
            start_worker(actor_id).map_err(|_| OperationError::RuntimeUnavailable)?;
        self.actor = actor;
        self.join = Some(join);
        Ok(())
    }

    /// Stops admission, drains the actor, drains I/O, then closes the session.
    ///
    /// # Errors
    ///
    /// Returns an error if the actor cannot receive its drain request.
    pub fn shutdown(mut self) -> Result<PluginShutdownStage, ExampleError> {
        self.shutdown
            .advance(PluginShutdownStage::AdmissionStopped)
            .map_err(|_| ExampleError::ShutdownOrder)?;
        self.actor
            .stop_deadline(StopMode::Drain, Instant::now() + Duration::from_secs(1))
            .map_err(|_| ExampleError::Runtime)?;
        if let Some(join) = self.join.take() {
            join.join().map_err(|_| ExampleError::Runtime)?;
        }
        self.shutdown
            .advance(PluginShutdownStage::TopologyStopped)
            .and_then(|()| self.shutdown.advance(PluginShutdownStage::IoDrained))
            .and_then(|()| self.shutdown.advance(PluginShutdownStage::SessionClosed))
            .map_err(|_| ExampleError::ShutdownOrder)?;
        Ok(self.shutdown.stage())
    }
}

impl OperationHandler<ArithmeticOperation> for ActorPlugin {
    fn handle(&mut self, request: ArithmeticRequest) -> Result<i64, OperationError> {
        self.handle_request(request)
    }
}

fn start_worker(
    id: u64,
) -> Result<(ActorRef<WorkerMessage>, ActorJoinHandle<WorkerError>), ExampleError> {
    spawn_actor(
        ActorId::new(id).map_err(|_| ExampleError::Runtime)?,
        MailboxConfig::new(16, 1).map_err(|_| ExampleError::Runtime)?,
        ArithmeticWorker,
    )
    .map_err(|_| ExampleError::Runtime)
}

/// Example plugin lifecycle failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExampleError {
    /// Process generation was zero.
    InvalidGeneration,
    /// Actor runtime operation failed.
    Runtime,
    /// Shutdown ordering invariant failed.
    ShutdownOrder,
}

impl fmt::Display for ExampleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidGeneration => "process generation must be non-zero",
            Self::Runtime => "actor runtime operation failed",
            Self::ShutdownOrder => "plugin shutdown ordering failed",
        })
    }
}

impl Error for ExampleError {}

/// Encodes an addition request for the versioned example operation.
#[must_use]
pub fn encode_add(left: i64, right: i64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(17);
    payload.push(0);
    payload.extend_from_slice(&left.to_be_bytes());
    payload.extend_from_slice(&right.to_be_bytes());
    payload
}

/// Encodes the actor panic demonstration request.
#[must_use]
pub fn encode_panic() -> Vec<u8> {
    vec![1]
}
