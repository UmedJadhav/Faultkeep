//! Backend-neutral owned operations and synchronous execution boundary.

use std::fmt;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;

/// Backend-neutral owned blocking operation.
#[derive(Debug)]
pub enum Operation {
    /// Reads an entire file into an owned buffer.
    ReadFile {
        /// File path owned by the operation.
        path: PathBuf,
    },
    /// Writes an owned buffer to a file.
    WriteFile {
        /// Destination path owned by the operation.
        path: PathBuf,
        /// Buffer retained until the operation reaches a terminal state.
        data: Vec<u8>,
    },
    /// Resolves a host and service port.
    Resolve {
        /// Host name owned by the operation.
        host: String,
        /// Service port included in returned socket addresses.
        port: u16,
    },
}

/// Successful operation result.
#[derive(Debug)]
pub enum OperationOutput {
    /// Bytes returned by a file read.
    Bytes(Vec<u8>),
    /// Number of bytes written.
    Written(usize),
    /// Addresses returned by name resolution.
    Addresses(Vec<SocketAddr>),
}

/// Slot and generation identity that prevents ABA reuse.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct OperationId {
    slot: u32,
    generation: u32,
}

impl OperationId {
    /// Returns the stable slot index.
    pub const fn slot(self) -> u32 {
        self.slot
    }

    /// Returns the slot generation.
    pub const fn generation(self) -> u32 {
        self.generation
    }
}

/// Closed operation lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperationState {
    /// Caller owns an operation that has not been accepted.
    Created,
    /// Driver accepted and queued the operation.
    Submitted,
    /// A worker owns and is executing the operation.
    Completing,
    /// Completion won the terminal-state race.
    Completed,
    /// Cancellation requested the terminal-state race.
    Cancelling,
    /// Cancellation won the terminal-state race.
    Cancelled,
}

impl OperationState {
    /// Reports whether no further transition is permitted.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Cancelled)
    }
}

/// Result of racing cancellation against completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancelDisposition {
    /// Cancellation transitioned an accepted operation toward cancellation.
    CancellationWon,
    /// The operation had already reached a terminal state.
    CompletionWon,
    /// The slot or generation is not active.
    Unknown,
}

/// Shutdown deadline result with every unfinished identity retained.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShutdownReport {
    /// Operations still owned by workers at the deadline.
    pub unfinished: Vec<OperationId>,
    /// Accepted operations terminal by the deadline.
    pub terminal_operations: usize,
    /// Whether the deadline expired before worker join.
    pub deadline_expired: bool,
    /// Whether all worker threads were joined.
    pub workers_joined: bool,
}

/// Pluggable execution boundary used by the blocking backend and conformance tests.
pub trait OperationExecutor: Send + Sync + 'static {
    /// Performs one owned operation on a blocking worker.
    fn execute(&self, operation: Operation) -> Result<OperationOutput, OperationError>;
}

/// Standard-library file and DNS operation executor.
#[derive(Clone, Copy, Debug, Default)]
pub struct StandardOperationExecutor;

impl OperationExecutor for StandardOperationExecutor {
    fn execute(&self, operation: Operation) -> Result<OperationOutput, OperationError> {
        match operation {
            Operation::ReadFile { path } => std::fs::read(path)
                .map(OperationOutput::Bytes)
                .map_err(OperationError::Io),
            Operation::WriteFile { path, data } => {
                let length = data.len();
                std::fs::write(path, data)
                    .map(|()| OperationOutput::Written(length))
                    .map_err(OperationError::Io)
            }
            Operation::Resolve { host, port } => (host.as_str(), port)
                .to_socket_addrs()
                .map(|addresses| OperationOutput::Addresses(addresses.collect()))
                .map_err(OperationError::Io),
        }
    }
}

/// Operation terminal failure.
#[derive(Debug)]
pub enum OperationError {
    /// File or DNS operation failed.
    Io(io::Error),
    /// Cancellation won the race.
    Cancelled,
    /// Driver disappeared before the handle completed.
    DriverClosed,
    /// Slot was reused and the handle generation is stale.
    StaleHandle,
    /// A terminal state lacked its required result.
    MissingOutcome,
    /// Backend operation code unwound at the worker boundary.
    WorkerPanicked,
}

impl fmt::Display for OperationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for OperationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod lifecycle_vocabulary_tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn identity_includes_both_slot_and_generation() {
        let initial = OperationId {
            slot: 2,
            generation: 1,
        };
        let replacement = OperationId {
            slot: 2,
            generation: 2,
        };
        let neighbor = OperationId {
            slot: 3,
            generation: 1,
        };
        assert_eq!(initial.slot(), 2);
        assert_eq!(initial.generation(), 1);
        assert_eq!(
            HashSet::from([initial, initial, replacement, neighbor]).len(),
            3
        );
    }

    #[test]
    fn cancellation_request_is_not_terminal() {
        for state in [
            OperationState::Created,
            OperationState::Submitted,
            OperationState::Completing,
            OperationState::Cancelling,
        ] {
            assert!(!state.is_terminal(), "{state:?}");
        }
        assert!(OperationState::Completed.is_terminal());
        assert!(OperationState::Cancelled.is_terminal());
    }

    #[test]
    fn shutdown_report_retains_exact_unfinished_identity() {
        let id = OperationId {
            slot: 4,
            generation: 9,
        };
        let report = ShutdownReport {
            unfinished: vec![id],
            terminal_operations: 2,
            deadline_expired: true,
            workers_joined: false,
        };
        assert_eq!(report.clone(), report);
        assert_eq!(report.unfinished, [id]);
        assert_eq!(report.terminal_operations, 2);
        assert!(report.deadline_expired);
        assert!(!report.workers_joined);
    }
}
