//! Blocking I/O backend conformance and lifecycle-race tests.

use faultkeep_runtime_kernel::executor::{Executor, ExecutorConfig};
use faultkeep_runtime_kernel::io_driver::{
    BlockingIoConfig, BlockingIoDriver, CancelDisposition, IoDriver, Operation, OperationError,
    OperationExecutor, OperationOutput, OperationState, StandardOperationExecutor, SubmitErrorKind,
};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn config(maximum_operations: usize) -> BlockingIoConfig {
    BlockingIoConfig {
        workers: 1,
        queue_capacity: maximum_operations,
        maximum_operations,
    }
}

fn read_operation() -> Operation {
    Operation::ReadFile {
        path: PathBuf::from("ignored-by-test-executor"),
    }
}

struct ControlledExecutor {
    started: SyncSender<()>,
    release: Mutex<Receiver<()>>,
}

impl OperationExecutor for ControlledExecutor {
    fn execute(&self, _operation: Operation) -> Result<OperationOutput, OperationError> {
        self.started.send(()).unwrap();
        self.release.lock().unwrap().recv().unwrap();
        Ok(OperationOutput::Bytes(vec![1, 2, 3]))
    }
}

fn controlled_driver(
    maximum_operations: usize,
) -> (BlockingIoDriver, Receiver<()>, SyncSender<()>) {
    let (started_tx, started_rx) = mpsc::sync_channel(maximum_operations);
    let (release_tx, release_rx) = mpsc::sync_channel(maximum_operations);
    let driver = BlockingIoDriver::with_executor(
        config(maximum_operations),
        Arc::new(ControlledExecutor {
            started: started_tx,
            release: Mutex::new(release_rx),
        }),
    )
    .unwrap();
    (driver, started_rx, release_tx)
}

fn wait_for_state(
    driver: &BlockingIoDriver,
    id: faultkeep_runtime_kernel::io_driver::OperationId,
    expected: OperationState,
) {
    let deadline = Instant::now() + Duration::from_secs(1);
    while driver.state(id) != Some(expected) {
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
}

#[test]
fn standard_backend_reads_writes_and_resolves() {
    let driver = BlockingIoDriver::new(BlockingIoConfig {
        workers: 2,
        queue_capacity: 4,
        maximum_operations: 8,
    })
    .unwrap();
    let path = std::env::temp_dir().join(format!(
        "faultkeep-io-{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ));
    let written = driver
        .submit(Operation::WriteFile {
            path: path.clone(),
            data: b"owned buffer".to_vec(),
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(matches!(written, OperationOutput::Written(12)));
    let read = driver
        .submit(Operation::ReadFile { path: path.clone() })
        .unwrap()
        .join()
        .unwrap();
    assert!(matches!(read, OperationOutput::Bytes(bytes) if bytes == b"owned buffer"));
    let addresses = driver
        .submit(Operation::Resolve {
            host: "localhost".into(),
            port: 80,
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(matches!(addresses, OperationOutput::Addresses(values) if !values.is_empty()));
    std::fs::remove_file(path).unwrap();
    let report = driver.shutdown(Instant::now() + Duration::from_secs(1));
    assert!(report.workers_joined);
    assert!(report.unfinished.is_empty());
}

#[test]
fn submission_failure_returns_owned_operation() {
    let (driver, started, release) = controlled_driver(2);
    let first = driver.submit(read_operation()).unwrap();
    started.recv_timeout(Duration::from_secs(1)).unwrap();
    let second = driver.submit(read_operation()).unwrap();
    let error = driver.submit(read_operation()).unwrap_err();
    assert_eq!(error.kind(), SubmitErrorKind::Full);
    assert!(matches!(error.into_operation(), Operation::ReadFile { .. }));
    release.send(()).unwrap();
    first.join().unwrap();
    started.recv_timeout(Duration::from_secs(1)).unwrap();
    release.send(()).unwrap();
    second.join().unwrap();
}

#[test]
fn cancellation_wins_during_execution_and_completion_wins_after_terminal() {
    let (driver, started, release) = controlled_driver(2);
    let handle = driver.submit(read_operation()).unwrap();
    let id = handle.id();
    started.recv_timeout(Duration::from_secs(1)).unwrap();
    wait_for_state(&driver, id, OperationState::Completing);
    assert_eq!(driver.cancel(id), CancelDisposition::CancellationWon);
    release.send(()).unwrap();
    assert!(matches!(handle.join(), Err(OperationError::Cancelled)));

    let completed = driver.submit(read_operation()).unwrap();
    let completed_id = completed.id();
    started.recv_timeout(Duration::from_secs(1)).unwrap();
    release.send(()).unwrap();
    wait_for_state(&driver, completed_id, OperationState::Completed);
    assert_eq!(
        driver.cancel(completed_id),
        CancelDisposition::CompletionWon
    );
    completed.join().unwrap();
}

#[test]
fn queued_cancellation_reaches_one_cancelled_terminal_state() {
    let (driver, started, release) = controlled_driver(2);
    let running = driver.submit(read_operation()).unwrap();
    started.recv_timeout(Duration::from_secs(1)).unwrap();
    let queued = driver.submit(read_operation()).unwrap();
    let queued_id = queued.id();
    assert_eq!(driver.state(queued_id), Some(OperationState::Submitted));
    assert_eq!(driver.cancel(queued_id), CancelDisposition::CancellationWon);
    release.send(()).unwrap();
    running.join().unwrap();
    wait_for_state(&driver, queued_id, OperationState::Cancelled);
    assert_eq!(driver.cancel(queued_id), CancelDisposition::CompletionWon);
    assert!(matches!(queued.join(), Err(OperationError::Cancelled)));
    assert_eq!(driver.cancel(queued_id), CancelDisposition::Unknown);
}

#[test]
fn dropped_future_retains_worker_owned_operation_until_terminal() {
    let (driver, started, release) = controlled_driver(1);
    let handle = driver.submit(read_operation()).unwrap();
    let stale = handle.id();
    started.recv_timeout(Duration::from_secs(1)).unwrap();
    drop(handle);
    assert_eq!(
        driver.submit(read_operation()).unwrap_err().kind(),
        SubmitErrorKind::Full
    );
    release.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    let replacement = loop {
        match driver.submit(read_operation()) {
            Ok(handle) => break handle,
            Err(error) if error.kind() == SubmitErrorKind::Full => {
                assert!(Instant::now() < deadline);
                std::thread::yield_now();
            }
            Err(error) => panic!("unexpected submission error: {error}"),
        }
    };
    assert_eq!(replacement.id().slot(), stale.slot());
    assert_ne!(replacement.id().generation(), stale.generation());
    assert_eq!(driver.cancel(stale), CancelDisposition::Unknown);
    started.recv_timeout(Duration::from_secs(1)).unwrap();
    release.send(()).unwrap();
    replacement.join().unwrap();
}

#[test]
fn operation_handle_is_a_wake_driven_future() {
    let driver =
        BlockingIoDriver::with_executor(config(1), Arc::new(StandardOperationExecutor)).unwrap();
    let path = std::env::temp_dir().join(format!("faultkeep-future-{}", std::process::id()));
    std::fs::write(&path, b"future").unwrap();
    let handle = driver
        .submit(Operation::ReadFile { path: path.clone() })
        .unwrap();
    let executor = Executor::new(ExecutorConfig { max_tasks: 2 }).unwrap();
    let output = executor.block_on(handle).unwrap().unwrap();
    assert!(matches!(output, OperationOutput::Bytes(bytes) if bytes == b"future"));
    executor.shutdown().unwrap();
    std::fs::remove_file(path).unwrap();
}

#[test]
fn shutdown_reports_inflight_operations_at_deadline() {
    let (driver, started, release) = controlled_driver(1);
    let handle = driver.submit(read_operation()).unwrap();
    let id = handle.id();
    started.recv_timeout(Duration::from_secs(1)).unwrap();
    let report = driver.shutdown(Instant::now());
    assert!(report.deadline_expired);
    assert!(!report.workers_joined);
    assert_eq!(report.unfinished, [id]);
    release.send(()).unwrap();
    assert!(matches!(handle.join(), Err(OperationError::Cancelled)));
}
