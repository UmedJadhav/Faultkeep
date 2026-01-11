//! Synchronous owned-operation contract before worker admission arrives.

use faultkeep_runtime_kernel::io_driver::{
    Operation, OperationError, OperationExecutor, OperationOutput, StandardOperationExecutor,
};
use faultkeep_testkit::filesystem::TempLayout;
use std::error::Error;

#[test]
fn standard_executor_moves_file_buffers_and_resolves_localhost() {
    let layout = TempLayout::new("io-contract").unwrap();
    let path = layout.state().join("owned");
    let executor = StandardOperationExecutor;
    let written = executor
        .execute(Operation::WriteFile {
            path: path.clone(),
            data: b"owned buffer".to_vec(),
        })
        .unwrap();
    assert!(matches!(written, OperationOutput::Written(12)));
    let read = executor.execute(Operation::ReadFile { path }).unwrap();
    assert!(matches!(read, OperationOutput::Bytes(bytes) if bytes == b"owned buffer"));
    let addresses = executor
        .execute(Operation::Resolve {
            host: "localhost".into(),
            port: 80,
        })
        .unwrap();
    assert!(matches!(addresses, OperationOutput::Addresses(values)
        if !values.is_empty() && values.iter().all(|value| value.port() == 80)));
}

#[test]
fn standard_executor_preserves_underlying_io_failure() {
    let layout = TempLayout::new("io-error").unwrap();
    let error = StandardOperationExecutor
        .execute(Operation::ReadFile {
            path: layout.state().join("absent"),
        })
        .unwrap_err();
    assert!(matches!(&error, OperationError::Io(source)
        if source.kind() == std::io::ErrorKind::NotFound));
    assert!(error.source().is_some());
    assert!(OperationError::Cancelled.source().is_none());
}
