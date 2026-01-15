//! Shared-file cursor and validated-open contract tests.

use faultkeep_runtime_kernel::io_driver::{
    BlockingIoConfig, BlockingIoDriver, FileOpenOptions, FileSeek, IoDriver, Operation,
    OperationError, OperationOutput,
};
use faultkeep_testkit::filesystem::TempLayout;

fn driver() -> BlockingIoDriver {
    BlockingIoDriver::new(BlockingIoConfig {
        workers: 2,
        queue_capacity: 8,
        maximum_operations: 16,
    })
    .unwrap()
}

#[test]
fn shared_file_serializes_cursor_and_exposes_metadata_and_sync() {
    let driver = driver();
    let layout = TempLayout::new("file-cursor").unwrap();
    let path = layout.write("state/data", b"abcdef").unwrap();
    let OperationOutput::OpenedFile(file) = driver
        .submit(Operation::OpenFile {
            path,
            options: FileOpenOptions::read_write(),
        })
        .unwrap()
        .join()
        .unwrap()
    else {
        panic!("expected opened file");
    };
    for expected in [b"abc", b"def"] {
        let output = driver
            .submit(Operation::ReadFileSequential {
                file: file.clone(),
                buffer: vec![0; 3],
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(
            matches!(output, OperationOutput::Read { buffer, initialized: 3 }
            if buffer == expected)
        );
    }
    let position = driver
        .submit(Operation::SeekFile {
            file: file.clone(),
            position: FileSeek::Start(1),
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(matches!(position, OperationOutput::Position(1)));
    let written = driver
        .submit(Operation::WriteFileSequential {
            file: file.clone(),
            data: b"XY".to_vec(),
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(matches!(written, OperationOutput::Written(2)));
    let metadata = driver
        .submit(Operation::FileMetadata { file: file.clone() })
        .unwrap()
        .join()
        .unwrap();
    assert!(matches!(metadata, OperationOutput::Metadata(value) if value.len() == 6));
    assert_eq!(file.file().metadata().unwrap().len(), 6);
    let synced = driver
        .submit(Operation::SyncFile {
            file,
            metadata: false,
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(matches!(synced, OperationOutput::Synced));
    assert_eq!(
        std::fs::read(layout.state().join("data")).unwrap(),
        b"aXYdef"
    );
}

#[test]
fn invalid_open_flags_are_rejected_before_touching_the_file() {
    let driver = driver();
    let layout = TempLayout::new("file-flags").unwrap();
    let path = layout.write("state/data", b"retain").unwrap();
    for options in [
        FileOpenOptions {
            read: false,
            ..FileOpenOptions::read_only()
        },
        FileOpenOptions {
            truncate: true,
            ..FileOpenOptions::read_only()
        },
    ] {
        let result = driver
            .submit(Operation::OpenFile {
                path: path.clone(),
                options,
            })
            .unwrap()
            .join();
        assert!(matches!(result, Err(OperationError::Io(error))
            if error.kind() == std::io::ErrorKind::InvalidInput));
        assert_eq!(std::fs::read(&path).unwrap(), b"retain");
    }
}

#[cfg(unix)]
#[test]
fn positioned_operations_leave_the_shared_cursor_unchanged() {
    let driver = driver();
    let layout = TempLayout::new("file-positioned").unwrap();
    let path = layout.write("state/data", b"abcdef").unwrap();
    let OperationOutput::OpenedFile(file) = driver
        .submit(Operation::OpenFile {
            path,
            options: FileOpenOptions::read_write(),
        })
        .unwrap()
        .join()
        .unwrap()
    else {
        panic!("expected opened file");
    };
    let output = driver
        .submit(Operation::ReadFileAt {
            file: file.clone(),
            buffer: vec![0; 8],
            offset: 4,
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(
        matches!(output, OperationOutput::Read { buffer, initialized: 2 }
        if &buffer[..2] == b"ef")
    );
    let output = driver
        .submit(Operation::WriteFileAt {
            file: file.clone(),
            data: b"XY".to_vec(),
            offset: 2,
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(matches!(output, OperationOutput::Written(2)));
    let output = driver
        .submit(Operation::ReadFileSequential {
            file,
            buffer: vec![0; 6],
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(
        matches!(output, OperationOutput::Read { buffer, initialized: 6 }
        if buffer == b"abXYef")
    );
}
