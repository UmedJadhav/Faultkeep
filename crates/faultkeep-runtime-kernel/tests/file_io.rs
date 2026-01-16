//! Bounded file operation conformance tests.

use std::time::{Duration, Instant};

use faultkeep_runtime_kernel::io_driver::{
    BlockingIoConfig, BlockingIoDriver, FileOpenOptions, FileSeek, IoDriver, Operation,
    OperationOutput,
};

fn driver() -> BlockingIoDriver {
    BlockingIoDriver::new(BlockingIoConfig {
        workers: 2,
        queue_capacity: 8,
        maximum_operations: 16,
    })
    .unwrap()
}

#[test]
fn sequential_positioned_and_vectored_operations_preserve_semantics() {
    let driver = driver();
    let path = std::env::temp_dir().join(format!("faultkeep-file-{}", std::process::id()));
    let opened = driver
        .submit(Operation::OpenFile {
            path: path.clone(),
            options: FileOpenOptions {
                read: true,
                write: true,
                append: false,
                truncate: true,
                create: true,
                create_new: false,
            },
        })
        .unwrap()
        .join()
        .unwrap();
    let OperationOutput::OpenedFile(file) = opened else {
        panic!("unexpected open output")
    };

    assert!(matches!(
        driver
            .submit(Operation::WriteFileVectoredAt {
                file: file.clone(),
                buffers: vec![b"abc".to_vec(), b"defg".to_vec(), b"hi".to_vec()],
                offset: 0,
            })
            .unwrap()
            .join()
            .unwrap(),
        OperationOutput::Written(9)
    ));
    assert!(matches!(
        driver
            .submit(Operation::ReadFileAt {
                file: file.clone(),
                buffer: vec![0; 4],
                offset: 2,
            })
            .unwrap()
            .join()
            .unwrap(),
        OperationOutput::Read { buffer, initialized: 4 } if &buffer[..4] == b"cdef"
    ));

    driver
        .submit(Operation::SeekFile {
            file: file.clone(),
            position: FileSeek::Start(0),
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(matches!(
        driver
            .submit(Operation::ReadFileSequential {
                file: file.clone(),
                buffer: vec![0; 3],
            })
            .unwrap()
            .join()
            .unwrap(),
        OperationOutput::Read { buffer, initialized: 3 } if &buffer[..3] == b"abc"
    ));
    assert!(matches!(
        driver
            .submit(Operation::FileMetadata { file: file.clone() })
            .unwrap()
            .join()
            .unwrap(),
        OperationOutput::Metadata(metadata) if metadata.len() == 9
    ));
    assert!(matches!(
        driver
            .submit(Operation::SyncFile {
                file,
                metadata: true,
            })
            .unwrap()
            .join()
            .unwrap(),
        OperationOutput::Synced
    ));

    std::fs::remove_file(path).unwrap();
    assert!(
        driver
            .shutdown(Instant::now() + Duration::from_secs(1))
            .workers_joined
    );
}

#[test]
fn vectored_read_reports_initialized_prefix_across_segments() {
    let driver = driver();
    let path = std::env::temp_dir().join(format!("faultkeep-vectored-{}", std::process::id()));
    std::fs::write(&path, b"hello").unwrap();
    let OperationOutput::OpenedFile(file) = driver
        .submit(Operation::OpenFile {
            path: path.clone(),
            options: FileOpenOptions::read_only(),
        })
        .unwrap()
        .join()
        .unwrap()
    else {
        panic!("unexpected open output")
    };
    let output = driver
        .submit(Operation::ReadFileVectoredAt {
            file,
            buffers: vec![vec![0; 2], vec![0; 5]],
            offset: 0,
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(matches!(
        output,
        OperationOutput::VectoredRead { buffers, initialized: 5 }
            if &buffers[0] == b"he" && &buffers[1][..3] == b"llo"
    ));
    std::fs::remove_file(path).unwrap();
}
