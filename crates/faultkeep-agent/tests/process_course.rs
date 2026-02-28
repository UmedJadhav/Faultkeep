//! Portable lifecycle contract teaching tests.

use faultkeep_agent::process::{
    ChildIdentity, ExitCause, ProcessScope, SpawnError, SpawnFailureKind, SpawnSpec,
};
use std::io;

#[test]
fn capture_retains_newest_bytes_across_chunk_boundaries() {
    use faultkeep_agent::process::CapturedOutput;
    let capacity = std::num::NonZeroUsize::new(4).expect("capacity");
    for (chunks, expected, dropped) in [
        (vec![&b""[..]], &b""[..], 0),
        (vec![&b"abcd"[..]], &b"abcd"[..], 0),
        (vec![&b"abc"[..], &b"def"[..]], &b"cdef"[..], 2),
        (vec![&b"abc"[..], &b"123456"[..]], &b"3456"[..], 5),
    ] {
        assert_eq!(
            CapturedOutput::capture_chunks(capacity, &chunks),
            CapturedOutput {
                bytes: expected.to_vec(),
                dropped_bytes: dropped,
            }
        );
    }
    let full = b"abcdefghij";
    let expected = CapturedOutput::capture_chunks(capacity, &[full]);
    for split in 0..=full.len() {
        assert_eq!(
            CapturedOutput::capture_chunks(capacity, &[&full[..split], &full[split..]]),
            expected
        );
    }
}

#[test]
fn identity_constructor_rejects_root_but_public_fields_need_boundary_rechecks() {
    assert_eq!(
        ChildIdentity::new(0, 1),
        Err(SpawnError::PrivilegedIdentity)
    );
    assert_eq!(
        ChildIdentity::new(1, 0),
        Err(SpawnError::PrivilegedIdentity)
    );
    assert_eq!(
        ChildIdentity::new(u32::MAX, u32::MAX),
        Ok(ChildIdentity {
            uid: u32::MAX,
            gid: u32::MAX,
        })
    );
    let bypass = ChildIdentity { uid: 0, gid: 1 };
    assert_eq!(bypass.uid, 0);
}

#[test]
fn spawn_defaults_bound_output_and_preserve_typed_failure_classification() {
    let spec = SpawnSpec::new("/local/example-not-executed");
    assert_eq!(spec.output_capacity.get(), 64 * 1024);
    assert_eq!(spec.scope, ProcessScope::ProcessGroup);
    assert_eq!(ProcessScope::default(), ProcessScope::ProcessGroup);
    assert!(spec.arguments.is_empty());
    assert!(spec.environment.is_empty());
    assert!(!spec.clear_environment);
    assert!(spec.identity.is_none());
    assert!(spec.current_dir.is_none());
    for (error, kind) in [
        (
            SpawnError::PrivilegedIdentity,
            SpawnFailureKind::PrivilegedIdentity,
        ),
        (
            SpawnError::InvalidProcessId,
            SpawnFailureKind::InvalidProcessId,
        ),
        (
            SpawnError::AdmissionClosed,
            SpawnFailureKind::AdmissionClosed,
        ),
        (
            SpawnError::Io {
                operation: "spawn",
                kind: io::ErrorKind::NotFound,
            },
            SpawnFailureKind::OperatingSystem(io::ErrorKind::NotFound),
        ),
    ] {
        assert_eq!(error.exit_cause(), ExitCause::SpawnFailure(kind));
        assert!(!error.to_string().is_empty());
    }
}
