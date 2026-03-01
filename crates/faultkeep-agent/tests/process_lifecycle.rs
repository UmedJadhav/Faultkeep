#![cfg(unix)]

//! Adversarial process spawning, capture, signalling, and reaping tests.

use std::{
    future::Future,
    num::NonZeroUsize,
    pin::pin,
    task::{Context, Poll, Waker},
};

use faultkeep_agent::process::{
    ChildIdentity, ExitCause, LifecycleState, ProcessSpawner, SpawnSpec, StdProcessSpawner,
};

fn ready<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("spawn unexpectedly yielded"),
    }
}

fn shell(script: &str) -> SpawnSpec {
    let mut spec = SpawnSpec::new("/bin/sh");
    spec.arguments = vec!["-c".into(), script.into()];
    spec.identity = test_identity();
    spec
}

fn test_identity() -> Option<ChildIdentity> {
    if rustix::process::geteuid().is_root() || rustix::process::getegid().is_root() {
        Some(ChildIdentity::new(65_534, 65_534).expect("nobody is unprivileged"))
    } else {
        None
    }
}

#[test]
fn captures_both_streams_and_classifies_exit_code() {
    let spawned =
        ready(StdProcessSpawner.spawn(shell("printf 'hello'; printf 'warning' >&2; exit 23")))
            .expect("child should spawn");
    let report = spawned.exit.wait_blocking();

    assert_eq!(report.cause, ExitCause::Code(23));
    assert_eq!(report.stdout.bytes, b"hello");
    assert_eq!(report.stderr.bytes, b"warning");
    assert_eq!(spawned.exit.state(), LifecycleState::Exited);
    assert_eq!(spawned.exit.try_wait(), Some(report));
}

#[test]
fn output_capture_is_strictly_bounded_while_pipes_are_drained() {
    let mut spec = shell("i=0; while [ $i -lt 4096 ]; do printf x; i=$((i+1)); done");
    spec.output_capacity = NonZeroUsize::new(64).expect("non-zero");
    let spawned = ready(StdProcessSpawner.spawn(spec)).expect("child should spawn");
    let report = spawned.exit.wait_blocking();

    assert_eq!(report.cause, ExitCause::Code(0));
    assert_eq!(report.stdout.bytes, vec![b'x'; 64]);
    assert_eq!(report.stdout.dropped_bytes, 4_032);
}

#[test]
fn early_stream_close_does_not_delay_reaping() {
    let spawned =
        ready(StdProcessSpawner.spawn(shell("exec 1>&-; printf 'still-drained' >&2; exit 0")))
            .expect("child should spawn");

    let report = spawned.exit.wait_blocking();
    assert_eq!(report.cause, ExitCause::Code(0));
    assert!(report.stdout.bytes.is_empty());
    assert_eq!(report.stderr.bytes, b"still-drained");
}
