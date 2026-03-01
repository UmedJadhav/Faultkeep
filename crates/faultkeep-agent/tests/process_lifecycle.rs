#![cfg(unix)]

//! Adversarial process spawning, capture, signalling, and reaping tests.

use std::{
    future::Future,
    num::NonZeroUsize,
    pin::pin,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use faultkeep_agent::process::{
    ChildIdentity, ExitCause, IdentityMechanism, LifecycleState, ProcessScope, ProcessSpawner,
    ProcessSupervisor, SpawnError, SpawnSpec, StdProcessSpawner,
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

fn wait_for_stdout(spawned: &faultkeep_agent::process::SpawnedPlugin, expected: &[u8]) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !spawned.exit.stdout().bytes.ends_with(expected) {
        assert!(
            Instant::now() < deadline,
            "child readiness marker timed out"
        );
        std::thread::sleep(Duration::from_millis(5));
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

#[test]
fn graceful_termination_records_the_signal_and_reaps_once() {
    let spawned =
        ready(StdProcessSpawner.spawn(shell("exec sleep 30"))).expect("child should spawn");
    let second_monitor = spawned.exit.clone();

    let report = spawned
        .termination
        .terminate(Instant::now() + Duration::from_secs(1));
    assert_eq!(report.cause, ExitCause::Signal(15));
    assert_eq!(second_monitor.wait_blocking(), report);
    assert_eq!(spawned.exit.wait_blocking(), report);
}

#[test]
fn ignored_graceful_signal_escalates_to_forceful_termination() {
    let spawned = ready(StdProcessSpawner.spawn(shell(
        "trap '' TERM; printf ready; while :; do sleep 1; done",
    )))
    .expect("child should spawn");
    wait_for_stdout(&spawned, b"ready");

    let report = spawned
        .termination
        .terminate(Instant::now() + Duration::from_millis(30));
    assert_eq!(report.cause, ExitCause::Signal(9));
    assert_eq!(spawned.exit.state(), LifecycleState::Exited);
}

#[test]
fn readiness_timeout_remains_distinct_after_signal_escalation() {
    let spawned = ready(StdProcessSpawner.spawn(shell(
        "trap '' TERM; printf ready; while :; do sleep 1; done",
    )))
    .expect("child should spawn");
    wait_for_stdout(&spawned, b"ready");

    let report = spawned
        .termination
        .terminate_for_readiness_timeout(Instant::now() + Duration::from_millis(30));
    assert_eq!(report.cause, ExitCause::ReadinessTimeout);
}

#[test]
fn process_group_termination_covers_child_tree() {
    let mut spec = shell("sleep 30 & wait");
    spec.scope = ProcessScope::ProcessGroup;
    let spawned = ready(StdProcessSpawner.spawn(spec)).expect("child should spawn");

    let report = spawned
        .termination
        .terminate(Instant::now() + Duration::from_secs(1));
    assert!(matches!(report.cause, ExitCause::Signal(15 | 9)));
}

#[test]
fn supervisor_rejects_launches_after_bounded_shutdown() {
    let supervisor =
        ProcessSupervisor::new(StdProcessSpawner, NonZeroUsize::new(2).expect("non-zero"));
    for _ in 0..4 {
        ready(supervisor.launch(shell("exec sleep 30"))).expect("child should spawn");
    }

    let report = supervisor.shutdown(Instant::now() + Duration::from_secs(1));
    assert_eq!(report.exits.len(), 4);
    assert!(
        report
            .exits
            .iter()
            .all(|exit| matches!(exit.cause, ExitCause::Signal(15 | 9)))
    );
    assert!(matches!(
        ready(supervisor.launch(shell("exit 0"))),
        Err(SpawnError::AdmissionClosed)
    ));
}

#[test]
fn dropping_supervisor_force_terminates_and_reaps_owned_children() {
    let supervisor =
        ProcessSupervisor::new(StdProcessSpawner, NonZeroUsize::new(1).expect("non-zero"));
    let spawned = ready(supervisor.launch(shell("exec sleep 30"))).expect("child should spawn");
    let exit = spawned.exit.clone();

    drop(supervisor);

    assert_eq!(exit.wait_blocking().cause, ExitCause::Signal(9));
    assert_eq!(exit.state(), LifecycleState::Exited);
}

#[test]
fn diagnostic_pid_cannot_be_used_as_a_signal_capability() {
    let spawned = ready(StdProcessSpawner.spawn(shell("exit 0"))).expect("child should spawn");
    assert_ne!(spawned.pid.get(), 0);
    assert!(matches!(
        spawned.termination.identity_mechanism(),
        IdentityMechanism::PidFd | IdentityMechanism::OwnedChild
    ));
    assert_eq!(spawned.exit.wait_blocking().cause, ExitCause::Code(0));
}

#[cfg(target_os = "linux")]
#[test]
fn supported_linux_kernel_uses_pidfd_identity() {
    let spawned = ready(StdProcessSpawner.spawn(shell("exit 0"))).expect("child should spawn");
    assert_eq!(
        spawned.termination.identity_mechanism(),
        IdentityMechanism::PidFd
    );
    assert_eq!(spawned.exit.wait_blocking().cause, ExitCause::Code(0));
}

#[test]
fn repeated_spawn_and_exit_leaves_every_child_reaped() {
    #[cfg(target_os = "linux")]
    let descriptors_before = std::fs::read_dir("/proc/self/fd")
        .expect("descriptor directory")
        .count();

    for _ in 0..1_000 {
        let spawned = ready(StdProcessSpawner.spawn(shell("exit 0"))).expect("child should spawn");
        assert_eq!(spawned.exit.wait_blocking().cause, ExitCause::Code(0));
    }

    #[cfg(target_os = "linux")]
    {
        let descriptors_after = std::fs::read_dir("/proc/self/fd")
            .expect("descriptor directory")
            .count();
        assert!(
            descriptors_after <= descriptors_before + 2,
            "descriptor count grew from {descriptors_before} to {descriptors_after}"
        );
    }
}
