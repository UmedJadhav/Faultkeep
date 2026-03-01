#![cfg(unix)]

//! Temporary owned-process control exercise, retired at final conformance.

use faultkeep_agent::process::{
    ChildIdentity, ExitCause, ProcessSpawner, SpawnSpec, StdProcessSpawner,
};
use std::{
    future::Future,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

#[test]
fn owned_child_can_resume_then_rejects_control_after_exit() {
    let mut spec = SpawnSpec::new("/bin/sh");
    spec.arguments = vec!["-c".into(), "printf ready; sleep 1; printf done".into()];
    if rustix::process::geteuid().is_root() || rustix::process::getegid().is_root() {
        spec.identity = Some(ChildIdentity::new(65_534, 65_534).expect("unprivileged"));
    }
    let mut spawn = std::pin::pin!(StdProcessSpawner.spawn(spec));
    let mut context = Context::from_waker(Waker::noop());
    let spawned = match spawn.as_mut().poll(&mut context) {
        Poll::Ready(result) => result.expect("spawn"),
        Poll::Pending => panic!("std spawner unexpectedly yielded"),
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while !spawned.exit.stdout().bytes.ends_with(b"ready") {
        assert!(Instant::now() < deadline, "readiness timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
    spawned.suspend().expect("suspend owned scope");
    spawned.resume().expect("resume owned scope");
    let report = spawned.exit.wait_blocking();
    assert_eq!(report.cause, ExitCause::Code(0));
    assert_eq!(report.stdout.bytes, b"readydone");
    assert!(spawned.suspend().is_err());
    assert!(spawned.resume().is_err());
}
