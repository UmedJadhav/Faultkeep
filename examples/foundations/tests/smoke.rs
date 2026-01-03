//! Black-box smoke tests for foundation binaries that run on the current host.

use std::{io, process::Command};

fn run(binary: &str, arguments: &[&str]) -> io::Result<String> {
    let output = Command::new(binary).args(arguments).output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{} failed: {}",
            binary,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    String::from_utf8(output.stdout).map_err(io::Error::other)
}

#[test]
fn ownership_moves_into_worker() -> io::Result<()> {
    let output = run(env!("CARGO_BIN_EXE_ownership_transfer"), &[])?;
    assert!(output.contains("sum=28"));
    Ok(())
}

#[test]
fn bounded_channel_reports_wait() -> io::Result<()> {
    let output = run(env!("CARGO_BIN_EXE_bounded_backpressure"), &[])?;
    assert!(output.contains("capacity=1"));
    assert!(output.contains("received=[1, 2]"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn child_outcomes_are_distinct() -> io::Result<()> {
    let output = run(env!("CARGO_BIN_EXE_child_outcomes"), &[])?;
    assert!(output.contains("outcome=normal success=true"));
    assert!(output.contains("outcome=panic success=false"));
    assert!(output.contains("outcome=signal success=false"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_socket_round_trips() -> io::Result<()> {
    let output = run(env!("CARGO_BIN_EXE_unix_socket_echo"), &["--hold-ms", "0"])?;
    assert!(output.contains("echo=ping"));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn nonblocking_pipe_reaches_capacity() -> io::Result<()> {
    let output = run(env!("CARGO_BIN_EXE_nonblocking_pipe"), &[])?;
    assert!(output.contains("eagain=true"));
    assert!(output.contains("first_partial="));
    Ok(())
}
