//! Executable syscall trace target for Linux descriptor lifecycle inspection.

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use faultkeep_runtime_kernel::linux_fd::{EventNotifier, NonblockingFd, read_once, write_once};
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

    let notifier = EventNotifier::new()?;
    notifier.notify_work()?;
    let _ = notifier.take_work()?;

    let (left, right) = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    let left = NonblockingFd::new(left)?;
    let right = NonblockingFd::new(right)?;
    let _ = write_once(&left, b"trace")?;
    let mut buffer = [0_u8; 16];
    let _ = read_once(&right, &mut buffer)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("this trace target requires Linux");
}
