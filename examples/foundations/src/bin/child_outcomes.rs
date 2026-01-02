//! Observes normal, panic, and signal-driven child-process exits.

#[cfg(unix)]
mod unix {
    use rustix::process::{Pid, Signal, kill_process};
    use std::{
        env, io,
        os::unix::process::ExitStatusExt,
        process::{Command, ExitStatus, Stdio},
        thread,
        time::Duration,
    };

    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        if let Some(mode) = child_mode() {
            return run_child(mode);
        }

        let executable = env::current_exe()?;
        let normal = Command::new(&executable)
            .args(["--child", "normal"])
            .status()?;
        let panicked = Command::new(&executable)
            .args(["--child", "panic"])
            .stderr(Stdio::null())
            .status()?;

        let mut signaled = Command::new(executable).args(["--child", "wait"]).spawn()?;
        thread::sleep(Duration::from_millis(100));
        kill_process(Pid::from_child(&signaled), Signal::TERM)?;
        let signaled = signaled.wait()?;

        print_status("normal", normal);
        print_status("panic", panicked);
        print_status("signal", signaled);
        Ok(())
    }

    fn child_mode() -> Option<String> {
        let mut arguments = env::args().skip(1);
        match (arguments.next().as_deref(), arguments.next()) {
            (Some("--child"), mode) => mode,
            _ => None,
        }
    }

    fn run_child(mode: String) -> Result<(), Box<dyn std::error::Error>> {
        match mode.as_str() {
            "normal" => Ok(()),
            "panic" => panic!("intentional observation-lab panic"),
            "wait" => loop {
                thread::sleep(Duration::from_secs(60));
            },
            _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "unknown child mode").into()),
        }
    }

    fn print_status(label: &str, status: ExitStatus) {
        println!(
            "outcome={label} success={} code={:?} signal={:?}",
            status.success(),
            status.code(),
            status.signal()
        );
    }
}

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    unix::run()
}

#[cfg(not(unix))]
fn main() {
    println!("this observation lab requires a Unix host");
}
