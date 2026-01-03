//! Starts, inspects, and cleans up a transient user service.

#[cfg(target_os = "linux")]
mod linux {
    use std::{io, process, process::Command};

    struct TransientUnit(String);

    impl Drop for TransientUnit {
        fn drop(&mut self) {
            let stop = Command::new("systemctl")
                .args(["--user", "stop", &self.0])
                .status();
            if let Err(error) = stop {
                eprintln!("failed to stop {}: {error}", self.0);
            }
            let _ = Command::new("systemctl")
                .args(["--user", "reset-failed", &self.0])
                .status();
        }
    }

    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        let unit = TransientUnit(format!("faultkeep-foundation-{}.service", process::id()));
        checked_status(
            Command::new("systemd-run")
                .args([
                    "--user",
                    "--collect",
                    "--property=Type=exec",
                    &format!("--unit={}", unit.0),
                    "/bin/sleep",
                    "30",
                ])
                .status()?,
            "systemd-run",
        )?;

        let output = Command::new("systemctl")
            .args([
                "--user",
                "show",
                &unit.0,
                "--property=Id,ActiveState,SubState,MainPID,ControlGroup",
            ])
            .output()?;
        checked_status(output.status, "systemctl show")?;
        print!("{}", String::from_utf8(output.stdout)?);
        Ok(())
    }

    fn checked_status(status: process::ExitStatus, command: &str) -> io::Result<()> {
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "{command} failed with status {status}"
            )))
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    linux::run()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("this observation lab requires Linux");
}
