//! Production artifact-synchronizer executable.

use faultkeep_agent::daemon::{ShutdownToken, SyncerConfig, run_syncer};
use std::{env, path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("faultkeep-syncer: {error}");
            ExitCode::FAILURE
        }
    }
}

fn execute() -> Result<(), Box<dyn std::error::Error>> {
    let path = config_path(env::args_os().skip(1))?;
    let config = SyncerConfig::load(&path)?;
    let shutdown = ShutdownToken::default();
    shutdown.install_signals()?;
    run_syncer(config, shutdown)?;
    Ok(())
}

fn config_path(
    arguments: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<PathBuf, &'static str> {
    let mut arguments = arguments.into_iter();
    if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--config")) {
        return Err("usage: faultkeep-syncer --config <path>");
    }
    let path = arguments
        .next()
        .map(PathBuf::from)
        .ok_or("missing configuration path")?;
    if arguments.next().is_some() {
        return Err("unexpected argument");
    }
    Ok(path)
}
