//! Executes deterministic process actions for testkit clients.

use std::{env, process::ExitCode};

fn main() -> ExitCode {
    match faultkeep_testkit::process::run_script(env::args_os().skip(1)) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("scripted child failed: {error}");
            ExitCode::from(2)
        }
    }
}
