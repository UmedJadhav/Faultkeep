//! Bounded machine-readable entry point for release qualification gates.

use faultkeep_qualification::{
    capacity::CapacityEvidence, performance::PerformanceQualification,
    release::ReleaseCandidateQualification, security::SecurityQualification,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::{env, fs, path::Path, process};

const MAXIMUM_INPUT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Serialize)]
struct GateOutput<'a> {
    schema_version: u32,
    mode: &'a str,
    passed: bool,
    reason: &'a str,
}

fn main() {
    let arguments = env::args().skip(1).collect::<Vec<_>>();
    let (mode, input) = match arguments.as_slice() {
        [mode, input] => (mode.as_str(), input.as_str()),
        _ => {
            emit("input", false, "usage");
            process::exit(2);
        }
    };
    let result = match mode {
        "capacity" => read_json::<CapacityEvidence>(Path::new(input))
            .map(|qualification| qualification.evaluate().is_ok()),
        "security" => read_json::<SecurityQualification>(Path::new(input))
            .map(|qualification| qualification.evaluate().is_ok()),
        "performance" => read_json::<PerformanceQualification>(Path::new(input))
            .map(|qualification| qualification.evaluate().is_ok()),
        "release" => read_json::<ReleaseCandidateQualification>(Path::new(input))
            .map(|qualification| qualification.evaluate().is_ok()),
        _ => {
            emit(mode, false, "unknown-mode");
            process::exit(2);
        }
    };
    match result {
        Ok(true) => emit(mode, true, "qualified"),
        Ok(false) => {
            emit(mode, false, "gate-failed");
            process::exit(1);
        }
        Err(()) => {
            emit(mode, false, "invalid-input");
            process::exit(2);
        }
    }
}

fn read_json<T>(path: &Path) -> Result<T, ()>
where
    T: DeserializeOwned,
{
    let metadata = fs::symlink_metadata(path).map_err(|_| ())?;
    if !metadata.file_type().is_file() || metadata.len() > MAXIMUM_INPUT_BYTES {
        return Err(());
    }
    let bytes = fs::read(path).map_err(|_| ())?;
    serde_json::from_slice(&bytes).map_err(|_| ())
}

fn emit(mode: &str, passed: bool, reason: &str) {
    let output = GateOutput {
        schema_version: 1,
        mode,
        passed,
        reason,
    };
    if serde_json::to_writer(std::io::stdout().lock(), &output).is_err() {
        process::exit(2);
    }
}
