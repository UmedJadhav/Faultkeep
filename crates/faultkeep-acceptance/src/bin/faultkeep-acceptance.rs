//! Versioned deterministic model and authenticated real-lab acceptance executable.

use faultkeep_acceptance::{
    evidence::{LabEvidenceBundle, TrustBundle},
    simulation::AcceptanceLab,
};
use std::{
    fs,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let json = arguments.iter().any(|argument| argument == "--json");
    let require_full = arguments
        .iter()
        .any(|argument| argument == "--require-full");
    if let Some(evidence_path) = value_after(&arguments, "--lab-evidence") {
        let Some(trust_path) = value_after(&arguments, "--trust") else {
            eprintln!("--lab-evidence requires --trust");
            return ExitCode::FAILURE;
        };
        return run_lab_gate(evidence_path, trust_path, json, require_full);
    }
    if require_full {
        eprintln!("--require-full requires authenticated real-lab evidence");
        return ExitCode::FAILURE;
    }
    let report = AcceptanceLab::default().run();
    if json {
        match report.to_json() {
            Ok(value) => println!("{value}"),
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!("{report}");
    }
    if report.passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn value_after<'a>(arguments: &'a [String], flag: &str) -> Option<&'a str> {
    arguments
        .iter()
        .position(|argument| argument == flag)
        .and_then(|index| arguments.get(index.saturating_add(1)))
        .map(String::as_str)
}

fn run_lab_gate(
    evidence_path: &str,
    trust_path: &str,
    json: bool,
    _require_full: bool,
) -> ExitCode {
    let result = (|| {
        let evidence_bytes = fs::read(evidence_path).map_err(|error| error.to_string())?;
        let trust_bytes = fs::read(trust_path).map_err(|error| error.to_string())?;
        let bundle: LabEvidenceBundle =
            serde_json::from_slice(&evidence_bytes).map_err(|error| error.to_string())?;
        let trust: TrustBundle =
            serde_json::from_slice(&trust_bytes).map_err(|error| error.to_string())?;
        let verifier = trust.verifier(86_400).map_err(|error| error.to_string())?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_secs();
        verifier
            .verify(&bundle, now)
            .map_err(|error| error.to_string())
    })();
    match result {
        Ok(report) => {
            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(encoded) => println!("{encoded}"),
                    Err(error) => {
                        eprintln!("{error}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!("{report}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("real-lab gate failed: {error}");
            ExitCode::FAILURE
        }
    }
}
