//! Versioned deterministic workload generator with JSON output.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{env, error::Error, fmt, process};

const WORKLOAD_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Scenario {
    Runtime,
    Ipc,
    Reconciliation,
    ControlPlane,
    Invocation,
    Soak,
}

impl Scenario {
    fn parse(value: &str) -> Result<Self, InputError> {
        match value {
            "runtime" => Ok(Self::Runtime),
            "ipc" => Ok(Self::Ipc),
            "reconciliation" => Ok(Self::Reconciliation),
            "control-plane" => Ok(Self::ControlPlane),
            "invocation" => Ok(Self::Invocation),
            "soak" => Ok(Self::Soak),
            _ => Err(InputError("unsupported scenario")),
        }
    }
}

#[derive(Debug, Serialize)]
struct Workload {
    schema_version: u32,
    workload_version: u32,
    scenario: Scenario,
    seed: u64,
    concurrency: u32,
    requests: u32,
    events: Vec<WorkloadEvent>,
    /// Digest of the same payload with this field empty, ready for external signing.
    payload_sha256: String,
}

#[derive(Debug, Serialize)]
struct WorkloadEvent {
    sequence: u32,
    lane: u32,
    arrival_offset_micros: u64,
    payload_bytes: u32,
    cancellation: bool,
}

#[derive(Debug)]
struct InputError(&'static str);

impl fmt::Display for InputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl Error for InputError {}

fn main() {
    if let Err(error) = run() {
        eprintln!("workload generation failed: {error}");
        process::exit(2);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut scenario = None;
    let mut requests = 1_000_u32;
    let mut concurrency = 32_u32;
    let mut seed = 1_u64;
    let mut arguments = env::args().skip(1);
    while let Some(argument) = arguments.next() {
        let value = arguments.next().ok_or(InputError("missing option value"))?;
        match argument.as_str() {
            "--scenario" => scenario = Some(Scenario::parse(&value)?),
            "--requests" => requests = value.parse()?,
            "--concurrency" => concurrency = value.parse()?,
            "--seed" => seed = value.parse()?,
            _ => return Err(Box::new(InputError("unsupported option"))),
        }
    }
    let scenario = scenario.ok_or(InputError("--scenario is required"))?;
    if requests == 0 || requests > 1_000_000 || concurrency == 0 || concurrency > 65_536 {
        return Err(Box::new(InputError("workload bounds are invalid")));
    }
    let mut state = seed;
    let mut events = Vec::with_capacity(usize::try_from(requests)?);
    for sequence in 0..requests {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let payload_bytes = u32::try_from((state >> 24) % 65_536 + 1)?;
        events.push(WorkloadEvent {
            sequence,
            lane: sequence % concurrency,
            arrival_offset_micros: u64::from(sequence).saturating_mul(100),
            payload_bytes,
            cancellation: state.is_multiple_of(101),
        });
    }
    let mut output = Workload {
        schema_version: 1,
        workload_version: WORKLOAD_VERSION,
        scenario,
        seed,
        concurrency,
        requests,
        events,
        payload_sha256: String::new(),
    };
    output.payload_sha256 = format!("{:x}", Sha256::digest(serde_json::to_vec(&output)?));
    serde_json::to_writer(std::io::stdout().lock(), &output)?;
    Ok(())
}
