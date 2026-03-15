//! Minimal single-threaded launcher for production workloads.

fn main() -> std::io::Result<()> {
    faultkeep_agent::production::run_launcher(std::env::args_os().skip(1))
}
