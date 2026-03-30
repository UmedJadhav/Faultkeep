//! Structured observability-sink process for the real lab.
use faultkeep_lab::{
    services::{ObservabilitySink, ProviderOptions},
    transport,
};
fn main() {
    if let Err(error) = execute() {
        eprintln!("faultkeep-observability-sink: {error}");
        std::process::exit(1);
    }
}
fn execute() -> Result<(), Box<dyn std::error::Error>> {
    let options = ProviderOptions::parse(std::env::args().skip(1))?;
    transport::run(options.tls, ObservabilitySink::new(options.root)?)?;
    Ok(())
}
