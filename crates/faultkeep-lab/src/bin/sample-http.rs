//! Mutual-TLS sample HTTP workload.
use faultkeep_lab::{
    services::SampleHttp,
    transport::{self, TlsServiceOptions},
};
fn main() {
    if let Err(error) = execute() {
        eprintln!("sample-http: {error}");
        std::process::exit(1);
    }
}
fn execute() -> Result<(), Box<dyn std::error::Error>> {
    let options = TlsServiceOptions::parse(std::env::args().skip(1))?;
    transport::run(options, SampleHttp)?;
    Ok(())
}
