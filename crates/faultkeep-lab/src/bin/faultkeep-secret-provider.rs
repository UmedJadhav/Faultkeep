//! Scoped secret-provider process for the real lab.
use faultkeep_lab::{
    services::{ProviderOptions, SecretProvider},
    transport,
};
fn main() {
    if let Err(error) = execute() {
        eprintln!("faultkeep-secret-provider: {error}");
        std::process::exit(1);
    }
}
fn execute() -> Result<(), Box<dyn std::error::Error>> {
    let options = ProviderOptions::parse(std::env::args().skip(1))?;
    transport::run(options.tls, SecretProvider::new(options.root)?)?;
    Ok(())
}
