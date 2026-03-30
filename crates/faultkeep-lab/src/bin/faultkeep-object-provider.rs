//! Immutable object-provider process for the real lab.
use faultkeep_lab::{
    services::{ObjectProvider, ProviderOptions},
    transport,
};
fn main() {
    if let Err(error) = execute() {
        eprintln!("faultkeep-object-provider: {error}");
        std::process::exit(1);
    }
}
fn execute() -> Result<(), Box<dyn std::error::Error>> {
    let options = ProviderOptions::parse(std::env::args().skip(1))?;
    transport::run(options.tls, ObjectProvider::new(options.root)?)?;
    Ok(())
}
