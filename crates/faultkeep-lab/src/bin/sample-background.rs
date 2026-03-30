//! Background lifecycle sample workload.
fn main() {
    if let Err(error) = faultkeep_lab::services::run_passive(std::env::args().skip(1), "background")
    {
        eprintln!("sample-background: {error}");
        std::process::exit(1);
    }
}
