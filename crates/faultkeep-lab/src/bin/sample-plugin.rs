//! Plugin lifecycle sample workload.
fn main() {
    if let Err(error) = faultkeep_lab::services::run_passive(std::env::args().skip(1), "plugin") {
        eprintln!("sample-plugin: {error}");
        std::process::exit(1);
    }
}
