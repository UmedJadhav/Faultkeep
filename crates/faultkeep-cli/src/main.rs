//! Command-line entry point for local validation and authenticated control requests.

use faultkeep_cli::transport::{execute_invocation, parse_invocation};

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match parse_invocation(&arguments).and_then(execute_invocation) {
        Ok(output) => println!("{output}"),
        Err(error) => {
            eprintln!("faultkeepctl: {error}");
            std::process::exit(2);
        }
    }
}
