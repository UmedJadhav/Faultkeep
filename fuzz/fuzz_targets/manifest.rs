#![no_main]

use faultkeep_agent::manifest::{parse_json, parse_toml};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_json(text);
        let _ = parse_toml(text);
    }
});
