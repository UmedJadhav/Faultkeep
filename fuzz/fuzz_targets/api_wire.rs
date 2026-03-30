#![no_main]

use faultkeep_control::model::{Node, Project, Service};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = serde_json::from_str::<Project>(text);
        let _ = serde_json::from_str::<Service>(text);
        let _ = serde_json::from_str::<Node>(text);
    }
});
