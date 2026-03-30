#![no_main]

use faultkeep_agent::protocol::{Envelope, ProtocolCompatibility, ProtocolLimits};
use libfuzzer_sys::fuzz_target;
use prost::Message;

fuzz_target!(|data: &[u8]| {
    if let Ok(envelope) = Envelope::decode(data) {
        let _ = envelope.validate(ProtocolCompatibility::default(), ProtocolLimits::default());
    }
});
