//! Portable contract validation teaching tests.

use faultkeep_agent::contracts::{ContractError, ContractVersion, PayloadSchema};
use std::num::NonZeroUsize;

#[test]
fn contract_constructor_rejects_zero_major_but_fields_remain_public() {
    assert_eq!(
        ContractVersion::new(0, 1),
        Err(ContractError::InvalidVersion)
    );
    assert_eq!(
        ContractVersion::new(1, 0),
        Ok(ContractVersion { major: 1, minor: 0 })
    );
    assert_eq!(
        ContractVersion::new(u32::MAX, u32::MAX)
            .expect("nonzero")
            .minor,
        u32::MAX
    );
    assert_eq!(ContractVersion { major: 0, minor: 0 }.major, 0);
}

#[test]
fn payload_type_validation_has_inclusive_ascii_byte_limit() {
    let max_bytes = NonZeroUsize::new(1024).expect("constant");
    for name in [
        "",
        "type name",
        "type\nname",
        "é",
        "google.protobuf.Any",
        "GOOGLE.PROTOBUF.ANY",
    ] {
        assert_eq!(
            PayloadSchema::new(name, max_bytes),
            Err(ContractError::InvalidPayloadType)
        );
    }
    let boundary = "x".repeat(256);
    let schema = PayloadSchema::new(&boundary, max_bytes).expect("inclusive boundary");
    assert_eq!(schema.type_url(), boundary);
    assert_eq!(schema.max_bytes(), max_bytes);
    assert_eq!(
        PayloadSchema::new(&"x".repeat(257), max_bytes),
        Err(ContractError::InvalidPayloadType)
    );
    for name in [
        "types.example/Request",
        ".-_/:",
        "google.protobuf.Any/extra",
    ] {
        PayloadSchema::new(name, max_bytes).expect("source character grammar");
    }
}
