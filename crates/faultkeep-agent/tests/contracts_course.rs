//! Portable contract validation teaching tests.

use faultkeep_agent::contracts::{ContractError, ContractVersion, PayloadSchema};
use faultkeep_agent::contracts::{OperationContract, PluginContract};
use std::num::NonZeroUsize;
use std::time::Duration;

#[test]
fn routing_outcomes_map_to_distinct_external_classes_and_audit_omits_body() {
    use faultkeep_agent::contracts::{AuditRecord, CallerIdentity, ExternalOutcome, ProxyError};
    use faultkeep_agent::manifest::PluginId;
    use faultkeep_agent::routing::RouteOutcome;
    let outcomes = [
        (
            RouteOutcome::Response(b"private-body".to_vec()),
            ExternalOutcome::Success,
        ),
        (RouteOutcome::Timeout, ExternalOutcome::Timeout),
        (RouteOutcome::Cancelled, ExternalOutcome::Cancelled),
        (RouteOutcome::Disconnected, ExternalOutcome::Disconnected),
        (
            RouteOutcome::StaleGeneration,
            ExternalOutcome::StaleGeneration,
        ),
    ];
    for (route, expected) in outcomes {
        assert_eq!(ExternalOutcome::from(&route), expected);
    }
    let audit = AuditRecord {
        caller: CallerIdentity::new("example/client").expect("label"),
        plugin: PluginId::new("worker").expect("plugin"),
        operation: "run".to_owned(),
        outcome: ExternalOutcome::Timeout,
    };
    assert!(!format!("{audit:?}").contains("private-body"));
    assert_eq!(
        ProxyError::Unauthorized.to_string(),
        "request is unauthorized"
    );
    assert_eq!(
        ProxyError::DuplicateRequest.to_string(),
        "request identifier is already active"
    );
}

#[test]
fn caller_and_transport_policy_validate_lexical_and_deadline_boundaries() {
    use faultkeep_agent::contracts::{
        CallerIdentity, ProxyConfigurationError, ProxyPolicy, TransportSecurity,
    };
    for invalid in [
        "",
        "contains space",
        "line\nbreak",
        "nonascii-é",
        "bad@name",
    ] {
        assert_eq!(
            CallerIdentity::new(invalid),
            Err(ProxyConfigurationError::InvalidCallerIdentity)
        );
    }
    assert!(CallerIdentity::new(&"a".repeat(256)).is_ok());
    assert!(CallerIdentity::new(&"a".repeat(257)).is_err());
    let caller = CallerIdentity::new("spiffe://example/client").expect("lexical identity");
    assert_eq!(caller.as_str(), "spiffe://example/client");
    // The trust domain is an allowlisted label, not a DNS parser or handshake.
    assert!(TransportSecurity::remote_mutual_tls("a/b:c").is_ok());
    assert!(TransportSecurity::remote_mutual_tls(&"a".repeat(253)).is_ok());
    assert_eq!(
        TransportSecurity::remote_mutual_tls(&"a".repeat(254)),
        Err(ProxyConfigurationError::InvalidTrustDomain)
    );
    let mut policy = ProxyPolicy {
        max_body_bytes: size(1),
        max_deadline: Duration::from_nanos(1),
        max_concurrency: size(1),
        transport: TransportSecurity::LocalOnly,
    };
    assert_eq!(policy.validate(), Ok(()));
    policy.max_deadline = Duration::ZERO;
    assert_eq!(
        policy.validate(),
        Err(ProxyConfigurationError::InvalidDeadline)
    );
    policy.max_deadline = Duration::from_secs(1);
    policy.transport = TransportSecurity::MutualTls {
        trust_domain: String::new(),
    };
    assert_eq!(
        policy.validate(),
        Err(ProxyConfigurationError::InvalidTrustDomain)
    );
    policy.transport = TransportSecurity::remote_mutual_tls("example").expect("label");
    assert_eq!(policy.validate(), Ok(()));
}

fn size(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).expect("nonzero")
}

fn operation(
    name: &str,
    bytes: usize,
    deadline: Duration,
) -> Result<OperationContract, ContractError> {
    OperationContract::new(
        name,
        "types/Request",
        "types/Response",
        size(bytes),
        deadline,
        size(2),
        true,
    )
}

fn schemas() -> Vec<PayloadSchema> {
    vec![
        PayloadSchema::new("types/Request", size(100)).expect("schema"),
        PayloadSchema::new("types/Response", size(200)).expect("schema"),
    ]
}

#[test]
fn operations_bound_names_and_deadlines_without_parsing_payloads() {
    let deadline = Duration::from_secs(1);
    assert_eq!(
        operation("", 100, deadline),
        Err(ContractError::InvalidOperation)
    );
    assert_eq!(
        operation(&"x".repeat(129), 100, deadline),
        Err(ContractError::InvalidOperation)
    );
    assert_eq!(
        operation("run", 100, Duration::ZERO),
        Err(ContractError::InvalidDeadline)
    );
    let declared = operation(&"x".repeat(128), 100, deadline).expect("boundary");
    assert_eq!(declared.name().len(), 128);
    assert_eq!(declared.request_type(), "types/Request");
    assert_eq!(declared.response_type(), "types/Response");
    assert!(declared.supports_cancellation());
    assert_eq!(
        OperationContract::new(
            "run",
            "bad type",
            "types/Response",
            size(1),
            deadline,
            size(1),
            false
        ),
        Err(ContractError::InvalidPayloadType)
    );
}

#[test]
fn plugin_contract_validates_duplicates_references_and_inclusive_limits() {
    let version = ContractVersion::new(1, 2).expect("version");
    let declared = operation("run", 100, Duration::from_secs(1)).expect("operation");
    let make =
        |minimum, schemas, operations| PluginContract::new(version, minimum, schemas, operations);
    assert!(matches!(
        make(3, schemas(), vec![declared.clone()]),
        Err(ContractError::InvalidVersion)
    ));
    assert!(matches!(
        make(0, vec![], vec![declared.clone()]),
        Err(ContractError::UnregisteredPayloadType)
    ));
    let mut duplicate = schemas();
    duplicate.push(duplicate[0].clone());
    assert!(matches!(
        make(0, duplicate, vec![declared.clone()]),
        Err(ContractError::DuplicatePayloadType)
    ));
    assert!(matches!(
        make(0, vec![schemas()[0].clone()], vec![declared.clone()]),
        Err(ContractError::UnregisteredPayloadType)
    ));
    assert!(matches!(
        make(0, schemas(), vec![]),
        Err(ContractError::InvalidOperation)
    ));
    assert!(matches!(
        make(0, schemas(), vec![declared.clone(), declared.clone()]),
        Err(ContractError::DuplicateOperation)
    ));
    let excessive =
        operation("run", 101, Duration::from_secs(1)).expect("operation construction is separate");
    assert!(matches!(
        make(0, schemas(), vec![excessive]),
        Err(ContractError::PayloadLimitMismatch)
    ));
    let contract = make(1, schemas(), vec![declared]).expect("inclusive limit");
    assert!(contract.operation("run").is_some());
    assert!(contract.operation("missing").is_none());
    assert_eq!(
        contract
            .schema("types/Request")
            .expect("schema")
            .max_bytes(),
        size(100)
    );
    for (major, minor, expected) in [
        (1, 0, false),
        (1, 1, true),
        (1, 2, true),
        (1, 3, false),
        (2, 1, false),
    ] {
        assert_eq!(
            contract.is_compatible(ContractVersion { major, minor }),
            expected
        );
    }
}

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
