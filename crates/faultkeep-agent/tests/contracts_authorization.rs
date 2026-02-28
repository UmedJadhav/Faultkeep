//! Contract validation and authorization-first proxy tests.

use faultkeep_agent::admission::Generation;
use faultkeep_agent::contracts::{
    Authorizer, CallerIdentity, ContractError, ContractVersion, ExternalOutcome, OperationContract,
    PayloadSchema, PluginContract, ProxyDecision, ProxyError, ProxyGateway, ProxyPolicy,
    ProxyRequest, TransportSecurity,
};
use faultkeep_agent::manifest::PluginId;
use faultkeep_agent::routing::RequestId;
use std::cell::Cell;
use std::num::NonZeroUsize;
use std::rc::Rc;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct TestAuthorizer {
    allow: bool,
    calls: Rc<Cell<usize>>,
}

impl Authorizer for TestAuthorizer {
    fn authorize(&self, _caller: &CallerIdentity, _plugin: &PluginId, _operation: &str) -> bool {
        self.calls.set(self.calls.get() + 1);
        self.allow
    }
}

fn nonzero(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).expect("test value must be non-zero")
}

fn plugin() -> PluginId {
    PluginId::new("worker-a").expect("test plugin identifier must be valid")
}

fn version(minor: u32) -> ContractVersion {
    ContractVersion::new(1, minor).expect("test version must be valid")
}

fn contract(max_concurrency: usize, cancellation: bool) -> PluginContract {
    let request = PayloadSchema::new("types.example/RunRequest", nonzero(64))
        .expect("request schema must be valid");
    let response = PayloadSchema::new("types.example/RunResponse", nonzero(128))
        .expect("response schema must be valid");
    let operation = OperationContract::new(
        "run",
        request.type_url(),
        response.type_url(),
        nonzero(32),
        Duration::from_secs(5),
        nonzero(max_concurrency),
        cancellation,
    )
    .expect("operation must be valid");
    PluginContract::new(version(2), 1, [request, response], [operation])
        .expect("contract must be valid")
}

fn policy(max_concurrency: usize) -> ProxyPolicy {
    ProxyPolicy {
        max_body_bytes: nonzero(128),
        max_deadline: Duration::from_secs(10),
        max_concurrency: nonzero(max_concurrency),
        transport: TransportSecurity::LocalOnly,
    }
}

fn request(id: u64) -> ProxyRequest {
    ProxyRequest {
        request_id: RequestId::new(id).expect("test identifier must be non-zero"),
        caller: CallerIdentity::new("spiffe://example/client-a")
            .expect("test caller must be valid"),
        plugin: plugin(),
        generation: Generation::new(7).expect("test generation must be non-zero"),
        operation: "run".to_owned(),
        payload_type: "types.example/RunRequest".to_owned(),
        body: b"private-body".to_vec(),
        contract_version: version(1),
        deadline: Duration::from_secs(3),
    }
}

fn gateway(allow: bool, max_concurrency: usize) -> (ProxyGateway<TestAuthorizer>, Rc<Cell<usize>>) {
    let calls = Rc::new(Cell::new(0));
    let mut gateway = ProxyGateway::new(
        policy(max_concurrency),
        TestAuthorizer {
            allow,
            calls: Rc::clone(&calls),
        },
    )
    .expect("test policy must be valid");
    gateway.install(plugin(), contract(max_concurrency, true));
    (gateway, calls)
}

#[test]
fn opaque_or_unregistered_payloads_cannot_enter_a_contract() {
    assert_eq!(
        PayloadSchema::new("google.protobuf.Any", nonzero(64)),
        Err(ContractError::InvalidPayloadType)
    );

    let request =
        PayloadSchema::new("types.example/RunRequest", nonzero(64)).expect("schema must be valid");
    let operation = OperationContract::new(
        "run",
        request.type_url(),
        "types.example/MissingResponse",
        nonzero(32),
        Duration::from_secs(1),
        nonzero(1),
        false,
    )
    .expect("operation syntax must be valid");
    assert!(matches!(
        PluginContract::new(version(1), 0, [request], [operation]),
        Err(ContractError::UnregisteredPayloadType)
    ));
}

#[test]
fn compatibility_window_is_explicit() {
    let contract = contract(1, false);
    assert!(contract.is_compatible(version(1)));
    assert!(contract.is_compatible(version(2)));
    assert!(!contract.is_compatible(version(0)));
    assert!(!contract.is_compatible(version(3)));
    assert!(!contract.is_compatible(ContractVersion::new(2, 1).expect("version must be valid")));
}

#[test]
fn authorization_happens_before_contract_disclosure_or_routing() {
    let calls = Rc::new(Cell::new(0));
    let mut gateway = ProxyGateway::new(
        policy(1),
        TestAuthorizer {
            allow: false,
            calls: Rc::clone(&calls),
        },
    )
    .expect("test policy must be valid");
    let mut unknown = request(1);
    unknown.plugin = PluginId::new("not-installed").expect("identifier must be valid");
    unknown.operation = "secret-operation".to_owned();

    let ProxyDecision::Rejected { error, audit } = gateway.admit(Instant::now(), unknown) else {
        panic!("unauthorized request must be rejected");
    };
    assert_eq!(error, ProxyError::Unauthorized);
    assert_eq!(audit.outcome, ExternalOutcome::Unauthorized);
    assert_eq!(calls.get(), 1);
    assert_eq!(gateway.active_len(), 0);
}

#[test]
fn unsupported_operation_and_payload_type_are_distinct() {
    let (mut gateway, _) = gateway(true, 2);
    let mut unsupported = request(1);
    unsupported.operation = "delete-everything".to_owned();
    assert!(matches!(
        gateway.admit(Instant::now(), unsupported),
        ProxyDecision::Rejected {
            error: ProxyError::UnsupportedOperation,
            ..
        }
    ));

    let mut wrong_type = request(2);
    wrong_type.payload_type = "types.example/RunResponse".to_owned();
    assert!(matches!(
        gateway.admit(Instant::now(), wrong_type),
        ProxyDecision::Rejected {
            error: ProxyError::UnregisteredPayloadType,
            ..
        }
    ));
}

#[test]
fn body_deadline_and_concurrency_limits_apply_before_routing() {
    let (mut gateway, _) = gateway(true, 1);
    let mut too_large = request(1);
    too_large.body = vec![0; 33];
    assert!(matches!(
        gateway.admit(Instant::now(), too_large),
        ProxyDecision::Rejected {
            error: ProxyError::BodyTooLarge,
            ..
        }
    ));

    let mut too_slow = request(2);
    too_slow.deadline = Duration::from_secs(6);
    assert!(matches!(
        gateway.admit(Instant::now(), too_slow),
        ProxyDecision::Rejected {
            error: ProxyError::InvalidDeadline,
            ..
        }
    ));

    assert!(matches!(
        gateway.admit(Instant::now(), request(3)),
        ProxyDecision::Accepted(_)
    ));
    assert!(matches!(
        gateway.admit(Instant::now(), request(4)),
        ProxyDecision::Rejected {
            error: ProxyError::Overloaded,
            ..
        }
    ));
    assert_eq!(gateway.active_len(), 1);
}

#[test]
fn admitted_deadline_is_fixed_and_cancellation_propagates_by_contract() {
    let now = Instant::now();
    let (mut gateway, _) = gateway(true, 2);
    let ProxyDecision::Accepted(admission) = gateway.admit(now, request(1)) else {
        panic!("valid request must be admitted");
    };
    assert_eq!(admission.route.deadline, now + Duration::from_secs(3));

    let (directive, audit) = gateway
        .cancel(RequestId::new(1).expect("constant is non-zero"))
        .expect("active request must cancel");
    assert!(directive.notify_plugin);
    assert_eq!(directive.generation, Generation::new(7).expect("non-zero"));
    assert_eq!(audit.outcome, ExternalOutcome::Cancelled);
    assert_eq!(gateway.active_len(), 0);
    assert_eq!(
        gateway.cancel(RequestId::new(1).expect("constant is non-zero")),
        Err(ProxyError::UnknownRequest)
    );
}

#[test]
fn audit_records_identify_route_and_outcome_without_body_or_secret_fields() {
    let (mut gateway, _) = gateway(true, 1);
    assert!(matches!(
        gateway.admit(Instant::now(), request(1)),
        ProxyDecision::Accepted(_)
    ));
    let audit = gateway
        .complete(
            RequestId::new(1).expect("constant is non-zero"),
            ExternalOutcome::Timeout,
        )
        .expect("active request must complete");
    assert_eq!(audit.caller.as_str(), "spiffe://example/client-a");
    assert_eq!(audit.plugin, plugin());
    assert_eq!(audit.operation, "run");
    assert_eq!(audit.outcome, ExternalOutcome::Timeout);
    assert!(!format!("{audit:?}").contains("private-body"));
}

#[test]
fn remote_exposure_can_only_be_constructed_as_mutual_tls() {
    let transport =
        TransportSecurity::remote_mutual_tls("prod.example").expect("trust domain must be valid");
    assert!(matches!(
        transport,
        TransportSecurity::MutualTls { ref trust_domain } if trust_domain == "prod.example"
    ));
    assert!(TransportSecurity::remote_mutual_tls("contains whitespace").is_err());
    let direct_invalid = ProxyPolicy {
        transport: TransportSecurity::MutualTls {
            trust_domain: String::new(),
        },
        ..policy(1)
    };
    assert!(direct_invalid.validate().is_err());
}

#[test]
fn external_terminal_outcomes_remain_distinguishable() {
    let outcomes = [
        ExternalOutcome::Unauthorized,
        ExternalOutcome::Overloaded,
        ExternalOutcome::StaleGeneration,
        ExternalOutcome::Timeout,
        ExternalOutcome::Disconnected,
    ];
    for (index, outcome) in outcomes.iter().enumerate() {
        assert!(!outcomes[..index].contains(outcome));
    }
    assert_eq!(
        ExternalOutcome::from(&faultkeep_agent::routing::RouteOutcome::StaleGeneration),
        ExternalOutcome::StaleGeneration
    );
    assert_eq!(
        ExternalOutcome::from(&faultkeep_agent::routing::RouteOutcome::Timeout),
        ExternalOutcome::Timeout
    );
    assert_eq!(
        ExternalOutcome::from(&faultkeep_agent::routing::RouteOutcome::Disconnected),
        ExternalOutcome::Disconnected
    );
}
