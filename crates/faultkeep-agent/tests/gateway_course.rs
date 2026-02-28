//! Portable authorization and gateway lifecycle teaching tests.

use faultkeep_agent::admission::Generation;
use faultkeep_agent::contracts::*;
use faultkeep_agent::manifest::PluginId;
use faultkeep_agent::routing::RequestId;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

struct Permit(bool);
impl Authorizer for Permit {
    fn authorize(&self, _: &CallerIdentity, _: &PluginId, _: &str) -> bool {
        self.0
    }
}

fn size(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).expect("nonzero")
}
fn plugin() -> PluginId {
    PluginId::new("worker").expect("plugin")
}
fn request(n: u64) -> ProxyRequest {
    ProxyRequest {
        request_id: RequestId::new(n).expect("id"),
        caller: CallerIdentity::new("example/client").expect("caller"),
        plugin: plugin(),
        generation: Generation::new(7).expect("generation"),
        operation: "run".to_owned(),
        payload_type: "types/Request".to_owned(),
        body: vec![0; 4],
        contract_version: ContractVersion::new(1, 1).expect("version"),
        deadline: Duration::from_secs(1),
    }
}
fn gateway(allow: bool) -> ProxyGateway<Permit> {
    let mut gateway = ProxyGateway::new(
        ProxyPolicy {
            max_body_bytes: size(8),
            max_deadline: Duration::from_secs(2),
            max_concurrency: size(2),
            transport: TransportSecurity::LocalOnly,
        },
        Permit(allow),
    )
    .expect("policy");
    gateway.install(
        plugin(),
        PluginContract::new(
            ContractVersion::new(1, 1).expect("version"),
            0,
            [PayloadSchema::new("types/Request", size(8)).expect("schema")],
            [OperationContract::new(
                "run",
                "types/Request",
                "types/Request",
                size(4),
                Duration::from_secs(1),
                size(1),
                false,
            )
            .expect("operation")],
        )
        .expect("contract"),
    );
    gateway
}

#[test]
fn denied_request_hides_every_later_validation_failure() {
    let now = Instant::now();
    let mut denied = request(1);
    denied.plugin = PluginId::new("unknown").expect("plugin");
    denied.operation = "unsupported".to_owned();
    denied.body = vec![0; 9];
    denied.deadline = Duration::ZERO;
    let mut gateway = gateway(false);
    assert!(matches!(
        gateway.admit(now, denied),
        ProxyDecision::Rejected {
            error: ProxyError::Unauthorized,
            audit: AuditRecord {
                outcome: ExternalOutcome::Unauthorized,
                ..
            }
        }
    ));
    assert_eq!(gateway.active_len(), 0);
}

#[test]
fn admission_fixes_deadline_and_terminal_cleanup_releases_capacity_once() {
    let now = Instant::now();
    let mut gateway = gateway(true);
    let ProxyDecision::Accepted(first) = gateway.admit(now, request(1)) else {
        panic!("valid request");
    };
    assert_eq!(first.route.deadline, now + Duration::from_secs(1));
    assert!(matches!(
        gateway.admit(now, request(1)),
        ProxyDecision::Rejected {
            error: ProxyError::DuplicateRequest,
            ..
        }
    ));
    assert!(matches!(
        gateway.admit(now, request(2)),
        ProxyDecision::Rejected {
            error: ProxyError::Overloaded,
            ..
        }
    ));
    let (directive, audit) = gateway.cancel(first.route.request_id).expect("cancel");
    assert!(!directive.notify_plugin);
    assert_eq!(directive.generation, first.route.generation);
    assert_eq!(audit.outcome, ExternalOutcome::Cancelled);
    assert_eq!(gateway.active_len(), 0);
    assert_eq!(
        gateway.complete(first.route.request_id, ExternalOutcome::Success),
        Err(ProxyError::UnknownRequest)
    );
    assert!(matches!(
        gateway.admit(now, request(2)),
        ProxyDecision::Accepted(_)
    ));
    let id = RequestId::new(2).expect("id");
    assert_eq!(
        gateway
            .complete(id, ExternalOutcome::Timeout)
            .expect("complete")
            .outcome,
        ExternalOutcome::Timeout
    );
    assert_eq!(gateway.active_len(), 0);
    assert_eq!(gateway.transport_security(), &TransportSecurity::LocalOnly);
}
