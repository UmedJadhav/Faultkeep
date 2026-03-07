//! Resource-isolation contract tests.

use std::{
    collections::BTreeSet,
    num::NonZeroU64,
    sync::{Arc, Mutex},
};

use faultkeep_agent::resources::{
    FrozenProcess, IsolationError, MemoryEvents, ResourceIsolator, ResourceLimits, ResourceOutcome,
    ScopeName, ScopeProperty, SystemManagerTransport, SystemdResourceIsolator,
    TransientScopeRequest, parse_unified_cgroup,
};

#[derive(Clone, Debug, Default)]
struct Recorder(Arc<Mutex<Vec<String>>>);

impl Recorder {
    fn push(&self, event: impl Into<String>) {
        self.0.lock().expect("event lock").push(event.into());
    }

    fn events(&self) -> Vec<String> {
        self.0.lock().expect("event lock").clone()
    }
}

#[derive(Clone, Debug)]
struct MockProcess(Recorder);

impl FrozenProcess for MockProcess {
    fn diagnostic_pid(&self) -> u32 {
        41
    }

    fn freeze(&self) -> Result<(), IsolationError> {
        self.0.push("freeze:41");
        Ok(())
    }

    fn thaw(&self) -> Result<(), IsolationError> {
        self.0.push("thaw:41");
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct FailingThawProcess(Recorder);

impl FrozenProcess for FailingThawProcess {
    fn diagnostic_pid(&self) -> u32 {
        41
    }

    fn freeze(&self) -> Result<(), IsolationError> {
        self.0.push("freeze:41");
        Ok(())
    }

    fn thaw(&self) -> Result<(), IsolationError> {
        self.0.push("thaw:41");
        Err(IsolationError::ProcessControl)
    }
}

#[derive(Clone, Debug)]
struct MockManager {
    events: Recorder,
    scopes: Vec<ScopeName>,
}

#[derive(Clone, Debug)]
struct RejectingManager(Recorder);

impl SystemManagerTransport for RejectingManager {
    fn start_transient_scope(&self, request: &TransientScopeRequest) -> Result<(), IsolationError> {
        self.0.push(format!("reject:{}", request.name.as_str()));
        Err(IsolationError::ServiceManager)
    }

    fn stop_unit(&self, name: &ScopeName) -> Result<(), IsolationError> {
        self.0.push(format!("stop:{}", name.as_str()));
        Err(IsolationError::ServiceManager)
    }

    fn list_plugin_scopes(&self) -> Result<Vec<ScopeName>, IsolationError> {
        Ok(vec![scope("stale-a"), scope("stale-b")])
    }
}

impl SystemManagerTransport for MockManager {
    fn start_transient_scope(&self, request: &TransientScopeRequest) -> Result<(), IsolationError> {
        self.events.push(format!("start:{}", request.name.as_str()));
        assert!(matches!(request.properties[0], ScopeProperty::MemoryMax(_)));
        assert!(matches!(request.properties[1], ScopeProperty::TasksMax(_)));
        assert!(matches!(request.properties[2], ScopeProperty::CpuWeight(_)));
        assert!(
            request
                .properties
                .iter()
                .any(|property| { matches!(property, ScopeProperty::Pids(pids) if pids == &[41]) })
        );
        Ok(())
    }

    fn stop_unit(&self, name: &ScopeName) -> Result<(), IsolationError> {
        self.events.push(format!("stop:{}", name.as_str()));
        Ok(())
    }

    fn list_plugin_scopes(&self) -> Result<Vec<ScopeName>, IsolationError> {
        Ok(self.scopes.clone())
    }
}

fn limits() -> ResourceLimits {
    ResourceLimits::new(
        NonZeroU64::new(64 * 1024 * 1024).expect("memory limit"),
        NonZeroU64::new(32).expect("task limit"),
        100,
        NonZeroU64::new(250_000),
    )
    .expect("valid limits")
}

fn scope(suffix: &str) -> ScopeName {
    ScopeName::parse(format!("faultkeep-plugin-{suffix}.scope")).expect("valid scope")
}

#[test]
fn production_order_is_freeze_place_then_thaw() {
    let events = Recorder::default();
    let isolator = SystemdResourceIsolator::new(MockManager {
        events: events.clone(),
        scopes: Vec::new(),
    });
    let process = MockProcess(events.clone());

    let lease = isolator
        .isolate(scope("alpha"), &process, limits())
        .expect("isolation succeeds");
    assert_eq!(lease.pid, 41);
    assert_eq!(
        events.events(),
        ["freeze:41", "start:faultkeep-plugin-alpha.scope", "thaw:41"]
    );
}

#[test]
fn restart_reconciliation_removes_only_stale_scopes() {
    let events = Recorder::default();
    let active = scope("active");
    let stale = scope("stale");
    let isolator = SystemdResourceIsolator::new(MockManager {
        events: events.clone(),
        scopes: vec![active.clone(), stale.clone()],
    });
    let removed = isolator
        .reconcile_stale(&BTreeSet::from([active]))
        .expect("reconciliation succeeds");
    assert_eq!(removed, vec![stale]);
    assert_eq!(events.events(), ["stop:faultkeep-plugin-stale.scope"]);
}

#[test]
fn placement_rejection_still_thaws_owned_process() {
    let events = Recorder::default();
    let isolator = SystemdResourceIsolator::new(RejectingManager(events.clone()));
    let process = MockProcess(events.clone());
    assert_eq!(
        isolator.isolate(scope("rejected"), &process, limits()),
        Err(IsolationError::ServiceManager)
    );
    assert_eq!(
        events.events(),
        [
            "freeze:41",
            "reject:faultkeep-plugin-rejected.scope",
            "thaw:41"
        ]
    );
}

#[test]
fn thaw_failure_cleans_the_new_scope() {
    let events = Recorder::default();
    let isolator = SystemdResourceIsolator::new(MockManager {
        events: events.clone(),
        scopes: Vec::new(),
    });
    let process = FailingThawProcess(events.clone());
    assert_eq!(
        isolator.isolate(scope("thaw-failure"), &process, limits()),
        Err(IsolationError::ProcessControl)
    );
    assert_eq!(
        events.events(),
        [
            "freeze:41",
            "start:faultkeep-plugin-thaw-failure.scope",
            "thaw:41",
            "stop:faultkeep-plugin-thaw-failure.scope"
        ]
    );
}

#[test]
fn stale_cleanup_failure_is_reported_and_stops_iteration() {
    let events = Recorder::default();
    let isolator = SystemdResourceIsolator::new(RejectingManager(events.clone()));
    assert_eq!(
        isolator.reconcile_stale(&BTreeSet::new()),
        Err(IsolationError::ServiceManager)
    );
    assert_eq!(events.events(), ["stop:faultkeep-plugin-stale-a.scope"]);
}

#[test]
fn parsers_classify_oom_and_unified_membership() {
    let before = MemoryEvents::parse("low 0\noom 1\noom_kill 2\n").expect("baseline events");
    let after = MemoryEvents::parse("low 4\noom 2\noom_kill 3\n").expect("final events");
    assert_eq!(after.classify_since(before), ResourceOutcome::OutOfMemory);
    assert_eq!(
        parse_unified_cgroup("0::/workload.slice/faultkeep-plugin-alpha.scope\n"),
        Ok("/workload.slice/faultkeep-plugin-alpha.scope")
    );
}

#[test]
fn invalid_limits_and_accounting_are_rejected() {
    let memory = NonZeroU64::new(1).expect("non-zero");
    let tasks = NonZeroU64::new(1).expect("non-zero");
    assert_eq!(
        ResourceLimits::new(memory, tasks, 0, None),
        Err(IsolationError::InvalidLimits)
    );
    assert_eq!(
        MemoryEvents::parse("oom_kill 1\noom_kill 2\n"),
        Err(IsolationError::InvalidAccounting)
    );
    assert_eq!(
        parse_unified_cgroup("0::/safe/../escape\n"),
        Err(IsolationError::InvalidAccounting)
    );
}
