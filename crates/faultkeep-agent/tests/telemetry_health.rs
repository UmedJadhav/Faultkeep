//! Bounded telemetry overload and health-semantics coverage.

use faultkeep_agent::telemetry::{
    AgentHealth, Collector, CollectorOutcome, HealthStatus, Label, LabelKey, MetricName,
    MetricSample, ObservabilityCatalog, PluginHealth, PluginObservation, PluginState,
    ProductionObservation, ProductionTelemetry, TelemetryError, TelemetryLimits, TelemetryRegistry,
};
use std::{
    num::NonZeroUsize,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

struct Immediate;

impl Collector for Immediate {
    fn collect(&self, _deadline: Instant, _remaining: usize) -> Result<Vec<MetricSample>, String> {
        Ok(vec![
            MetricSample::new(MetricName::IpcConnections, Vec::new(), 2, 3)
                .expect("bounded sample"),
        ])
    }
}

struct Slow;

impl Collector for Slow {
    fn collect(&self, _deadline: Instant, _remaining: usize) -> Result<Vec<MetricSample>, String> {
        thread::sleep(Duration::from_millis(80));
        Ok(Vec::new())
    }
}

fn limits(concurrency: usize, deadline_ms: u64) -> TelemetryLimits {
    TelemetryLimits {
        maximum_collectors: NonZeroUsize::new(8).expect("non-zero"),
        maximum_concurrency: NonZeroUsize::new(concurrency).expect("non-zero"),
        maximum_samples: NonZeroUsize::new(8).expect("non-zero"),
        maximum_labels_per_sample: 3,
        deadline: Duration::from_millis(deadline_ms),
    }
}

#[test]
fn stable_names_and_bounded_labels_exclude_unbounded_keys() {
    assert_eq!(
        MetricName::IpcPendingRequests.as_str(),
        "faultkeep_ipc_pending_requests"
    );
    let plugin = Label::new(LabelKey::Plugin, "worker-a").expect("valid label");
    assert_eq!(plugin.value(), "worker-a");
    assert_eq!(
        Label::new(LabelKey::Plugin, "worker\nforged"),
        Err(TelemetryError::InvalidLabel)
    );
    assert_eq!(
        Label::new(LabelKey::Plugin, "x".repeat(64).as_str()),
        Err(TelemetryError::InvalidLabel)
    );
    assert_eq!(
        MetricSample::new(
            MetricName::PluginLifecycleState,
            vec![plugin.clone(), plugin],
            1,
            3,
        ),
        Err(TelemetryError::DuplicateLabel)
    );
}

#[test]
fn deadline_and_global_concurrency_bound_overload() {
    let mut registry = TelemetryRegistry::new(limits(2, 20)).expect("valid registry");
    registry.register(Arc::new(Slow)).expect("collector one");
    registry.register(Arc::new(Slow)).expect("collector two");
    registry
        .register(Arc::new(Immediate))
        .expect("collector three");

    let started = Instant::now();
    let scrape = registry.scrape();
    assert!(started.elapsed() < Duration::from_millis(60));
    assert_eq!(
        scrape.outcomes,
        vec![
            CollectorOutcome::TimedOut,
            CollectorOutcome::TimedOut,
            CollectorOutcome::Overloaded,
        ]
    );
    assert!(scrape.samples.is_empty());

    let second = registry.scrape();
    assert!(
        second
            .outcomes
            .iter()
            .all(|outcome| *outcome == CollectorOutcome::Overloaded)
    );
    assert!(registry.in_flight() <= 2);
}

#[test]
fn health_separates_liveness_readiness_and_degraded_service() {
    let now = Instant::now();
    let base = AgentHealth {
        last_progress: now,
        initial_reconciliation_complete: true,
        ipc_listener_usable: true,
        unhealthy_plugins: 0,
    };
    assert_eq!(
        base.status(now, Duration::from_secs(1)),
        HealthStatus::Ready
    );
    assert_eq!(
        AgentHealth {
            unhealthy_plugins: 1,
            ..base
        }
        .status(now, Duration::from_secs(1)),
        HealthStatus::Degraded
    );
    assert_eq!(
        AgentHealth {
            ipc_listener_usable: false,
            ..base
        }
        .status(now, Duration::from_secs(1)),
        HealthStatus::NotReady
    );
    assert_eq!(
        base.status(now + Duration::from_secs(2), Duration::from_secs(1)),
        HealthStatus::NotLive
    );

    assert!(
        PluginHealth {
            desired_generation: 7,
            authenticated_generation: Some(7),
            checks_pass: true,
        }
        .is_healthy()
    );
    assert!(
        !PluginHealth {
            desired_generation: 7,
            authenticated_generation: Some(6),
            checks_pass: true,
        }
        .is_healthy()
    );
}

#[test]
fn default_dashboards_and_alerts_reference_stable_bounded_queries() {
    let catalog = ObservabilityCatalog::defaults().expect("valid built-in catalog");
    let referenced = catalog
        .panels
        .iter()
        .map(|panel| panel.metric)
        .chain(catalog.alerts.iter().map(|alert| alert.metric))
        .collect::<Vec<_>>();
    for required in [
        MetricName::RuntimeRunnable,
        MetricName::IpcTimeoutTotal,
        MetricName::IpcStaleTotal,
        MetricName::SyncRollbackTotal,
        MetricName::AgentReconciliationErrorsTotal,
        MetricName::AgentHealthStatus,
    ] {
        assert!(referenced.contains(&required), "missing {required:?}");
        assert!(required.as_str().starts_with("faultkeep_"));
    }
    assert!(
        catalog
            .panels
            .iter()
            .all(|panel| panel.window <= Duration::from_secs(86_400))
    );
    assert!(
        catalog
            .alerts
            .iter()
            .all(|alert| !alert.window.is_zero() && alert.window <= Duration::from_secs(86_400))
    );
}

#[test]
fn production_export_is_bounded_redacted_and_covers_every_subsystem() {
    let telemetry =
        ProductionTelemetry::new(2, Duration::from_secs(1)).expect("valid production telemetry");
    telemetry.set_listener_usable(true);
    telemetry
        .record_reconciliation(
            ProductionObservation {
                runtime_runnable: 2,
                runtime_mailbox_depth: 1,
                runtime_poll_latency_micros: 345,
                driver_in_flight: 1,
                ipc_connections: 1,
                ipc_pending_requests: 1,
                desired_plugins: vec![PluginObservation {
                    plugin: "worker-a".to_owned(),
                    desired_generation: 7,
                    current_generation: Some(7),
                    state: PluginState::Ready,
                    healthy: true,
                }],
            },
            Duration::from_millis(12),
        )
        .expect("bounded observation");
    let output = telemetry.render_prometheus().expect("bounded scrape");

    for required in [
        "faultkeep_runtime_runnable 2",
        "faultkeep_runtime_poll_latency_microseconds 345",
        "faultkeep_driver_in_flight{driver=\"completion\"} 1",
        "faultkeep_plugin_lifecycle_state{plugin=\"worker-a\",state=\"ready\"} 1",
        "faultkeep_ipc_connections 1",
        "faultkeep_sync_attempts_total 0",
        "faultkeep_agent_reconciliation_duration_milliseconds 12",
        "faultkeep_agent_health_status{state=\"ready\"} 1",
    ] {
        assert!(output.contains(required), "missing metric: {required}");
    }
    assert!(!output.contains("request_id"));
    assert!(!output.contains("secret"));
    assert!(output.lines().count() <= 40);

    let excessive = ProductionObservation {
        desired_plugins: vec![
            PluginObservation {
                plugin: "worker-a".to_owned(),
                desired_generation: 1,
                current_generation: None,
                state: PluginState::Starting,
                healthy: false,
            },
            PluginObservation {
                plugin: "worker-b".to_owned(),
                desired_generation: 1,
                current_generation: None,
                state: PluginState::Starting,
                healthy: false,
            },
            PluginObservation {
                plugin: "worker-c".to_owned(),
                desired_generation: 1,
                current_generation: None,
                state: PluginState::Starting,
                healthy: false,
            },
        ],
        ..ProductionObservation::default()
    };
    assert_eq!(
        telemetry.record_reconciliation(excessive, Duration::from_millis(1)),
        Err(TelemetryError::InvalidProductionState)
    );
}

#[test]
fn production_health_fails_closed_and_recovers_from_subsystem_state() {
    let telemetry =
        ProductionTelemetry::new(1, Duration::from_millis(20)).expect("valid production telemetry");
    assert_eq!(telemetry.health(Instant::now()), HealthStatus::NotReady);

    telemetry.set_listener_usable(true);
    telemetry
        .record_reconciliation(ProductionObservation::default(), Duration::from_millis(1))
        .expect("initial reconciliation");
    assert_eq!(telemetry.health(Instant::now()), HealthStatus::Ready);

    telemetry.set_listener_usable(false);
    assert_eq!(telemetry.health(Instant::now()), HealthStatus::NotReady);
    telemetry.set_listener_usable(true);
    telemetry
        .record_reconciliation(
            ProductionObservation {
                desired_plugins: vec![PluginObservation {
                    plugin: "worker-a".to_owned(),
                    desired_generation: 2,
                    current_generation: None,
                    state: PluginState::Failed,
                    healthy: false,
                }],
                ..ProductionObservation::default()
            },
            Duration::from_millis(1),
        )
        .expect("degraded reconciliation");
    assert_eq!(telemetry.health(Instant::now()), HealthStatus::Degraded);

    thread::sleep(Duration::from_millis(30));
    assert_eq!(telemetry.health(Instant::now()), HealthStatus::NotLive);
    telemetry
        .record_reconciliation(ProductionObservation::default(), Duration::from_millis(1))
        .expect("recovered reconciliation");
    assert_eq!(telemetry.health(Instant::now()), HealthStatus::Ready);
}
