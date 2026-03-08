//! Incremental test coverage for the bounded metric registry and health.
//!
//! The full `telemetry_health.rs` suite replaces this file once the
//! production exporter and observability catalog land.

use faultkeep_agent::telemetry::{
    AgentHealth, Collector, CollectorOutcome, HealthStatus, Label, LabelKey, MetricName,
    MetricSample, PluginHealth, TelemetryError, TelemetryLimits, TelemetryRegistry,
    render_prometheus,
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
fn prometheus_rendering_is_grouped_and_escaped() {
    let plugin = Label::new(LabelKey::Plugin, "a\\b\"c").expect("printable label");
    let samples = [
        MetricSample::new(MetricName::IpcStaleTotal, Vec::new(), 4, 3).expect("sample"),
        MetricSample::new(MetricName::IpcConnections, vec![plugin], 2, 3).expect("sample"),
    ];
    assert_eq!(
        render_prometheus(&samples),
        "faultkeep_ipc_connections{plugin=\"a\\\\b\\\"c\"} 2\nfaultkeep_ipc_stale_total 4\n"
    );
}
