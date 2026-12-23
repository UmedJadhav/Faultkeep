//! Contract probe using the actual production exporter implementation.
//! Controlled observations, not a running agent or real fleet fixture.
#[path = "../crates/faultkeep-agent/src/telemetry.rs"]
mod telemetry;

use std::time::{Duration, Instant};
use telemetry::{
    Collector, PluginObservation, PluginState, ProductionObservation, ProductionTelemetry,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let exporter = ProductionTelemetry::new(2, Duration::from_secs(15))?;
    exporter.set_listener_usable(true);
    exporter.record_reconciliation(
        ProductionObservation {
            runtime_runnable: 2,
            desired_plugins: vec![PluginObservation {
                plugin: "worker-a".to_owned(),
                desired_generation: 7,
                current_generation: None,
                state: PluginState::Starting,
                healthy: false,
            }],
            ..ProductionObservation::default()
        },
        Duration::from_millis(12),
    )?;
    if std::env::args().nth(1).as_deref() == Some("partial") {
        let samples = exporter.collect(Instant::now() + Duration::from_secs(1), 28)?;
        print!("{}", telemetry::render_prometheus(&samples));
    } else {
        print!("{}", exporter.render_prometheus()?);
    }
    Ok(())
}
