//! Temporary default-policy checks before Linux runtime startup.
#![cfg(target_os = "linux")]

use faultkeep_runtime_kernel::completion_backend::BackendChoice;
use faultkeep_runtime_kernel::placement::PlacementPolicy;
use faultkeep_runtime_kernel::runtime::{FairnessBudgets, RuntimeConfig, RuntimeExecution};
use faultkeep_runtime_kernel::work_stealing::{InjectionPriority, LocalOrder};

#[test]
fn defaults_size_independent_sources_and_select_observable_policies() {
    let config = RuntimeConfig::default();
    let RuntimeExecution::Production(production) = config.execution else {
        panic!("production scheduler is the default");
    };
    assert!(production.scheduler.workers > 0);
    assert_eq!(production.scheduler.maximum_backlog, 1_024);
    assert_eq!(production.scheduler.local_order, LocalOrder::Lifo);
    assert_eq!(production.scheduler.steal_batch_size, 4);
    assert_eq!(production.scheduler.fairness_budget, 64);
    assert_eq!(
        production.scheduler.injection_priority,
        InjectionPriority::LocalFirst
    );
    assert_eq!(production.placement, PlacementPolicy::Any);
    assert!(!production.strict_affinity);
    assert_eq!(production.cross_node_after, 4);
    assert_eq!(config.backend.choice, BackendChoice::Auto);
    assert_eq!(config.backend.probe_entries, 8);
    assert_eq!(config.backend.supported_kernels.minimum, (6, 1));
    assert_eq!(config.backend.supported_kernels.maximum, (6, 12));
    assert_eq!(config.notification_capacity, 1_024);
    assert_eq!(config.fairness, FairnessBudgets::default());
    assert_eq!(config.reactor.command_capacity, 1_024);
    assert_eq!(config.reactor.maximum_registrations, 1_024);
    assert_eq!(config.reactor.events_per_wait, 256);
    assert_eq!(config.blocking_io.workers, 2);
    assert_eq!(config.blocking_io.queue_capacity, 256);
    assert_eq!(config.blocking_io.maximum_operations, 512);
}
