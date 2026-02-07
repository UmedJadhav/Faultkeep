//! Public runtime scheduler and backend-selection conformance.
#![cfg(target_os = "linux")]

use faultkeep_runtime_kernel::completion_backend::{
    BackendChoice, CapabilityProbe, CapabilityReport, SelectedBackend,
};
use faultkeep_runtime_kernel::runtime::{
    ProductionExecutorConfig, Runtime, RuntimeBackendConfig, RuntimeBuildError, RuntimeConfig,
    RuntimeExecution, RuntimeExecutionKind,
};
use faultkeep_runtime_kernel::work_stealing::{InjectionPriority, LocalOrder, WorkStealingConfig};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone)]
struct FixedProbe(CapabilityReport);

impl CapabilityProbe for FixedProbe {
    fn probe(&self) -> CapabilityReport {
        self.0.clone()
    }
}

fn unsupported_probe() -> FixedProbe {
    FixedProbe(CapabilityReport {
        ring_available: false,
        kernel_release: None,
        missing_opcodes: Vec::new(),
        missing_features: Vec::new(),
        failure: Some("ring unavailable in conformance probe".into()),
        published_kernel: false,
    })
}

fn supported_probe() -> FixedProbe {
    FixedProbe(CapabilityReport {
        ring_available: true,
        kernel_release: Some("6.12.0-test".into()),
        missing_opcodes: Vec::new(),
        missing_features: Vec::new(),
        failure: None,
        published_kernel: true,
    })
}

fn explicit_readiness_config(execution: RuntimeExecution) -> RuntimeConfig {
    RuntimeConfig {
        execution,
        backend: RuntimeBackendConfig {
            choice: BackendChoice::Epoll,
            ..RuntimeConfig::default().backend
        },
        ..RuntimeConfig::default()
    }
}

fn assert_task_and_shutdown_conformance(execution: RuntimeExecution) -> RuntimeExecutionKind {
    let runtime =
        Runtime::new_with_backend_probe(explicit_readiness_config(execution), &unsupported_probe())
            .unwrap();
    let execution = runtime.readiness().execution;
    let completed = Arc::new(AtomicUsize::new(0));
    let joins = (0..128)
        .map(|_| {
            let completed = Arc::clone(&completed);
            runtime
                .spawn(async move {
                    completed.fetch_add(1, Ordering::AcqRel);
                })
                .unwrap()
        })
        .collect::<Vec<_>>();
    for join in joins {
        join.join().unwrap();
    }
    assert_eq!(completed.load(Ordering::Acquire), 128);
    let report = runtime.shutdown(Instant::now() + Duration::from_secs(2));
    assert!(report.is_clean(), "{report:?}");
    execution
}

#[test]
fn task_and_shutdown_contract_is_shared_by_development_and_production_schedulers() {
    assert_eq!(
        assert_task_and_shutdown_conformance(RuntimeExecution::SingleThread),
        RuntimeExecutionKind::SingleThread
    );
    let production = ProductionExecutorConfig {
        scheduler: WorkStealingConfig {
            workers: 2,
            maximum_backlog: 256,
            local_order: LocalOrder::Lifo,
            steal_batch_size: 2,
            fairness_budget: 8,
            injection_priority: InjectionPriority::LocalFirst,
        },
        placement: faultkeep_runtime_kernel::placement::PlacementPolicy::Any,
        strict_affinity: false,
        cross_node_after: 2,
    };
    assert_eq!(
        assert_task_and_shutdown_conformance(RuntimeExecution::Production(production)),
        RuntimeExecutionKind::WorkStealing
    );
}

#[test]
fn auto_activates_completion_or_reports_the_activation_failure() {
    let expected = supported_probe().0;
    let runtime = Runtime::new_with_backend_probe(RuntimeConfig::default(), &supported_probe())
        .expect("automatic policy falls back safely");
    let readiness = runtime.readiness();
    assert_eq!(readiness.backend_capabilities, expected);
    assert!(readiness.backend_capabilities.is_supported());
    match readiness.backend {
        SelectedBackend::IoUring => {
            assert!(runtime.resources().uses_completion_backend());
            assert!(readiness.fallback_reason.is_none());
        }
        SelectedBackend::Epoll => {
            assert!(!runtime.resources().uses_completion_backend());
            assert!(
                readiness
                    .fallback_reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("activation failed"))
            );
        }
    }
    assert!(
        runtime
            .shutdown(Instant::now() + Duration::from_secs(2))
            .is_clean()
    );
}

#[test]
fn auto_deliberately_falls_back_when_the_probe_is_unsupported() {
    let runtime = Runtime::new_with_backend_probe(RuntimeConfig::default(), &unsupported_probe())
        .expect("automatic fallback");
    assert_eq!(runtime.readiness().backend, SelectedBackend::Epoll);
    assert!(!runtime.resources().uses_completion_backend());
    assert!(
        runtime
            .readiness()
            .fallback_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("ring unavailable"))
    );
    assert!(
        runtime
            .shutdown(Instant::now() + Duration::from_secs(2))
            .is_clean()
    );
}

#[test]
fn explicit_readiness_policy_does_not_activate_a_supported_ring() {
    let runtime = Runtime::new_with_backend_probe(
        explicit_readiness_config(RuntimeExecution::SingleThread),
        &supported_probe(),
    )
    .expect("explicit readiness");
    assert_eq!(runtime.readiness().backend, SelectedBackend::Epoll);
    assert!(!runtime.resources().uses_completion_backend());
    assert!(runtime.readiness().fallback_reason.is_none());
    assert!(
        runtime
            .shutdown(Instant::now() + Duration::from_secs(2))
            .is_clean()
    );
}

#[test]
fn strict_completion_policy_activates_or_returns_the_construction_error() {
    let config = RuntimeConfig {
        backend: RuntimeBackendConfig {
            choice: BackendChoice::IoUring,
            ..RuntimeConfig::default().backend
        },
        ..RuntimeConfig::default()
    };
    match Runtime::new_with_backend_probe(config, &supported_probe()) {
        Ok(runtime) => {
            assert_eq!(runtime.readiness().backend, SelectedBackend::IoUring);
            assert!(runtime.resources().uses_completion_backend());
            assert!(
                runtime
                    .shutdown(Instant::now() + Duration::from_secs(2))
                    .is_clean()
            );
        }
        Err(RuntimeBuildError::CompletionIo(_)) => {}
        Err(error) => panic!("unexpected strict completion result: {error}"),
    }
}

#[test]
fn strict_completion_policy_preserves_probe_failure_evidence() {
    let config = RuntimeConfig {
        backend: RuntimeBackendConfig {
            choice: BackendChoice::IoUring,
            ..RuntimeConfig::default().backend
        },
        ..RuntimeConfig::default()
    };
    assert!(matches!(
        Runtime::new_with_backend_probe(config, &unsupported_probe()),
        Err(RuntimeBuildError::BackendSelection(error))
            if error.report().failure.as_deref()
                == Some("ring unavailable in conformance probe")
    ));
}
