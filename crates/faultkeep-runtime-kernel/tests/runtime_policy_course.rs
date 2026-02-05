//! Temporary pure policy checks before ring activation and runtime ownership.
#![cfg(target_os = "linux")]

use faultkeep_runtime_kernel::completion_backend::{
    BackendChoice, CapabilityReport, SelectedBackend,
};
use faultkeep_runtime_kernel::runtime::{RuntimeBuildError, course_backend_policy};

fn unsupported() -> CapabilityReport {
    CapabilityReport {
        ring_available: false,
        kernel_release: None,
        missing_opcodes: Vec::new(),
        missing_features: Vec::new(),
        failure: Some("stage probe unavailable".into()),
        published_kernel: false,
    }
}

#[test]
fn auto_records_fallback_while_strict_preserves_probe_evidence() {
    let report = unsupported();
    assert_eq!(
        course_backend_policy(
            BackendChoice::Auto,
            &report,
            Some("placement fallback".into())
        )
        .unwrap(),
        (
            SelectedBackend::Epoll,
            Some("stage probe unavailable; placement fallback".into())
        )
    );
    assert!(matches!(
        course_backend_policy(BackendChoice::IoUring, &report, None),
        Err(RuntimeBuildError::BackendSelection(error)) if error.report() == &report
    ));
    assert_eq!(
        course_backend_policy(BackendChoice::Epoll, &report, None).unwrap(),
        (SelectedBackend::Epoll, None)
    );
    let mut missing = report;
    missing.failure = None;
    let (_, fallback) = course_backend_policy(BackendChoice::Auto, &missing, None).unwrap();
    assert!(fallback.unwrap().contains("ring_available=false"));
}

#[test]
fn positive_evidence_selects_completion_without_proving_activation() {
    let report = CapabilityReport {
        ring_available: true,
        kernel_release: Some("6.12.0-stage".into()),
        missing_opcodes: Vec::new(),
        missing_features: Vec::new(),
        failure: None,
        published_kernel: true,
    };
    for choice in [BackendChoice::Auto, BackendChoice::IoUring] {
        assert_eq!(
            course_backend_policy(choice, &report, None).unwrap(),
            (SelectedBackend::IoUring, None)
        );
    }
    assert_eq!(
        course_backend_policy(
            BackendChoice::Epoll,
            &report,
            Some("affinity fallback".into())
        )
        .unwrap(),
        (SelectedBackend::Epoll, Some("affinity fallback".into()))
    );
}
