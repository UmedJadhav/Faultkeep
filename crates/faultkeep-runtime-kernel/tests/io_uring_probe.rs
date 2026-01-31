//! Linux kernel completion-queue startup probe tests.

#![cfg(target_os = "linux")]

#[path = "../src/completion_backend.rs"]
#[allow(dead_code)]
mod completion_backend;
#[path = "../src/io_uring_driver.rs"]
#[allow(dead_code)]
mod io_uring_driver;

use completion_backend::{BackendChoice, CapabilityProbe, SelectedBackend};
use io_uring_driver::{KernelReleaseRange, LinuxIoUringProbe};

fn all_test_kernels() -> KernelReleaseRange {
    KernelReleaseRange {
        minimum: (1, 0),
        maximum: (u32::MAX, u32::MAX),
    }
}

#[test]
fn real_probe_never_reports_support_without_ring_and_required_capabilities() {
    let probe = LinuxIoUringProbe::new(2, all_test_kernels()).unwrap();
    let report = probe.probe();
    if report.is_supported() {
        assert!(report.ring_available);
        assert!(report.missing_opcodes.is_empty());
        assert!(report.missing_features.is_empty());
        assert!(report.failure.is_none());
    } else {
        assert!(
            !report.ring_available
                || !report.missing_opcodes.is_empty()
                || !report.missing_features.is_empty()
                || report.failure.is_some()
        );
    }
}

#[test]
fn auto_uses_readiness_when_the_real_probe_is_not_fully_supported() {
    let probe = LinuxIoUringProbe::new(
        2,
        KernelReleaseRange {
            minimum: (u32::MAX, u32::MAX),
            maximum: (u32::MAX, u32::MAX),
        },
    )
    .unwrap();
    let (selected, report) = probe.select(BackendChoice::Auto).unwrap();
    assert_eq!(selected, SelectedBackend::Epoll);
    assert!(!report.published_kernel);
}

#[test]
fn strict_selection_reports_real_probe_evidence() {
    let probe = LinuxIoUringProbe::new(
        2,
        KernelReleaseRange {
            minimum: (u32::MAX, u32::MAX),
            maximum: (u32::MAX, u32::MAX),
        },
    )
    .unwrap();
    let error = probe.select(BackendChoice::IoUring).unwrap_err();
    assert!(!error.report().published_kernel);
    assert!(error.report().kernel_release.is_some() || error.report().failure.is_some());
}
