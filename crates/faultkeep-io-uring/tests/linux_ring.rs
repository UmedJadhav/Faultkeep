//! Real-kernel capability probing.

#![cfg(target_os = "linux")]

use faultkeep_io_uring::{KernelReleaseRange, probe};

#[test]
fn real_probe_reports_setup_truthfully() {
    let report = probe(
        2,
        KernelReleaseRange {
            minimum: (1, 0),
            maximum: (u32::MAX, u32::MAX),
        },
    );
    if report.is_supported() {
        assert!(report.ring_available);
        assert!(report.missing_opcodes.is_empty());
        assert!(report.missing_features.is_empty());
    } else {
        assert!(
            !report.ring_available
                || !report.missing_opcodes.is_empty()
                || !report.missing_features.is_empty()
                || report.failure.is_some()
        );
    }
}
