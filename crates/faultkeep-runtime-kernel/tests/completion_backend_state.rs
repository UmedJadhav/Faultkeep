//! Userspace completion-backend fallback conformance tests.

#[path = "../src/completion_backend.rs"]
#[allow(dead_code)]
mod completion_backend;

use completion_backend::{
    BackendChoice, CapabilityReport, RequiredFeature, RequiredOpcode, SelectedBackend,
    probe_and_select, select_backend,
};

fn supported() -> CapabilityReport {
    CapabilityReport {
        ring_available: true,
        kernel_release: Some("supported-test-kernel".into()),
        missing_opcodes: Vec::new(),
        missing_features: Vec::new(),
        failure: None,
        published_kernel: true,
    }
}

struct TestProbe(CapabilityReport);

impl completion_backend::CapabilityProbe for TestProbe {
    fn probe(&self) -> CapabilityReport {
        self.0.clone()
    }
}

#[test]
fn backend_selection_is_strict_or_deliberately_falls_back() {
    let report = supported();
    assert_eq!(
        select_backend(BackendChoice::Auto, &report),
        Ok(SelectedBackend::IoUring)
    );
    assert_eq!(
        select_backend(BackendChoice::Epoll, &report),
        Ok(SelectedBackend::Epoll)
    );

    let unavailable = CapabilityReport {
        ring_available: true,
        kernel_release: Some("unpublished-test-kernel".into()),
        missing_opcodes: vec![RequiredOpcode::Cancel],
        missing_features: vec![RequiredFeature::NoDrop],
        failure: None,
        published_kernel: false,
    };
    assert_eq!(
        select_backend(BackendChoice::Auto, &unavailable),
        Ok(SelectedBackend::Epoll)
    );
    let error = select_backend(BackendChoice::IoUring, &unavailable).unwrap_err();
    assert_eq!(error.report(), &unavailable);

    let (selected, observed) = probe_and_select(BackendChoice::Auto, &TestProbe(report.clone()))
        .expect("supported startup probe must select completion I/O");
    assert_eq!(selected, SelectedBackend::IoUring);
    assert_eq!(observed, report);
}

#[test]
fn packed_completion_identity_preserves_all_slot_and_generation_bits() {
    use completion_backend::CompletionId;

    for (slot, generation) in [(0_u32, 1_u32), (7, 42), (u32::MAX, u32::MAX)] {
        let packed = (u64::from(generation) << 32) | u64::from(slot);
        let id = CompletionId::from_user_data(packed);
        assert_eq!(id.slot(), slot);
        assert_eq!(id.generation(), generation);
        assert_eq!(id.user_data(), packed);
    }
}
