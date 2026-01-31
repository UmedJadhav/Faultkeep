//! Userspace completion-backend fallback conformance tests.

#[path = "../src/completion_backend.rs"]
#[allow(dead_code)]
mod completion_backend;

use std::sync::{Arc, Mutex};

use completion_backend::{
    AdmissionErrorKind, ApplyResult, BackendChoice, CapabilityReport, CompletionOperation,
    CompletionTable, OwnedSubmission, RequiredFeature, RequiredOpcode, SelectedBackend,
    TerminalOutcome, probe_and_select, select_backend,
};

fn submission(
    resource: Arc<Mutex<Option<Vec<u8>>>>,
) -> OwnedSubmission<Arc<Mutex<Option<Vec<u8>>>>> {
    OwnedSubmission {
        operation: CompletionOperation::Read,
        resource,
    }
}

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
fn unsupported_opcode_is_terminal_instead_of_transient_pressure() {
    let mut table = CompletionTable::new(1).unwrap();
    let id = table.admit(submission(Arc::new(Mutex::new(None)))).unwrap();
    assert_eq!(
        table.reject_unsupported(id, RequiredOpcode::Accept),
        ApplyResult::Finalized(TerminalOutcome::UnsupportedOpcode(RequiredOpcode::Accept))
    );
    assert_eq!(
        table.take_terminal(id).unwrap().outcome,
        TerminalOutcome::UnsupportedOpcode(RequiredOpcode::Accept)
    );
}

#[test]
fn permanent_submission_fault_is_not_retried_as_ring_pressure() {
    let mut table = CompletionTable::new(1).unwrap();
    let id = table.admit(submission(Arc::new(Mutex::new(None)))).unwrap();
    assert_eq!(
        table.reject_submission(id, -22),
        ApplyResult::Finalized(TerminalOutcome::SubmissionFault(-22))
    );
    let terminal = table.take_terminal(id).unwrap();
    assert_eq!(terminal.id, id);
    assert_eq!(terminal.outcome, TerminalOutcome::SubmissionFault(-22));
}

#[test]
fn user_data_round_trip_preserves_slot_and_generation() {
    let mut table = CompletionTable::new(3).unwrap();
    let id = table.admit(submission(Arc::new(Mutex::new(None)))).unwrap();
    let decoded = completion_backend::CompletionId::from_user_data(id.user_data());
    assert_eq!(decoded, id);
}

#[test]
fn bounded_table_returns_owned_work_and_rejects_retired_identities() {
    let mut table = CompletionTable::new(1).unwrap();
    let resource = Arc::new(Mutex::new(Some(vec![2])));
    let id = table.admit(submission(Arc::new(Mutex::new(None)))).unwrap();
    let rejected = table.admit(submission(Arc::clone(&resource))).unwrap_err();
    assert_eq!(rejected.kind, AdmissionErrorKind::Full);
    assert!(Arc::ptr_eq(&rejected.submission.resource, &resource));
    assert_eq!(
        table.reject_submission(id, -22),
        ApplyResult::Finalized(TerminalOutcome::SubmissionFault(-22))
    );
    drop(table.take_terminal(id).unwrap());
    let next = table.admit(rejected.submission).unwrap();
    assert_eq!(id.slot(), next.slot());
    assert_ne!(id.generation(), next.generation());
    assert_eq!(table.reject_submission(id, -22), ApplyResult::Stale);
    assert_eq!(table.begin_shutdown(), vec![next]);
    assert_eq!(table.active(), 1);
    assert!(table.take_terminal(next).is_none());
    let closed = table
        .admit(submission(Arc::new(Mutex::new(None))))
        .unwrap_err();
    assert_eq!(closed.kind, AdmissionErrorKind::Closed);
}
