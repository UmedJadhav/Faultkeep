//! Userspace completion-backend lifecycle and fallback conformance tests.

#[path = "../src/completion_backend.rs"]
#[allow(dead_code)]
mod completion_backend;

use std::sync::{Arc, Mutex};

use completion_backend::{
    ActiveState, AdmissionErrorKind, ApplyResult, BackendChoice, CapabilityReport,
    CompletionOperation, CompletionTable, OwnedSubmission, RequiredFeature, RequiredOpcode,
    SelectedBackend, TerminalOutcome, probe_and_select, select_backend,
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
fn forced_one_entry_ring_applies_backpressure_without_losing_ownership() {
    let first = Arc::new(Mutex::new(Some(vec![1])));
    let second = Arc::new(Mutex::new(Some(vec![2])));
    let mut table = CompletionTable::new(1).unwrap();
    let first_id = table.admit(submission(Arc::clone(&first))).unwrap();
    let rejected = table.admit(submission(Arc::clone(&second))).unwrap_err();
    assert_eq!(rejected.kind, AdmissionErrorKind::Full);
    assert!(Arc::ptr_eq(&rejected.submission.resource, &second));

    assert!(table.mark_submitted(first_id));
    assert_eq!(
        table.apply_completion(first_id.user_data(), 1, false),
        ApplyResult::Finalized(TerminalOutcome::Completed(1))
    );
    let terminal = table.take_terminal(first_id).unwrap();
    assert!(Arc::ptr_eq(&terminal.submission.resource, &first));

    let next_id = table.admit(rejected.submission).unwrap();
    assert_eq!(next_id.slot(), first_id.slot());
    assert_ne!(next_id.generation(), first_id.generation());
    assert_eq!(
        table.apply_completion(first_id.user_data(), 7, false),
        ApplyResult::Stale
    );
}

#[test]
fn resource_is_retained_until_a_terminal_cqe_is_consumed() {
    let resource = Arc::new(Mutex::new(Some(vec![1, 2, 3])));
    let external = Arc::clone(&resource);
    let mut table = CompletionTable::new(1).unwrap();
    let id = table.admit(submission(resource)).unwrap();
    assert!(table.mark_submitted(id));
    assert!(table.request_cancel(id));
    assert_eq!(table.state(id), Some(ActiveState::CancelRequested));
    assert_eq!(Arc::strong_count(&external), 2);

    assert_eq!(
        table.apply_cancellation(id.user_data(), true),
        ApplyResult::Pending
    );
    assert_eq!(Arc::strong_count(&external), 2);
    assert_eq!(
        table.apply_cancelled_completion(id.user_data()),
        ApplyResult::Finalized(TerminalOutcome::Cancelled)
    );
    drop(table.take_terminal(id).unwrap());
    assert_eq!(Arc::strong_count(&external), 1);
}

#[test]
fn completion_and_cancellation_finalize_exactly_once() {
    let mut completion_wins = CompletionTable::new(1).unwrap();
    let id = completion_wins
        .admit(submission(Arc::new(Mutex::new(None))))
        .unwrap();
    assert!(completion_wins.mark_submitted(id));
    assert!(completion_wins.request_cancel(id));
    assert_eq!(
        completion_wins.apply_completion(id.user_data(), 12, false),
        ApplyResult::Finalized(TerminalOutcome::Completed(12))
    );
    assert_eq!(
        completion_wins.apply_cancellation(id.user_data(), true),
        ApplyResult::Stale
    );

    let mut cancellation_wins = CompletionTable::new(1).unwrap();
    let id = cancellation_wins
        .admit(submission(Arc::new(Mutex::new(None))))
        .unwrap();
    assert!(cancellation_wins.mark_submitted(id));
    assert!(cancellation_wins.request_cancel(id));
    assert_eq!(
        cancellation_wins.apply_cancellation(id.user_data(), true),
        ApplyResult::Pending
    );
    assert_eq!(
        cancellation_wins.apply_cancelled_completion(id.user_data()),
        ApplyResult::Finalized(TerminalOutcome::Cancelled)
    );
    assert_eq!(
        cancellation_wins.apply_completion(id.user_data(), 12, false),
        ApplyResult::Stale
    );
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
fn multishot_resources_survive_until_the_terminating_cqe() {
    let resource = Arc::new(Mutex::new(Some(vec![8])));
    let external = Arc::clone(&resource);
    let mut table = CompletionTable::new(2).unwrap();
    let id = table
        .admit(OwnedSubmission {
            operation: CompletionOperation::Accept { multishot: true },
            resource,
        })
        .unwrap();
    assert!(table.mark_submitted(id));
    assert_eq!(
        table.apply_completion(id.user_data(), 41, true),
        ApplyResult::More
    );
    assert_eq!(
        table.apply_completion(id.user_data(), 42, true),
        ApplyResult::More
    );
    assert_eq!(Arc::strong_count(&external), 2);
    assert_eq!(
        table.apply_completion(id.user_data(), -125, false),
        ApplyResult::Finalized(TerminalOutcome::MultishotTerminated(-125))
    );
    let terminal = table.take_terminal(id).unwrap();
    assert_eq!(terminal.multishot_results, vec![41, 42]);
    assert!(Arc::ptr_eq(&terminal.submission.resource, &external));
    assert_eq!(table.buffered_multishot_results(), 0);
}

#[test]
fn multishot_saturation_fails_closed_and_terminalizes_exactly_once() {
    let resource = Arc::new(Mutex::new(Some(vec![8])));
    let external = Arc::clone(&resource);
    let mut table = CompletionTable::new(1).unwrap();
    let id = table
        .admit(OwnedSubmission {
            operation: CompletionOperation::Accept { multishot: true },
            resource,
        })
        .unwrap();
    assert!(table.mark_submitted(id));
    assert_eq!(
        table.apply_completion(id.user_data(), 41, true),
        ApplyResult::More
    );
    assert_eq!(table.buffered_multishot_results(), 1);

    assert_eq!(
        table.apply_completion(id.user_data(), 42, true),
        ApplyResult::CancelRequired
    );
    assert_eq!(table.state(id), Some(ActiveState::CancelRequested));
    assert_eq!(table.buffered_multishot_results(), 1);
    assert_eq!(Arc::strong_count(&external), 2);
    assert_eq!(
        table.apply_completion(id.user_data(), 43, true),
        ApplyResult::CancelRequired
    );
    assert_eq!(
        table.apply_cancellation(id.user_data(), true),
        ApplyResult::Pending
    );
    assert_eq!(
        table.apply_cancelled_completion(id.user_data()),
        ApplyResult::Finalized(TerminalOutcome::MultishotOverflow)
    );
    assert_eq!(
        table.apply_cancelled_completion(id.user_data()),
        ApplyResult::Stale
    );

    let terminal = table.take_terminal(id).unwrap();
    assert_eq!(terminal.outcome, TerminalOutcome::MultishotOverflow);
    assert_eq!(terminal.multishot_results, vec![41]);
    assert!(Arc::ptr_eq(&terminal.submission.resource, &external));
    assert_eq!(table.buffered_multishot_results(), 0);
}

#[test]
fn shutdown_after_multishot_saturation_retains_resources_until_terminal_cqe() {
    let resource = Arc::new(Mutex::new(Some(vec![9])));
    let external = Arc::clone(&resource);
    let mut table = CompletionTable::new(1).unwrap();
    let id = table
        .admit(OwnedSubmission {
            operation: CompletionOperation::Accept { multishot: true },
            resource,
        })
        .unwrap();
    assert!(table.mark_submitted(id));
    assert_eq!(
        table.apply_completion(id.user_data(), 51, true),
        ApplyResult::More
    );
    assert_eq!(
        table.apply_completion(id.user_data(), 52, true),
        ApplyResult::CancelRequired
    );

    assert_eq!(table.begin_shutdown(), vec![id]);
    assert_eq!(table.active(), 1);
    assert_eq!(table.buffered_multishot_results(), 1);
    assert_eq!(Arc::strong_count(&external), 2);
    assert_eq!(
        table.apply_cancelled_completion(id.user_data()),
        ApplyResult::Finalized(TerminalOutcome::MultishotOverflow)
    );
    drop(table.take_terminal(id).unwrap());
    assert_eq!(table.active(), 0);
    assert_eq!(table.buffered_multishot_results(), 0);
    assert_eq!(Arc::strong_count(&external), 1);
}

#[test]
fn shutdown_closes_admission_and_retains_unfinished_resources() {
    let resource = Arc::new(Mutex::new(Some(vec![5])));
    let external = Arc::clone(&resource);
    let mut table = CompletionTable::new(2).unwrap();
    let id = table.admit(submission(resource)).unwrap();
    assert!(table.mark_submitted(id));
    assert_eq!(table.begin_shutdown(), vec![id]);
    assert_eq!(table.active(), 1);
    assert_eq!(Arc::strong_count(&external), 2);

    let rejected = table
        .admit(submission(Arc::new(Mutex::new(Some(vec![9])))))
        .unwrap_err();
    assert_eq!(rejected.kind, AdmissionErrorKind::Closed);
    assert_eq!(
        table.apply_cancellation(id.user_data(), true),
        ApplyResult::Pending
    );
    assert_eq!(table.active(), 1);
    assert_eq!(Arc::strong_count(&external), 2);
    assert_eq!(
        table.apply_cancelled_completion(id.user_data()),
        ApplyResult::Finalized(TerminalOutcome::Cancelled)
    );
    drop(table.take_terminal(id).unwrap());
    assert_eq!(table.active(), 0);
    assert_eq!(Arc::strong_count(&external), 1);
}

#[test]
fn user_data_round_trip_preserves_slot_and_generation() {
    let mut table = CompletionTable::new(3).unwrap();
    let id = table.admit(submission(Arc::new(Mutex::new(None)))).unwrap();
    let decoded = completion_backend::CompletionId::from_user_data(id.user_data());
    assert_eq!(decoded, id);
}
