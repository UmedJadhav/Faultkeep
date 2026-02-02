//! Temporary pure report predicate checks before runtime teardown wiring.
#![cfg(target_os = "linux")]

use faultkeep_runtime_kernel::completion_io::CompletionIoShutdown;
use faultkeep_runtime_kernel::io_driver::ShutdownReport;
use faultkeep_runtime_kernel::runtime::RuntimeShutdownReport;

fn clean() -> RuntimeShutdownReport {
    RuntimeShutdownReport {
        stages: Vec::new(),
        io: ShutdownReport {
            unfinished: Vec::new(),
            terminal_operations: 0,
            deadline_expired: false,
            workers_joined: true,
        },
        completion_io: None,
        reactor_joined: true,
        unfinished_registrations: 0,
        discarded_notifications: 0,
        supervisors_joined: true,
        dispatcher_joined: true,
        executor_joined: true,
        deadline_expired: false,
    }
}

#[test]
fn clean_predicate_requires_reported_joins_and_settled_resources() {
    assert!(clean().is_clean());
    let mut report = clean();
    report.supervisors_joined = false;
    assert!(!report.is_clean());
    report = clean();
    report.unfinished_registrations = 1;
    assert!(!report.is_clean());
    report = clean();
    report.deadline_expired = true;
    assert!(!report.is_clean());
    report = clean();
    report.completion_io = Some(CompletionIoShutdown {
        driver_joined: true,
        unfinished_operations: 1,
    });
    assert!(!report.is_clean());
    report = clean();
    report.discarded_notifications = 3;
    assert!(report.is_clean(), "discard count is not a failed join");
}
