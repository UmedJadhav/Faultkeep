//! Temporary portable lane tests; runtime integration replaces this scaffold.
use faultkeep_runtime_kernel::runtime::{
    DispatchError, FairDispatcher, FairnessBudgets, WorkClass,
};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

fn dispatcher(capacity: usize) -> FairDispatcher {
    FairDispatcher::course_new(
        capacity,
        FairnessBudgets {
            mailboxes: 1,
            timers: 1,
            completions: 1,
        },
    )
    .expect("nonzero configuration")
}

#[test]
fn each_lane_reserves_capacity_and_close_precedes_full() {
    let dispatcher = dispatcher(1);
    for class in [WorkClass::Mailbox, WorkClass::Timer, WorkClass::Completion] {
        dispatcher
            .dispatch(class, || {})
            .expect("independent capacity");
        assert_eq!(
            dispatcher.dispatch(class, || {}),
            Err(DispatchError::Full(class))
        );
    }
    assert_eq!(dispatcher.metrics().pending, 3);
    dispatcher.course_close_admission();
    assert_eq!(
        dispatcher.dispatch(WorkClass::Mailbox, || {}),
        Err(DispatchError::Closed)
    );
    assert_eq!(dispatcher.course_stop(), 3);
    assert_eq!(dispatcher.metrics().pending, 0);
    assert!(FairDispatcher::course_new(0, FairnessBudgets::default()).is_none());
    assert!(
        FairDispatcher::course_new(
            1,
            FairnessBudgets {
                mailboxes: 0,
                ..FairnessBudgets::default()
            }
        )
        .is_none()
    );
}

#[test]
fn budgets_reserve_progress_and_callbacks_can_reenter_dispatch() {
    let dispatcher = dispatcher(8);
    let (sent, received) = mpsc::channel();
    for _ in 0..4 {
        let sent = sent.clone();
        dispatcher
            .dispatch(WorkClass::Completion, move || {
                sent.send(WorkClass::Completion).expect("observer");
            })
            .expect("completion lane");
    }
    let reentrant = dispatcher.clone();
    let mailbox_sent = sent.clone();
    dispatcher
        .dispatch(WorkClass::Mailbox, move || {
            reentrant
                .dispatch(WorkClass::Timer, || {})
                .expect("outside queue lock");
            mailbox_sent.send(WorkClass::Mailbox).expect("observer");
        })
        .expect("mailbox lane");
    dispatcher
        .dispatch(WorkClass::Timer, move || {
            sent.send(WorkClass::Timer).expect("observer");
        })
        .expect("timer lane");
    let runner = dispatcher.clone();
    let worker = thread::spawn(move || runner.course_run());
    for class in [WorkClass::Mailbox, WorkClass::Timer, WorkClass::Completion] {
        assert_eq!(
            received
                .recv_timeout(Duration::from_secs(2))
                .expect("progress"),
            class
        );
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while dispatcher.metrics().completions != 4 && Instant::now() < deadline {
        thread::yield_now();
    }
    let metrics = dispatcher.metrics();
    dispatcher.course_stop();
    worker.join().expect("runner stopped");
    assert_eq!(
        (metrics.mailboxes, metrics.timers, metrics.completions),
        (1, 2, 4)
    );
    assert_eq!(metrics.ticks, 4);
    assert_eq!(metrics.pending, 0);
}
