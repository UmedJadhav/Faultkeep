//! Context admission, timeout and ownership conformance.
#![cfg(target_os = "linux")]

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use faultkeep_runtime_kernel::async_resource::{ResourceContext, ResourceError};
use faultkeep_runtime_kernel::epoll_reactor::{EpollConfig, EpollReactor};
use faultkeep_runtime_kernel::io_driver::{
    BlockingIoConfig, BlockingIoDriver, IoDriver, Operation, OperationError, OperationExecutor,
    OperationOutput, SubmitErrorKind,
};
use faultkeep_runtime_kernel::timer::TimerDriver;

fn block_on<F: Future>(future: F) -> F::Output {
    struct ThreadWake(std::thread::Thread);
    impl Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = pin!(future);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
        assert!(Instant::now() < deadline, "future did not become ready");
        std::thread::park_timeout(Duration::from_millis(5));
    }
}

#[derive(Default)]
struct OperationGate {
    state: Mutex<(bool, bool)>,
    changed: Condvar,
}

impl OperationGate {
    fn wait_until_started(&self) {
        let mut state = self.state.lock().unwrap();
        while !state.0 {
            state = self.changed.wait(state).unwrap();
        }
    }

    fn release(&self) {
        let mut state = self.state.lock().unwrap();
        state.1 = true;
        self.changed.notify_all();
    }
}

struct GatedExecutor(Arc<OperationGate>);

impl OperationExecutor for GatedExecutor {
    fn execute(&self, _operation: Operation) -> Result<OperationOutput, OperationError> {
        let mut state = self.0.state.lock().unwrap();
        state.0 = true;
        self.0.changed.notify_all();
        while !state.1 {
            state = self.0.changed.wait(state).unwrap();
        }
        Ok(OperationOutput::Bytes(Vec::new()))
    }
}

#[test]
fn bounded_operation_facade_times_out_without_releasing_driver_owned_work() {
    let reactor = EpollReactor::new(EpollConfig {
        command_capacity: 4,
        maximum_registrations: 4,
        events_per_wait: 4,
    })
    .unwrap();
    let timer = TimerDriver::new(4).unwrap();
    let gate = Arc::new(OperationGate::default());
    let driver = Arc::new(
        BlockingIoDriver::with_executor(
            BlockingIoConfig {
                workers: 1,
                queue_capacity: 1,
                maximum_operations: 1,
            },
            Arc::new(GatedExecutor(Arc::clone(&gate))),
        )
        .unwrap(),
    );
    let context = ResourceContext::new(
        reactor.handle(),
        timer.handle(),
        Arc::clone(&driver) as Arc<dyn IoDriver>,
    );

    let mut operation = Box::pin(context.execute_before(
        Operation::ReadFile {
            path: "/not-opened-by-test".into(),
        },
        Instant::now() + Duration::from_millis(100),
    ));
    let mut task = Context::from_waker(Waker::noop());
    assert!(operation.as_mut().poll(&mut task).is_pending());
    gate.wait_until_started();
    let result = block_on(operation);
    assert!(matches!(result, Err(ResourceError::TimedOut)));

    let rejected = block_on(context.execute(Operation::ReadFile {
        path: "/still-owned".into(),
    }))
    .unwrap_err();
    assert!(matches!(
        &rejected,
        ResourceError::Submission {
            kind: SubmitErrorKind::Full,
            ..
        }
    ));
    assert!(matches!(
        rejected.into_rejected_operation(),
        Some(Operation::ReadFile { path }) if path.to_string_lossy() == "/still-owned"
    ));

    gate.release();
    context.begin_shutdown();
    let deadline = Instant::now() + Duration::from_secs(2);
    assert!(driver.shutdown(deadline).workers_joined);
    assert!(reactor.shutdown(deadline).driver_joined);
    timer.shutdown().unwrap();
}
