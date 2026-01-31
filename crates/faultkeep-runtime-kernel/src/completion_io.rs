//! Bounded asynchronous access to the single-owner Linux completion ring.

use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use faultkeep_io_uring::{
    BuildError, CancelError, Completion, OperationId, RingConfig, RingDriver, Submission,
    SubmitErrorKind,
};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const OWNER_POLL_INTERVAL: Duration = Duration::from_millis(1);
const OWNER_IDLE_INTERVAL: Duration = Duration::from_millis(10);

/// Cloneable, bounded submission endpoint for the runtime resource facade.
#[derive(Clone)]
pub struct CompletionIoHandle {
    sender: Sender<Command>,
    shared: Arc<DriverState>,
}

/// Owner of the ring and its one driver thread.
pub struct CompletionIoDriver {
    handle: CompletionIoHandle,
    worker: Mutex<Option<JoinHandle<()>>>,
}

/// Failure to submit or complete an owned ring operation.
#[derive(Debug)]
pub enum CompletionIoError {
    /// The combined queued and active operation budget is exhausted.
    Full(Submission),
    /// Driver shutdown rejected the operation before ownership crossed the boundary.
    Closed(Submission),
    /// The future requested cancellation and the kernel emitted terminal proof.
    Cancelled,
    /// The ring owner encountered an unrecoverable submit error.
    Driver(std::io::Error),
}

impl fmt::Display for CompletionIoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full(_) => write!(formatter, "completion operation capacity is exhausted"),
            Self::Closed(_) => write!(formatter, "completion operation admission is closed"),
            Self::Cancelled => write!(formatter, "completion operation was cancelled"),
            Self::Driver(error) => write!(formatter, "completion driver failed: {error}"),
        }
    }
}

impl std::error::Error for CompletionIoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Driver(error) => Some(error),
            _ => None,
        }
    }
}

/// Deadline-bounded completion-driver shutdown evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompletionIoShutdown {
    /// Whether the ring owner thread joined before the deadline.
    pub driver_joined: bool,
    /// Operations that had not reached terminal completion at the deadline.
    pub unfinished_operations: usize,
}

impl CompletionIoDriver {
    /// Creates a ring and starts its sole owner thread.
    pub fn new(config: RingConfig) -> Result<Self, CompletionIoBuildError> {
        let ring = RingDriver::new(config).map_err(CompletionIoBuildError::Ring)?;
        let (sender, receiver) = bounded(config.maximum_operations);
        let shared = Arc::new(DriverState {
            admission: Mutex::new(()),
            accepting: AtomicBool::new(true),
            stopping: AtomicBool::new(false),
            admitted: AtomicUsize::new(0),
            maximum_operations: config.maximum_operations,
            progress: Mutex::new(Progress { finished: false }),
            changed: Condvar::new(),
            #[cfg(test)]
            before_send: Mutex::new(None),
        });
        let worker_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("faultkeep-completion-io".into())
            .spawn(move || owner_loop(ring, receiver, &worker_shared))
            .map_err(CompletionIoBuildError::Thread)?;
        Ok(Self {
            handle: CompletionIoHandle { sender, shared },
            worker: Mutex::new(Some(worker)),
        })
    }

    /// Returns a cloneable submission endpoint.
    #[must_use]
    pub fn handle(&self) -> CompletionIoHandle {
        self.handle.clone()
    }

    /// Closes admission, requests cancellation, and waits until `deadline`.
    #[must_use]
    pub fn shutdown(&self, deadline: Instant) -> CompletionIoShutdown {
        close_admission(&self.handle.shared);
        let mut progress = lock(&self.handle.shared.progress);
        while !progress.finished {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let waited = self
                .handle
                .shared
                .changed
                .wait_timeout(progress, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            progress = waited.0;
            if waited.1.timed_out() {
                break;
            }
        }
        let finished = progress.finished;
        drop(progress);
        let driver_joined = finished
            && lock(&self.worker)
                .take()
                .is_none_or(|worker| worker.join().is_ok());
        CompletionIoShutdown {
            driver_joined,
            unfinished_operations: self.handle.shared.admitted.load(Ordering::Acquire),
        }
    }
}

impl Drop for CompletionIoDriver {
    fn drop(&mut self) {
        close_admission(&self.handle.shared);
        let finished = lock(&self.handle.shared.progress).finished;
        if finished {
            if let Some(worker) = lock(&self.worker).take() {
                let _ = worker.join();
            }
        } else {
            // A still-running owner retains all kernel-borrowed resources. Dropping
            // its JoinHandle detaches rather than invalidating those resources.
            lock(&self.worker).take();
        }
    }
}

impl CompletionIoHandle {
    /// Submits an owned operation or returns it intact on bounded rejection.
    pub fn submit(&self, submission: Submission) -> Result<CompletionFuture, CompletionIoError> {
        let _admission = lock(&self.shared.admission);
        if !self.shared.accepting.load(Ordering::Acquire) {
            return Err(CompletionIoError::Closed(submission));
        }
        if !reserve(&self.shared.admitted, self.shared.maximum_operations) {
            return Err(CompletionIoError::Full(submission));
        }
        let state = Arc::new(RequestState {
            cancel_requested: AtomicBool::new(false),
            terminal: Mutex::new(TerminalState {
                result: None,
                waker: None,
                on_terminal: None,
            }),
        });
        let command = Command {
            submission,
            state: Arc::clone(&state),
        };
        #[cfg(test)]
        if let Some(hook) = lock(&self.shared.before_send).clone() {
            hook();
        }
        match self.sender.try_send(command) {
            Ok(()) => Ok(CompletionFuture {
                state,
                consumed: false,
            }),
            Err(TrySendError::Full(command)) => {
                self.shared.admitted.fetch_sub(1, Ordering::AcqRel);
                Err(CompletionIoError::Full(command.submission))
            }
            Err(TrySendError::Disconnected(command)) => {
                self.shared.admitted.fetch_sub(1, Ordering::AcqRel);
                Err(CompletionIoError::Closed(command.submission))
            }
        }
    }
}

/// Future resolving after an operation's terminal CQE.
pub struct CompletionFuture {
    state: Arc<RequestState>,
    consumed: bool,
}

impl CompletionFuture {
    /// Runs `callback` after the driver observes terminal kernel completion.
    ///
    /// The callback remains registered when this future is dropped, so callers
    /// can retain logical ownership while cancellation completes asynchronously.
    pub(crate) fn on_terminal(self, callback: impl FnOnce() + Send + 'static) -> Self {
        let callback: Box<dyn FnOnce() + Send> = Box::new(callback);
        let immediate = {
            let mut terminal = lock(&self.state.terminal);
            if terminal.result.is_some() {
                Some(callback)
            } else {
                terminal.on_terminal = Some(callback);
                None
            }
        };
        if let Some(callback) = immediate {
            callback();
        }
        self
    }
}

impl Future for CompletionFuture {
    type Output = Result<Completion, CompletionIoError>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let result = {
            let mut terminal = lock(&self.state.terminal);
            if let Some(result) = terminal.result.take() {
                Some(result)
            } else {
                terminal.waker = Some(context.waker().clone());
                None
            }
        };
        if let Some(result) = result {
            self.consumed = true;
            Poll::Ready(result)
        } else {
            Poll::Pending
        }
    }
}

impl Drop for CompletionFuture {
    fn drop(&mut self) {
        if !self.consumed {
            self.state.cancel_requested.store(true, Ordering::Release);
        }
    }
}

struct Command {
    submission: Submission,
    state: Arc<RequestState>,
}

struct RequestState {
    cancel_requested: AtomicBool,
    terminal: Mutex<TerminalState>,
}

struct TerminalState {
    result: Option<Result<Completion, CompletionIoError>>,
    waker: Option<Waker>,
    on_terminal: Option<Box<dyn FnOnce() + Send>>,
}

struct DriverState {
    admission: Mutex<()>,
    accepting: AtomicBool,
    stopping: AtomicBool,
    admitted: AtomicUsize,
    maximum_operations: usize,
    progress: Mutex<Progress>,
    changed: Condvar,
    #[cfg(test)]
    before_send: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

struct Progress {
    finished: bool,
}

fn owner_loop(mut ring: RingDriver, receiver: Receiver<Command>, shared: &Arc<DriverState>) {
    let mut pending = VecDeque::new();
    let mut active = HashMap::new();
    loop {
        drain_commands(&receiver, &mut pending);
        if shared.stopping.load(Ordering::Acquire) {
            while let Some(command) = pending.pop_front() {
                finish(
                    &command.state,
                    Err(CompletionIoError::Cancelled),
                    shared,
                    true,
                );
            }
        } else {
            submit_pending(&mut ring, &mut pending, &mut active, shared);
        }
        request_cancellations(&mut ring, &active);
        if let Err(error) = ring.flush() {
            close_admission(shared);
            drain_commands(&receiver, &mut pending);
            fail_requests(&mut active, &mut pending, error, shared);
            break;
        }
        ring.drain_completions();
        while let Some(completion) = ring.pop_completion() {
            if let Some(state) = active.remove(&completion.id) {
                let result = if matches!(
                    completion.result,
                    faultkeep_io_uring::CompletionResult::Cancelled
                ) {
                    Err(CompletionIoError::Cancelled)
                } else {
                    Ok(completion)
                };
                finish(&state, result, shared, true);
            }
        }
        if may_exit(shared, pending.is_empty(), active.is_empty()) {
            break;
        }
        let wait = if active.is_empty() && pending.is_empty() {
            OWNER_IDLE_INTERVAL
        } else {
            OWNER_POLL_INTERVAL
        };
        match receiver.recv_timeout(wait) {
            Ok(command) => pending.push_back(command),
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                close_admission(shared);
            }
        }
    }
    drop(ring);
    let mut progress = lock(&shared.progress);
    progress.finished = true;
    shared.changed.notify_all();
}

fn drain_commands(receiver: &Receiver<Command>, pending: &mut VecDeque<Command>) {
    while let Ok(command) = receiver.try_recv() {
        pending.push_back(command);
    }
}

fn submit_pending(
    ring: &mut RingDriver,
    pending: &mut VecDeque<Command>,
    active: &mut HashMap<OperationId, Arc<RequestState>>,
    shared: &DriverState,
) {
    while let Some(mut command) = pending.pop_front() {
        if command.state.cancel_requested.load(Ordering::Acquire) {
            finish(
                &command.state,
                Err(CompletionIoError::Cancelled),
                shared,
                true,
            );
            continue;
        }
        match ring.submit(command.submission) {
            Ok(id) => {
                active.insert(id, command.state);
            }
            Err(error) if error.kind() == SubmitErrorKind::Full => {
                command.submission = error.into_submission();
                pending.push_front(command);
                break;
            }
            Err(error) => {
                let submission = error.into_submission();
                finish(
                    &command.state,
                    Err(CompletionIoError::Closed(submission)),
                    shared,
                    true,
                );
            }
        }
    }
}

fn request_cancellations(ring: &mut RingDriver, active: &HashMap<OperationId, Arc<RequestState>>) {
    for (id, state) in active {
        if state.cancel_requested.load(Ordering::Acquire) {
            match ring.cancel(*id) {
                Ok(()) | Err(CancelError::Unknown) => {}
                Err(CancelError::Full) => break,
            }
        }
    }
}

fn fail_requests(
    active: &mut HashMap<OperationId, Arc<RequestState>>,
    pending: &mut VecDeque<Command>,
    error: std::io::Error,
    shared: &DriverState,
) {
    let kind = error.kind();
    let message = error.to_string();
    for (_, state) in active.drain() {
        finish(
            &state,
            Err(CompletionIoError::Driver(std::io::Error::new(
                kind,
                message.clone(),
            ))),
            shared,
            false,
        );
    }
    while let Some(command) = pending.pop_front() {
        finish(
            &command.state,
            Err(CompletionIoError::Driver(std::io::Error::new(
                kind,
                message.clone(),
            ))),
            shared,
            true,
        );
    }
}

fn finish(
    state: &RequestState,
    result: Result<Completion, CompletionIoError>,
    shared: &DriverState,
    terminal_proven: bool,
) {
    let (waker, on_terminal) = {
        let mut terminal = lock(&state.terminal);
        if terminal.result.is_some() {
            return;
        }
        terminal.result = Some(result);
        let on_terminal = terminal_proven
            .then(|| terminal.on_terminal.take())
            .flatten();
        (terminal.waker.take(), on_terminal)
    };
    shared.admitted.fetch_sub(1, Ordering::AcqRel);
    shared.changed.notify_all();
    if let Some(on_terminal) = on_terminal {
        on_terminal();
    }
    if let Some(waker) = waker {
        waker.wake();
    }
}

fn close_admission(shared: &DriverState) {
    let _admission = lock(&shared.admission);
    shared.accepting.store(false, Ordering::Release);
    shared.stopping.store(true, Ordering::Release);
}

fn may_exit(shared: &DriverState, pending_empty: bool, active_empty: bool) -> bool {
    let _admission = lock(&shared.admission);
    shared.stopping.load(Ordering::Acquire)
        && pending_empty
        && active_empty
        && shared.admitted.load(Ordering::Acquire) == 0
}

fn reserve(admitted: &AtomicUsize, maximum: usize) -> bool {
    let mut current = admitted.load(Ordering::Acquire);
    loop {
        if current >= maximum {
            return false;
        }
        match admitted.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Completion-owner construction failure.
#[derive(Debug)]
pub enum CompletionIoBuildError {
    /// Ring creation or validation failed.
    Ring(BuildError),
    /// The owner thread could not be started.
    Thread(std::io::Error),
}

impl fmt::Display for CompletionIoBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for CompletionIoBuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ring(error) => Some(error),
            Self::Thread(error) => Some(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::mpsc;

    #[test]
    fn shutdown_cannot_pass_an_in_progress_admission() {
        let Ok(driver) = CompletionIoDriver::new(RingConfig {
            entries: 2,
            maximum_operations: 2,
        }) else {
            return;
        };
        let driver = Arc::new(driver);
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let hook_entered = Arc::clone(&entered);
        let hook_release = Arc::clone(&release);
        *lock(&driver.handle.shared.before_send) = Some(Arc::new(move || {
            hook_entered.wait();
            hook_release.wait();
        }));

        let submit_handle = driver.handle();
        let (future_sender, future_receiver) = mpsc::channel();
        let submitter = thread::spawn(move || {
            future_sender
                .send(submit_handle.submit(Submission::Nop))
                .expect("submit result receiver remains available");
        });
        entered.wait();

        let shutdown_started = Arc::new(Barrier::new(2));
        let shutdown_driver = Arc::clone(&driver);
        let shutdown_worker_started = Arc::clone(&shutdown_started);
        let (report_sender, report_receiver) = mpsc::channel();
        let shutdown_worker = thread::spawn(move || {
            shutdown_worker_started.wait();
            report_sender
                .send(shutdown_driver.shutdown(Instant::now() + Duration::from_secs(2)))
                .expect("shutdown result receiver remains available");
        });
        shutdown_started.wait();
        assert!(
            report_receiver
                .recv_timeout(Duration::from_millis(20))
                .is_err(),
            "shutdown must wait for the admission critical section"
        );

        release.wait();
        submitter.join().expect("submitter joins");
        let future = future_receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("submission returns")
            .expect("submission crossed admission before shutdown");
        let report = report_receiver
            .recv_timeout(Duration::from_secs(2))
            .expect("shutdown completes");
        shutdown_worker.join().expect("shutdown worker joins");
        assert!(report.driver_joined, "{report:?}");
        assert_eq!(report.unfinished_operations, 0, "{report:?}");
        assert!(matches!(
            block_on(future),
            Ok(_) | Err(CompletionIoError::Cancelled)
        ));
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        struct ThreadWake(thread::Thread);

        impl std::task::Wake for ThreadWake {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }

        let waker = Waker::from(Arc::new(ThreadWake(thread::current())));
        let mut context = Context::from_waker(&waker);
        let mut future = std::pin::pin!(future);
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(output) => return output,
                Poll::Pending => thread::park_timeout(Duration::from_millis(5)),
            }
        }
    }
}
