//! Bounded completion-backend selection and kernel-independent lifecycle logic.
//!
//! The table in this module deliberately contains no syscalls. A Linux ring owner
//! can keep descriptors and buffers in [`OwnedSubmission`] until a terminal CQE
//! is applied, while the state machine remains suitable for Miri and exhaustive
//! userspace testing.

use std::fmt;

/// Runtime I/O backend requested by configuration.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BackendChoice {
    /// Use completion I/O only when the complete startup probe succeeds.
    #[default]
    Auto,
    /// Require completion I/O and fail startup when any requirement is absent.
    IoUring,
    /// Select readiness I/O and bounded blocking work deliberately.
    Epoll,
}

/// Backend selected after applying configuration to a capability report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectedBackend {
    /// A probed completion-queue backend.
    IoUring,
    /// The readiness reactor plus bounded blocking operations.
    Epoll,
}

/// Operations required before completion I/O is considered supported.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RequiredOpcode {
    /// Stream or file read.
    Read,
    /// Stream or file write.
    Write,
    /// Accept a connection.
    Accept,
    /// Connect a socket.
    Connect,
    /// Kernel timeout.
    Timeout,
    /// Asynchronous cancellation.
    Cancel,
    /// Positioned file read.
    ReadAt,
    /// Positioned file write.
    WriteAt,
}

/// Features required from a completion queue.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RequiredFeature {
    /// CQ overflow events are reported without silently losing completions.
    NoDrop,
    /// Submitted operations can be associated with a stable owning task.
    SubmitStable,
}

/// Result of probing the running kernel and every required operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityReport {
    /// Whether ring creation succeeded.
    pub ring_available: bool,
    /// Kernel release recorded for diagnostics and support-matrix decisions.
    pub kernel_release: Option<String>,
    /// Required opcodes that the kernel did not advertise.
    pub missing_opcodes: Vec<RequiredOpcode>,
    /// Required features that the ring did not advertise.
    pub missing_features: Vec<RequiredFeature>,
    /// Stable diagnostic explaining a failed low-level probe.
    pub failure: Option<String>,
    /// Whether this kernel is on the explicitly published support matrix.
    pub published_kernel: bool,
}

impl CapabilityReport {
    /// Returns whether every production requirement was positively established.
    pub fn is_supported(&self) -> bool {
        self.ring_available
            && self.published_kernel
            && self.missing_opcodes.is_empty()
            && self.missing_features.is_empty()
            && self.failure.is_none()
    }
}

/// Startup probe boundary implemented by the platform-specific ring adapter.
pub trait CapabilityProbe {
    /// Creates a disposable ring and probes required features and opcodes.
    fn probe(&self) -> CapabilityReport;
}

/// Runs the startup probe exactly once and applies the configured policy.
pub fn probe_and_select(
    choice: BackendChoice,
    probe: &impl CapabilityProbe,
) -> Result<(SelectedBackend, CapabilityReport), BackendSelectionError> {
    let report = probe.probe();
    select_backend(choice, &report).map(|selected| (selected, report))
}

/// Applies strict or fallback backend policy to one complete probe report.
pub fn select_backend(
    choice: BackendChoice,
    report: &CapabilityReport,
) -> Result<SelectedBackend, BackendSelectionError> {
    match choice {
        BackendChoice::Epoll => Ok(SelectedBackend::Epoll),
        BackendChoice::Auto if report.is_supported() => Ok(SelectedBackend::IoUring),
        BackendChoice::Auto => Ok(SelectedBackend::Epoll),
        BackendChoice::IoUring if report.is_supported() => Ok(SelectedBackend::IoUring),
        BackendChoice::IoUring => Err(BackendSelectionError {
            report: report.clone(),
        }),
    }
}

/// Strict completion-backend startup failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackendSelectionError {
    report: CapabilityReport,
}

impl BackendSelectionError {
    /// Returns the complete probe evidence behind this failure.
    pub const fn report(&self) -> &CapabilityReport {
        &self.report
    }
}

impl fmt::Display for BackendSelectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "completion backend requirements are unavailable")
    }
}

impl std::error::Error for BackendSelectionError {}

/// Operation identity encoded directly into kernel `user_data`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CompletionId {
    slot: u32,
    generation: u32,
}

impl CompletionId {
    /// Returns the bounded slot index.
    pub const fn slot(self) -> u32 {
        self.slot
    }

    /// Returns the generation that fences stale CQEs.
    pub const fn generation(self) -> u32 {
        self.generation
    }

    /// Encodes slot and generation for kernel `user_data`.
    pub const fn user_data(self) -> u64 {
        (self.generation as u64) << 32 | self.slot as u64
    }

    /// Decodes kernel `user_data` without accepting it as live.
    pub const fn from_user_data(value: u64) -> Self {
        Self {
            slot: value as u32,
            generation: (value >> 32) as u32,
        }
    }
}

/// Operation class carried to the single ring owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletionOperation {
    /// One-shot read.
    Read,
    /// One-shot write.
    Write,
    /// One-shot or multishot accept.
    Accept {
        /// Whether one SQE may produce multiple accepted descriptors.
        multishot: bool,
    },
    /// Socket connect.
    Connect,
    /// Kernel timeout.
    Timeout,
    /// Positioned file read.
    ReadAt {
        /// Absolute byte offset in the file.
        offset: u64,
    },
    /// Positioned file write.
    WriteAt {
        /// Absolute byte offset in the file.
        offset: u64,
    },
}

/// Submission whose resource must outlive every kernel reference.
#[derive(Debug)]
pub struct OwnedSubmission<R> {
    /// Operation understood by the syscall adapter.
    pub operation: CompletionOperation,
    /// Descriptor, address storage, buffer, or aggregate owned until final CQE.
    pub resource: R,
}

/// Why bounded admission rejected an operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionErrorKind {
    /// Every configured submission slot is occupied.
    Full,
    /// Shutdown has closed admission.
    Closed,
}

/// Admission failure that preserves caller ownership.
#[derive(Debug)]
pub struct AdmissionError<R> {
    /// Rejection reason.
    pub kind: AdmissionErrorKind,
    /// Original, unsubmitted operation.
    pub submission: OwnedSubmission<R>,
}

/// Non-terminal lifecycle visible to the ring owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveState {
    /// Accepted by userspace but not yet submitted to the kernel.
    Queued,
    /// A successful submit made the kernel a potential resource borrower.
    Submitted,
    /// Cancellation was requested; a terminal CQE still decides the race.
    CancelRequested,
}

/// Exactly-once terminal result retained with the owned resource.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalOutcome {
    /// The operation CQE won, carrying its signed kernel result.
    Completed(i32),
    /// The cancellation CQE won the terminal race.
    Cancelled,
    /// A probed-unsupported operation was rejected permanently.
    UnsupportedOpcode(RequiredOpcode),
    /// The kernel reported a permanent submission fault.
    SubmissionFault(i32),
    /// A multishot operation emitted its final CQE.
    MultishotTerminated(i32),
    /// A multishot result exceeded the bounded result budget.
    ///
    /// This is reported only after a real terminal CQE proves that the kernel
    /// has stopped borrowing the operation's resources.
    MultishotOverflow,
}

/// Result of applying one kernel or submission event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplyResult {
    /// An acknowledgement was recorded but the target operation remains live.
    Pending,
    /// The operation remains live after a multishot CQE.
    More,
    /// The multishot result budget filled and the live operation must be cancelled.
    ///
    /// Callers retain the operation resource and submit cancellation; a later
    /// target CQE establishes the unique terminal outcome.
    CancelRequired,
    /// This event established the unique terminal outcome.
    Finalized(TerminalOutcome),
    /// The slot was absent, stale, or already terminal.
    Stale,
}

/// Terminal operation and its still-owned kernel resource.
#[derive(Debug)]
pub struct TerminalSubmission<R> {
    /// Generation-fenced operation identity.
    pub id: CompletionId,
    /// Unique terminal result.
    pub outcome: TerminalOutcome,
    /// Resource released only after terminal proof.
    pub submission: OwnedSubmission<R>,
    /// Results emitted by prior multishot CQEs.
    pub multishot_results: Vec<i32>,
}

/// Bounded table shared conceptually with one syscall-owning ring thread.
///
/// The configured operation capacity also bounds the total number of retained
/// nonterminal multishot results. The first result beyond that budget is
/// discarded and returns [`ApplyResult::CancelRequired`]. The target resource
/// remains owned until its terminal CQE, which produces exactly one
/// [`TerminalOutcome::MultishotOverflow`] result.
#[derive(Debug)]
pub struct CompletionTable<R> {
    accepting: bool,
    active: usize,
    buffered_multishot_results: usize,
    slots: Vec<Slot<R>>,
    free: Vec<usize>,
}

#[derive(Debug)]
struct Slot<R> {
    generation: u32,
    entry: Option<Entry<R>>,
}

#[derive(Debug)]
struct Entry<R> {
    state: ActiveState,
    terminal: Option<TerminalOutcome>,
    submission: OwnedSubmission<R>,
    multishot_results: Vec<i32>,
    multishot_overflowed: bool,
}

impl<R> CompletionTable<R> {
    /// Creates a table whose capacity is also the maximum SQ pressure.
    pub fn new(capacity: usize) -> Result<Self, CompletionConfigError> {
        if capacity == 0 || capacity > u32::MAX as usize {
            return Err(CompletionConfigError);
        }
        Ok(Self {
            accepting: true,
            active: 0,
            buffered_multishot_results: 0,
            slots: (0..capacity)
                .map(|_| Slot {
                    generation: 1,
                    entry: None,
                })
                .collect(),
            free: (0..capacity).rev().collect(),
        })
    }

    /// Admits owned work or returns it intact when bounded capacity is exhausted.
    pub fn admit(
        &mut self,
        submission: OwnedSubmission<R>,
    ) -> Result<CompletionId, AdmissionError<R>> {
        if !self.accepting {
            return Err(AdmissionError {
                kind: AdmissionErrorKind::Closed,
                submission,
            });
        }
        let Some(index) = self.free.pop() else {
            return Err(AdmissionError {
                kind: AdmissionErrorKind::Full,
                submission,
            });
        };
        let slot = &mut self.slots[index];
        let id = CompletionId {
            slot: u32::try_from(index).expect("capacity validation bounds slot indices"),
            generation: slot.generation,
        };
        slot.entry = Some(Entry {
            state: ActiveState::Queued,
            terminal: None,
            submission,
            multishot_results: Vec::new(),
            multishot_overflowed: false,
        });
        self.active += 1;
        Ok(id)
    }

    /// Records successful SQ submission and the start of kernel borrowing.
    pub fn mark_submitted(&mut self, id: CompletionId) -> bool {
        let Some(entry) = self.entry_mut(id) else {
            return false;
        };
        if entry.state != ActiveState::Queued || entry.terminal.is_some() {
            return false;
        }
        entry.state = ActiveState::Submitted;
        true
    }

    /// Requests async cancellation without releasing kernel-held resources.
    pub fn request_cancel(&mut self, id: CompletionId) -> bool {
        let Some(entry) = self.entry_mut(id) else {
            return false;
        };
        if entry.terminal.is_some() {
            return false;
        }
        entry.state = ActiveState::CancelRequested;
        true
    }

    /// Applies an operation CQE, including multishot continuation semantics.
    pub fn apply_completion(&mut self, user_data: u64, result: i32, more: bool) -> ApplyResult {
        let id = CompletionId::from_user_data(user_data);
        let result_budget_full = self.buffered_multishot_results >= self.slots.len();
        let outcome = {
            let Some(entry) = self.entry_mut(id) else {
                return ApplyResult::Stale;
            };
            if entry.terminal.is_some() {
                return ApplyResult::Stale;
            }
            let multishot = matches!(
                entry.submission.operation,
                CompletionOperation::Accept { multishot: true }
            );
            if more && multishot {
                if entry.multishot_overflowed || result_budget_full {
                    entry.state = ActiveState::CancelRequested;
                    entry.multishot_overflowed = true;
                    return ApplyResult::CancelRequired;
                }
                entry.multishot_results.push(result);
                None
            } else if entry.multishot_overflowed {
                Some(TerminalOutcome::MultishotOverflow)
            } else if multishot {
                Some(TerminalOutcome::MultishotTerminated(result))
            } else {
                Some(TerminalOutcome::Completed(result))
            }
        };
        let Some(outcome) = outcome else {
            self.buffered_multishot_results += 1;
            return ApplyResult::More;
        };
        self.finalize(id, outcome)
    }

    /// Applies the CQE for an asynchronous cancellation request.
    ///
    /// A successful cancel CQE only acknowledges that the request reached its
    /// target. It does not prove that the target stopped borrowing resources;
    /// only the target operation's terminal CQE can do that.
    pub fn apply_cancellation(
        &mut self,
        user_data: u64,
        cancellation_succeeded: bool,
    ) -> ApplyResult {
        let id = CompletionId::from_user_data(user_data);
        let Some(entry) = self.entry_mut(id) else {
            return ApplyResult::Stale;
        };
        if entry.terminal.is_some() || !cancellation_succeeded {
            return ApplyResult::Stale;
        }
        ApplyResult::Pending
    }

    /// Applies the target operation's terminal cancellation CQE.
    pub fn apply_cancelled_completion(&mut self, user_data: u64) -> ApplyResult {
        let id = CompletionId::from_user_data(user_data);
        let outcome = if self
            .entry(id)
            .is_some_and(|entry| entry.multishot_overflowed)
        {
            TerminalOutcome::MultishotOverflow
        } else {
            TerminalOutcome::Cancelled
        };
        self.finalize(id, outcome)
    }

    /// Finalizes an unsupported opcode as a permanent capability error.
    pub fn reject_unsupported(&mut self, id: CompletionId, opcode: RequiredOpcode) -> ApplyResult {
        self.finalize(id, TerminalOutcome::UnsupportedOpcode(opcode))
    }

    /// Finalizes a permanent SQ submission error without retrying it as pressure.
    pub fn reject_submission(&mut self, id: CompletionId, error: i32) -> ApplyResult {
        self.finalize(id, TerminalOutcome::SubmissionFault(error))
    }

    /// Removes a terminal operation, finally releasing its owned resource.
    pub fn take_terminal(&mut self, id: CompletionId) -> Option<TerminalSubmission<R>> {
        let index = usize::try_from(id.slot).ok()?;
        let slot = self.slots.get_mut(index)?;
        if slot.generation != id.generation {
            return None;
        }
        let entry = slot.entry.as_ref()?;
        let outcome = entry.terminal?;
        let entry = slot.entry.take().expect("entry was checked above");
        self.buffered_multishot_results = self
            .buffered_multishot_results
            .saturating_sub(entry.multishot_results.len());
        let reusable = slot.generation != u32::MAX;
        if reusable {
            slot.generation += 1;
        }
        self.active = self.active.saturating_sub(1);
        if reusable {
            self.free.push(index);
        }
        Some(TerminalSubmission {
            id,
            outcome,
            submission: entry.submission,
            multishot_results: entry.multishot_results,
        })
    }

    /// Stops admission and requests cancellation for every active operation.
    pub fn begin_shutdown(&mut self) -> Vec<CompletionId> {
        self.accepting = false;
        let mut pending = Vec::with_capacity(self.active);
        for (index, slot) in self.slots.iter_mut().enumerate() {
            let Some(entry) = slot.entry.as_mut() else {
                continue;
            };
            if entry.terminal.is_none() {
                entry.state = ActiveState::CancelRequested;
                pending.push(CompletionId {
                    slot: u32::try_from(index).expect("capacity validation bounds slot indices"),
                    generation: slot.generation,
                });
            }
        }
        pending
    }

    /// Returns how many resources remain owned by active or terminal slots.
    pub const fn active(&self) -> usize {
        self.active
    }

    /// Returns the retained nonterminal multishot result count.
    ///
    /// This never exceeds the configured table capacity, even when the kernel
    /// produces an unbounded stream of multishot CQEs.
    pub const fn buffered_multishot_results(&self) -> usize {
        self.buffered_multishot_results
    }

    /// Returns the active state for a generation-fenced identity.
    pub fn state(&self, id: CompletionId) -> Option<ActiveState> {
        self.entry(id).map(|entry| entry.state)
    }

    fn finalize(&mut self, id: CompletionId, outcome: TerminalOutcome) -> ApplyResult {
        let Some(entry) = self.entry_mut(id) else {
            return ApplyResult::Stale;
        };
        if entry.terminal.is_some() {
            return ApplyResult::Stale;
        }
        entry.terminal = Some(outcome);
        ApplyResult::Finalized(outcome)
    }

    fn entry(&self, id: CompletionId) -> Option<&Entry<R>> {
        self.slots
            .get(usize::try_from(id.slot).ok()?)
            .filter(|slot| slot.generation == id.generation)
            .and_then(|slot| slot.entry.as_ref())
    }

    fn entry_mut(&mut self, id: CompletionId) -> Option<&mut Entry<R>> {
        self.slots
            .get_mut(usize::try_from(id.slot).ok()?)
            .filter(|slot| slot.generation == id.generation)
            .and_then(|slot| slot.entry.as_mut())
    }
}

/// Invalid bounded completion-table capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompletionConfigError;

impl fmt::Display for CompletionConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "completion capacity must be between one and u32::MAX"
        )
    }
}

impl std::error::Error for CompletionConfigError {}

#[cfg(test)]
mod tests {
    use super::{
        AdmissionErrorKind, ApplyResult, CompletionOperation, CompletionTable, OwnedSubmission,
        TerminalOutcome,
    };

    #[test]
    fn exhausted_generation_retires_the_slot_instead_of_permitting_aba() {
        let mut table = CompletionTable::new(1).unwrap();
        table.slots[0].generation = u32::MAX;
        let id = table
            .admit(OwnedSubmission {
                operation: CompletionOperation::Timeout,
                resource: (),
            })
            .unwrap();
        assert_eq!(
            table.apply_completion(id.user_data(), 0, false),
            ApplyResult::Finalized(TerminalOutcome::Completed(0))
        );
        let _terminal = table.take_terminal(id).unwrap();
        let rejected = table
            .admit(OwnedSubmission {
                operation: CompletionOperation::Timeout,
                resource: (),
            })
            .unwrap_err();
        assert_eq!(rejected.kind, AdmissionErrorKind::Full);
    }
}
