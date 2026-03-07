//! Crash-injected activation and rollback recovery coverage.

use faultkeep_agent::{
    activation::{
        ActivationBackend, ActivationEngine, ActivationError, ActivationObserver,
        ActivationOutcome, ActivationRecord, ActivationStep, GenerationValue, RecoveryAction,
    },
    admission::Generation,
    artifact_store::ReleaseId,
};
use std::{
    fs, io,
    path::PathBuf,
    process,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

static NEXT_ROOT: AtomicU64 = AtomicU64::new(1);

struct TestRoot(PathBuf);

impl TestRoot {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "faultkeep-activation-{}-{}",
            process::id(),
            NEXT_ROOT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).expect("test root");
        Self(path)
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0)
            && error.kind() != io::ErrorKind::NotFound
        {
            panic!("cleanup failed: {error}");
        }
    }
}

#[derive(Clone)]
struct Backend(Arc<Mutex<BackendState>>);

struct BackendState {
    current: Option<ReleaseId>,
    target_ready: bool,
    previous_ready: bool,
    calls: Vec<String>,
    retired: Vec<ReleaseId>,
}

impl Backend {
    fn new(target_ready: bool, previous_ready: bool) -> Self {
        Self(Arc::new(Mutex::new(BackendState {
            current: Some(release("old")),
            target_ready,
            previous_ready,
            calls: Vec::new(),
            retired: Vec::new(),
        })))
    }

    fn call(&self, name: &str) {
        self.0
            .lock()
            .expect("backend lock")
            .calls
            .push(name.to_owned());
    }
}

impl ActivationBackend for Backend {
    fn fetch(&mut self, _plugin: &str, _target: &ReleaseId) -> Result<(), ActivationError> {
        self.call("fetch");
        Ok(())
    }
    fn verify(&mut self, _plugin: &str, _target: &ReleaseId) -> Result<(), ActivationError> {
        self.call("verify");
        Ok(())
    }
    fn unpack(&mut self, _plugin: &str, _target: &ReleaseId) -> Result<(), ActivationError> {
        self.call("unpack");
        Ok(())
    }
    fn validate(&mut self, _plugin: &str, _target: &ReleaseId) -> Result<(), ActivationError> {
        self.call("validate");
        Ok(())
    }
    fn sync_staging(&mut self, _plugin: &str, _target: &ReleaseId) -> Result<(), ActivationError> {
        self.call("sync");
        Ok(())
    }
    fn publish(&mut self, _plugin: &str, _target: &ReleaseId) -> Result<(), ActivationError> {
        self.call("publish");
        Ok(())
    }
    fn current(&mut self, _plugin: &str) -> Result<Option<ReleaseId>, ActivationError> {
        Ok(self.0.lock().expect("backend lock").current.clone())
    }
    fn record_previous(
        &mut self,
        _plugin: &str,
        _previous: Option<&ReleaseId>,
    ) -> Result<(), ActivationError> {
        self.call("previous");
        Ok(())
    }
    fn request_generation(
        &mut self,
        _plugin: &str,
        release: &ReleaseId,
        _generation: Generation,
    ) -> Result<(), ActivationError> {
        self.call(&format!("request:{}", release.as_str()));
        Ok(())
    }
    fn is_ready(
        &mut self,
        _plugin: &str,
        release: &ReleaseId,
        _generation: Generation,
    ) -> Result<bool, ActivationError> {
        let state = self.0.lock().expect("backend lock");
        Ok(if release.as_str() == "new" {
            state.target_ready
        } else {
            state.previous_ready
        })
    }
    fn commit_current(
        &mut self,
        _plugin: &str,
        release: &ReleaseId,
    ) -> Result<(), ActivationError> {
        self.0.lock().expect("backend lock").current = Some(release.clone());
        Ok(())
    }
    fn schedule_retirement(
        &mut self,
        _plugin: &str,
        release: &ReleaseId,
    ) -> Result<(), ActivationError> {
        self.0
            .lock()
            .expect("backend lock")
            .retired
            .push(release.clone());
        Ok(())
    }
}

struct FailAt {
    remaining: usize,
}

impl ActivationObserver for FailAt {
    fn completed(&mut self, record: &ActivationRecord) -> Result<(), ActivationError> {
        self.remaining = self.remaining.saturating_sub(1);
        if self.remaining == 0 {
            Err(ActivationError::Interrupted(record.step))
        } else {
            Ok(())
        }
    }
}

fn release(value: &str) -> ReleaseId {
    ReleaseId::new(value).expect("release ID")
}

fn generation(value: u64) -> Generation {
    Generation::new(value).expect("non-zero generation")
}

#[test]
fn crash_after_every_commit_arrow_recovers_to_one_committed_release() {
    let durable_steps = 11;
    for fail_at in 1..=durable_steps {
        let root = TestRoot::new();
        let backend = Backend::new(true, true);
        let mut interrupted = ActivationEngine::with_observer(
            &root.0,
            backend.clone(),
            FailAt { remaining: fail_at },
        );
        assert!(matches!(
            interrupted.activate("worker-a", release("new"), generation(7)),
            Err(ActivationError::Interrupted(_))
        ));

        let mut recovered = ActivationEngine::new(&root.0, backend.clone());
        assert_eq!(
            recovered.recover("worker-a").expect("recovery"),
            Some(ActivationOutcome::Committed {
                release: release("new")
            })
        );
        let state = backend.0.lock().expect("backend lock");
        assert_eq!(state.current.as_ref().map(ReleaseId::as_str), Some("new"));
        assert!(state.retired.iter().any(|item| item.as_str() == "old"));
    }
}

#[test]
fn readiness_failure_requires_previous_release_readiness_before_success() {
    let root = TestRoot::new();
    let backend = Backend::new(false, true);
    let mut engine = ActivationEngine::new(&root.0, backend.clone());
    assert_eq!(
        engine
            .activate("worker-a", release("new"), generation(7))
            .expect("rollback"),
        ActivationOutcome::RolledBack {
            release: release("old")
        }
    );
    let state = backend.0.lock().expect("backend lock");
    assert_eq!(state.current.as_ref().map(ReleaseId::as_str), Some("old"));
    assert!(
        state.retired.is_empty(),
        "last known-good must not be retired"
    );
}

#[test]
fn every_persisted_state_has_an_explicit_recovery_action() {
    let expected = [
        (ActivationStep::Fetched, RecoveryAction::ResumePreparation),
        (ActivationStep::Verified, RecoveryAction::ResumePreparation),
        (ActivationStep::Unpacked, RecoveryAction::ResumePreparation),
        (ActivationStep::Validated, RecoveryAction::ResumePreparation),
        (ActivationStep::Synced, RecoveryAction::ResumePreparation),
        (ActivationStep::Published, RecoveryAction::ResumePreparation),
        (
            ActivationStep::PreviousRecorded,
            RecoveryAction::ResumeActivation,
        ),
        (
            ActivationStep::GenerationRequested,
            RecoveryAction::ResumeActivation,
        ),
        (
            ActivationStep::ReadinessObserved,
            RecoveryAction::RecheckTargetReadiness,
        ),
        (ActivationStep::Committed, RecoveryAction::FinishCommit),
        (
            ActivationStep::RetirementScheduled,
            RecoveryAction::FinishCommit,
        ),
        (
            ActivationStep::RollbackRequested,
            RecoveryAction::ResumeRollback,
        ),
        (
            ActivationStep::RollbackReady,
            RecoveryAction::FinishRollback,
        ),
    ];
    for (step, recovery) in expected {
        let record = ActivationRecord {
            schema_version: 1,
            plugin: "worker-a".to_owned(),
            target: release("new"),
            previous: Some(release("old")),
            next_generation: GenerationValue::from_generation(generation(7)),
            step,
        };
        assert_eq!(record.recovery_action(), recovery);
    }
}

#[test]
fn corrupt_journal_fails_closed_without_backend_mutation() {
    let root = TestRoot::new();
    fs::write(root.0.join("worker-a.activation"), b"{not-json").expect("corrupt journal");
    let backend = Backend::new(true, true);
    let mut engine = ActivationEngine::new(&root.0, backend.clone());
    assert!(matches!(
        engine.recover("worker-a"),
        Err(ActivationError::Json(_))
    ));
    assert!(backend.0.lock().expect("backend lock").calls.is_empty());
}

#[test]
fn concurrent_restart_cannot_replace_an_owned_transaction() {
    let root = TestRoot::new();
    let backend = Backend::new(true, true);
    let mut first =
        ActivationEngine::with_observer(&root.0, backend.clone(), FailAt { remaining: 1 });
    assert!(matches!(
        first.activate("worker-a", release("new"), generation(7)),
        Err(ActivationError::Interrupted(ActivationStep::Fetched))
    ));
    let mut restarted = ActivationEngine::new(&root.0, backend);
    assert!(matches!(
        restarted.activate("worker-a", release("other"), generation(8)),
        Err(ActivationError::TransactionConflict)
    ));
}

#[test]
fn journal_filesystem_failure_is_reported_and_retry_can_converge() {
    let root = TestRoot::new();
    let blocked = root.0.join("blocked");
    fs::write(&blocked, b"not-a-directory").expect("blocking file");
    let backend = Backend::new(true, true);
    let mut engine = ActivationEngine::new(&blocked, backend.clone());
    assert!(matches!(
        engine.activate("worker-a", release("new"), generation(7)),
        Err(ActivationError::Io(_))
    ));

    fs::remove_file(&blocked).expect("remove injected failure");
    let mut retry = ActivationEngine::new(&blocked, backend);
    assert_eq!(
        retry
            .activate("worker-a", release("new"), generation(7))
            .expect("retry after filesystem recovery"),
        ActivationOutcome::Committed {
            release: release("new")
        }
    );
}

#[test]
fn crashes_in_each_rollback_state_recover_only_after_old_release_is_ready() {
    for fail_at in [9, 10] {
        let root = TestRoot::new();
        let backend = Backend::new(false, true);
        let mut interrupted = ActivationEngine::with_observer(
            &root.0,
            backend.clone(),
            FailAt { remaining: fail_at },
        );
        assert!(matches!(
            interrupted.activate("worker-a", release("new"), generation(7)),
            Err(ActivationError::Interrupted(
                ActivationStep::RollbackRequested | ActivationStep::RollbackReady
            ))
        ));
        let mut restarted = ActivationEngine::new(&root.0, backend.clone());
        assert_eq!(
            restarted.recover("worker-a").expect("rollback recovery"),
            Some(ActivationOutcome::RolledBack {
                release: release("old")
            })
        );
        assert_eq!(
            backend
                .0
                .lock()
                .expect("backend lock")
                .current
                .as_ref()
                .map(ReleaseId::as_str),
            Some("old")
        );
    }
}
