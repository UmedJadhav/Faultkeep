//! Deterministic capacity, parity, and resumable-soak gate tests.

use faultkeep_qualification::capacity::{
    CapacityError, CapacityEvidence, CapacityObservation, CapacityThresholds, QualificationClock,
    ResourceCounters, ResourceMetrics, SoakRecorder,
};
use faultkeep_qualification::performance::{IoBackend, TestEnvironment};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

struct FakeClock(Rc<Cell<u64>>);
impl QualificationClock for FakeClock {
    fn now_micros(&self) -> u64 {
        self.0.get()
    }
}

struct FakeMetrics(RefCell<VecDeque<ResourceCounters>>);
impl ResourceMetrics for FakeMetrics {
    fn observe(&self) -> Result<ResourceCounters, CapacityError> {
        self.0
            .borrow_mut()
            .pop_front()
            .ok_or(CapacityError::MetricsUnavailable)
    }
}

fn metrics(values: Vec<ResourceCounters>) -> FakeMetrics {
    FakeMetrics(RefCell::new(values.into()))
}
fn counters(errors: u64) -> ResourceCounters {
    ResourceCounters {
        rss_bytes: 100,
        file_descriptors: 10,
        threads: 4,
        errors,
    }
}
fn environment() -> TestEnvironment {
    TestEnvironment {
        hardware: "controlled-host".into(),
        kernel: "6.12".into(),
        compiler: "rustc".into(),
        configuration_digest: "a".repeat(64),
    }
}
fn observation(backend: IoBackend, throughput: u64) -> CapacityObservation {
    CapacityObservation {
        backend,
        completed: throughput,
        errors: 0,
        elapsed_micros: 1_000_000,
        latency_micros: vec![10, 20, 30, 40, 50],
        rss_bytes: 100,
        file_descriptors: 10,
        threads: 4,
        collapse_throughput_per_second: throughput * 2,
        environment: environment(),
        externally_observed: true,
    }
}
fn thresholds() -> CapacityThresholds {
    CapacityThresholds {
        minimum_throughput_per_second: 900,
        maximum_p99_latency_micros: 100,
        maximum_error_basis_points: 1,
        maximum_rss_bytes: 1_000,
        maximum_file_descriptors: 20,
        maximum_threads: 8,
        minimum_headroom_basis_points: 4_000,
        maximum_backend_delta_basis_points: 1_000,
    }
}

fn completed_soak(run_id: &str) -> faultkeep_qualification::capacity::SoakCheckpoint {
    let time = Rc::new(Cell::new(0));
    let clock = FakeClock(Rc::clone(&time));
    let mut recorder = SoakRecorder::start(
        clock,
        metrics(vec![counters(0), counters(0)]),
        run_id.into(),
        "b".repeat(64),
    )
    .unwrap();
    recorder.sample().unwrap();
    time.set(10);
    recorder.sample().unwrap();
    recorder.finish(10).unwrap()
}

#[test]
fn interruption_resume_preserves_only_real_samples() {
    let clock = FakeClock(Rc::new(Cell::new(10)));
    let mut recorder = SoakRecorder::start(
        clock,
        metrics(vec![counters(0)]),
        "resume".into(),
        "c".repeat(64),
    )
    .unwrap();
    recorder.sample().unwrap();
    let checkpoint = recorder.checkpoint();
    let clock = FakeClock(Rc::new(Cell::new(20)));
    let mut resumed = SoakRecorder::resume(clock, metrics(vec![counters(0)]), checkpoint).unwrap();
    resumed.sample().unwrap();
    let finished = resumed.finish(10).unwrap();
    assert_eq!(finished.samples.len(), 2);
    assert_eq!(finished.samples[1].sequence, 1);
}

#[test]
fn thresholds_and_backend_parity_fail_closed() {
    let evidence = CapacityEvidence {
        schema_version: 1,
        run_id: "capacity".into(),
        thresholds: thresholds(),
        observations: vec![
            observation(IoBackend::Epoll, 1_000),
            observation(IoBackend::IoUring, 1_000),
        ],
        soak: completed_soak("capacity"),
        payload_sha256: String::new(),
    }
    .seal()
    .unwrap();
    evidence.evaluate().unwrap();
    let mut slow = evidence.clone();
    slow.observations[0].latency_micros.push(1_000);
    slow = slow.seal().unwrap();
    assert_eq!(slow.evaluate(), Err(CapacityError::ThresholdFailed));
    let mut divergent = evidence;
    divergent.observations[1].completed = 500;
    divergent.thresholds.minimum_throughput_per_second = 400;
    divergent = divergent.seal().unwrap();
    assert_eq!(
        divergent.evaluate(),
        Err(CapacityError::BackendParityFailed)
    );
}

#[test]
fn templates_and_missing_observations_never_qualify() {
    let mut placeholder = observation(IoBackend::Epoll, 1_000);
    placeholder.externally_observed = false;
    let evidence = CapacityEvidence {
        schema_version: 1,
        run_id: "missing".into(),
        thresholds: thresholds(),
        observations: vec![placeholder, observation(IoBackend::IoUring, 1_000)],
        soak: completed_soak("missing"),
        payload_sha256: String::new(),
    }
    .seal()
    .unwrap();
    assert_eq!(
        evidence.evaluate(),
        Err(CapacityError::MissingRealObservation)
    );
}

#[test]
fn malformed_versions_digests_and_checkpoint_boundaries_fail_closed() {
    let base = CapacityEvidence {
        schema_version: 1,
        run_id: "capacity".into(),
        thresholds: thresholds(),
        observations: vec![
            observation(IoBackend::Epoll, 1_000),
            observation(IoBackend::IoUring, 1_000),
        ],
        soak: completed_soak("capacity"),
        payload_sha256: String::new(),
    }
    .seal()
    .unwrap();

    let mut future = base.clone();
    future.schema_version = 2;
    future = future.seal().unwrap();
    assert_eq!(future.evaluate(), Err(CapacityError::InvalidEvidence));

    let time = Rc::new(Cell::new(0));
    assert!(matches!(
        SoakRecorder::start(
            FakeClock(time),
            metrics(vec![]),
            "run".into(),
            "A".repeat(64),
        ),
        Err(CapacityError::InvalidCheckpoint)
    ));

    let mut malformed = base;
    malformed.soak.last_observed_micros += 1;
    malformed = malformed.seal().unwrap();
    assert_eq!(malformed.evaluate(), Err(CapacityError::InvalidCheckpoint));
}
