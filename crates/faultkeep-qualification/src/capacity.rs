//! Deterministic capacity and resumable soak evidence.
#![allow(
    missing_docs,
    reason = "serialized field names are the evidence schema"
)]

use crate::performance::{IoBackend, TestEnvironment};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{error::Error, fmt};

/// Release thresholds declared before a workload starts.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityThresholds {
    pub minimum_throughput_per_second: u64,
    pub maximum_p99_latency_micros: u64,
    pub maximum_error_basis_points: u16,
    pub maximum_rss_bytes: u64,
    pub maximum_file_descriptors: u32,
    pub maximum_threads: u32,
    pub minimum_headroom_basis_points: u16,
    pub maximum_backend_delta_basis_points: u16,
}

/// A real, externally observed workload interval.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityObservation {
    pub backend: IoBackend,
    pub completed: u64,
    pub errors: u64,
    pub elapsed_micros: u64,
    pub latency_micros: Vec<u64>,
    pub rss_bytes: u64,
    pub file_descriptors: u32,
    pub threads: u32,
    pub collapse_throughput_per_second: u64,
    pub environment: TestEnvironment,
    /// False for templates or synthetic placeholders; such data never qualifies.
    pub externally_observed: bool,
}

impl CapacityObservation {
    pub fn throughput_per_second(&self) -> u64 {
        self.completed
            .saturating_mul(1_000_000)
            .checked_div(self.elapsed_micros)
            .unwrap_or(0)
    }

    pub fn p99_latency_micros(&self) -> Option<u64> {
        let mut values = self.latency_micros.clone();
        values.sort_unstable();
        let rank = values.len().saturating_mul(99).div_ceil(100);
        values.get(rank.saturating_sub(1)).copied()
    }
}

/// Resource counters sampled by a soak recorder.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceCounters {
    pub rss_bytes: u64,
    pub file_descriptors: u32,
    pub threads: u32,
    pub errors: u64,
}

/// Resumable checkpoint. It is evidence input, not evidence of elapsed work by itself.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SoakCheckpoint {
    pub schema_version: u32,
    pub run_id: String,
    pub configuration_digest: String,
    pub started_micros: u64,
    pub last_observed_micros: u64,
    pub next_sequence: u64,
    pub samples: Vec<CheckpointSample>,
    pub complete: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointSample {
    pub sequence: u64,
    pub observed_micros: u64,
    pub counters: ResourceCounters,
    pub externally_observed: bool,
}

/// Clock boundary used by deterministic tests and the production recorder.
pub trait QualificationClock {
    fn now_micros(&self) -> u64;
}

/// Metrics boundary used by deterministic tests and the production recorder.
pub trait ResourceMetrics {
    fn observe(&self) -> Result<ResourceCounters, CapacityError>;
}

/// Checkpointing recorder that never fills gaps after interruption.
pub struct SoakRecorder<C, M> {
    clock: C,
    metrics: M,
    checkpoint: SoakCheckpoint,
}

impl<C: QualificationClock, M: ResourceMetrics> SoakRecorder<C, M> {
    pub fn start(
        clock: C,
        metrics: M,
        run_id: String,
        configuration_digest: String,
    ) -> Result<Self, CapacityError> {
        validate_identity(&run_id, &configuration_digest)?;
        let now = clock.now_micros();
        Ok(Self {
            clock,
            metrics,
            checkpoint: SoakCheckpoint {
                schema_version: 1,
                run_id,
                configuration_digest,
                started_micros: now,
                last_observed_micros: now,
                next_sequence: 0,
                samples: Vec::new(),
                complete: false,
            },
        })
    }

    pub fn resume(clock: C, metrics: M, checkpoint: SoakCheckpoint) -> Result<Self, CapacityError> {
        validate_checkpoint(&checkpoint)?;
        if checkpoint.complete || clock.now_micros() < checkpoint.last_observed_micros {
            return Err(CapacityError::InvalidCheckpoint);
        }
        Ok(Self {
            clock,
            metrics,
            checkpoint,
        })
    }

    pub fn sample(&mut self) -> Result<(), CapacityError> {
        let observed_micros = self.clock.now_micros();
        if observed_micros < self.checkpoint.last_observed_micros {
            return Err(CapacityError::ClockRegressed);
        }
        let counters = self.metrics.observe()?;
        self.checkpoint.samples.push(CheckpointSample {
            sequence: self.checkpoint.next_sequence,
            observed_micros,
            counters,
            externally_observed: true,
        });
        self.checkpoint.next_sequence = self.checkpoint.next_sequence.saturating_add(1);
        self.checkpoint.last_observed_micros = observed_micros;
        Ok(())
    }

    pub fn checkpoint(&self) -> SoakCheckpoint {
        self.checkpoint.clone()
    }

    pub fn finish(mut self, minimum_duration_micros: u64) -> Result<SoakCheckpoint, CapacityError> {
        if self
            .checkpoint
            .last_observed_micros
            .saturating_sub(self.checkpoint.started_micros)
            < minimum_duration_micros
            || self.checkpoint.samples.len() < 2
        {
            return Err(CapacityError::IncompleteSoak);
        }
        self.checkpoint.complete = true;
        Ok(self.checkpoint)
    }
}

/// Canonical, unsigned payload suitable for an external signer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityEvidence {
    pub schema_version: u32,
    pub run_id: String,
    pub thresholds: CapacityThresholds,
    pub observations: Vec<CapacityObservation>,
    pub soak: SoakCheckpoint,
    /// SHA-256 of the same structure with this field empty.
    pub payload_sha256: String,
}

impl CapacityEvidence {
    pub fn seal(mut self) -> Result<Self, CapacityError> {
        self.payload_sha256.clear();
        self.payload_sha256 =
            hex_digest(&serde_json::to_vec(&self).map_err(|_| CapacityError::InvalidEvidence)?);
        Ok(self)
    }

    pub fn evaluate(&self) -> Result<(), CapacityError> {
        let mut unsigned = self.clone();
        unsigned.payload_sha256.clear();
        let digest =
            hex_digest(&serde_json::to_vec(&unsigned).map_err(|_| CapacityError::InvalidEvidence)?);
        if self.schema_version != 1
            || self.run_id != self.soak.run_id
            || self.thresholds.minimum_throughput_per_second == 0
            || self.thresholds.maximum_p99_latency_micros == 0
            || self.thresholds.maximum_rss_bytes == 0
            || self.thresholds.maximum_file_descriptors == 0
            || self.thresholds.maximum_threads == 0
            || self.thresholds.minimum_headroom_basis_points > 10_000
            || self.thresholds.maximum_error_basis_points > 10_000
            || self.thresholds.maximum_backend_delta_basis_points > 10_000
            || digest != self.payload_sha256
        {
            return Err(CapacityError::InvalidEvidence);
        }
        if !self.soak.complete
            || self.observations.is_empty()
            || self
                .observations
                .iter()
                .any(|item| !item.externally_observed)
            || self
                .soak
                .samples
                .iter()
                .any(|sample| !sample.externally_observed)
        {
            return Err(CapacityError::MissingRealObservation);
        }
        validate_checkpoint(&self.soak)?;
        for observation in &self.observations {
            let throughput = observation.throughput_per_second();
            let p99 = observation
                .p99_latency_micros()
                .ok_or(CapacityError::ThresholdFailed)?;
            let errors = observation
                .errors
                .saturating_mul(10_000)
                .checked_div(observation.completed.saturating_add(observation.errors))
                .unwrap_or(u64::MAX);
            let headroom = observation
                .collapse_throughput_per_second
                .saturating_sub(throughput)
                .saturating_mul(10_000)
                .checked_div(observation.collapse_throughput_per_second)
                .unwrap_or(0);
            if throughput < self.thresholds.minimum_throughput_per_second
                || p99 > self.thresholds.maximum_p99_latency_micros
                || errors > u64::from(self.thresholds.maximum_error_basis_points)
                || observation.rss_bytes > self.thresholds.maximum_rss_bytes
                || observation.file_descriptors > self.thresholds.maximum_file_descriptors
                || observation.threads > self.thresholds.maximum_threads
                || headroom < u64::from(self.thresholds.minimum_headroom_basis_points)
            {
                return Err(CapacityError::ThresholdFailed);
            }
        }
        let epoll = self
            .observations
            .iter()
            .find(|item| item.backend == IoBackend::Epoll)
            .ok_or(CapacityError::BackendParityMissing)?;
        let ring = self
            .observations
            .iter()
            .find(|item| item.backend == IoBackend::IoUring)
            .ok_or(CapacityError::BackendParityMissing)?;
        if epoll.environment != ring.environment {
            return Err(CapacityError::BackendParityMissing);
        }
        let high = epoll
            .throughput_per_second()
            .max(ring.throughput_per_second());
        let delta = epoll
            .throughput_per_second()
            .abs_diff(ring.throughput_per_second())
            .saturating_mul(10_000)
            .checked_div(high)
            .unwrap_or(0);
        let epoll_p99 = epoll
            .p99_latency_micros()
            .ok_or(CapacityError::BackendParityMissing)?;
        let ring_p99 = ring
            .p99_latency_micros()
            .ok_or(CapacityError::BackendParityMissing)?;
        let latency_high = epoll_p99.max(ring_p99);
        let latency_delta = epoll_p99
            .abs_diff(ring_p99)
            .saturating_mul(10_000)
            .checked_div(latency_high)
            .unwrap_or(0);
        if delta > u64::from(self.thresholds.maximum_backend_delta_basis_points)
            || latency_delta > u64::from(self.thresholds.maximum_backend_delta_basis_points)
        {
            return Err(CapacityError::BackendParityFailed);
        }
        Ok(())
    }
}

fn validate_identity(run_id: &str, digest: &str) -> Result<(), CapacityError> {
    if run_id.is_empty()
        || run_id.len() > 128
        || run_id
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')))
        || digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Err(CapacityError::InvalidCheckpoint)
    } else {
        Ok(())
    }
}

fn validate_checkpoint(checkpoint: &SoakCheckpoint) -> Result<(), CapacityError> {
    validate_identity(&checkpoint.run_id, &checkpoint.configuration_digest)?;
    let ordered = checkpoint.samples.windows(2).all(|pair| {
        pair[0].sequence + 1 == pair[1].sequence
            && pair[0].observed_micros <= pair[1].observed_micros
    });
    let boundaries_match = match (checkpoint.samples.first(), checkpoint.samples.last()) {
        (Some(first), Some(last)) => {
            first.sequence == 0
                && first.observed_micros >= checkpoint.started_micros
                && last.observed_micros == checkpoint.last_observed_micros
        }
        (None, None) => {
            checkpoint.next_sequence == 0
                && checkpoint.last_observed_micros == checkpoint.started_micros
                && !checkpoint.complete
        }
        _ => false,
    };
    if checkpoint.schema_version != 1
        || !ordered
        || !boundaries_match
        || checkpoint.next_sequence != checkpoint.samples.len() as u64
    {
        Err(CapacityError::InvalidCheckpoint)
    } else {
        Ok(())
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapacityError {
    InvalidCheckpoint,
    ClockRegressed,
    MetricsUnavailable,
    IncompleteSoak,
    InvalidEvidence,
    MissingRealObservation,
    ThresholdFailed,
    BackendParityMissing,
    BackendParityFailed,
}
impl fmt::Display for CapacityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "capacity qualification failed: {self:?}")
    }
}
impl Error for CapacityError {}
