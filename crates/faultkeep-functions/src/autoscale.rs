//! Deterministic scale-to-zero planning with hysteresis and drain safety.

use crate::model::FunctionSpec;
use std::error::Error;
use std::fmt;

/// Autoscaler observations from one immutable snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScaleInput {
    /// Store-clock time.
    pub now_ms: u64,
    /// Current leader fence.
    pub controller_epoch: u64,
    /// Durable queued work.
    pub queued: u64,
    /// Admitted active work.
    pub admitted: u64,
    /// Exponentially observed execution duration.
    pub observed_duration_ms: u64,
    /// Ready current-revision workers.
    pub ready_instances: u32,
    /// Maximum workers that currently fit node capacity.
    pub capacity_instances: u32,
}

/// Rate bounds for deterministic scaling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AutoscalePolicy {
    /// Planning interval used for duration pressure.
    pub target_window_ms: u64,
    /// Maximum workers added in one decision.
    pub scale_up_step: u32,
    /// Maximum workers removed in one decision.
    pub scale_down_step: u32,
}

/// Explainable autoscaling result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScaleDecision {
    /// Desired current-revision worker count.
    pub desired_instances: u32,
    /// Why the target was bounded.
    pub reason: ScaleReason,
    /// Leader fence attached to the resulting desired state.
    pub controller_epoch: u64,
}

/// Deterministic scaling reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScaleReason {
    /// Current demand determines the target.
    Demand,
    /// The configured minimum determines the target.
    Minimum,
    /// An idle target is retained during scale-down hysteresis.
    IdleHysteresis,
    /// Existing workers are being drained.
    Draining,
    /// Available capacity bounds the desired target.
    CapacityShortage,
    /// The target did not change.
    Stable,
}

/// Function-specific autoscaler memory.
pub struct Autoscaler {
    policy: AutoscalePolicy,
    desired: u32,
    idle_since_ms: Option<u64>,
    controller_epoch: u64,
}

impl Autoscaler {
    /// Creates a fenced autoscaler.
    pub fn new(policy: AutoscalePolicy, controller_epoch: u64) -> Result<Self, AutoscaleError> {
        if policy.target_window_ms == 0
            || policy.scale_up_step == 0
            || policy.scale_down_step == 0
            || controller_epoch == 0
        {
            return Err(AutoscaleError::InvalidPolicy);
        }
        Ok(Self {
            policy,
            desired: 0,
            idle_since_ms: None,
            controller_epoch,
        })
    }

    /// Computes one rate-limited desired count.
    pub fn decide(
        &mut self,
        spec: &FunctionSpec,
        input: ScaleInput,
    ) -> Result<ScaleDecision, AutoscaleError> {
        spec.validate().map_err(|_| AutoscaleError::InvalidPolicy)?;
        if input.controller_epoch < self.controller_epoch {
            return Err(AutoscaleError::Fenced);
        }
        if input.controller_epoch > self.controller_epoch {
            self.controller_epoch = input.controller_epoch;
        }
        let concurrency = u64::from(spec.max_concurrency_per_instance);
        let duration_pressure = input
            .queued
            .checked_mul(input.observed_duration_ms)
            .ok_or(AutoscaleError::Overflow)?;
        let duration_slots = ceil_div(duration_pressure, self.policy.target_window_ms)?;
        let demand_slots = input
            .queued
            .checked_add(input.admitted)
            .and_then(|value| value.checked_add(duration_slots))
            .ok_or(AutoscaleError::Overflow)?;
        let demand_instances =
            u32::try_from(ceil_div(demand_slots, concurrency)?).unwrap_or(u32::MAX);
        let active_floor =
            u32::try_from(ceil_div(input.admitted, concurrency)?).unwrap_or(u32::MAX);
        let mut raw = demand_instances
            .max(active_floor)
            .max(spec.min_instances)
            .min(spec.max_instances);
        let mut reason = if raw == spec.min_instances && demand_slots == 0 {
            ScaleReason::Minimum
        } else if raw > self.desired {
            ScaleReason::Demand
        } else {
            ScaleReason::Stable
        };

        if demand_slots == 0 {
            let idle_since = *self.idle_since_ms.get_or_insert(input.now_ms);
            if input.now_ms.saturating_sub(idle_since) < spec.idle_hysteresis_ms {
                raw = raw.max(self.desired);
                reason = ScaleReason::IdleHysteresis;
            }
        } else {
            self.idle_since_ms = None;
        }

        let upper = self
            .desired
            .saturating_add(self.policy.scale_up_step)
            .min(spec.max_instances);
        let lower = self
            .desired
            .saturating_sub(self.policy.scale_down_step)
            .max(active_floor)
            .min(spec.max_instances)
            .min(upper);
        let mut desired = raw.clamp(lower, upper);
        if desired < input.ready_instances && input.admitted > 0 {
            reason = ScaleReason::Draining;
        }
        if desired > input.capacity_instances {
            desired = input
                .capacity_instances
                .max(active_floor.min(input.ready_instances))
                .min(spec.max_instances);
            reason = ScaleReason::CapacityShortage;
        }
        self.desired = desired;
        Ok(ScaleDecision {
            desired_instances: desired,
            reason,
            controller_epoch: self.controller_epoch,
        })
    }
}

fn ceil_div(value: u64, divisor: u64) -> Result<u64, AutoscaleError> {
    if divisor == 0 {
        return Err(AutoscaleError::InvalidPolicy);
    }
    Ok(value / divisor + u64::from(!value.is_multiple_of(divisor)))
}

/// Autoscaling input failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AutoscaleError {
    /// Policy values are inconsistent or unbounded.
    InvalidPolicy,
    /// The controller epoch is stale.
    Fenced,
    /// Checked integer accounting overflowed.
    Overflow,
}
impl fmt::Display for AutoscaleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "autoscaling error: {self:?}")
    }
}
impl Error for AutoscaleError {}
