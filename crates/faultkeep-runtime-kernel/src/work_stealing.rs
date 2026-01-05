//! Work-stealing policy and explicit worker placement outcomes.

use crate::placement::{CpuSet, NumaNodeId};
use std::fmt;
use std::sync::Arc;

/// Pop order for a worker's own deque.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalOrder {
    /// Recently woken local work runs first.
    Lifo,
    /// Older local work runs first.
    Fifo,
}

/// Whether a worker checks external injection before its local deque.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InjectionPriority {
    /// Check externally injected work first.
    ExternalFirst,
    /// Prefer local work until the fairness budget expires.
    LocalFirst,
}

/// Explicit work-stealing scheduler policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkStealingConfig {
    /// Fixed number of worker threads.
    pub workers: usize,
    /// Maximum admitted tasks and runnable backlog.
    pub maximum_backlog: usize,
    /// Local pop order.
    pub local_order: LocalOrder,
    /// Maximum victims sampled after a successful steal.
    pub steal_batch_size: usize,
    /// Local polls permitted before injection is mandatory.
    pub fairness_budget: usize,
    /// Normal injection priority.
    pub injection_priority: InjectionPriority,
}

impl WorkStealingConfig {
    /// Rejects zero scheduler bounds before workers are started.
    pub fn validate(self) -> Result<Self, StealingSpawnError> {
        if self.workers == 0
            || self.maximum_backlog == 0
            || self.steal_batch_size == 0
            || self.fairness_budget == 0
        {
            Err(StealingSpawnError::InvalidConfig)
        } else {
            Ok(self)
        }
    }
}

/// CPU and node assignment for one workload worker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerBinding {
    /// Explicit NUMA node.
    pub node: NumaNodeId,
    /// CPU set applied to the worker.
    pub cpus: CpuSet,
}

/// Result of applying one worker binding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerPlacementStatus {
    /// Worker index.
    pub worker: usize,
    /// Requested binding.
    pub binding: WorkerBinding,
    /// Fallback reason when affinity could not be applied.
    pub fallback_reason: Option<String>,
}

/// Topology-aware worker startup and stealing policy.
pub struct WorkerPlacement {
    bindings: Vec<WorkerBinding>,
    strict: bool,
    apply: Arc<AffinityApply>,
}

type AffinityApply = dyn Fn(&CpuSet) -> Result<(), String> + Send + Sync;

impl WorkerPlacement {
    /// Creates a placement policy. Strict failures prevent executor readiness.
    pub fn new<F>(
        bindings: Vec<WorkerBinding>,
        cross_node_after: usize,
        strict: bool,
        apply: F,
    ) -> Result<Self, StealingSpawnError>
    where
        F: Fn(&CpuSet) -> Result<(), String> + Send + Sync + 'static,
    {
        if bindings.is_empty() || cross_node_after == 0 {
            return Err(StealingSpawnError::InvalidConfig);
        }
        Ok(Self {
            bindings,
            strict,
            apply: Arc::new(apply),
        })
    }
}

impl WorkerPlacement {
    /// Applies this policy to one worker during the course's manual stage.
    pub fn apply_worker(&self, worker: usize) -> Result<WorkerPlacementStatus, String> {
        apply_worker_placement(worker, Some(self)).map(|status| status.expect("policy supplied"))
    }
}

fn apply_worker_placement(
    worker: usize,
    placement: Option<&WorkerPlacement>,
) -> Result<Option<WorkerPlacementStatus>, String> {
    let Some(placement) = placement else {
        return Ok(None);
    };
    let binding = placement
        .bindings
        .get(worker)
        .cloned()
        .ok_or_else(|| "worker binding is missing".to_owned())?;
    match (placement.apply)(&binding.cpus) {
        Ok(()) => Ok(Some(WorkerPlacementStatus {
            worker,
            binding,
            fallback_reason: None,
        })),
        Err(reason) if placement.strict => Err(reason),
        Err(reason) => Ok(Some(WorkerPlacementStatus {
            worker,
            binding,
            fallback_reason: Some(reason),
        })),
    }
}

/// Work-stealing admission error.
#[derive(Debug)]
pub enum StealingSpawnError {
    /// Configuration contains a zero or inconsistent bound.
    InvalidConfig,
    /// The task backlog is full.
    Full,
    /// Shutdown has begun.
    Closed,
    /// A worker could not be started.
    Thread(std::io::Error),
    /// Strict worker placement prevented readiness.
    Placement(String),
}

/// Work-stealing task outcome error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StealingJoinError {
    /// Shutdown cancelled the task.
    Cancelled,
    /// Task panic was contained.
    Panicked,
}

/// Work-stealing shutdown failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StealingShutdownError {
    /// A worker unwound outside the task boundary.
    WorkerPanicked,
}

macro_rules! error_display {
    ($type:ty) => {
        impl fmt::Display for $type {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{self:?}")
            }
        }
        impl std::error::Error for $type {}
    };
}
error_display!(StealingSpawnError);
error_display!(StealingJoinError);
error_display!(StealingShutdownError);

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> WorkStealingConfig {
        WorkStealingConfig {
            workers: 2,
            maximum_backlog: 8,
            local_order: LocalOrder::Lifo,
            steal_batch_size: 4,
            fairness_budget: 8,
            injection_priority: InjectionPriority::LocalFirst,
        }
    }

    #[test]
    fn each_zero_bound_is_rejected_independently() {
        assert_eq!(config().validate().unwrap(), config());
        for field in 0..4 {
            let mut candidate = config();
            match field {
                0 => candidate.workers = 0,
                1 => candidate.maximum_backlog = 0,
                2 => candidate.steal_batch_size = 0,
                _ => candidate.fairness_budget = 0,
            }
            assert!(matches!(
                candidate.validate(),
                Err(StealingSpawnError::InvalidConfig)
            ));
        }
    }

    fn binding() -> WorkerBinding {
        WorkerBinding {
            node: NumaNodeId::new(0),
            cpus: CpuSet::new([crate::placement::CpuId::new(0)]).unwrap(),
        }
    }

    #[test]
    fn placement_rejects_empty_bindings_and_zero_threshold() {
        assert!(matches!(
            WorkerPlacement::new(vec![], 1, true, |_| Ok(())),
            Err(StealingSpawnError::InvalidConfig)
        ));
        assert!(matches!(
            WorkerPlacement::new(vec![binding()], 0, true, |_| Ok(())),
            Err(StealingSpawnError::InvalidConfig)
        ));
    }

    #[test]
    fn affinity_success_strict_failure_and_fallback_are_distinct() {
        assert!(apply_worker_placement(0, None).unwrap().is_none());
        let success = WorkerPlacement::new(vec![binding()], 1, true, |_| Ok(())).unwrap();
        let status = success.apply_worker(0).unwrap();
        assert_eq!(status.worker, 0);
        assert_eq!(status.binding, binding());
        assert_eq!(status.fallback_reason, None);
        assert!(success.apply_worker(1).is_err());
        let strict =
            WorkerPlacement::new(vec![binding()], 1, true, |_| Err("denied".into())).unwrap();
        assert_eq!(strict.apply_worker(0).unwrap_err(), "denied");
        let fallback =
            WorkerPlacement::new(vec![binding()], 1, false, |_| Err("denied".into())).unwrap();
        assert_eq!(
            fallback.apply_worker(0).unwrap().fallback_reason.as_deref(),
            Some("denied")
        );
    }
}
