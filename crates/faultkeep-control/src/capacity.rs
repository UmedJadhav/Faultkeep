//! Deterministic planning for durable function capacity demands.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

/// Maximum number of pending demands consumed by one reconciliation transaction.
pub const MAX_CAPACITY_DEMAND_BATCH: usize = 100;

/// One durable, metadata-only request for warm function capacity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionCapacityDemand {
    /// Resource version that identifies the durable command and intent.
    pub resource_version: u64,
    /// Owning project.
    pub project_id: String,
    /// Target function.
    pub function_id: String,
    /// Immutable target revision.
    pub revision_id: String,
    /// Gateway coalescing ticket.
    pub ticket: u64,
    /// Absolute admission deadline in store-clock milliseconds.
    pub wait_until_ms: u64,
}

/// Validated catalog and current desired-state snapshot for one function.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionCapacityCatalog {
    /// Owning project.
    pub project_id: String,
    /// Function identity.
    pub function_id: String,
    /// Current immutable revision.
    pub revision_id: String,
    /// Configured minimum warm workers.
    pub min_instances: u32,
    /// Configured maximum workers.
    pub max_instances: u32,
    /// Maximum admitted invocations per worker.
    pub max_concurrency_per_instance: u32,
    /// Current durable target.
    pub desired_instances: u32,
}

impl FunctionCapacityCatalog {
    fn validate(&self) -> bool {
        !self.project_id.is_empty()
            && !self.function_id.is_empty()
            && !self.revision_id.is_empty()
            && self.max_instances > 0
            && self.min_instances <= self.max_instances
            && self.max_concurrency_per_instance > 0
            && self.desired_instances <= self.max_instances
    }
}

/// Terminal classification persisted for one demand.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapacityDemandTerminal {
    /// The desired warm target was durably established.
    Completed,
    /// The deadline elapsed before reconciliation.
    Expired,
    /// The referenced project, function, or revision was absent or inconsistent.
    InvalidCatalog,
}

/// Idempotent terminal decision for one durable intent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapacityDemandDecision {
    /// Resource version of the demand to transition.
    pub resource_version: u64,
    /// Terminal classification.
    pub terminal: CapacityDemandTerminal,
    /// Desired target to persist for successful demands.
    pub desired_instances: Option<u32>,
}

/// Leader-fenced, bounded capacity planner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FunctionCapacityReconciler {
    max_batch: usize,
}

impl FunctionCapacityReconciler {
    /// Creates a reconciler with a hard per-transaction demand bound.
    pub fn new(max_batch: usize) -> Result<Self, CapacityReconcileError> {
        if max_batch == 0 || max_batch > MAX_CAPACITY_DEMAND_BATCH {
            return Err(CapacityReconcileError::InvalidBound);
        }
        Ok(Self { max_batch })
    }

    /// Coalesces valid demands and returns deterministic terminal decisions.
    pub fn plan(
        &self,
        now_ms: u64,
        controller_epoch: u64,
        pending: &[FunctionCapacityDemand],
        catalog: &BTreeMap<(String, String), FunctionCapacityCatalog>,
    ) -> Result<Vec<CapacityDemandDecision>, CapacityReconcileError> {
        if controller_epoch == 0 {
            return Err(CapacityReconcileError::Fenced);
        }
        let mut selected = pending.iter().collect::<Vec<_>>();
        selected.sort_by_key(|demand| demand.resource_version);
        selected.truncate(self.max_batch);

        let mut valid_groups: BTreeMap<(&str, &str), Vec<&FunctionCapacityDemand>> =
            BTreeMap::new();
        let mut decisions = Vec::with_capacity(selected.len());
        for demand in selected {
            if demand.resource_version == 0 || demand.ticket == 0 || demand.wait_until_ms <= now_ms
            {
                decisions.push(CapacityDemandDecision {
                    resource_version: demand.resource_version,
                    terminal: CapacityDemandTerminal::Expired,
                    desired_instances: None,
                });
                continue;
            }
            valid_groups
                .entry((&demand.function_id, &demand.revision_id))
                .or_default()
                .push(demand);
        }

        for ((function_id, revision_id), demands) in valid_groups {
            let key = (function_id.to_owned(), revision_id.to_owned());
            let snapshot = catalog.get(&key);
            let valid_catalog = snapshot.is_some_and(|value| {
                value.validate()
                    && value.function_id == function_id
                    && value.revision_id == revision_id
            });
            let valid_count = snapshot.map_or(0, |value| {
                demands
                    .iter()
                    .filter(|demand| demand.project_id == value.project_id)
                    .count()
            });
            let desired = snapshot.filter(|_| valid_catalog).map(|value| {
                let queued = u64::try_from(valid_count).unwrap_or(u64::MAX);
                let concurrency = u64::from(value.max_concurrency_per_instance);
                let demand_instances = queued.div_ceil(concurrency).try_into().unwrap_or(u32::MAX);
                value
                    .desired_instances
                    .max(value.min_instances)
                    .max(demand_instances)
                    .max(1)
                    .min(value.max_instances)
            });
            for demand in demands {
                let valid = valid_catalog
                    && snapshot.is_some_and(|value| demand.project_id == value.project_id);
                decisions.push(CapacityDemandDecision {
                    resource_version: demand.resource_version,
                    terminal: if valid {
                        CapacityDemandTerminal::Completed
                    } else {
                        CapacityDemandTerminal::InvalidCatalog
                    },
                    desired_instances: if valid { desired } else { None },
                });
            }
        }
        decisions.sort_by_key(|decision| decision.resource_version);
        Ok(decisions)
    }
}

/// Capacity planning failure that must leave durable intents pending.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapacityReconcileError {
    /// The configured transaction batch is zero or exceeds the hard limit.
    InvalidBound,
    /// No valid leader fence was supplied.
    Fenced,
}

impl fmt::Display for CapacityReconcileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "capacity reconciliation error: {self:?}")
    }
}

impl Error for CapacityReconcileError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn demand(version: u64, ticket: u64, deadline: u64) -> FunctionCapacityDemand {
        FunctionCapacityDemand {
            resource_version: version,
            project_id: "project-1".into(),
            function_id: "function-1".into(),
            revision_id: "revision-1".into(),
            ticket,
            wait_until_ms: deadline,
        }
    }

    fn catalog(desired_instances: u32) -> BTreeMap<(String, String), FunctionCapacityCatalog> {
        let value = FunctionCapacityCatalog {
            project_id: "project-1".into(),
            function_id: "function-1".into(),
            revision_id: "revision-1".into(),
            min_instances: 0,
            max_instances: 10,
            max_concurrency_per_instance: 4,
            desired_instances,
        };
        BTreeMap::from([(
            (value.function_id.clone(), value.revision_id.clone()),
            value,
        )])
    }

    #[test]
    fn coalesces_demands_into_one_bounded_warm_target() {
        let decisions = FunctionCapacityReconciler::new(100)
            .expect("bound")
            .plan(
                100,
                7,
                &[demand(2, 2, 1_000), demand(1, 1, 1_000)],
                &catalog(0),
            )
            .expect("plan");
        assert_eq!(decisions.len(), 2);
        assert!(decisions.iter().all(|decision| {
            decision.terminal == CapacityDemandTerminal::Completed
                && decision.desired_instances == Some(1)
        }));
    }

    #[test]
    fn retry_after_commit_is_idempotent() {
        let reconciler = FunctionCapacityReconciler::new(100).expect("bound");
        let first = reconciler
            .plan(100, 7, &[demand(1, 1, 1_000)], &catalog(0))
            .expect("first");
        let second = reconciler
            .plan(100, 7, &[demand(1, 1, 1_000)], &catalog(1))
            .expect("retry");
        assert_eq!(first[0].desired_instances, second[0].desired_instances);
        assert_eq!(first[0].terminal, second[0].terminal);
    }

    #[test]
    fn crash_before_commit_leaves_a_replayable_plan() {
        let reconciler = FunctionCapacityReconciler::new(100).expect("bound");
        let before = reconciler
            .plan(100, 7, &[demand(1, 1, 1_000)], &catalog(0))
            .expect("before crash");
        let after = reconciler
            .plan(100, 7, &[demand(1, 1, 1_000)], &catalog(0))
            .expect("after restart");
        assert_eq!(before, after);
    }

    #[test]
    fn expires_at_the_store_clock_deadline() {
        let decisions = FunctionCapacityReconciler::new(100)
            .expect("bound")
            .plan(1_000, 7, &[demand(1, 1, 1_000)], &catalog(0))
            .expect("plan");
        assert_eq!(decisions[0].terminal, CapacityDemandTerminal::Expired);
        assert_eq!(decisions[0].desired_instances, None);
    }

    #[test]
    fn rejects_cross_project_or_stale_revision_catalog() {
        let mut bad = catalog(0);
        bad.values_mut().next().expect("catalog").project_id = "project-2".into();
        let decisions = FunctionCapacityReconciler::new(100)
            .expect("bound")
            .plan(100, 7, &[demand(1, 1, 1_000)], &bad)
            .expect("plan");
        assert_eq!(
            decisions[0].terminal,
            CapacityDemandTerminal::InvalidCatalog
        );
    }

    #[test]
    fn cross_project_demand_cannot_poison_a_valid_coalesced_group() {
        let mut foreign = demand(2, 2, 1_000);
        foreign.project_id = "project-2".into();
        let decisions = FunctionCapacityReconciler::new(100)
            .expect("bound")
            .plan(100, 7, &[demand(1, 1, 1_000), foreign], &catalog(0))
            .expect("plan");
        assert_eq!(decisions[0].terminal, CapacityDemandTerminal::Completed);
        assert_eq!(
            decisions[1].terminal,
            CapacityDemandTerminal::InvalidCatalog
        );
        assert_eq!(decisions[1].desired_instances, None);
    }

    #[test]
    fn processes_only_the_oldest_bounded_batch() {
        let pending = (1..=101)
            .rev()
            .map(|version| demand(version, version, 1_000))
            .collect::<Vec<_>>();
        let decisions = FunctionCapacityReconciler::new(100)
            .expect("bound")
            .plan(100, 7, &pending, &catalog(0))
            .expect("plan");
        assert_eq!(decisions.len(), 100);
        assert_eq!(
            decisions.first().map(|value| value.resource_version),
            Some(1)
        );
        assert_eq!(
            decisions.last().map(|value| value.resource_version),
            Some(100)
        );
    }
}
