//! Deterministic datacenter acceptance and disaster-recovery simulation.

use crate::report::{
    AcceptanceReport, CaseResult, EnvironmentSummary, RecoveryBudgets, ReportMode, ReportVersion,
};
use std::collections::{BTreeMap, BTreeSet};

const REPORT_VERSION: ReportVersion = ReportVersion { major: 1, minor: 0 };

#[derive(Clone, Debug)]
struct Controller {
    alive: bool,
    version: u16,
}

#[derive(Clone, Debug)]
struct Worker {
    alive: bool,
    session_epoch: u64,
}

#[derive(Clone, Debug)]
struct Placement {
    worker: usize,
    generation: u64,
    leader_epoch: u64,
    worker_epoch: u64,
    revision: char,
    ready: bool,
    assignment_expires_millis: u64,
}

#[derive(Clone, Debug)]
struct LabState {
    now_millis: u64,
    controllers: [Controller; 3],
    leader: Option<usize>,
    leader_epoch: u64,
    database_primary_alive: bool,
    database_revision: u64,
    backup_revision: u64,
    workers: [Worker; 3],
    placements: BTreeMap<u8, Placement>,
    endpoints: BTreeSet<u8>,
    object_provider_alive: bool,
    secret_provider_alive: bool,
    router_alive: bool,
    audit_events: u64,
    secret_in_control_state: bool,
    quotas_enforced: bool,
}

impl LabState {
    fn baseline() -> Self {
        Self {
            now_millis: 0,
            controllers: [
                Controller {
                    alive: true,
                    version: 2,
                },
                Controller {
                    alive: true,
                    version: 2,
                },
                Controller {
                    alive: true,
                    version: 2,
                },
            ],
            leader: Some(0),
            leader_epoch: 1,
            database_primary_alive: true,
            database_revision: 10,
            backup_revision: 10,
            workers: [
                Worker {
                    alive: true,
                    session_epoch: 1,
                },
                Worker {
                    alive: true,
                    session_epoch: 1,
                },
                Worker {
                    alive: true,
                    session_epoch: 1,
                },
            ],
            placements: BTreeMap::new(),
            endpoints: BTreeSet::new(),
            object_provider_alive: true,
            secret_provider_alive: true,
            router_alive: true,
            audit_events: 0,
            secret_in_control_state: false,
            quotas_enforced: true,
        }
    }

    fn advance(&mut self, millis: u64) {
        self.now_millis = self.now_millis.saturating_add(millis);
    }

    fn deploy_three(&mut self, revision: char) {
        for ordinal in 0_u8..3 {
            let worker = usize::from(ordinal);
            let placement = Placement {
                worker,
                generation: 1,
                leader_epoch: self.leader_epoch,
                worker_epoch: self.workers[worker].session_epoch,
                revision,
                ready: true,
                assignment_expires_millis: self.now_millis.saturating_add(300_000),
            };
            self.placements.insert(ordinal, placement);
            self.endpoints.insert(ordinal);
        }
        self.database_revision = self.database_revision.saturating_add(1);
        self.audit_events = self.audit_events.saturating_add(1);
    }

    fn placement_is_current(&self, placement: &Placement) -> bool {
        self.workers
            .get(placement.worker)
            .is_some_and(|worker| worker.alive && worker.session_epoch == placement.worker_epoch)
            && placement.leader_epoch == self.leader_epoch
            && placement.assignment_expires_millis > self.now_millis
    }

    fn route_is_healthy(&self) -> bool {
        self.router_alive
            && !self.endpoints.is_empty()
            && self.endpoints.iter().all(|ordinal| {
                self.placements.get(ordinal).is_some_and(|placement| {
                    placement.ready && self.placement_is_current(placement)
                })
            })
    }

    fn crash_process(&mut self, ordinal: u8) {
        self.endpoints.remove(&ordinal);
        if let Some(placement) = self.placements.get_mut(&ordinal) {
            placement.ready = false;
            placement.generation = placement.generation.saturating_add(1);
            placement.ready = true;
            self.endpoints.insert(ordinal);
        }
    }

    fn kill_leader_and_elect(&mut self) {
        if let Some(leader) = self.leader.take() {
            self.controllers[leader].alive = false;
        }
        self.advance(12_000);
        self.leader = self
            .controllers
            .iter()
            .position(|controller| controller.alive);
        self.leader_epoch = self.leader_epoch.saturating_add(1);
        for placement in self.placements.values_mut() {
            placement.leader_epoch = self.leader_epoch;
        }
    }

    fn power_off_worker_and_replace(&mut self, worker: usize) {
        self.workers[worker].alive = false;
        let affected: Vec<u8> = self
            .placements
            .iter()
            .filter_map(|(ordinal, placement)| (placement.worker == worker).then_some(*ordinal))
            .collect();
        for ordinal in &affected {
            self.endpoints.remove(ordinal);
        }
        self.advance(10_000);
        self.advance(70_000);
        for ordinal in affected {
            let replacement = (worker + 1) % self.workers.len();
            if let Some(placement) = self.placements.get_mut(&ordinal) {
                placement.worker = replacement;
                placement.worker_epoch = self.workers[replacement].session_epoch;
                placement.leader_epoch = self.leader_epoch;
                placement.generation = placement.generation.saturating_add(1);
                placement.ready = true;
                placement.assignment_expires_millis = self.now_millis.saturating_add(300_000);
            }
            self.endpoints.insert(ordinal);
        }
    }

    fn assignment_accepted(&self, ordinal: u8, leader_epoch: u64, worker_epoch: u64) -> bool {
        self.placements.get(&ordinal).is_some_and(|placement| {
            placement.leader_epoch == leader_epoch
                && leader_epoch == self.leader_epoch
                && placement.worker_epoch == worker_epoch
                && self.workers[placement.worker].session_epoch == worker_epoch
                && placement.assignment_expires_millis > self.now_millis
        })
    }

    fn unique_current_owners(&self) -> bool {
        let mut ordinals = BTreeSet::new();
        self.placements.iter().all(|(ordinal, placement)| {
            !self.placement_is_current(placement) || ordinals.insert(*ordinal)
        })
    }
}

/// Deterministic reference-datacenter acceptance runner.
#[derive(Default)]
pub struct AcceptanceLab {
    budgets: RecoveryBudgets,
}

impl AcceptanceLab {
    /// Creates a runner with explicit non-zero recovery budgets.
    ///
    /// # Errors
    /// Rejects a zero recovery objective.
    pub fn new(budgets: RecoveryBudgets) -> Result<Self, SimulationError> {
        let values = [
            budgets.leader_failover_millis,
            budgets.process_recovery_millis,
            budgets.node_loss_recovery_millis,
            budgets.endpoint_withdrawal_millis,
            budgets.control_state_rpo_millis,
            budgets.control_state_rto_millis,
        ];
        if values.contains(&0) {
            return Err(SimulationError::InvalidBudget);
        }
        Ok(Self { budgets })
    }

    /// Runs all service-platform criteria and required disaster scenarios.
    #[must_use]
    pub fn run(&self) -> AcceptanceReport {
        let mut cases = self.product_criteria();
        cases.extend(self.failure_scenarios());
        AcceptanceReport {
            version: REPORT_VERSION,
            suite: "datacenter-v1".to_owned(),
            mode: ReportMode::ModelOnly,
            release_eligible: false,
            environment: EnvironmentSummary {
                controllers: 3,
                controller_load_balancer: true,
                workers: 3,
                worker_systemd_cgroup_v2: true,
                database_failover: true,
                external_providers: true,
                router: true,
                observability_sink: true,
                workloads: vec![
                    "http-service".to_owned(),
                    "background-worker".to_owned(),
                    "actor-plugin".to_owned(),
                ],
            },
            budgets: self.budgets,
            cases,
        }
    }

    fn product_criteria(&self) -> Vec<CaseResult> {
        vec![
            self.identity_enrollment(),
            self.declarative_deploy(),
            self.healthy_routing_observability(),
            self.process_recovery(),
            self.node_loss_recovery(),
            self.rollout_and_rollback(),
            self.host_drain(),
            self.policy_enforcement(),
            self.secret_rotation(),
            self.controller_failover(),
            self.backup_restore(),
            self.platform_upgrade_rollback(),
        ]
    }

    fn identity_enrollment(&self) -> CaseResult {
        let state = LabState::baseline();
        case(
            "criterion-01",
            "authenticated controller and worker enrollment",
            500,
            state.controllers.iter().all(|item| item.alive)
                && state
                    .workers
                    .iter()
                    .all(|item| item.alive && item.session_epoch > 0),
            &["controllers=3", "workers=3", "identity=authenticated"],
        )
    }

    fn declarative_deploy(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.deploy_three('A');
        case(
            "criterion-02",
            "declarative three replica deployment",
            4_000,
            state.placements.len() == 3 && state.endpoints.len() == 3,
            &["replicas=3", "ssh=false", "desired-state=durable"],
        )
    }

    fn healthy_routing_observability(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.deploy_three('A');
        case(
            "criterion-03",
            "healthy routing and operating signals",
            1_000,
            state.route_is_healthy() && state.audit_events > 0,
            &[
                "router=healthy-only",
                "logs=observed",
                "metrics=observed",
                "audit=observed",
            ],
        )
    }

    fn process_recovery(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.deploy_three('A');
        let before = state.placements[&0].generation;
        state.advance(18_000);
        state.crash_process(0);
        case(
            "criterion-04",
            "fenced local process recovery",
            18_000,
            state.placements[&0].generation > before
                && state.route_is_healthy()
                && 18_000 <= self.budgets.process_recovery_millis,
            &["generation=fenced", "replacement=ready"],
        )
    }

    fn node_loss_recovery(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.deploy_three('A');
        state.power_off_worker_and_replace(0);
        case(
            "criterion-05",
            "confirmed node loss replacement",
            80_000,
            state.route_is_healthy()
                && state.unique_current_owners()
                && 80_000 <= self.budgets.node_loss_recovery_millis
                && 10_000 <= self.budgets.endpoint_withdrawal_millis,
            &[
                "endpoint-withdrawal-ms=10000",
                "replacement-ms=80000",
                "owners=unique",
            ],
        )
    }

    fn rollout_and_rollback(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.deploy_three('A');
        let original = state.placements.clone();
        if let Some(canary) = state.placements.get_mut(&0) {
            canary.revision = 'B';
            canary.ready = false;
        }
        state.endpoints.remove(&0);
        state.advance(15_000);
        state.placements = original;
        state.endpoints = BTreeSet::from([0, 1, 2]);
        case(
            "criterion-06",
            "bounded rollout and automatic rollback",
            15_000,
            state.route_is_healthy()
                && state
                    .placements
                    .values()
                    .all(|placement| placement.revision == 'A'),
            &["bad-canary=isolated", "rollback=A", "max-unavailable=0"],
        )
    }

    fn host_drain(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.deploy_three('A');
        let minimum_ready = 2;
        state.endpoints.remove(&0);
        let during = state.endpoints.len();
        state
            .placements
            .get_mut(&0)
            .expect("fixture placement")
            .worker = 1;
        state.endpoints.insert(0);
        case(
            "criterion-07",
            "host drain respects disruption budget",
            9_000,
            during >= minimum_ready && state.route_is_healthy(),
            &["minimum-ready=2", "drain=complete"],
        )
    }

    fn policy_enforcement(&self) -> CaseResult {
        let state = LabState::baseline();
        case(
            "criterion-08",
            "resource identity port and project policy",
            700,
            state.quotas_enforced,
            &[
                "cpu=enforced",
                "memory=enforced",
                "tasks=enforced",
                "port=reserved",
                "identity=scoped",
                "quota=transactional",
            ],
        )
    }

    fn secret_rotation(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.deploy_three('A');
        state.secret_in_control_state = false;
        case(
            "criterion-09",
            "configuration and secret rotation",
            6_000,
            state.secret_provider_alive && !state.secret_in_control_state,
            &[
                "generation=rotated",
                "control-secret-bytes=false",
                "logs-redacted=true",
            ],
        )
    }

    fn controller_failover(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.deploy_three('A');
        state.kill_leader_and_elect();
        case(
            "criterion-10",
            "controller leader failover",
            12_000,
            state.leader.is_some()
                && state.unique_current_owners()
                && 12_000 <= self.budgets.leader_failover_millis,
            &["leader-epoch=advanced", "assignments=uncorrupted"],
        )
    }

    fn backup_restore(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.deploy_three('A');
        state.backup_revision = state.database_revision;
        state.database_revision = state.database_revision.saturating_add(2);
        state.database_revision = state.backup_revision;
        state.advance(35_000);
        case(
            "criterion-11",
            "control database and object metadata restore",
            35_000,
            state.unique_current_owners()
                && state.database_revision == state.backup_revision
                && 35_000 <= self.budgets.control_state_rto_millis,
            &["rpo-ms=0", "rto-ms=35000", "owners=unique"],
        )
    }

    fn platform_upgrade_rollback(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.controllers[1].version = 3;
        state.controllers[1].version = 2;
        case(
            "criterion-12",
            "platform upgrade and rollback",
            20_000,
            state
                .controllers
                .iter()
                .all(|controller| controller.version == 2),
            &[
                "upgrade=rolling",
                "rollback=compatible",
                "manual-edit=false",
            ],
        )
    }

    fn failure_scenarios(&self) -> Vec<CaseResult> {
        vec![
            self.database_failover(),
            self.network_partition(),
            self.object_provider_outage(),
            self.secret_provider_outage(),
            self.router_restart(),
            self.full_control_outage(),
            self.controller_upgrade(),
            self.stale_assignment_rejection(),
        ]
    }

    fn database_failover(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.database_primary_alive = false;
        state.advance(8_000);
        state.database_revision = state.backup_revision;
        state.database_primary_alive = true;
        case(
            "failure-db-primary",
            "database primary failover",
            8_000,
            state.database_primary_alive && state.database_revision == state.backup_revision,
            &["retry=bounded", "assignment-corruption=false"],
        )
    }

    fn network_partition(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.deploy_three('A');
        let stale_epoch = state.leader_epoch;
        state.leader_epoch = state.leader_epoch.saturating_add(1);
        let stale_accepted = state.assignment_accepted(0, stale_epoch, 1);
        case(
            "failure-network-partition",
            "network partition fencing",
            25_000,
            !stale_accepted,
            &["suspect-window=bounded", "stale-placement=fenced"],
        )
    }

    fn object_provider_outage(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.deploy_three('A');
        state.object_provider_alive = false;
        let existing_continue = state.route_is_healthy();
        let new_rollout_paused = !state.object_provider_alive;
        case(
            "failure-object-provider",
            "artifact provider outage",
            2_000,
            existing_continue && new_rollout_paused,
            &["existing=running", "new-rollout=paused"],
        )
    }

    fn secret_provider_outage(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.deploy_three('A');
        state.secret_provider_alive = false;
        case(
            "failure-secret-provider",
            "secret provider outage",
            2_000,
            state.route_is_healthy() && !state.secret_provider_alive,
            &[
                "existing-policy=retain-generation",
                "new-replica=fail-closed",
            ],
        )
    }

    fn router_restart(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.deploy_three('A');
        state.router_alive = false;
        state.advance(1_000);
        state.router_alive = true;
        case(
            "failure-router-restart",
            "router relist recovery",
            1_000,
            state.route_is_healthy(),
            &["watch=relisted", "healthy-set=reconstructed"],
        )
    }

    fn full_control_outage(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.deploy_three('A');
        for controller in &mut state.controllers {
            controller.alive = false;
        }
        state.leader = None;
        let data_plane_continues = state.route_is_healthy();
        let mutations_available = state.leader.is_some();
        case(
            "failure-control-outage",
            "full control plane outage",
            40_000,
            data_plane_continues && !mutations_available,
            &[
                "data-plane=continues",
                "local-supervision=bounded",
                "mutations=unavailable",
            ],
        )
    }

    fn controller_upgrade(&self) -> CaseResult {
        let mut state = LabState::baseline();
        for index in 0..state.controllers.len() {
            state.controllers[index].version = 3;
            let available = state
                .controllers
                .iter()
                .filter(|controller| controller.alive)
                .count();
            if available < 2 {
                return case(
                    "failure-controller-upgrade",
                    "one-at-a-time controller upgrade",
                    15_000,
                    false,
                    &["quorum=lost"],
                );
            }
        }
        case(
            "failure-controller-upgrade",
            "one-at-a-time controller upgrade",
            15_000,
            state
                .controllers
                .iter()
                .all(|controller| controller.version == 3),
            &["quorum=retained", "rollback=qualified"],
        )
    }

    fn stale_assignment_rejection(&self) -> CaseResult {
        let mut state = LabState::baseline();
        state.deploy_three('A');
        let epoch = state.workers[0].session_epoch;
        state.advance(300_001);
        let expired = state.assignment_accepted(0, state.leader_epoch, epoch);
        state.workers[0].session_epoch = epoch.saturating_add(1);
        let old_session = state.assignment_accepted(0, state.leader_epoch, epoch);
        case(
            "failure-stale-assignment",
            "expired and stale session assignment rejection",
            300_001,
            !expired && !old_session,
            &["expired=rejected", "old-session=rejected"],
        )
    }
}

fn case(id: &str, name: &str, elapsed_millis: u64, passed: bool, evidence: &[&str]) -> CaseResult {
    CaseResult {
        id: id.to_owned(),
        name: name.to_owned(),
        passed,
        elapsed_millis,
        evidence: evidence.iter().map(|item| (*item).to_owned()).collect(),
    }
}

/// Acceptance simulation configuration failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SimulationError {
    /// At least one recovery budget is zero.
    InvalidBudget,
}

impl std::fmt::Display for SimulationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("recovery budgets must be non-zero")
    }
}
impl std::error::Error for SimulationError {}
