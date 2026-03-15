//! Production adapter around the deterministic plugin supervisor.

use crate::{
    admission::Generation,
    manifest::{HealthPolicy, ProcessIntegration, RestartPolicy},
    plugin_supervisor::{
        MonotonicTime, NoJitter, PluginState, PluginSupervisor, SupervisorAction, SupervisorEvent,
        SupervisorPolicy,
    },
    process::ExitCause,
};
use std::time::Duration;

/// Result of polling a production lifecycle after a failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestartDecision {
    /// The current backoff has not elapsed.
    Waiting,
    /// A new process attempt may be started.
    Start,
    /// Restart intensity exhausted the manifest policy.
    Disabled,
}

/// Stateful production adapter which retains restart history across attempts.
#[derive(Debug)]
pub struct ProductionLifecycle {
    supervisor: PluginSupervisor,
    attempt: Generation,
    backoff_deadline: Option<MonotonicTime>,
    stable_deadline: Option<MonotonicTime>,
    restart_enabled: bool,
    disabled: bool,
}

impl ProductionLifecycle {
    /// Creates and starts a lifecycle using manifest policy.
    pub fn start(
        integration: &ProcessIntegration,
        health: &HealthPolicy,
        restart: RestartPolicy,
        now: MonotonicTime,
    ) -> Result<Self, crate::plugin_supervisor::PolicyError> {
        let readiness_timeout = health_timeout(health);
        let restart_enabled = restart.max_attempts != 0;
        let policy = SupervisorPolicy {
            initial_backoff: if restart_enabled {
                restart.initial_backoff
            } else {
                Duration::from_millis(1)
            },
            maximum_backoff: if restart_enabled {
                restart.maximum_backoff
            } else {
                Duration::from_millis(1)
            },
            jitter_basis_points: 0,
            restart_window: restart.window,
            maximum_restarts: usize::try_from(restart.max_attempts.max(1)).unwrap_or(usize::MAX),
            registration_timeout: readiness_timeout,
            readiness_timeout,
            stable_duration: restart.window,
        };
        let mut supervisor = PluginSupervisor::new(integration, policy)?;
        let actions = supervisor.transition(
            now,
            SupervisorEvent::DesiredStateChanged(crate::plugin_supervisor::DesiredState::Running),
            &mut NoJitter,
        );
        let attempt = actions
            .iter()
            .find_map(|action| match action {
                SupervisorAction::Spawn { generation } => Some(*generation),
                _ => None,
            })
            .expect("running a discovered supervisor starts one attempt");
        Ok(Self {
            supervisor,
            attempt,
            backoff_deadline: None,
            stable_deadline: None,
            restart_enabled,
            disabled: false,
        })
    }

    /// Records process creation. Authentication and health remain independent.
    pub fn spawned(&mut self, now: MonotonicTime) {
        let actions = self.supervisor.transition(
            now,
            SupervisorEvent::Spawned {
                generation: self.attempt,
            },
            &mut NoJitter,
        );
        self.apply(actions);
    }

    /// Records successful SDK authentication.
    pub fn authenticated(&mut self, now: MonotonicTime) {
        let actions = self.supervisor.transition(
            now,
            SupervisorEvent::Authenticated {
                generation: self.attempt,
            },
            &mut NoJitter,
        );
        self.apply(actions);
    }

    /// Records one declared health result.
    pub fn health(&mut self, now: MonotonicTime, healthy: bool) {
        let actions = self.supervisor.transition(
            now,
            SupervisorEvent::HealthResult {
                generation: self.attempt,
                healthy,
            },
            &mut NoJitter,
        );
        self.apply(actions);
    }

    /// Records a launch failure before a child was installed.
    pub fn spawn_failed(&mut self, now: MonotonicTime) {
        self.fail(now, true);
    }

    /// Records that the owned child exited or was terminated as unhealthy.
    pub fn exited(&mut self, now: MonotonicTime) {
        self.fail(now, false);
    }

    /// Polls stable reset and restart timers using caller-supplied monotonic time.
    pub fn poll(&mut self, now: MonotonicTime) -> RestartDecision {
        if self.disabled {
            return RestartDecision::Disabled;
        }
        if self.stable_deadline.is_some_and(|deadline| now >= deadline) {
            self.stable_deadline = None;
            let actions = self.supervisor.transition(
                now,
                SupervisorEvent::StableDeadline {
                    generation: self.attempt,
                },
                &mut NoJitter,
            );
            self.apply(actions);
        }
        let Some(deadline) = self.backoff_deadline else {
            return RestartDecision::Waiting;
        };
        if now < deadline {
            return RestartDecision::Waiting;
        }
        self.backoff_deadline = None;
        let actions = self.supervisor.transition(
            now,
            SupervisorEvent::BackoffElapsed {
                generation: self.attempt,
            },
            &mut NoJitter,
        );
        let start = actions.iter().any(|action| {
            matches!(action, SupervisorAction::Spawn { generation } if *generation == self.attempt)
        });
        self.apply(actions);
        if start {
            RestartDecision::Start
        } else if self.disabled {
            RestartDecision::Disabled
        } else {
            RestartDecision::Waiting
        }
    }

    /// Returns whether authentication (when required) and declared health passed.
    #[must_use]
    pub fn ready(&self) -> bool {
        matches!(self.supervisor.state(), PluginState::Ready { .. })
    }

    /// Returns whether policy permanently suppressed restart.
    #[must_use]
    pub const fn disabled(&self) -> bool {
        self.disabled
    }

    fn fail(&mut self, now: MonotonicTime, spawn_failed: bool) {
        self.stable_deadline = None;
        if !self.restart_enabled {
            self.disabled = true;
            self.backoff_deadline = None;
            return;
        }
        let event = if spawn_failed {
            SupervisorEvent::SpawnFailed {
                generation: self.attempt,
                cause: ExitCause::Unknown,
            }
        } else {
            SupervisorEvent::Exited {
                generation: self.attempt,
                cause: ExitCause::Unknown,
            }
        };
        let actions = self.supervisor.transition(now, event, &mut NoJitter);
        self.apply(actions);
    }

    fn apply(&mut self, actions: Vec<SupervisorAction>) {
        for action in actions {
            match action {
                SupervisorAction::ArmBackoff {
                    generation,
                    deadline,
                } => {
                    self.attempt = generation;
                    self.backoff_deadline = Some(deadline);
                }
                SupervisorAction::ArmStableDeadline {
                    generation,
                    deadline,
                } if generation == self.attempt => self.stable_deadline = Some(deadline),
                SupervisorAction::DisableForRestartIntensity => {
                    self.disabled = true;
                    self.backoff_deadline = None;
                }
                _ => {}
            }
        }
    }
}

fn health_timeout(health: &HealthPolicy) -> Duration {
    match health {
        HealthPolicy::Process { timeout }
        | HealthPolicy::Http { timeout, .. }
        | HealthPolicy::Tcp { timeout, .. }
        | HealthPolicy::Exec { timeout, .. }
        | HealthPolicy::Sdk { timeout } => *timeout,
    }
}
