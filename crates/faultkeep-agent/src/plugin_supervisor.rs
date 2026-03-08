//! Serialized, generation-fenced lifecycle decisions for one plugin process.
//!
//! The owner supplies monotonic time and executes the returned actions. This
//! keeps policy deterministic and lets one task serialize all lifecycle input.

use crate::{admission::Generation, manifest::ProcessIntegration, process::ExitCause};
use std::collections::VecDeque;
use std::fmt;
use std::time::Duration;

/// A monotonic timestamp represented independently of any system clock.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct MonotonicTime(u64);

impl MonotonicTime {
    /// Creates a timestamp from elapsed milliseconds.
    #[must_use]
    pub const fn from_millis(milliseconds: u64) -> Self {
        Self(milliseconds)
    }

    /// Returns the elapsed millisecond representation.
    #[must_use]
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    fn add(self, duration: Duration) -> Self {
        let milliseconds = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        Self(self.0.saturating_add(milliseconds))
    }

    fn elapsed_since(self, earlier: Self) -> Duration {
        Duration::from_millis(self.0.saturating_sub(earlier.0))
    }
}

/// Validated lifecycle timing and restart policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SupervisorPolicy {
    /// Backoff before the first restart.
    pub initial_backoff: Duration,
    /// Upper bound for exponential backoff before jitter.
    pub maximum_backoff: Duration,
    /// Symmetric jitter range in basis points, at most 10,000.
    pub jitter_basis_points: u16,
    /// Sliding window used to measure restart intensity.
    pub restart_window: Duration,
    /// Maximum crash restarts admitted inside the window.
    pub maximum_restarts: usize,
    /// Deadline for an SDK-integrated process to authenticate.
    pub registration_timeout: Duration,
    /// Deadline for either integration mode to become healthy.
    pub readiness_timeout: Duration,
    /// Healthy duration after which crash history is forgotten.
    pub stable_duration: Duration,
}

impl SupervisorPolicy {
    /// Checks that durations and limits make forward progress.
    ///
    /// # Errors
    ///
    /// Returns a typed error for a zero duration, zero restart limit, a
    /// descending backoff range, or jitter greater than 100 percent.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.initial_backoff.is_zero()
            || self.maximum_backoff.is_zero()
            || self.restart_window.is_zero()
            || self.registration_timeout.is_zero()
            || self.readiness_timeout.is_zero()
            || self.stable_duration.is_zero()
        {
            return Err(PolicyError::ZeroDuration);
        }
        if self.initial_backoff > self.maximum_backoff {
            return Err(PolicyError::DescendingBackoff);
        }
        if self.maximum_restarts == 0 {
            return Err(PolicyError::ZeroRestartLimit);
        }
        if self.jitter_basis_points > 10_000 {
            return Err(PolicyError::ExcessiveJitter);
        }
        Ok(())
    }
}

/// Invalid supervisor policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    /// A deadline or interval is zero.
    ZeroDuration,
    /// Maximum backoff is below initial backoff.
    DescendingBackoff,
    /// No crash restart is permitted by the supplied limit.
    ZeroRestartLimit,
    /// Jitter exceeds 100 percent.
    ExcessiveJitter,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::ZeroDuration => "supervisor durations must be non-zero",
            Self::DescendingBackoff => "maximum backoff must not precede initial backoff",
            Self::ZeroRestartLimit => "maximum restarts must be non-zero",
            Self::ExcessiveJitter => "jitter must not exceed 100 percent",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for PolicyError {}

/// Injectable source used solely to vary a computed backoff.
pub trait JitterSource {
    /// Returns a signed position in the configured jitter range.
    ///
    /// Values are clamped to `-10_000..=10_000`; zero means no jitter.
    fn offset_basis_points(&mut self) -> i16;
}

/// Jitter source that always selects the middle of the allowed range.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoJitter;

impl JitterSource for NoJitter {
    fn offset_basis_points(&mut self) -> i16 {
        0
    }
}

/// Desired durable disposition of a plugin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DesiredState {
    /// The plugin should have a ready process.
    Running,
    /// The plugin remains installed but must not run.
    Disabled,
    /// The plugin and its runtime state should be absent.
    Absent,
}

/// Why an owned process is intentionally or defensively terminated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminationReason {
    /// A newer generation is requested.
    Update,
    /// Desired state changed to disabled.
    Disable,
    /// Desired state changed to absent.
    Remove,
    /// Agent shutdown has begun.
    Shutdown,
    /// SDK authentication missed its deadline.
    RegistrationTimeout,
    /// Declared health missed its readiness deadline.
    ReadinessTimeout,
    /// A ready process later became unhealthy.
    Unhealthy,
}

impl TerminationReason {
    fn counts_as_crash(self) -> bool {
        matches!(
            self,
            Self::RegistrationTimeout | Self::ReadinessTimeout | Self::Unhealthy
        )
    }
}

/// Complete state of the serialized per-plugin lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PluginState {
    /// Durable configuration was found but has not yet been launched.
    Discovered,
    /// A process launch is in flight.
    Starting {
        /// Generation assigned to the launch.
        generation: Generation,
    },
    /// The process exists and is waiting on authentication and/or health.
    AwaitingRegistration {
        /// Current process generation.
        generation: Generation,
        /// Whether SDK authentication is complete.
        authenticated: bool,
        /// Whether declared health is passing.
        healthy: bool,
        /// Authentication deadline for SDK mode.
        registration_deadline: Option<MonotonicTime>,
        /// Health-readiness deadline for either mode.
        readiness_deadline: MonotonicTime,
    },
    /// The current generation is authenticated when required and healthy.
    Ready {
        /// Current process generation.
        generation: Generation,
        /// Time at which readiness was established.
        since: MonotonicTime,
    },
    /// A crash restart is delayed by policy.
    Backoff {
        /// Generation that will be launched when the delay expires.
        generation: Generation,
        /// Generation-fenced restart deadline.
        restart_at: MonotonicTime,
    },
    /// A newer generation is being prepared.
    Updating {
        /// Process currently being replaced.
        generation: Generation,
        /// Generation that must become ready before clearing the marker.
        target_generation: Generation,
        /// Opaque durable update marker identity.
        marker: u64,
    },
    /// The current process is expected to exit after termination.
    Terminating {
        /// Process generation being terminated.
        generation: Generation,
        /// Reason termination was requested.
        reason: TerminationReason,
        /// Replacement generation for an update, if any.
        target_generation: Option<Generation>,
    },
    /// Removal is waiting for a current process to exit.
    Removing {
        /// Current process generation, if a launch had begun.
        generation: Option<Generation>,
    },
    /// The plugin is installed but administratively disabled.
    Disabled,
    /// No installed or running plugin remains.
    Absent,
}

impl PluginState {
    fn generation(&self) -> Option<Generation> {
        match self {
            Self::Starting { generation }
            | Self::AwaitingRegistration { generation, .. }
            | Self::Ready { generation, .. }
            | Self::Backoff { generation, .. }
            | Self::Updating { generation, .. }
            | Self::Terminating { generation, .. } => Some(*generation),
            Self::Removing { generation } => *generation,
            Self::Discovered | Self::Disabled | Self::Absent => None,
        }
    }
}

/// Input serialized by the owner of one [`PluginSupervisor`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SupervisorEvent {
    /// Durable desired state changed.
    DesiredStateChanged(DesiredState),
    /// The process owner completed a launch.
    Spawned {
        /// Generation that was launched.
        generation: Generation,
    },
    /// The process owner failed a launch.
    SpawnFailed {
        /// Generation whose launch failed.
        generation: Generation,
        /// Stable launch failure classification.
        cause: ExitCause,
    },
    /// The authenticated local SDK channel admitted the process.
    Authenticated {
        /// Authenticated generation.
        generation: Generation,
    },
    /// The declared health policy produced a result.
    HealthResult {
        /// Checked generation.
        generation: Generation,
        /// Whether the check passed.
        healthy: bool,
    },
    /// The owned process was reaped.
    Exited {
        /// Reaped generation.
        generation: Generation,
        /// Stable exit classification.
        cause: ExitCause,
    },
    /// A durable update marker requests a new generation.
    UpdateRequested {
        /// Opaque update marker identity.
        marker: u64,
    },
    /// Removal was requested.
    RemoveRequested,
    /// SDK registration deadline fired.
    RegistrationDeadline {
        /// Generation captured when the timer was armed.
        generation: Generation,
    },
    /// Startup/readiness deadline fired.
    ReadinessDeadline {
        /// Generation captured when the timer was armed.
        generation: Generation,
    },
    /// A backoff timer fired.
    BackoffElapsed {
        /// Generation captured when the timer was armed.
        generation: Generation,
    },
    /// The stable-running timer fired.
    StableDeadline {
        /// Generation captured when the timer was armed.
        generation: Generation,
    },
    /// Termination dispatch was accepted, making the update transition explicit.
    TerminationIssued {
        /// Generation receiving the termination request.
        generation: Generation,
    },
    /// Agent shutdown began and permanently wins over future restart input.
    Shutdown,
}

/// Side effect requested from the lifecycle owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SupervisorAction {
    /// Start exactly this process generation.
    Spawn {
        /// New generation.
        generation: Generation,
    },
    /// Terminate an owned process generation.
    Terminate {
        /// Generation to terminate.
        generation: Generation,
        /// Reason for termination.
        reason: TerminationReason,
    },
    /// Arm an SDK authentication deadline.
    ArmRegistrationDeadline {
        /// Generation fenced by the timer.
        generation: Generation,
        /// Absolute monotonic deadline.
        deadline: MonotonicTime,
    },
    /// Arm a readiness deadline.
    ArmReadinessDeadline {
        /// Generation fenced by the timer.
        generation: Generation,
        /// Absolute monotonic deadline.
        deadline: MonotonicTime,
    },
    /// Run the plugin's declared health policy.
    CheckHealth {
        /// Generation to inspect.
        generation: Generation,
    },
    /// Arm a crash restart delay.
    ArmBackoff {
        /// Generation fenced by the timer.
        generation: Generation,
        /// Absolute monotonic deadline.
        deadline: MonotonicTime,
    },
    /// Arm a stable-running history reset.
    ArmStableDeadline {
        /// Generation fenced by the timer.
        generation: Generation,
        /// Absolute monotonic deadline.
        deadline: MonotonicTime,
    },
    /// Clear a durable marker after its intended generation is ready.
    ClearUpdateMarker {
        /// Opaque update marker identity.
        marker: u64,
        /// Generation that proved the update ready.
        generation: Generation,
    },
    /// Persist that crash restart intensity disabled the plugin.
    DisableForRestartIntensity,
    /// Finish durable removal after the process is gone.
    MarkAbsent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IntegrationMode {
    ExecOnly,
    Sdk,
}

impl From<&ProcessIntegration> for IntegrationMode {
    fn from(integration: &ProcessIntegration) -> Self {
        match integration {
            ProcessIntegration::ExecOnly => Self::ExecOnly,
            ProcessIntegration::FaultkeepSdk { .. } => Self::Sdk,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingUpdate {
    marker: u64,
    target_generation: Generation,
}

/// Pure policy state owned and called by one serialized plugin task.
#[derive(Debug)]
pub struct PluginSupervisor {
    state: PluginState,
    desired: DesiredState,
    integration: IntegrationMode,
    policy: SupervisorPolicy,
    crash_times: VecDeque<MonotonicTime>,
    consecutive_failures: u32,
    last_generation: Option<Generation>,
    pending_update: Option<PendingUpdate>,
    shutting_down: bool,
}

impl PluginSupervisor {
    /// Creates a discovered plugin supervisor.
    ///
    /// # Errors
    ///
    /// Returns an error when the policy is invalid.
    pub fn new(
        integration: &ProcessIntegration,
        policy: SupervisorPolicy,
    ) -> Result<Self, PolicyError> {
        policy.validate()?;
        Ok(Self {
            state: PluginState::Discovered,
            desired: DesiredState::Disabled,
            integration: integration.into(),
            policy,
            crash_times: VecDeque::new(),
            consecutive_failures: 0,
            last_generation: None,
            pending_update: None,
            shutting_down: false,
        })
    }

    /// Returns the complete current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> &PluginState {
        &self.state
    }

    /// Returns the number of crash restarts retained in the sliding window.
    #[must_use]
    pub fn restart_count(&self) -> usize {
        self.crash_times.len()
    }

    /// Applies one serialized event and returns only the side effects it caused.
    pub fn transition(
        &mut self,
        now: MonotonicTime,
        event: SupervisorEvent,
        jitter: &mut impl JitterSource,
    ) -> Vec<SupervisorAction> {
        if self.shutting_down
            && !matches!(
                event,
                SupervisorEvent::Shutdown
                    | SupervisorEvent::Exited { .. }
                    | SupervisorEvent::Spawned { .. }
            )
        {
            return Vec::new();
        }
        match event {
            SupervisorEvent::DesiredStateChanged(desired) => {
                if desired == self.desired && !matches!(self.state, PluginState::Discovered) {
                    return Vec::new();
                }
                self.desired = desired;
                self.apply_desired()
            }
            SupervisorEvent::Spawned { generation } => self.spawned(now, generation),
            SupervisorEvent::SpawnFailed {
                generation,
                cause: _,
            } => {
                if !matches!(self.state, PluginState::Starting { generation: current } if current == generation)
                {
                    return Vec::new();
                }
                self.failed(now, generation, jitter)
            }
            SupervisorEvent::Authenticated { generation } => self.authenticated(now, generation),
            SupervisorEvent::HealthResult {
                generation,
                healthy,
            } => self.health_result(now, generation, healthy),
            SupervisorEvent::Exited {
                generation,
                cause: _,
            } => self.exited(now, generation, jitter),
            SupervisorEvent::UpdateRequested { marker } => self.update_requested(marker),
            SupervisorEvent::RemoveRequested => {
                self.desired = DesiredState::Absent;
                self.remove_requested()
            }
            SupervisorEvent::RegistrationDeadline { generation } => {
                self.deadline(now, generation, true)
            }
            SupervisorEvent::ReadinessDeadline { generation } => {
                self.deadline(now, generation, false)
            }
            SupervisorEvent::BackoffElapsed { generation } => {
                if matches!(self.state, PluginState::Backoff { generation: current, restart_at } if current == generation && now >= restart_at)
                    && self.desired == DesiredState::Running
                {
                    self.state = PluginState::Starting { generation };
                    vec![SupervisorAction::Spawn { generation }]
                } else {
                    Vec::new()
                }
            }
            SupervisorEvent::StableDeadline { generation } => {
                if matches!(self.state, PluginState::Ready { generation: current, since } if current == generation && now >= since.add(self.policy.stable_duration))
                {
                    self.crash_times.clear();
                    self.consecutive_failures = 0;
                }
                Vec::new()
            }
            SupervisorEvent::TerminationIssued { generation } => {
                self.termination_issued(generation)
            }
            SupervisorEvent::Shutdown => self.shutdown(),
        }
    }

    fn apply_desired(&mut self) -> Vec<SupervisorAction> {
        match self.desired {
            DesiredState::Running => match self.state {
                PluginState::Discovered | PluginState::Disabled | PluginState::Absent => {
                    self.start_next_generation()
                }
                _ => Vec::new(),
            },
            DesiredState::Disabled => self.stop_for(TerminationReason::Disable),
            DesiredState::Absent => self.remove_requested(),
        }
    }

    fn start_next_generation(&mut self) -> Vec<SupervisorAction> {
        let Some(next) = self.allocate_generation() else {
            self.state = PluginState::Disabled;
            return vec![SupervisorAction::DisableForRestartIntensity];
        };
        self.state = PluginState::Starting { generation: next };
        vec![SupervisorAction::Spawn { generation: next }]
    }

    fn spawned(&mut self, now: MonotonicTime, generation: Generation) -> Vec<SupervisorAction> {
        if !matches!(self.state, PluginState::Starting { generation: current } if current == generation)
        {
            if self.shutting_down
                && matches!(self.state, PluginState::Terminating { generation: current, reason: TerminationReason::Shutdown, .. } if current == generation)
            {
                return vec![SupervisorAction::Terminate {
                    generation,
                    reason: TerminationReason::Shutdown,
                }];
            }
            return Vec::new();
        }
        let authenticated = self.integration == IntegrationMode::ExecOnly;
        let registration_deadline = (self.integration == IntegrationMode::Sdk)
            .then(|| now.add(self.policy.registration_timeout));
        let readiness_deadline = now.add(self.policy.readiness_timeout);
        self.state = PluginState::AwaitingRegistration {
            generation,
            authenticated,
            healthy: false,
            registration_deadline,
            readiness_deadline,
        };
        let mut actions = Vec::with_capacity(3);
        if self.integration == IntegrationMode::Sdk {
            actions.push(SupervisorAction::ArmRegistrationDeadline {
                generation,
                deadline: registration_deadline.expect("SDK mode has a registration deadline"),
            });
        }
        actions.push(SupervisorAction::ArmReadinessDeadline {
            generation,
            deadline: readiness_deadline,
        });
        if authenticated {
            actions.push(SupervisorAction::CheckHealth { generation });
        }
        actions
    }

    fn authenticated(
        &mut self,
        _now: MonotonicTime,
        generation: Generation,
    ) -> Vec<SupervisorAction> {
        if self.integration != IntegrationMode::Sdk {
            return Vec::new();
        }
        let PluginState::AwaitingRegistration {
            generation: current,
            authenticated,
            ..
        } = &mut self.state
        else {
            return Vec::new();
        };
        if *current != generation || *authenticated {
            return Vec::new();
        }
        *authenticated = true;
        vec![SupervisorAction::CheckHealth { generation }]
    }

    fn health_result(
        &mut self,
        now: MonotonicTime,
        generation: Generation,
        healthy: bool,
    ) -> Vec<SupervisorAction> {
        match &mut self.state {
            PluginState::AwaitingRegistration {
                generation: current,
                authenticated,
                healthy: current_health,
                ..
            } if *current == generation && *authenticated => {
                *current_health = healthy;
                if healthy {
                    self.become_ready(now, generation)
                } else {
                    Vec::new()
                }
            }
            PluginState::Ready {
                generation: current,
                ..
            } if *current == generation && !healthy => {
                self.state = PluginState::Terminating {
                    generation,
                    reason: TerminationReason::Unhealthy,
                    target_generation: None,
                };
                vec![SupervisorAction::Terminate {
                    generation,
                    reason: TerminationReason::Unhealthy,
                }]
            }
            _ => Vec::new(),
        }
    }

    fn become_ready(
        &mut self,
        now: MonotonicTime,
        generation: Generation,
    ) -> Vec<SupervisorAction> {
        self.state = PluginState::Ready {
            generation,
            since: now,
        };
        let mut actions = vec![SupervisorAction::ArmStableDeadline {
            generation,
            deadline: now.add(self.policy.stable_duration),
        }];
        if self
            .pending_update
            .is_some_and(|pending| pending.target_generation == generation)
        {
            let pending = self
                .pending_update
                .take()
                .expect("pending update was checked");
            actions.push(SupervisorAction::ClearUpdateMarker {
                marker: pending.marker,
                generation,
            });
        }
        actions
    }

    fn update_requested(&mut self, marker: u64) -> Vec<SupervisorAction> {
        if self.shutting_down
            || self.desired != DesiredState::Running
            || self.pending_update.is_some()
        {
            return Vec::new();
        }
        let generation = match self.state {
            PluginState::Starting { generation }
            | PluginState::AwaitingRegistration { generation, .. }
            | PluginState::Ready { generation, .. } => generation,
            _ => return Vec::new(),
        };
        let Some(target_generation) = next_generation(generation) else {
            self.state = PluginState::Disabled;
            return vec![SupervisorAction::DisableForRestartIntensity];
        };
        self.last_generation = Some(target_generation);
        self.pending_update = Some(PendingUpdate {
            marker,
            target_generation,
        });
        self.state = PluginState::Updating {
            generation,
            target_generation,
            marker,
        };
        vec![SupervisorAction::Terminate {
            generation,
            reason: TerminationReason::Update,
        }]
    }

    fn termination_issued(&mut self, generation: Generation) -> Vec<SupervisorAction> {
        let PluginState::Updating {
            generation: current,
            target_generation,
            ..
        } = self.state
        else {
            return Vec::new();
        };
        if current != generation {
            return Vec::new();
        }
        self.state = PluginState::Terminating {
            generation,
            reason: TerminationReason::Update,
            target_generation: Some(target_generation),
        };
        Vec::new()
    }

    fn deadline(
        &mut self,
        now: MonotonicTime,
        generation: Generation,
        registration: bool,
    ) -> Vec<SupervisorAction> {
        let PluginState::AwaitingRegistration {
            generation: current,
            authenticated,
            registration_deadline,
            readiness_deadline,
            ..
        } = self.state
        else {
            return Vec::new();
        };
        let due = if registration {
            registration_deadline
        } else {
            Some(readiness_deadline)
        };
        if current != generation
            || (registration && authenticated)
            || due.is_none_or(|deadline| now < deadline)
        {
            return Vec::new();
        }
        let reason = if registration {
            TerminationReason::RegistrationTimeout
        } else {
            TerminationReason::ReadinessTimeout
        };
        self.state = PluginState::Terminating {
            generation,
            reason,
            target_generation: None,
        };
        vec![SupervisorAction::Terminate { generation, reason }]
    }

    fn stop_for(&mut self, reason: TerminationReason) -> Vec<SupervisorAction> {
        if matches!(
            self.state,
            PluginState::Discovered
                | PluginState::Backoff { .. }
                | PluginState::Disabled
                | PluginState::Absent
        ) {
            self.pending_update = None;
            self.state = PluginState::Disabled;
            return Vec::new();
        }
        let Some(generation) = self.state.generation() else {
            self.pending_update = None;
            self.state = PluginState::Disabled;
            return Vec::new();
        };
        self.pending_update = None;
        self.state = PluginState::Terminating {
            generation,
            reason,
            target_generation: None,
        };
        vec![SupervisorAction::Terminate { generation, reason }]
    }

    fn remove_requested(&mut self) -> Vec<SupervisorAction> {
        self.pending_update = None;
        if matches!(
            self.state,
            PluginState::Discovered
                | PluginState::Backoff { .. }
                | PluginState::Disabled
                | PluginState::Absent
        ) {
            self.state = PluginState::Absent;
            return vec![SupervisorAction::MarkAbsent];
        }
        let generation = self.state.generation();
        self.state = PluginState::Removing { generation };
        if let Some(generation) = generation {
            vec![SupervisorAction::Terminate {
                generation,
                reason: TerminationReason::Remove,
            }]
        } else {
            self.state = PluginState::Absent;
            vec![SupervisorAction::MarkAbsent]
        }
    }

    fn shutdown(&mut self) -> Vec<SupervisorAction> {
        if self.shutting_down {
            return Vec::new();
        }
        self.shutting_down = true;
        self.pending_update = None;
        if matches!(
            self.state,
            PluginState::Discovered
                | PluginState::Backoff { .. }
                | PluginState::Disabled
                | PluginState::Absent
        ) {
            self.state = PluginState::Absent;
            return Vec::new();
        }
        let Some(generation) = self.state.generation() else {
            self.state = PluginState::Absent;
            return Vec::new();
        };
        self.state = PluginState::Terminating {
            generation,
            reason: TerminationReason::Shutdown,
            target_generation: None,
        };
        vec![SupervisorAction::Terminate {
            generation,
            reason: TerminationReason::Shutdown,
        }]
    }

    fn exited(
        &mut self,
        now: MonotonicTime,
        generation: Generation,
        jitter: &mut impl JitterSource,
    ) -> Vec<SupervisorAction> {
        if self.state.generation() != Some(generation) {
            return Vec::new();
        }
        if self.shutting_down {
            self.state = PluginState::Absent;
            return Vec::new();
        }
        match self.state {
            PluginState::Removing { .. } => {
                self.state = PluginState::Absent;
                vec![SupervisorAction::MarkAbsent]
            }
            PluginState::Updating {
                target_generation, ..
            }
            | PluginState::Terminating {
                reason: TerminationReason::Update,
                target_generation: Some(target_generation),
                ..
            } => {
                self.state = PluginState::Starting {
                    generation: target_generation,
                };
                vec![SupervisorAction::Spawn {
                    generation: target_generation,
                }]
            }
            PluginState::Terminating { reason, .. } if !reason.counts_as_crash() => {
                self.state = match reason {
                    TerminationReason::Disable => PluginState::Disabled,
                    TerminationReason::Remove | TerminationReason::Shutdown => PluginState::Absent,
                    TerminationReason::Update
                    | TerminationReason::RegistrationTimeout
                    | TerminationReason::ReadinessTimeout
                    | TerminationReason::Unhealthy => PluginState::Disabled,
                };
                Vec::new()
            }
            _ => self.failed(now, generation, jitter),
        }
    }

    fn failed(
        &mut self,
        now: MonotonicTime,
        generation: Generation,
        jitter: &mut impl JitterSource,
    ) -> Vec<SupervisorAction> {
        if self.desired != DesiredState::Running || self.shutting_down {
            self.state = if self.desired == DesiredState::Absent {
                PluginState::Absent
            } else {
                PluginState::Disabled
            };
            return Vec::new();
        }
        while self
            .crash_times
            .front()
            .is_some_and(|time| now.elapsed_since(*time) >= self.policy.restart_window)
        {
            self.crash_times.pop_front();
        }
        if self.crash_times.len() >= self.policy.maximum_restarts {
            self.state = PluginState::Disabled;
            return vec![SupervisorAction::DisableForRestartIntensity];
        }
        self.crash_times.push_back(now);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let Some(next) = next_generation(generation) else {
            self.state = PluginState::Disabled;
            return vec![SupervisorAction::DisableForRestartIntensity];
        };
        self.last_generation = Some(next);
        let delay = self.backoff(jitter.offset_basis_points());
        let restart_at = now.add(delay);
        self.state = PluginState::Backoff {
            generation: next,
            restart_at,
        };
        vec![SupervisorAction::ArmBackoff {
            generation: next,
            deadline: restart_at,
        }]
    }

    fn backoff(&self, offset_basis_points: i16) -> Duration {
        let exponent = self.consecutive_failures.saturating_sub(1).min(63);
        let multiplier = 1_u128 << exponent;
        let base_millis = self.policy.initial_backoff.as_millis();
        let maximum_millis = self.policy.maximum_backoff.as_millis();
        let capped = base_millis.saturating_mul(multiplier).min(maximum_millis);
        let span = capped.saturating_mul(u128::from(self.policy.jitter_basis_points)) / 10_000;
        let normalized = i32::from(offset_basis_points).clamp(-10_000, 10_000);
        let displacement = span.saturating_mul(normalized.unsigned_abs().into()) / 10_000;
        let jittered = if normalized.is_negative() {
            capped.saturating_sub(displacement)
        } else {
            capped.saturating_add(displacement)
        };
        Duration::from_millis(u64::try_from(jittered).unwrap_or(u64::MAX))
    }

    fn allocate_generation(&mut self) -> Option<Generation> {
        let generation = match self.last_generation {
            Some(current) => next_generation(current)?,
            None => first_generation(),
        };
        self.last_generation = Some(generation);
        Some(generation)
    }
}

fn first_generation() -> Generation {
    Generation::new(1).expect("one is a non-zero generation")
}

fn next_generation(current: Generation) -> Option<Generation> {
    current.get().checked_add(1).and_then(Generation::new)
}
