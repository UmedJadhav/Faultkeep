//! Serialized, generation-fenced lifecycle decisions for one plugin process.
//!
//! The owner supplies monotonic time and executes the returned actions. This
//! keeps policy deterministic and lets one task serialize all lifecycle input.

use crate::{admission::Generation, process::ExitCause};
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

/// Input serialized by the owner of one plugin supervisor.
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
