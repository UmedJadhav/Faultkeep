//! State-machine, stale-event, and long-horizon supervisor coverage.

use faultkeep_agent::{
    admission::Generation,
    manifest::{ProcessIntegration, ProtocolRequirement},
    plugin_supervisor::{
        DesiredState, JitterSource, MonotonicTime, NoJitter, PluginState, SupervisorAction,
        SupervisorEvent, SupervisorPolicy, TerminationReason,
    },
    process::ExitCause,
};
use proptest::prelude::*;
use std::time::Duration;

fn time(milliseconds: u64) -> MonotonicTime {
    MonotonicTime::from_millis(milliseconds)
}

fn generation(value: u64) -> Generation {
    Generation::new(value).expect("test generation is non-zero")
}

fn policy() -> SupervisorPolicy {
    SupervisorPolicy {
        initial_backoff: Duration::from_millis(100),
        maximum_backoff: Duration::from_secs(2),
        jitter_basis_points: 2_000,
        restart_window: Duration::from_secs(60),
        maximum_restarts: 3,
        registration_timeout: Duration::from_secs(3),
        readiness_timeout: Duration::from_secs(5),
        stable_duration: Duration::from_secs(30),
    }
}

fn exec_supervisor() -> faultkeep_agent::plugin_supervisor::PluginSupervisor {
    faultkeep_agent::plugin_supervisor::PluginSupervisor::new(
        &ProcessIntegration::ExecOnly,
        policy(),
    )
    .expect("test policy is valid")
}

fn sdk_supervisor() -> faultkeep_agent::plugin_supervisor::PluginSupervisor {
    faultkeep_agent::plugin_supervisor::PluginSupervisor::new(
        &ProcessIntegration::FaultkeepSdk {
            protocol: ProtocolRequirement {
                major: 1,
                minimum_minor: 0,
            },
        },
        policy(),
    )
    .expect("test policy is valid")
}

fn start(
    supervisor: &mut faultkeep_agent::plugin_supervisor::PluginSupervisor,
    jitter: &mut impl JitterSource,
) -> Generation {
    let actions = supervisor.transition(
        time(0),
        SupervisorEvent::DesiredStateChanged(DesiredState::Running),
        jitter,
    );
    let [SupervisorAction::Spawn { generation }] = actions.as_slice() else {
        panic!("running desired state must request one spawn: {actions:?}");
    };
    *generation
}

fn ready_exec(
    supervisor: &mut faultkeep_agent::plugin_supervisor::PluginSupervisor,
    jitter: &mut impl JitterSource,
    now: u64,
) -> Generation {
    let generation = start(supervisor, jitter);
    let actions = supervisor.transition(time(now), SupervisorEvent::Spawned { generation }, jitter);
    assert!(actions.contains(&SupervisorAction::CheckHealth { generation }));
    supervisor.transition(
        time(now + 1),
        SupervisorEvent::HealthResult {
            generation,
            healthy: true,
        },
        jitter,
    );
    generation
}

#[test]
fn exec_mode_requires_declared_health_and_never_accepts_authentication_as_readiness() {
    let mut supervisor = exec_supervisor();
    let mut jitter = NoJitter;
    let current = start(&mut supervisor, &mut jitter);

    let actions = supervisor.transition(
        time(10),
        SupervisorEvent::Spawned {
            generation: current,
        },
        &mut jitter,
    );
    assert_eq!(actions.len(), 2);
    assert!(actions.contains(&SupervisorAction::CheckHealth {
        generation: current
    }));
    assert!(
        !actions
            .iter()
            .any(|action| matches!(action, SupervisorAction::ArmRegistrationDeadline { .. }))
    );

    assert!(
        supervisor
            .transition(
                time(11),
                SupervisorEvent::Authenticated {
                    generation: current,
                },
                &mut jitter,
            )
            .is_empty()
    );
    assert!(matches!(
        supervisor.state(),
        PluginState::AwaitingRegistration { healthy: false, .. }
    ));

    supervisor.transition(
        time(12),
        SupervisorEvent::HealthResult {
            generation: current,
            healthy: true,
        },
        &mut jitter,
    );
    assert!(matches!(
        supervisor.state(),
        PluginState::Ready { generation, .. } if *generation == current
    ));
}

#[test]
fn sdk_mode_arms_both_deadlines_and_requires_authentication_before_health() {
    let mut supervisor = sdk_supervisor();
    let mut jitter = NoJitter;
    let current = start(&mut supervisor, &mut jitter);
    let actions = supervisor.transition(
        time(100),
        SupervisorEvent::Spawned {
            generation: current,
        },
        &mut jitter,
    );
    assert_eq!(actions.len(), 2);
    assert!(
        actions.contains(&SupervisorAction::ArmRegistrationDeadline {
            generation: current,
            deadline: time(3_100),
        })
    );
    assert!(actions.contains(&SupervisorAction::ArmReadinessDeadline {
        generation: current,
        deadline: time(5_100),
    }));

    assert!(
        supervisor
            .transition(
                time(101),
                SupervisorEvent::HealthResult {
                    generation: current,
                    healthy: true,
                },
                &mut jitter,
            )
            .is_empty()
    );
    assert_eq!(
        supervisor.transition(
            time(102),
            SupervisorEvent::Authenticated {
                generation: current,
            },
            &mut jitter,
        ),
        vec![SupervisorAction::CheckHealth {
            generation: current
        }]
    );
    supervisor.transition(
        time(103),
        SupervisorEvent::HealthResult {
            generation: current,
            healthy: true,
        },
        &mut jitter,
    );
    assert!(matches!(supervisor.state(), PluginState::Ready { .. }));
}

#[test]
fn stale_generation_events_have_no_actions_or_state_effects() {
    let mut supervisor = exec_supervisor();
    let mut jitter = NoJitter;
    let current = ready_exec(&mut supervisor, &mut jitter, 10);
    let before = *supervisor.state();
    let stale = generation(current.get() + 99);
    let events = [
        SupervisorEvent::Spawned { generation: stale },
        SupervisorEvent::Authenticated { generation: stale },
        SupervisorEvent::HealthResult {
            generation: stale,
            healthy: false,
        },
        SupervisorEvent::RegistrationDeadline { generation: stale },
        SupervisorEvent::ReadinessDeadline { generation: stale },
        SupervisorEvent::BackoffElapsed { generation: stale },
        SupervisorEvent::StableDeadline { generation: stale },
        SupervisorEvent::TerminationIssued { generation: stale },
        SupervisorEvent::Exited {
            generation: stale,
            cause: ExitCause::Code(1),
        },
    ];
    for event in events {
        assert!(
            supervisor
                .transition(time(20), event, &mut jitter)
                .is_empty()
        );
        assert_eq!(supervisor.state(), &before);
    }
}

#[test]
fn matching_generation_timers_cannot_fire_before_their_deadlines() {
    let mut supervisor = sdk_supervisor();
    let mut jitter = NoJitter;
    let current = start(&mut supervisor, &mut jitter);
    supervisor.transition(
        time(100),
        SupervisorEvent::Spawned {
            generation: current,
        },
        &mut jitter,
    );
    assert!(
        supervisor
            .transition(
                time(3_099),
                SupervisorEvent::RegistrationDeadline {
                    generation: current,
                },
                &mut jitter,
            )
            .is_empty()
    );
    assert!(matches!(
        supervisor.state(),
        PluginState::AwaitingRegistration { .. }
    ));
    assert_eq!(
        supervisor.transition(
            time(3_100),
            SupervisorEvent::RegistrationDeadline {
                generation: current,
            },
            &mut jitter,
        ),
        vec![SupervisorAction::Terminate {
            generation: current,
            reason: TerminationReason::RegistrationTimeout,
        }]
    );

    let mut backing_off = exec_supervisor();
    let current = start(&mut backing_off, &mut jitter);
    let actions = backing_off.transition(
        time(10),
        SupervisorEvent::SpawnFailed {
            generation: current,
            cause: ExitCause::Unknown,
        },
        &mut jitter,
    );
    let [
        SupervisorAction::ArmBackoff {
            generation: next,
            deadline,
        },
    ] = actions.as_slice()
    else {
        panic!("crash should arm backoff");
    };
    assert!(
        backing_off
            .transition(
                time(deadline.as_millis() - 1),
                SupervisorEvent::BackoffElapsed { generation: *next },
                &mut jitter,
            )
            .is_empty()
    );
    assert!(matches!(backing_off.state(), PluginState::Backoff { .. }));
}

#[derive(Default)]
struct MaximumJitter;

impl JitterSource for MaximumJitter {
    fn offset_basis_points(&mut self) -> i16 {
        10_000
    }
}

#[test]
fn exponential_backoff_is_capped_and_deterministically_jittered() {
    let mut backoff_policy = policy();
    backoff_policy.maximum_restarts = 10;
    let mut supervisor = faultkeep_agent::plugin_supervisor::PluginSupervisor::new(
        &ProcessIntegration::ExecOnly,
        backoff_policy,
    )
    .expect("test policy is valid");
    let mut jitter = MaximumJitter;
    let mut current = start(&mut supervisor, &mut jitter);
    let expected_delays = [120, 240, 480, 960, 1_920, 2_400, 2_400];

    for (index, expected_delay) in expected_delays.into_iter().enumerate() {
        let now = u64::try_from(index).expect("small index") * 1_000;
        let actions = supervisor.transition(
            time(now),
            SupervisorEvent::SpawnFailed {
                generation: current,
                cause: ExitCause::Unknown,
            },
            &mut jitter,
        );
        let [
            SupervisorAction::ArmBackoff {
                generation: next,
                deadline,
            },
        ] = actions.as_slice()
        else {
            panic!("failure must arm one restart: {actions:?}");
        };
        assert_eq!(deadline.as_millis(), now + expected_delay);
        current = *next;
        assert_eq!(
            supervisor.transition(
                *deadline,
                SupervisorEvent::BackoffElapsed {
                    generation: current,
                },
                &mut jitter,
            ),
            vec![SupervisorAction::Spawn {
                generation: current
            }]
        );
    }
    assert!(matches!(supervisor.state(), PluginState::Starting { .. }));
}

#[test]
fn generations_are_never_reused_after_an_intentional_disable() {
    let mut supervisor = exec_supervisor();
    let mut jitter = NoJitter;
    let first = ready_exec(&mut supervisor, &mut jitter, 1);
    supervisor.transition(
        time(2),
        SupervisorEvent::DesiredStateChanged(DesiredState::Disabled),
        &mut jitter,
    );
    supervisor.transition(
        time(3),
        SupervisorEvent::Exited {
            generation: first,
            cause: ExitCause::Code(0),
        },
        &mut jitter,
    );
    let actions = supervisor.transition(
        time(4),
        SupervisorEvent::DesiredStateChanged(DesiredState::Running),
        &mut jitter,
    );
    assert_eq!(
        actions,
        vec![SupervisorAction::Spawn {
            generation: generation(first.get() + 1),
        }]
    );
    assert!(
        supervisor
            .transition(
                time(5),
                SupervisorEvent::Spawned { generation: first },
                &mut jitter,
            )
            .is_empty()
    );
}

#[test]
fn update_is_intentional_and_marker_waits_for_the_intended_generation() {
    let mut supervisor = exec_supervisor();
    let mut jitter = NoJitter;
    let old = ready_exec(&mut supervisor, &mut jitter, 10);
    assert_eq!(supervisor.restart_count(), 0);

    assert_eq!(
        supervisor.transition(
            time(20),
            SupervisorEvent::UpdateRequested { marker: 77 },
            &mut jitter,
        ),
        vec![SupervisorAction::Terminate {
            generation: old,
            reason: TerminationReason::Update,
        }]
    );
    let intended = generation(old.get() + 1);
    assert!(
        matches!(supervisor.state(), PluginState::Updating { target_generation, .. } if *target_generation == intended)
    );
    supervisor.transition(
        time(21),
        SupervisorEvent::TerminationIssued { generation: old },
        &mut jitter,
    );
    assert!(matches!(
        supervisor.state(),
        PluginState::Terminating { .. }
    ));
    assert_eq!(
        supervisor.transition(
            time(22),
            SupervisorEvent::Exited {
                generation: old,
                cause: ExitCause::Code(0),
            },
            &mut jitter,
        ),
        vec![SupervisorAction::Spawn {
            generation: intended
        }]
    );
    assert_eq!(supervisor.restart_count(), 0);

    supervisor.transition(
        time(23),
        SupervisorEvent::Spawned {
            generation: intended,
        },
        &mut jitter,
    );
    assert!(
        supervisor
            .transition(
                time(24),
                SupervisorEvent::HealthResult {
                    generation: old,
                    healthy: true,
                },
                &mut jitter,
            )
            .is_empty()
    );
    let actions = supervisor.transition(
        time(25),
        SupervisorEvent::HealthResult {
            generation: intended,
            healthy: true,
        },
        &mut jitter,
    );
    assert!(actions.contains(&SupervisorAction::ClearUpdateMarker {
        marker: 77,
        generation: intended,
    }));
}

#[test]
fn stable_generation_resets_crash_history_and_backoff_exponent() {
    let mut supervisor = exec_supervisor();
    let mut jitter = NoJitter;
    let first = ready_exec(&mut supervisor, &mut jitter, 1);
    let actions = supervisor.transition(
        time(10),
        SupervisorEvent::Exited {
            generation: first,
            cause: ExitCause::Code(1),
        },
        &mut jitter,
    );
    let [
        SupervisorAction::ArmBackoff {
            generation: second,
            deadline,
        },
    ] = actions.as_slice()
    else {
        panic!("crash should arm backoff");
    };
    let second = *second;
    supervisor.transition(
        *deadline,
        SupervisorEvent::BackoffElapsed { generation: second },
        &mut jitter,
    );
    supervisor.transition(
        time(111),
        SupervisorEvent::Spawned { generation: second },
        &mut jitter,
    );
    supervisor.transition(
        time(112),
        SupervisorEvent::HealthResult {
            generation: second,
            healthy: true,
        },
        &mut jitter,
    );
    assert_eq!(supervisor.restart_count(), 1);
    supervisor.transition(
        time(30_112),
        SupervisorEvent::StableDeadline { generation: second },
        &mut jitter,
    );
    assert_eq!(supervisor.restart_count(), 0);
    let actions = supervisor.transition(
        time(30_113),
        SupervisorEvent::Exited {
            generation: second,
            cause: ExitCause::Signal(9),
        },
        &mut jitter,
    );
    assert!(matches!(
        actions.as_slice(),
        [SupervisorAction::ArmBackoff { deadline, .. }] if deadline.as_millis() == 30_213
    ));
}

#[test]
fn removal_disable_and_shutdown_do_not_increment_crash_intensity() {
    let mut jitter = NoJitter;

    let mut removing = exec_supervisor();
    let current = ready_exec(&mut removing, &mut jitter, 1);
    removing.transition(time(2), SupervisorEvent::RemoveRequested, &mut jitter);
    assert!(matches!(removing.state(), PluginState::Removing { .. }));
    assert_eq!(
        removing.transition(
            time(3),
            SupervisorEvent::Exited {
                generation: current,
                cause: ExitCause::Signal(15),
            },
            &mut jitter,
        ),
        vec![SupervisorAction::MarkAbsent]
    );
    assert_eq!(removing.restart_count(), 0);

    let mut disabled = exec_supervisor();
    let current = ready_exec(&mut disabled, &mut jitter, 1);
    disabled.transition(
        time(2),
        SupervisorEvent::DesiredStateChanged(DesiredState::Disabled),
        &mut jitter,
    );
    disabled.transition(
        time(3),
        SupervisorEvent::Exited {
            generation: current,
            cause: ExitCause::Signal(15),
        },
        &mut jitter,
    );
    assert!(matches!(disabled.state(), PluginState::Disabled));
    assert_eq!(disabled.restart_count(), 0);

    let mut shutdown = exec_supervisor();
    let current = start(&mut shutdown, &mut jitter);
    shutdown.transition(
        time(1),
        SupervisorEvent::SpawnFailed {
            generation: current,
            cause: ExitCause::Unknown,
        },
        &mut jitter,
    );
    let pending = match shutdown.state() {
        PluginState::Backoff { generation, .. } => *generation,
        state => panic!("expected backoff, got {state:?}"),
    };
    assert!(
        shutdown
            .transition(time(2), SupervisorEvent::Shutdown, &mut jitter)
            .is_empty()
    );
    assert!(matches!(shutdown.state(), PluginState::Absent));
    assert!(
        shutdown
            .transition(
                time(1_000),
                SupervisorEvent::BackoffElapsed {
                    generation: pending,
                },
                &mut jitter,
            )
            .is_empty()
    );
}

#[test]
fn day_scale_fake_clock_keeps_crash_restarts_bounded() {
    let mut supervisor = exec_supervisor();
    let mut jitter = NoJitter;
    let mut now = 0_u64;
    let mut current = start(&mut supervisor, &mut jitter);
    let mut spawn_actions = 1_usize;

    while now < 86_400_000 {
        now = now.saturating_add(10);
        let actions = supervisor.transition(
            time(now),
            SupervisorEvent::SpawnFailed {
                generation: current,
                cause: ExitCause::Unknown,
            },
            &mut jitter,
        );
        let Some(SupervisorAction::ArmBackoff {
            generation: next,
            deadline,
        }) = actions.first()
        else {
            break;
        };
        current = *next;
        now = deadline.as_millis();
        let actions = supervisor.transition(
            *deadline,
            SupervisorEvent::BackoffElapsed {
                generation: current,
            },
            &mut jitter,
        );
        spawn_actions += actions
            .iter()
            .filter(|action| matches!(action, SupervisorAction::Spawn { .. }))
            .count();
    }

    assert!(matches!(supervisor.state(), PluginState::Disabled));
    assert_eq!(spawn_actions, policy().maximum_restarts + 1);
    for minute in 1..=1_440_u64 {
        let actions = supervisor.transition(
            time(minute * 60_000),
            SupervisorEvent::DesiredStateChanged(DesiredState::Running),
            &mut jitter,
        );
        assert!(
            actions.is_empty(),
            "unchanged desired state restarted circuit"
        );
    }
}

proptest! {
    #[test]
    fn arbitrary_delayed_generation_events_never_act_on_another_generation(
        values in prop::collection::vec((1_u64..100, any::<bool>(), 0_u8..5), 0..256)
    ) {
        let mut supervisor = exec_supervisor();
        let mut jitter = NoJitter;
        let current = ready_exec(&mut supervisor, &mut jitter, 1);

        for (raw_generation, flag, kind) in values {
            let event_generation = generation(raw_generation);
            let event = match kind {
                0 => SupervisorEvent::HealthResult { generation: event_generation, healthy: flag },
                1 => SupervisorEvent::RegistrationDeadline { generation: event_generation },
                2 => SupervisorEvent::ReadinessDeadline { generation: event_generation },
                3 => SupervisorEvent::BackoffElapsed { generation: event_generation },
                _ => SupervisorEvent::StableDeadline { generation: event_generation },
            };
            let actions = supervisor.transition(time(10), event, &mut jitter);
            if event_generation != current {
                prop_assert!(actions.is_empty());
            }
            for action in actions {
                let acted_generation = match action {
                    SupervisorAction::Spawn { generation }
                    | SupervisorAction::Terminate { generation, .. }
                    | SupervisorAction::ArmRegistrationDeadline { generation, .. }
                    | SupervisorAction::ArmReadinessDeadline { generation, .. }
                    | SupervisorAction::CheckHealth { generation }
                    | SupervisorAction::ArmBackoff { generation, .. }
                    | SupervisorAction::ArmStableDeadline { generation, .. }
                    | SupervisorAction::ClearUpdateMarker { generation, .. } => Some(generation),
                    SupervisorAction::DisableForRestartIntensity | SupervisorAction::MarkAbsent => None,
                };
                if let Some(acted_generation) = acted_generation {
                    prop_assert_eq!(acted_generation, event_generation);
                }
            }
        }
    }
}
