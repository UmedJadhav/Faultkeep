//! Temporary owner-thread lifecycle tests, replaced by reactor integration tests.
#![cfg(target_os = "linux")]

use std::time::{Duration, Instant};

use faultkeep_runtime_kernel::epoll_reactor::{EpollConfig, EpollReactor, ReactorBuildError};

fn config() -> EpollConfig {
    EpollConfig {
        command_capacity: 1,
        maximum_registrations: 1,
        events_per_wait: 1,
    }
}

#[test]
fn invalid_bounds_are_rejected_before_starting_a_worker() {
    assert!(matches!(
        EpollReactor::new(EpollConfig {
            events_per_wait: 0,
            ..config()
        }),
        Err(ReactorBuildError::InvalidConfig)
    ));
}

#[test]
fn idle_worker_shutdown_is_joined_and_repeatable() {
    let reactor = EpollReactor::new(config()).unwrap();
    for _ in 0..2 {
        let report = reactor.shutdown(Instant::now() + Duration::from_secs(2));
        assert!(report.driver_joined);
        assert_eq!(report.unfinished_registrations, 0);
    }
}

#[test]
fn elapsed_deadline_can_be_followed_by_a_joining_shutdown() {
    let reactor = EpollReactor::new(config()).unwrap();
    let first = reactor.shutdown(Instant::now());
    assert_eq!(first.unfinished_registrations, 0);
    assert!(
        reactor
            .shutdown(Instant::now() + Duration::from_secs(2))
            .driver_joined
    );
}

#[test]
fn dropping_idle_owners_reclaims_their_workers() {
    for _ in 0..16 {
        drop(EpollReactor::new(config()).unwrap());
    }
}
