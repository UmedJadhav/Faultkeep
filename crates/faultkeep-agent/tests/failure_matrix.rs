//! Composed shutdown ordering and failure-contract coverage.

use faultkeep_agent::failure_matrix::{
    FailureContractId, FailureInjection, ShutdownBoundary, ShutdownCoordinator, ShutdownError,
    required_outcome,
};
use std::time::{Duration, Instant};

#[test]
fn cooperative_shutdown_follows_every_normative_boundary() {
    let started = Instant::now();
    let mut coordinator = ShutdownCoordinator::new(started + Duration::from_secs(5));
    for boundary in [
        ShutdownBoundary::ExternalAdmissionStopped,
        ShutdownBoundary::ProxyRequestsStopped,
        ShutdownBoundary::PluginsDraining,
        ShutdownBoundary::ActorTopologiesStopped,
        ShutdownBoundary::PluginIoDrained,
        ShutdownBoundary::PluginIpcClosed,
        ShutdownBoundary::StragglersTerminated,
        ShutdownBoundary::ListenerAndTelemetryClosed,
        ShutdownBoundary::Complete,
    ] {
        coordinator
            .advance(boundary, started)
            .expect("next boundary is accepted");
    }
    assert_eq!(coordinator.boundary(), ShutdownBoundary::Complete);
}

#[test]
fn shutdown_hang_escalates_only_after_drain_and_deadline() {
    let started = Instant::now();
    let deadline = started + Duration::from_millis(10);
    let mut coordinator = ShutdownCoordinator::new(deadline);
    for boundary in [
        ShutdownBoundary::ExternalAdmissionStopped,
        ShutdownBoundary::ProxyRequestsStopped,
        ShutdownBoundary::PluginsDraining,
    ] {
        coordinator
            .advance(boundary, started)
            .expect("pre-deadline transition");
    }
    assert_eq!(
        coordinator.force_stragglers(started),
        Err(ShutdownError::DeadlineActive)
    );
    coordinator
        .force_stragglers(deadline + Duration::from_nanos(1))
        .expect("expired drain is forcefully contained");
    assert_eq!(
        coordinator.boundary(),
        ShutdownBoundary::StragglersTerminated
    );
}

#[test]
fn every_composed_failure_has_an_explicit_contract() {
    let cases = [
        (
            FailureInjection::ActorPanic,
            FailureContractId::InternalRestart,
        ),
        (
            FailureInjection::ActorRestartStorm,
            FailureContractId::HealthEscalation,
        ),
        (
            FailureInjection::PluginAbort,
            FailureContractId::ProcessReplacement,
        ),
        (
            FailureInjection::PluginShutdownHang,
            FailureContractId::ForcedTermination,
        ),
        (
            FailureInjection::AgentKilled,
            FailureContractId::StartupReconciliation,
        ),
        (
            FailureInjection::SyncKilledDuringDownload,
            FailureContractId::PrivateStaging,
        ),
        (
            FailureInjection::SyncKilledAfterPublish,
            FailureContractId::DurableActivation,
        ),
        (
            FailureInjection::PeerSpoof,
            FailureContractId::PeerAdmission,
        ),
        (
            FailureInjection::StaleGenerationResponse,
            FailureContractId::GenerationRouting,
        ),
        (
            FailureInjection::DiskFullDuringUpdate,
            FailureContractId::LastKnownGood,
        ),
        (
            FailureInjection::ResourceOutOfMemory,
            FailureContractId::ResourceContainment,
        ),
        (
            FailureInjection::HostRestart,
            FailureContractId::StartupReconciliation,
        ),
    ];
    for (injection, contract) in cases {
        let outcome = required_outcome(injection);
        assert_eq!(outcome.contract, contract);
        assert!(outcome.current_release_preserved);
    }
}

#[test]
fn recovery_requirements_match_durable_failure_boundaries() {
    for injection in [
        FailureInjection::AgentKilled,
        FailureInjection::SyncKilledDuringDownload,
        FailureInjection::SyncKilledAfterPublish,
        FailureInjection::DiskFullDuringUpdate,
        FailureInjection::HostRestart,
    ] {
        assert!(required_outcome(injection).reconciliation_required);
    }
    assert!(!required_outcome(FailureInjection::ActorPanic).generation_changes);
    assert!(required_outcome(FailureInjection::PluginAbort).generation_changes);
}
