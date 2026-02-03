//! Temporary error-chain checks before integrated runtime admission lands.
#![cfg(target_os = "linux")]

use faultkeep_runtime_kernel::epoll_reactor::RegisterError;
use faultkeep_runtime_kernel::executor::SpawnError;
use faultkeep_runtime_kernel::runtime::{
    RuntimeBuildError, RuntimeScheduleError, RuntimeSuperviseError,
};
use faultkeep_runtime_kernel::supervision::SupervisionError;
use std::error::Error;

#[test]
fn wrapper_errors_preserve_sources_but_local_rejections_have_none() {
    assert!(RuntimeBuildError::InvalidFairness.source().is_none());
    assert!(RuntimeSuperviseError::Closed.source().is_none());
    let build = RuntimeBuildError::Executor(SpawnError::Full);
    assert!(matches!(
        build.source().unwrap().downcast_ref::<SpawnError>(),
        Some(SpawnError::Full)
    ));
    let schedule = RuntimeScheduleError::Register(RegisterError::Closed);
    assert_eq!(
        schedule.source().unwrap().downcast_ref::<RegisterError>(),
        Some(&RegisterError::Closed)
    );
    let schedule = RuntimeScheduleError::Spawn(SpawnError::Closed);
    assert!(matches!(
        schedule.source().unwrap().downcast_ref::<SpawnError>(),
        Some(SpawnError::Closed)
    ));
    let supervision = RuntimeSuperviseError::Supervision(SupervisionError::InvalidPolicy);
    assert!(matches!(
        supervision
            .source()
            .unwrap()
            .downcast_ref::<SupervisionError>(),
        Some(SupervisionError::InvalidPolicy)
    ));
    assert_eq!(format!("{build}"), "Executor(Full)");
}
