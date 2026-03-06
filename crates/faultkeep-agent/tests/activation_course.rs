//! Temporary stage checks for the activation journal model.

use faultkeep_agent::{
    activation::{ActivationRecord, ActivationStep, GenerationValue, RecoveryAction},
    admission::Generation,
    artifact_store::ReleaseId,
};

fn record(step: ActivationStep) -> ActivationRecord {
    ActivationRecord {
        schema_version: 1,
        plugin: "worker-a".to_owned(),
        target: ReleaseId::new("new").expect("target"),
        previous: Some(ReleaseId::new("old").expect("previous")),
        next_generation: GenerationValue::from_generation(Generation::new(7).expect("generation")),
        step,
    }
}

#[test]
fn durable_steps_are_ordered_and_map_to_recovery() {
    assert!(ActivationStep::Published < ActivationStep::PreviousRecorded);
    assert!(ActivationStep::RetirementScheduled < ActivationStep::RollbackRequested);
    assert_eq!(
        record(ActivationStep::Synced).recovery_action(),
        RecoveryAction::ResumePreparation
    );
    assert_eq!(
        record(ActivationStep::GenerationRequested).recovery_action(),
        RecoveryAction::ResumeActivation
    );
    assert_eq!(
        record(ActivationStep::ReadinessObserved).recovery_action(),
        RecoveryAction::RecheckTargetReadiness
    );
    assert_eq!(
        record(ActivationStep::RollbackReady).recovery_action(),
        RecoveryAction::FinishRollback
    );
}

#[test]
fn journal_json_round_trips_and_rejects_zero_generation() {
    let original = record(ActivationStep::Committed);
    let json = serde_json::to_string(&original).expect("serialize");
    assert!(json.contains(r#""next_generation":7"#));
    assert_eq!(
        serde_json::from_str::<ActivationRecord>(&json).expect("decode"),
        original
    );
    assert_eq!(original.next_generation.generation().get(), 7);
    let zero = json.replace(r#""next_generation":7"#, r#""next_generation":0"#);
    assert!(serde_json::from_str::<ActivationRecord>(&zero).is_err());
    let unknown = json.replacen('{', r#"{"extra":true,"#, 1);
    assert!(serde_json::from_str::<ActivationRecord>(&unknown).is_err());
}
