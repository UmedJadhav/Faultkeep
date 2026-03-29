//! Complete deterministic datacenter acceptance and report execution.

use faultkeep_acceptance::{report::RecoveryBudgets, simulation::AcceptanceLab};
use std::process::Command;

#[test]
fn first_twelve_product_criteria_and_all_failure_cases_pass_within_budgets() {
    let report = AcceptanceLab::default().run();
    assert!(report.passed());
    assert!(
        !report.release_eligible,
        "model evidence must never certify a release"
    );
    assert_eq!(
        report.mode,
        faultkeep_acceptance::report::ReportMode::ModelOnly
    );
    assert_eq!(report.version.major, 1);
    assert_eq!(report.environment.controllers, 3);
    assert_eq!(report.environment.workers, 3);
    for number in 1..=12 {
        let id = format!("criterion-{number:02}");
        assert!(
            report.cases.iter().any(|case| case.id == id && case.passed),
            "missing {id}"
        );
    }
    let required_failures = [
        "failure-db-primary",
        "failure-network-partition",
        "failure-object-provider",
        "failure-secret-provider",
        "failure-router-restart",
        "failure-control-outage",
        "failure-controller-upgrade",
        "failure-stale-assignment",
    ];
    for id in required_failures {
        assert!(
            report.cases.iter().any(|case| case.id == id && case.passed),
            "missing {id}"
        );
    }
    let node = report
        .cases
        .iter()
        .find(|case| case.id == "criterion-05")
        .expect("node case");
    assert!(node.elapsed_millis <= report.budgets.node_loss_recovery_millis);
    let leader = report
        .cases
        .iter()
        .find(|case| case.id == "criterion-10")
        .expect("leader case");
    assert!(leader.elapsed_millis <= report.budgets.leader_failover_millis);
}

#[test]
fn invalid_recovery_objective_is_rejected() {
    let invalid = RecoveryBudgets {
        leader_failover_millis: 0,
        ..RecoveryBudgets::default()
    };
    assert!(AcceptanceLab::new(invalid).is_err());
}

#[test]
fn versioned_binary_emits_operator_text_and_machine_json() {
    let executable = env!("CARGO_BIN_EXE_faultkeep-acceptance");
    let text = Command::new(executable).output().expect("run text report");
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout).expect("utf8 report");
    assert!(text.contains("Faultkeep acceptance 1.0"));
    assert!(text.contains("mode: model-only; release-eligible=false"));
    assert!(text.contains("result: PASS"));
    let json = Command::new(executable)
        .arg("--json")
        .output()
        .expect("run json report");
    assert!(json.status.success());
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).expect("valid json");
    assert_eq!(value["version"]["major"], 1);
    assert!(
        !String::from_utf8(json.stdout)
            .expect("utf8 json")
            .to_ascii_lowercase()
            .contains("plaintext")
    );
}
