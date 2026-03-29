//! Authenticated real-lab evidence release gating.

use faultkeep_acceptance::{
    evidence::*,
    report::{RecoveryBudgets, ReportMode, ReportVersion},
};
use std::{
    collections::BTreeSet,
    fs,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

const KEY: [u8; 32] = [7; 32];

fn bundle(finished: u64) -> LabEvidenceBundle {
    let topology = LabTopology {
        controllers: vec![
            "controller-1".into(),
            "controller-2".into(),
            "controller-3".into(),
        ],
        workers: vec!["worker-1".into(), "worker-2".into(), "worker-3".into()],
        systemd_cgroup_v2_workers: BTreeSet::from([
            "worker-1".into(),
            "worker-2".into(),
            "worker-3".into(),
        ]),
        databases: vec!["database-1".into(), "database-2".into()],
        object_provider: "objects".into(),
        secret_provider: "secrets".into(),
        router: "router".into(),
        load_balancer: "load-balancer".into(),
        observability_sink: "telemetry".into(),
        workloads: BTreeSet::from([
            "http-service".into(),
            "background-worker".into(),
            "actor-plugin".into(),
        ]),
    };
    let sources: Vec<_> = topology
        .controllers
        .iter()
        .chain(&topology.workers)
        .chain(&topology.databases)
        .cloned()
        .chain([
            topology.object_provider.clone(),
            topology.secret_provider.clone(),
            topology.router.clone(),
            topology.load_balancer.clone(),
        ])
        .collect();
    let cases: Vec<String> = (1..=15)
        .map(|number| format!("criterion-{number:02}"))
        .chain(
            [
                "failure-db-primary",
                "failure-network-partition",
                "failure-object-provider",
                "failure-secret-provider",
                "failure-router-restart",
                "failure-control-outage",
                "failure-controller-upgrade",
                "failure-stale-assignment",
            ]
            .map(str::to_owned),
        )
        .collect();
    let mut observations = Vec::new();
    for (index, case_id) in cases.into_iter().enumerate() {
        let source_id = match case_id.as_str() {
            "criterion-01" | "failure-control-outage" => "load-balancer",
            "criterion-03" | "criterion-13" | "criterion-14" | "failure-router-restart" => "router",
            "criterion-04" | "failure-stale-assignment" => "worker-1",
            "criterion-05" => "worker-2",
            "criterion-07" => "worker-3",
            "criterion-15" => "worker-1",
            "criterion-09" | "failure-secret-provider" => "secrets",
            "criterion-11" => "database-1",
            "failure-db-primary" => "database-2",
            "failure-object-provider" => "objects",
            "criterion-06" | "criterion-10" | "failure-controller-upgrade" => "controller-1",
            "criterion-12" => "controller-2",
            "failure-network-partition" => "controller-3",
            _ => sources[index % sources.len()].as_str(),
        };
        let mut item = SignedObservation {
            case_id,
            source_id: source_id.to_owned(),
            observed_at_epoch: finished.saturating_sub(1),
            elapsed_millis: 1_000,
            rpo_millis: None,
            rto_millis: None,
            endpoint_withdrawal_millis: None,
            passed: true,
            artifact_digest: "ab".repeat(32),
            key_id: format!("{source_id}-key"),
            authentication: String::new(),
        };
        if item.case_id == "criterion-05" {
            item.endpoint_withdrawal_millis = Some(500);
        }
        if item.case_id == "criterion-11" {
            item.rpo_millis = Some(1_000);
            item.rto_millis = Some(2_000);
        }
        item.authentication = sign_observation(&KEY, "run-1", &item);
        observations.push(item);
    }
    LabEvidenceBundle {
        version: ReportVersion { major: 1, minor: 0 },
        run_id: "run-1".into(),
        started_at_epoch: finished.saturating_sub(100),
        finished_at_epoch: finished,
        budgets: RecoveryBudgets::default(),
        topology,
        observations,
    }
}
fn trust() -> TrustBundle {
    let sources = [
        "controller-1",
        "controller-2",
        "controller-3",
        "worker-1",
        "worker-2",
        "worker-3",
        "database-1",
        "database-2",
        "objects",
        "secrets",
        "router",
        "load-balancer",
    ];
    TrustBundle {
        keys: sources
            .into_iter()
            .map(|source| TrustKey {
                key_id: format!("{source}-key"),
                source_id: source.to_owned(),
                key_hex: "07".repeat(32),
            })
            .collect(),
    }
}

#[test]
fn complete_fresh_authenticated_real_lab_is_release_eligible() {
    let input = bundle(1_000);
    let report = trust()
        .verifier(500)
        .expect("verifier")
        .verify(&input, 1_100)
        .expect("gate");
    assert_eq!(report.mode, ReportMode::RealLab);
    assert!(report.release_eligible);
    assert_eq!(report.verified_cases, 23);
    assert_eq!(report.verified_sources, 12);
}

#[test]
fn missing_duplicate_stale_and_unauthenticated_evidence_fail_closed() {
    let verifier = trust().verifier(100).expect("verifier");
    let mut missing = bundle(1_000);
    missing.observations.pop();
    assert_eq!(
        verifier.verify(&missing, 1_050),
        Err(EvidenceError::MissingEvidence)
    );
    let mut duplicate = bundle(1_000);
    duplicate
        .observations
        .push(duplicate.observations[0].clone());
    assert_eq!(
        verifier.verify(&duplicate, 1_050),
        Err(EvidenceError::DuplicateOrUnexpectedCase)
    );
    assert_eq!(
        verifier.verify(&bundle(1_000), 1_101),
        Err(EvidenceError::StaleEvidence)
    );
    let mut forged = bundle(1_000);
    forged.observations[0].authentication = "00".repeat(32);
    assert_eq!(
        verifier.verify(&forged, 1_050),
        Err(EvidenceError::Unauthenticated)
    );
}

#[test]
fn incomplete_topology_and_over_budget_measurements_are_rejected() {
    let verifier = trust().verifier(500).expect("verifier");
    let mut topology = bundle(1_000);
    topology.topology.workers.pop();
    assert_eq!(
        verifier.verify(&topology, 1_050),
        Err(EvidenceError::InvalidTopology)
    );
    let mut slow = bundle(1_000);
    let process = slow
        .observations
        .iter_mut()
        .find(|item| item.case_id == "criterion-04")
        .expect("process");
    process.elapsed_millis = slow.budgets.process_recovery_millis + 1;
    process.authentication = sign_observation(&KEY, &slow.run_id, process);
    assert_eq!(
        verifier.verify(&slow, 1_050),
        Err(EvidenceError::BudgetExceeded)
    );
}

#[test]
fn executable_real_lab_mode_accepts_only_separate_trusted_evidence() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let input = bundle(now);
    let root = std::env::temp_dir().join(format!("faultkeep-lab-evidence-{}", std::process::id()));
    fs::create_dir_all(&root).expect("root");
    let evidence_path = root.join("evidence.json");
    let trust_path = root.join("trust.json");
    fs::write(
        &evidence_path,
        serde_json::to_vec(&input).expect("evidence json"),
    )
    .expect("write evidence");
    fs::write(
        &trust_path,
        serde_json::to_vec(&trust()).expect("trust json"),
    )
    .expect("write trust");
    let output = Command::new(env!("CARGO_BIN_EXE_faultkeep-acceptance"))
        .args([
            "--lab-evidence",
            evidence_path.to_str().expect("path"),
            "--trust",
            trust_path.to_str().expect("path"),
            "--json",
        ])
        .output()
        .expect("gate binary");
    assert!(output.status.success());
    let report: String = String::from_utf8(output.stdout).expect("utf8");
    assert!(report.contains("\"release_eligible\": true"));
    fs::remove_dir_all(root).expect("cleanup");
}
