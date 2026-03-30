//! Security, capacity, packaging, and evidence gate coverage.

use faultkeep_qualification::{
    packaging::{
        DataProtectionPlan, ExecutableInventory, LoadBalancerHealth, PackageManifest,
        ServiceHardening, ServiceRole,
    },
    performance::{
        BudgetKind, IoBackend, MeasurementUnit, Observation, PerformanceBudget,
        PerformanceQualification, SoakRun, SoakSample, TestEnvironment, all_budget_kinds,
    },
    release::{ReleaseCandidateQualification, all_requirements},
    security::{
        AutomationCapability, CapabilityStatus, FindingStatus, RiskFinding, SecurityCapability,
        SecurityQualification, Severity, TrustBoundary, all_capabilities, all_topics,
        automation_manifest, review_register,
    },
};
use std::{
    collections::BTreeSet,
    fs, io,
    path::PathBuf,
    process::{self, Command},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_ROOT: AtomicU64 = AtomicU64::new(1);

fn security() -> SecurityQualification {
    let boundaries = [
        TrustBoundary::ArtifactSync,
        TrustBoundary::Filesystem,
        TrustBoundary::LocalSocket,
        TrustBoundary::NodeAgent,
        TrustBoundary::Plugin,
        TrustBoundary::BuildSupplyChain,
        TrustBoundary::RegistryController,
        TrustBoundary::ExternalProxy,
        TrustBoundary::Database,
        TrustBoundary::Router,
        TrustBoundary::SecretProvider,
        TrustBoundary::Invocation,
    ];
    let findings = all_topics()
        .into_iter()
        .enumerate()
        .map(|(index, topic)| RiskFinding {
            id: format!("risk-{index:02}"),
            topic,
            boundary: boundaries[index % boundaries.len()],
            severity: if index % 2 == 0 {
                Severity::High
            } else {
                Severity::Medium
            },
            owner: "security-team".to_owned(),
            rationale: "bounded mitigation with regression evidence".to_owned(),
            status: FindingStatus::Resolved,
            evidence: format!("ci/security/{index}"),
        })
        .collect();
    let automation = all_capabilities()
        .into_iter()
        .map(|capability| AutomationCapability {
            capability,
            status: if capability == SecurityCapability::Miri {
                CapabilityStatus::NotApplicable
            } else {
                CapabilityStatus::Ready
            },
            command: if capability == SecurityCapability::Miri {
                String::new()
            } else {
                format!("ci-{capability:?}")
            },
            evidence: format!("ci/evidence/{capability:?}"),
            rationale: if capability == SecurityCapability::Miri {
                "no owned unsafe code".to_owned()
            } else {
                "required release job".to_owned()
            },
        })
        .collect();
    SecurityQualification {
        findings,
        automation,
    }
}

fn environment() -> TestEnvironment {
    TestEnvironment {
        hardware: "controlled-host-v1".to_owned(),
        kernel: "6.12.0".to_owned(),
        compiler: "rustc-1.85".to_owned(),
        configuration_digest: "a".repeat(64),
    }
}

fn performance() -> PerformanceQualification {
    let budgets = all_budget_kinds()
        .into_iter()
        .map(|kind| PerformanceBudget {
            kind,
            unit: MeasurementUnit::Milliseconds,
            target: 100,
            hard_limit: 700,
            collapse_point: 1_000,
            higher_is_better: false,
            minimum_headroom_basis_points: 2_000,
        })
        .collect::<Vec<_>>();
    let mut observations = all_budget_kinds()
        .into_iter()
        .map(|kind| Observation {
            kind,
            value: 50,
            nodes: 100,
            replicas: 2_000,
            watches: 10_000,
            workload_version: 1,
            backend: None,
            environment: environment(),
        })
        .collect::<Vec<_>>();
    observations.push(Observation {
        kind: BudgetKind::IpcRequestP99,
        value: 50,
        nodes: 100,
        replicas: 2_000,
        watches: 10_000,
        workload_version: 1,
        backend: Some(IoBackend::Epoll),
        environment: environment(),
    });
    observations.push(Observation {
        kind: BudgetKind::IpcRequestP99,
        value: 50,
        nodes: 100,
        replicas: 2_000,
        watches: 10_000,
        workload_version: 1,
        backend: Some(IoBackend::IoUring),
        environment: environment(),
    });
    PerformanceQualification {
        budgets,
        observations,
        soak: SoakRun {
            duration_hours: 24,
            maximum_rss_growth_bytes: 1_000_000,
            maximum_fd_growth: 4,
            maximum_thread_growth: 2,
            maximum_errors: 0,
            samples: vec![
                SoakSample {
                    elapsed_minutes: 0,
                    rss_bytes: 100,
                    file_descriptors: 10,
                    threads: 4,
                    errors: 0,
                },
                SoakSample {
                    elapsed_minutes: 1_440,
                    rss_bytes: 200,
                    file_descriptors: 11,
                    threads: 4,
                    errors: 0,
                },
            ],
        },
    }
}

#[test]
fn threat_and_automation_register_covers_every_required_topic_and_boundary() {
    let qualification = security();
    qualification.evaluate().expect("complete register");
    let boundaries = qualification
        .findings
        .iter()
        .map(|finding| finding.boundary)
        .collect::<BTreeSet<_>>();
    for required in [
        TrustBoundary::RegistryController,
        TrustBoundary::ArtifactSync,
        TrustBoundary::Filesystem,
        TrustBoundary::NodeAgent,
        TrustBoundary::LocalSocket,
        TrustBoundary::Plugin,
        TrustBoundary::ExternalProxy,
    ] {
        assert!(boundaries.contains(&required));
    }
    let mut blocked = qualification;
    blocked.findings[0].status = FindingStatus::Unresolved;
    assert!(
        blocked
            .evaluate()
            .expect_err("high risk blocks")
            .unresolved_blockers
            .contains(&"risk-00".to_owned())
    );
}

#[test]
fn repository_register_is_complete_but_blocks_until_real_review_evidence_exists() {
    let qualification = SecurityQualification {
        findings: review_register(),
        automation: automation_manifest(),
    };
    let error = qualification
        .evaluate()
        .expect_err("template must not self-certify release");
    assert_eq!(error.unresolved_blockers.len(), all_topics().len());
    assert!(
        error
            .invalid_automation
            .contains(&SecurityCapability::PrivateDisclosureExercise)
    );
}

#[test]
fn capacity_gate_requires_headroom_controlled_observations_backend_parity_and_soak() {
    let valid = performance();
    valid.evaluate().expect("qualified observations");
    let mut failed = valid;
    failed.budgets[0].hard_limit = 999;
    assert!(
        failed
            .evaluate()
            .expect_err("headroom blocks")
            .failed_budgets
            .contains(&failed.budgets[0].kind)
    );
}

#[test]
fn service_units_and_operational_configuration_are_machine_validated() {
    let units = [
        (
            ServiceRole::Controller,
            include_str!("../../../packaging/systemd/faultkeep-controller.service"),
        ),
        (
            ServiceRole::Agent,
            include_str!("../../../packaging/systemd/faultkeep-agent.service"),
        ),
        (
            ServiceRole::Syncer,
            include_str!("../../../packaging/systemd/faultkeep-syncer.service"),
        ),
        (
            ServiceRole::Router,
            include_str!("../../../packaging/systemd/faultkeep-router.service"),
        ),
        (
            ServiceRole::Gateway,
            include_str!("../../../packaging/systemd/faultkeep-gateway.service"),
        ),
    ];
    for (role, unit) in units {
        ServiceHardening::parse(role, unit).expect("hardened unit");
        assert!(unit.contains("Type=simple"));
        assert!(!unit.contains("Type=notify"));
    }
    let controller = include_str!("../../../packaging/systemd/faultkeep-controller.service");
    assert!(controller.contains("LoadCredential=database-url:"));
    assert!(controller.contains("LoadCredential=tls-key:"));
    let agent = include_str!("../../../packaging/systemd/faultkeep-agent.service");
    assert!(agent.contains("--tls-key %d/tls-key"));
    for unit in [
        include_str!("../../../packaging/systemd/faultkeep-router.service"),
        include_str!("../../../packaging/systemd/faultkeep-gateway.service"),
    ] {
        assert!(unit.contains("LoadCredential=tls-key:"));
        assert!(unit.contains("--config /etc/faultkeep/"));
    }
    let health: LoadBalancerHealth =
        serde_json::from_str(include_str!("../../../packaging/load-balancer/health.json"))
            .expect("health JSON");
    health.validate().expect("bounded health config");
    DataProtectionPlan {
        from_schema: 1,
        to_schema: 2,
        migration_role: "faultkeep-migrate".to_owned(),
        backup_program: PathBuf::from("/usr/bin/pg_dump"),
        backup_arguments: vec!["--format=custom".to_owned()],
        verify_program: PathBuf::from("/usr/libexec/faultkeep-verify-backup"),
        maximum_backup_age_seconds: 7_200,
        encrypted: true,
    }
    .validate()
    .expect("data protection plan");
}

#[test]
fn package_manifest_hashes_explicit_regular_files_and_rejects_traversal() {
    let root = std::env::temp_dir().join(format!(
        "faultkeep-package-{}-{}",
        process::id(),
        NEXT_ROOT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).expect("test root");
    fs::write(root.join("binary"), b"release").expect("fixture");
    let manifest =
        PackageManifest::generate(&root, "1.0.0", &[PathBuf::from("binary")]).expect("manifest");
    assert_eq!(manifest.files[0].sha256.len(), 64);
    assert!(PackageManifest::generate(&root, "1.0.0", &[PathBuf::from("../escape")]).is_err());
    if let Err(error) = fs::remove_dir_all(root)
        && error.kind() != io::ErrorKind::NotFound
    {
        panic!("cleanup: {error}");
    }
}

#[test]
fn release_candidate_never_self_certifies_absent_external_evidence() {
    assert_eq!(all_requirements().len(), 29);
    let qualification = ReleaseCandidateQualification {
        security: security(),
        performance: performance(),
        evidence: Vec::new(),
    };
    let error = qualification
        .evaluate()
        .expect_err("absent evidence blocks release");
    assert_eq!(error.missing.len(), 29);
    assert!(error.security.is_none());
    assert!(error.performance.is_none());
}

#[test]
fn package_inventory_blocks_units_whose_daemons_are_not_staged() {
    let referenced = [
        "/usr/bin/faultkeep-controller",
        "/usr/bin/faultkeep-agent",
        "/usr/bin/faultkeep-syncer",
        "/usr/bin/faultkeep-router",
        "/usr/bin/faultkeep-gateway",
        "/usr/bin/faultkeepctl",
        "/usr/libexec/faultkeep-backup",
        "/usr/libexec/faultkeep-verify-backup",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();
    let supplied = [
        "/usr/bin/faultkeepctl",
        "/usr/libexec/faultkeep-backup",
        "/usr/libexec/faultkeep-verify-backup",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();
    let error = ExecutableInventory {
        referenced,
        supplied,
    }
    .evaluate()
    .expect_err("missing daemons block package");
    assert_eq!(error.missing.len(), 5);
}

#[test]
fn workload_generator_is_versioned_deterministic_and_machine_readable() {
    let binary = env!("CARGO_BIN_EXE_faultkeep-workload");
    let run = || {
        Command::new(binary)
            .args([
                "--scenario",
                "ipc",
                "--requests",
                "4",
                "--concurrency",
                "2",
                "--seed",
                "9",
            ])
            .output()
            .expect("workload process")
    };
    let first = run();
    let second = run();
    assert!(first.status.success());
    assert_eq!(first.stdout, second.stdout);
    let json: serde_json::Value = serde_json::from_slice(&first.stdout).expect("JSON output");
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["workload_version"], 1);
    assert_eq!(json["events"].as_array().expect("events").len(), 4);
}

#[test]
fn qualification_binary_is_bounded_machine_readable_and_fails_closed() {
    let root = std::env::temp_dir().join(format!(
        "faultkeep-qualify-{}-{}",
        process::id(),
        NEXT_ROOT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).expect("test root");
    let valid = root.join("security.json");
    fs::write(
        &valid,
        serde_json::to_vec(&security()).expect("security JSON"),
    )
    .expect("valid input");
    let incomplete = root.join("incomplete.json");
    fs::write(&incomplete, br#"{"findings":[],"automation":[]}"#).expect("incomplete input");
    let invalid = root.join("invalid.json");
    fs::write(&invalid, b"{").expect("invalid input");
    let binary = env!("CARGO_BIN_EXE_faultkeep-qualify");

    let passed = Command::new(binary)
        .args(["security", valid.to_str().expect("UTF-8 path")])
        .output()
        .expect("qualification process");
    assert!(passed.status.success());
    let output: serde_json::Value = serde_json::from_slice(&passed.stdout).expect("machine output");
    assert_eq!(output["passed"], true);

    let blocked = Command::new(binary)
        .args(["security", incomplete.to_str().expect("UTF-8 path")])
        .output()
        .expect("qualification process");
    assert_eq!(blocked.status.code(), Some(1));
    let output: serde_json::Value =
        serde_json::from_slice(&blocked.stdout).expect("machine output");
    assert_eq!(output["reason"], "gate-failed");

    let rejected = Command::new(binary)
        .args(["security", invalid.to_str().expect("UTF-8 path")])
        .output()
        .expect("qualification process");
    assert_eq!(rejected.status.code(), Some(2));
    if let Err(error) = fs::remove_dir_all(root)
        && error.kind() != io::ErrorKind::NotFound
    {
        panic!("cleanup: {error}");
    }
}
