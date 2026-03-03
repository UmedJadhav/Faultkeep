//! Temporary stage checks for artifact identifiers.

use faultkeep_agent::artifact_store::{
    ActualPlugin, DesiredStateCursor, DesiredStateDocument, DesiredStateError, ReconcileAction,
    ReleaseId, Sha256Digest, plan_reconciliation,
};
use std::collections::BTreeMap;

#[test]
fn release_ids_enforce_bounded_lowercase_grammar() {
    for value in ["a", "0", "release-1", &"a".repeat(63)] {
        let release = ReleaseId::new(value).expect("valid release");
        assert_eq!(release.as_str(), value);
        assert_eq!(String::from(release), value);
    }
    for value in ["", "A", "-a", "a-", "a/b", "a_b", "é", &"a".repeat(64)] {
        assert!(matches!(
            ReleaseId::new(value),
            Err(DesiredStateError::InvalidReleaseId)
        ));
        let json = serde_json::to_string(value).expect("string JSON");
        assert!(serde_json::from_str::<ReleaseId>(&json).is_err());
    }
    let release = ReleaseId::try_from(String::from("release-1")).expect("conversion");
    let json = serde_json::to_string(&release).expect("serialize");
    assert_eq!(json, "\"release-1\"");
    assert_eq!(
        serde_json::from_str::<ReleaseId>(&json).expect("decode"),
        release
    );
}

#[test]
fn digests_validate_text_without_claiming_to_verify_bytes() {
    let value = "0123456789abcdef".repeat(4);
    let digest = Sha256Digest::try_from(value.clone()).expect("valid digest");
    assert_eq!(digest.as_str(), value);
    let json = serde_json::to_string(&digest).expect("serialize");
    assert_eq!(
        serde_json::from_str::<Sha256Digest>(&json).expect("decode"),
        digest
    );
    assert_eq!(String::from(digest), value);
    for invalid in [
        "".to_owned(),
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
    ] {
        assert!(matches!(
            Sha256Digest::new(&invalid),
            Err(DesiredStateError::InvalidDigest)
        ));
        let json = serde_json::to_string(&invalid).expect("string JSON");
        assert!(serde_json::from_str::<Sha256Digest>(&json).is_err());
    }
}

fn document(plugins: &str, issued: u64, maximum_age: u64) -> Vec<u8> {
    format!(
        r#"{{"schema_version":1,"revision":4,"issued_at_unix_seconds":{issued},"maximum_age_seconds":{maximum_age},"plugins":[{plugins}]}}"#
    )
    .into_bytes()
}

fn plugin(id: &str, release: &str) -> String {
    format!(
        r#"{{"id":"{id}","release":"{release}","artifact":{{"locator":"https://artifacts.example/{release}"}},"sha256":"{}","signature":null}}"#,
        "a".repeat(64)
    )
}

#[test]
fn desired_state_validates_freshness_and_nested_references() {
    let one = plugin("worker-a", "release-a");
    let parsed = DesiredStateDocument::parse(&document(&one, 100, 20), 120).expect("age boundary");
    assert!(!parsed.plugins[0].disabled);
    assert!(matches!(
        DesiredStateDocument::parse(&document(&one, 121, 20), 120),
        Err(DesiredStateError::FutureDated)
    ));
    assert!(matches!(
        DesiredStateDocument::parse(&document(&one, 100, 0), 100),
        Err(DesiredStateError::InvalidFreshnessPolicy)
    ));
    let unknown = String::from_utf8(document(&one, 100, 20))
        .expect("utf8")
        .replacen('{', r#"{"extra":true,"#, 1);
    assert!(matches!(
        DesiredStateDocument::parse(unknown.as_bytes(), 100),
        Err(DesiredStateError::Json(_))
    ));
    let mut invalid = parsed.clone();
    invalid.plugins[0].artifact.locator.clear();
    assert!(matches!(
        invalid.validate(100),
        Err(DesiredStateError::InvalidArtifactSource)
    ));
}

#[test]
fn cursor_only_advances_for_newer_revisions() {
    let mut document =
        DesiredStateDocument::parse(&document("", 100, 20), 100).expect("empty state");
    let mut cursor = DesiredStateCursor::default();
    cursor.accept(&document).expect("first revision");
    assert!(matches!(
        cursor.accept(&document),
        Err(DesiredStateError::RevisionNotNewer)
    ));
    document.revision = 5;
    cursor.accept(&document).expect("newer revision");
    assert_eq!(cursor.last_revision(), Some(5));
}

fn plugin_with_disabled(id: &str, release: &str, disabled: bool) -> String {
    plugin(id, release).replacen(
        r#""signature":null"#,
        &format!(r#""signature":null,"disabled":{disabled}"#),
        1,
    )
}

fn actual(release: &str, disabled: bool) -> ActualPlugin {
    ActualPlugin {
        current: Some(ReleaseId::new(release).expect("release")),
        previous: None,
        disabled,
    }
}

#[test]
fn reconciliation_plans_are_sorted_and_idempotent() {
    let plugins = [
        plugin("zeta", "release-z"),
        plugin("alpha", "release-a"),
        plugin_with_disabled("beta", "release-b", true),
        plugin("gamma", "release-g"),
    ]
    .join(",");
    let desired = DesiredStateDocument::parse(&document(&plugins, 100, 20), 100).expect("desired");
    let actual = BTreeMap::from([
        ("alpha".to_owned(), actual("release-a", false)),
        ("beta".to_owned(), actual("release-b", true)),
        ("gamma".to_owned(), actual("release-g", true)),
        ("old".to_owned(), actual("release-o", false)),
    ]);
    let planned = plan_reconciliation(&desired, &actual)
        .into_iter()
        .map(|action| (action.plugin, action.action))
        .collect::<Vec<_>>();
    assert_eq!(
        planned,
        [
            ("alpha".to_owned(), ReconcileAction::Noop),
            ("beta".to_owned(), ReconcileAction::Disable),
            ("gamma".to_owned(), ReconcileAction::Update),
            ("old".to_owned(), ReconcileAction::Remove),
            ("zeta".to_owned(), ReconcileAction::Install),
        ]
    );
    assert_eq!(
        plan_reconciliation(&desired, &actual),
        plan_reconciliation(&desired, &actual)
    );
}
