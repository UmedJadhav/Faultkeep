//! Identifier grammar checks before manifest decoding or OS integration.

use faultkeep_agent::manifest::{PluginId, ValidationKind};
use proptest::prelude::*;

#[test]
fn identifier_grammar_accepts_numeric_edges_consistently() {
    assert_eq!(PluginId::new("7agent").unwrap().as_str(), "7agent");
    assert_eq!(PluginId::new("agent7").unwrap().as_str(), "agent7");
}

#[test]
fn canonical_identifiers_preserve_text_and_order() {
    let first = PluginId::new("alpha-7").unwrap();
    let second = PluginId::new("beta").unwrap();
    assert_eq!(first.as_str(), "alpha-7");
    assert_eq!(first.to_string(), "alpha-7");
    assert!(first < second);
    assert_eq!(PluginId::new("a").unwrap().as_str(), "a");
    assert!(PluginId::new(&"a".repeat(63)).is_ok());
}

#[test]
fn invalid_identifiers_report_only_the_field_and_category() {
    for value in [
        "", "-agent", "agent-", "a--b", "Agent", "a/b", "a_b", "a.b", "é",
    ] {
        let error = PluginId::new(value).unwrap_err();
        assert_eq!(error.field(), "id");
        assert_eq!(error.kind(), ValidationKind::InvalidValue);
    }
    let rejected = "sensitive-invalid-identifier/";
    let error = PluginId::new(rejected).unwrap_err();
    assert!(!format!("{error:?} {error}").contains(rejected));
    assert!(PluginId::new(&"a".repeat(64)).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn invalid_identifier_characters_never_construct(
        prefix in "[a-z][a-z0-9-]{0,20}",
        invalid in prop_oneof![Just('/'), Just('_'), Just('.'), Just('A'), Just(' ')],
        suffix in "[a-z0-9]{0,20}"
    ) {
        let candidate = format!("{prefix}{invalid}{suffix}");
        prop_assert!(PluginId::new(&candidate).is_err());
    }
}
