//! Temporary stage checks for artifact identifiers.

use faultkeep_agent::artifact_store::{DesiredStateError, ReleaseId, Sha256Digest};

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
