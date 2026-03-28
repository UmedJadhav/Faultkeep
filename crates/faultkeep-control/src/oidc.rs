//! Offline-pinned operator token verification and server-side identity mapping.

use crate::{
    daemon::ControlRole,
    desired_api::{OperatorPrincipal, OperatorRole},
    model::ProjectId,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt, fs,
    path::Path,
};

const MAX_AUTHORIZATION_BYTES: u64 = 1024 * 1024;
const MAX_TOKEN_BYTES: usize = 16 * 1024;
const MAX_TOKEN_PART_BYTES: usize = 12 * 1024;
const ED25519_PUBLIC_KEY_BYTES: usize = 32;
const ED25519_SIGNATURE_BYTES: usize = 64;

/// Trusted token issuer, signing keys, and revocable operator identities.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OidcAuthorizations {
    /// Document schema version.
    pub schema_version: u16,
    /// Exact token issuer.
    pub issuer: String,
    /// Exact token audience.
    pub audience: String,
    /// Maximum accepted `exp - iat` in seconds.
    pub max_token_lifetime_seconds: u64,
    /// Maximum clock skew accepted for `iat` and `nbf`.
    #[serde(default)]
    pub clock_skew_seconds: u64,
    /// Offline-pinned Ed25519 verification keys.
    pub keys: Vec<OidcVerificationKey>,
    /// Server-owned identity, role, and scope mappings.
    pub principals: Vec<OidcPrincipal>,
}

/// One pinned Ed25519 public verification key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OidcVerificationKey {
    /// JWT key identity.
    pub kid: String,
    /// Base64url, unpadded raw Ed25519 public key.
    pub public_key: String,
}

/// One revocable token subject mapped to server-owned permissions.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OidcPrincipal {
    /// Exact token subject.
    pub subject: String,
    /// Version incremented whenever the identity is rotated.
    pub identity_version: u64,
    /// Exact mTLS leaf-certificate digest required with the token.
    pub certificate_sha256: String,
    /// Stable non-secret audit actor.
    pub actor: String,
    /// Desired-state role assigned by the server.
    pub operator_role: OperatorRole,
    /// Imperative-control role assigned by the server.
    pub control_role: ControlRole,
    /// Project scopes assigned by the server.
    #[serde(default)]
    pub projects: BTreeSet<ProjectId>,
}

impl OidcPrincipal {
    /// Produces the existing desired-state principal after token authentication.
    #[must_use]
    pub fn operator_principal(&self) -> OperatorPrincipal {
        OperatorPrincipal {
            certificate_sha256: self.certificate_sha256.clone(),
            actor: self.actor.clone(),
            role: self.operator_role,
            projects: self.projects.clone(),
        }
    }

    /// Returns whether this identity may cross all project boundaries.
    #[must_use]
    pub fn is_platform_admin(&self) -> bool {
        self.operator_role == OperatorRole::PlatformAdmin
    }

    /// Returns whether a project is in the server-owned scope.
    #[must_use]
    pub fn permits_project(&self, project: &str) -> bool {
        self.is_platform_admin() || self.projects.contains(&ProjectId(project.to_owned()))
    }
}

impl OidcAuthorizations {
    /// Loads a bounded regular JSON file without following a final symlink.
    ///
    /// Reloading this file for every operator request makes identity deletion,
    /// version rotation, and signing-key rotation effective at the next request.
    pub fn from_file(path: &Path) -> Result<Self, OidcError> {
        let metadata = fs::symlink_metadata(path).map_err(|_| OidcError::InvalidFile)?;
        if metadata.file_type().is_symlink()
            || !metadata.file_type().is_file()
            || metadata.len() == 0
            || metadata.len() > MAX_AUTHORIZATION_BYTES
        {
            return Err(OidcError::InvalidFile);
        }
        let bytes = fs::read(path).map_err(|_| OidcError::InvalidFile)?;
        Self::from_json(&bytes)
    }

    fn from_json(bytes: &[u8]) -> Result<Self, OidcError> {
        let document: Self =
            serde_json::from_slice(bytes).map_err(|_| OidcError::InvalidDocument)?;
        document.validate()?;
        Ok(document)
    }

    /// Verifies a bearer token and its exact mTLS binding, then resolves only
    /// server-configured permissions.
    pub fn authenticate(
        &self,
        token: &str,
        certificate_sha256: &str,
        now_epoch_seconds: u64,
    ) -> Result<&OidcPrincipal, OidcError> {
        if token.is_empty()
            || token.len() > MAX_TOKEN_BYTES
            || token
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        {
            return Err(OidcError::InvalidToken);
        }
        let mut parts = token.split('.');
        let header_part = parts.next().ok_or(OidcError::InvalidToken)?;
        let claims_part = parts.next().ok_or(OidcError::InvalidToken)?;
        let signature_part = parts.next().ok_or(OidcError::InvalidToken)?;
        if parts.next().is_some()
            || header_part.is_empty()
            || claims_part.is_empty()
            || signature_part.is_empty()
            || header_part.len() > MAX_TOKEN_PART_BYTES
            || claims_part.len() > MAX_TOKEN_PART_BYTES
            || signature_part.len() > MAX_TOKEN_PART_BYTES
            || token.contains('=')
        {
            return Err(OidcError::InvalidToken);
        }
        let header_bytes = decode_part(header_part)?;
        let claims_bytes = decode_part(claims_part)?;
        let signature_bytes = decode_part(signature_part)?;
        if signature_bytes.len() != ED25519_SIGNATURE_BYTES {
            return Err(OidcError::InvalidToken);
        }
        let header: JwtHeader =
            serde_json::from_slice(&header_bytes).map_err(|_| OidcError::InvalidToken)?;
        if header.alg != "EdDSA" || header.typ.as_deref().is_some_and(|typ| typ != "JWT") {
            return Err(OidcError::InvalidToken);
        }
        let key = self
            .keys
            .iter()
            .find(|key| key.kid == header.kid)
            .ok_or(OidcError::UnknownKey)?;
        let public_key = decode_public_key(&key.public_key)?;
        let signed = format!("{header_part}.{claims_part}");
        signature::UnparsedPublicKey::new(&signature::ED25519, public_key)
            .verify(signed.as_bytes(), &signature_bytes)
            .map_err(|_| OidcError::InvalidSignature)?;

        let claims: JwtClaims =
            serde_json::from_slice(&claims_bytes).map_err(|_| OidcError::InvalidToken)?;
        if claims.iss != self.issuer || claims.aud != self.audience {
            return Err(OidcError::InvalidToken);
        }
        let latest_start = now_epoch_seconds
            .checked_add(self.clock_skew_seconds)
            .ok_or(OidcError::InvalidToken)?;
        if claims.exp <= now_epoch_seconds
            || claims.iat > latest_start
            || claims
                .nbf
                .is_some_and(|not_before| not_before > latest_start)
            || claims.exp <= claims.iat
            || claims.exp.saturating_sub(claims.iat) > self.max_token_lifetime_seconds
        {
            return Err(OidcError::ExpiredToken);
        }
        let principal = self
            .principals
            .iter()
            .find(|principal| principal.subject == claims.sub)
            .ok_or(OidcError::DeletedIdentity)?;
        if principal.identity_version != claims.identity_version {
            return Err(OidcError::DeletedIdentity);
        }
        if principal.certificate_sha256 != certificate_sha256 {
            return Err(OidcError::CertificateMismatch);
        }
        Ok(principal)
    }

    fn validate(&self) -> Result<(), OidcError> {
        if self.schema_version != 1
            || !valid_issuer(&self.issuer)
            || !valid_audience(&self.audience)
            || !(60..=3_600).contains(&self.max_token_lifetime_seconds)
            || self.clock_skew_seconds > 60
            || self.keys.is_empty()
            || self.keys.len() > 64
            || self.principals.is_empty()
            || self.principals.len() > 10_000
        {
            return Err(OidcError::InvalidDocument);
        }
        let mut kids = BTreeSet::new();
        for key in &self.keys {
            if !valid_identity(&key.kid)
                || !kids.insert(&key.kid)
                || decode_public_key(&key.public_key).is_err()
            {
                return Err(OidcError::InvalidDocument);
            }
        }
        let mut subjects = BTreeSet::new();
        let mut actors = BTreeMap::new();
        for principal in &self.principals {
            if !valid_subject(&principal.subject)
                || principal.identity_version == 0
                || !valid_sha256(&principal.certificate_sha256)
                || !valid_identity(&principal.actor)
                || !subjects.insert(&principal.subject)
                || principal.projects.len() > 1_000
                || principal
                    .projects
                    .iter()
                    .any(|project| !valid_identity(&project.0))
                || (principal.operator_role != OperatorRole::PlatformAdmin
                    && principal.projects.is_empty())
            {
                return Err(OidcError::InvalidDocument);
            }
            let grants = (
                principal.operator_role,
                principal.control_role,
                principal.projects.clone(),
            );
            if actors
                .insert(&principal.actor, grants.clone())
                .is_some_and(|existing| existing != grants)
            {
                return Err(OidcError::InvalidDocument);
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JwtHeader {
    alg: String,
    kid: String,
    #[serde(default)]
    typ: Option<String>,
}

#[derive(Deserialize)]
struct JwtClaims {
    iss: String,
    aud: String,
    sub: String,
    exp: u64,
    iat: u64,
    #[serde(default)]
    nbf: Option<u64>,
    identity_version: u64,
}

fn decode_part(value: &str) -> Result<Vec<u8>, OidcError> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| OidcError::InvalidToken)
}

fn decode_public_key(value: &str) -> Result<Vec<u8>, OidcError> {
    if value.is_empty() || value.len() > 128 || value.contains('=') {
        return Err(OidcError::InvalidDocument);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| OidcError::InvalidDocument)?;
    if decoded.len() != ED25519_PUBLIC_KEY_BYTES {
        return Err(OidcError::InvalidDocument);
    }
    Ok(decoded)
}

fn valid_issuer(value: &str) -> bool {
    value.starts_with("https://")
        && value.len() > "https://".len()
        && value.len() <= 2_048
        && !value.contains(['\0', '\n', '\r', '#'])
        && !value.bytes().any(|byte| byte.is_ascii_whitespace())
}

fn valid_audience(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && !value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
}

fn valid_subject(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.bytes().any(|byte| byte.is_ascii_control())
}

fn valid_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Stable token-authentication failure classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OidcError {
    /// Authorization source is absent, unsafe, or outside its size bound.
    InvalidFile,
    /// Trusted keys or server-owned mappings violate their schema.
    InvalidDocument,
    /// Token syntax, claims, issuer, or audience are invalid.
    InvalidToken,
    /// Token lifetime is invalid or expired.
    ExpiredToken,
    /// The token names no currently trusted key.
    UnknownKey,
    /// The token signature did not verify.
    InvalidSignature,
    /// The subject was deleted or its version was rotated.
    DeletedIdentity,
    /// The token was not presented over its configured mTLS identity.
    CertificateMismatch,
}

impl fmt::Display for OidcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidFile => "invalid OIDC authorization file",
            Self::InvalidDocument => "invalid OIDC authorization document",
            Self::InvalidToken => "invalid operator token",
            Self::ExpiredToken => "expired operator token",
            Self::UnknownKey => "unknown operator token key",
            Self::InvalidSignature => "invalid operator token signature",
            Self::DeletedIdentity => "deleted or rotated operator identity",
            Self::CertificateMismatch => "operator token certificate mismatch",
        })
    }
}

impl Error for OidcError {}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    fn document(public_key: &[u8]) -> OidcAuthorizations {
        OidcAuthorizations::from_json(
            serde_json::json!({
                "schema_version": 1,
                "issuer": "https://identity.example.test",
                "audience": "faultkeep-control",
                "max_token_lifetime_seconds": 300,
                "clock_skew_seconds": 10,
                "keys": [{"kid":"primary", "public_key":URL_SAFE_NO_PAD.encode(public_key)}],
                "principals": [{
                    "subject":"operator@example.test",
                    "identity_version":7,
                    "certificate_sha256":"ab".repeat(32),
                    "actor":"operator-a",
                    "operator_role":"deployer",
                    "control_role":"operator",
                    "projects":["project-a"]
                }]
            })
            .to_string()
            .as_bytes(),
        )
        .expect("valid authorization document")
    }

    fn token(key: &Ed25519KeyPair, claims: serde_json::Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","kid":"primary","typ":"JWT"}"#);
        let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
        let signed = format!("{header}.{claims}");
        let signature = URL_SAFE_NO_PAD.encode(key.sign(signed.as_bytes()).as_ref());
        format!("{signed}.{signature}")
    }

    #[test]
    fn verifies_signature_claims_version_and_certificate_binding() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).expect("test key");
        let document = document(key.public_key().as_ref());
        let claims = serde_json::json!({
            "iss":"https://identity.example.test",
            "aud":"faultkeep-control",
            "sub":"operator@example.test",
            "iat":1_000,
            "nbf":1_000,
            "exp":1_300,
            "identity_version":7
        });
        let encoded = token(&key, claims.clone());
        let principal = document
            .authenticate(&encoded, &"ab".repeat(32), 1_001)
            .expect("authenticated token");
        assert_eq!(principal.actor, "operator-a");
        assert!(principal.permits_project("project-a"));
        assert!(!principal.permits_project("project-b"));
        assert_eq!(
            document.authenticate(&encoded, &"cd".repeat(32), 1_001),
            Err(OidcError::CertificateMismatch)
        );

        let rotated = token(
            &key,
            serde_json::json!({"iss":"https://identity.example.test","aud":"faultkeep-control","sub":"operator@example.test","iat":1_000,"exp":1_300,"identity_version":6}),
        );
        assert_eq!(
            document.authenticate(&rotated, &"ab".repeat(32), 1_001),
            Err(OidcError::DeletedIdentity)
        );
    }

    #[test]
    fn rejects_tampering_wrong_boundaries_and_long_or_expired_tokens() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).expect("test key");
        let document = document(key.public_key().as_ref());
        let valid = serde_json::json!({"iss":"https://identity.example.test","aud":"faultkeep-control","sub":"operator@example.test","iat":2_000,"exp":2_300,"identity_version":7});
        let mut tampered = token(&key, valid.clone()).into_bytes();
        let position = tampered
            .iter()
            .position(|byte| *byte == b'.')
            .expect("separator")
            + 2;
        tampered[position] = if tampered[position] == b'A' {
            b'B'
        } else {
            b'A'
        };
        assert!(
            document
                .authenticate(
                    std::str::from_utf8(&tampered).expect("ASCII token"),
                    &"ab".repeat(32),
                    2_001
                )
                .is_err()
        );

        let wrong_audience = token(
            &key,
            serde_json::json!({"iss":"https://identity.example.test","aud":"other","sub":"operator@example.test","iat":2_000,"exp":2_300,"identity_version":7}),
        );
        assert_eq!(
            document.authenticate(&wrong_audience, &"ab".repeat(32), 2_001),
            Err(OidcError::InvalidToken)
        );
        let too_long = token(
            &key,
            serde_json::json!({"iss":"https://identity.example.test","aud":"faultkeep-control","sub":"operator@example.test","iat":2_000,"exp":2_301,"identity_version":7}),
        );
        assert_eq!(
            document.authenticate(&too_long, &"ab".repeat(32), 2_001),
            Err(OidcError::ExpiredToken)
        );
        let expired = token(&key, valid);
        assert_eq!(
            document.authenticate(&expired, &"ab".repeat(32), 2_300),
            Err(OidcError::ExpiredToken)
        );
    }
}
