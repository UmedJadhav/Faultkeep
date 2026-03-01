//! Validated release identities and artifact digests.

use serde::{Deserialize, Serialize};
use std::{error::Error, fmt};

/// Validated immutable release identifier.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct ReleaseId(String);

impl ReleaseId {
    /// Parses a bounded release identifier.
    ///
    /// # Errors
    ///
    /// Rejects values outside the lowercase identifier grammar.
    pub fn new(value: &str) -> Result<Self, DesiredStateError> {
        let valid = (1..=63).contains(&value.len())
            && value
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && value
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
            && value
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if !valid {
            return Err(DesiredStateError::InvalidReleaseId);
        }
        Ok(Self(value.to_owned()))
    }

    /// Returns identifier text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ReleaseId {
    type Error = DesiredStateError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(&value)
    }
}

impl From<ReleaseId> for String {
    fn from(value: ReleaseId) -> Self {
        value.0
    }
}

/// Lowercase SHA-256 digest.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Digest(String);

impl Sha256Digest {
    /// Validates a lowercase hexadecimal digest.
    ///
    /// # Errors
    ///
    /// Rejects values other than 64 lowercase hexadecimal characters.
    pub fn new(value: &str) -> Result<Self, DesiredStateError> {
        if value.len() != 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(DesiredStateError::InvalidDigest);
        }
        Ok(Self(value.to_owned()))
    }

    /// Returns the hexadecimal digest.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Sha256Digest {
    type Error = DesiredStateError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(&value)
    }
}

impl From<Sha256Digest> for String {
    fn from(value: Sha256Digest) -> Self {
        value.0
    }
}

/// Desired-state validation error.
#[derive(Debug)]
pub enum DesiredStateError {
    /// Release ID is invalid.
    InvalidReleaseId,
    /// Digest is invalid.
    InvalidDigest,
}

impl fmt::Display for DesiredStateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidReleaseId => "desired release identifier is invalid",
            Self::InvalidDigest => "artifact digest is invalid",
        })
    }
}

impl Error for DesiredStateError {}
