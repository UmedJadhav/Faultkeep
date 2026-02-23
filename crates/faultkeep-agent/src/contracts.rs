//! Validated plugin contracts and authorization-first proxy admission.

use std::error::Error;
use std::fmt;
use std::num::NonZeroUsize;

/// A validated contract protocol version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContractVersion {
    /// Incompatible schema revision.
    pub major: u32,
    /// Backwards-compatible schema revision.
    pub minor: u32,
}

impl ContractVersion {
    /// Creates a version with a non-zero major revision.
    ///
    /// # Errors
    ///
    /// Rejects major revision zero.
    pub fn new(major: u32, minor: u32) -> Result<Self, ContractError> {
        if major == 0 {
            return Err(ContractError::InvalidVersion);
        }
        Ok(Self { major, minor })
    }
}

/// A registered, size-bounded payload type.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PayloadSchema {
    type_url: String,
    max_bytes: NonZeroUsize,
}

impl PayloadSchema {
    /// Validates a type URL and its maximum encoded size.
    ///
    /// # Errors
    ///
    /// Rejects empty, oversized, whitespace-containing, or opaque type names.
    pub fn new(type_url: &str, max_bytes: NonZeroUsize) -> Result<Self, ContractError> {
        if !valid_name(type_url, 256) || type_url.eq_ignore_ascii_case("google.protobuf.Any") {
            return Err(ContractError::InvalidPayloadType);
        }
        Ok(Self {
            type_url: type_url.to_owned(),
            max_bytes,
        })
    }

    /// Registered type URL.
    #[must_use]
    pub fn type_url(&self) -> &str {
        &self.type_url
    }

    /// Maximum encoded size for this type.
    #[must_use]
    pub const fn max_bytes(&self) -> NonZeroUsize {
        self.max_bytes
    }
}

/// Contract construction failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ContractError {
    /// Version bounds are inconsistent.
    InvalidVersion,
    /// A type URL is unsafe or malformed.
    InvalidPayloadType,
    /// A type URL was repeated.
    DuplicatePayloadType,
    /// An operation is unsafe, malformed, or absent.
    InvalidOperation,
    /// An operation name was repeated.
    DuplicateOperation,
    /// An operation references no registered schema.
    UnregisteredPayloadType,
    /// An operation permits more bytes than its schema.
    PayloadLimitMismatch,
    /// A deadline is zero.
    InvalidDeadline,
}

impl fmt::Display for ContractError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidVersion => "contract version is invalid",
            Self::InvalidPayloadType => "payload type is invalid",
            Self::DuplicatePayloadType => "payload type is duplicated",
            Self::InvalidOperation => "operation is invalid",
            Self::DuplicateOperation => "operation is duplicated",
            Self::UnregisteredPayloadType => "payload type is not registered",
            Self::PayloadLimitMismatch => "operation exceeds its payload schema limit",
            Self::InvalidDeadline => "deadline is invalid",
        })
    }
}

impl Error for ContractError {}

fn valid_name(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'/' | b':')
        })
}
