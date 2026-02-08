//! Versioned plugin manifests with a separate validation boundary.

use std::error::Error;
use std::fmt;

/// A validated plugin identifier.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PluginId(String);

impl PluginId {
    /// Creates an identifier using DNS-label-like lowercase grammar.
    ///
    /// # Errors
    ///
    /// Returns an error unless the value is 1–63 ASCII characters, starts and
    /// ends alphanumerically, and contains only lowercase letters, digits, or
    /// non-consecutive hyphens.
    pub fn new(value: &str) -> Result<Self, ValidationError> {
        let bytes = value.as_bytes();
        let edge_valid = bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric);
        let body_valid = bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-');
        if !(1..=63).contains(&bytes.len())
            || !edge_valid
            || !body_valid
            || bytes.windows(2).any(|pair| pair == b"--")
        {
            return Err(ValidationError::new("id", ValidationKind::InvalidValue));
        }
        Ok(Self(value.to_owned()))
    }

    /// Returns the identifier as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PluginId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Stable category for a validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidationKind {
    /// Schema version is not supported.
    UnsupportedSchema,
    /// Value does not match its grammar.
    InvalidValue,
    /// Path is not a safe relative path.
    InvalidPath,
    /// Path could not be inspected.
    InaccessiblePath,
    /// Canonical path escapes its configured root.
    EscapingPath,
    /// Opened target is not a regular file.
    NotRegularFile,
    /// Target changed since validation.
    ChangedPath,
    /// A collection exceeds its configured bound.
    TooManyItems,
    /// Aggregate byte size exceeds its configured bound.
    TooManyBytes,
    /// Numeric value is outside its allowed range.
    OutOfRange,
    /// Multiple fields form an invalid combination.
    CrossField,
}

/// A value-free validation failure with a stable field path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidationError {
    field: &'static str,
    kind: ValidationKind,
}

impl ValidationError {
    const fn new(field: &'static str, kind: ValidationKind) -> Self {
        Self { field, kind }
    }

    /// Returns the manifest field responsible for the failure.
    #[must_use]
    pub const fn field(&self) -> &'static str {
        self.field
    }

    /// Returns a stable failure category.
    #[must_use]
    pub const fn kind(&self) -> ValidationKind {
        self.kind
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "invalid manifest field `{}`: {:?}",
            self.field, self.kind
        )
    }
}

impl Error for ValidationError {}
