//! Versioned plugin manifests with a separate validation boundary.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::path::{Component, Path, PathBuf};

/// Manifest shape produced by TOML or JSON decoding, before semantic validation.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawManifest {
    /// Version of the manifest schema.
    pub schema_version: u32,
    /// Stable plugin identifier.
    pub id: String,
    /// Executable path relative to the configured plugin root.
    pub executable: String,
    /// Command-line arguments.
    #[serde(default)]
    pub arguments: Vec<String>,
    /// Environment passed to the process.
    #[serde(default)]
    pub environment: BTreeMap<String, RawEnvironmentValue>,
    /// Process integration contract.
    pub integration: RawProcessIntegration,
    /// Operating-system identity.
    pub identity: RawRunIdentity,
    /// Resource ceilings.
    pub resources: RawResourceLimits,
    /// Liveness policy.
    pub health: RawHealthPolicy,
    /// Agent IPC policy.
    pub ipc: RawIpcPolicy,
    /// Restart policy.
    pub restart: RawRestartPolicy,
}

impl fmt::Debug for RawManifest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RawManifest")
            .field("schema_version", &self.schema_version)
            .field("id", &self.id)
            .field("executable", &self.executable)
            .field("arguments", &self.arguments)
            .field("environment", &self.environment)
            .field("integration", &self.integration)
            .field("identity", &self.identity)
            .field("resources", &self.resources)
            .field("health", &self.health)
            .field("ipc", &self.ipc)
            .field("restart", &self.restart)
            .finish()
    }
}

/// An environment value that is either public text or an indirect secret reference.
#[derive(Clone, Deserialize)]
#[serde(untagged)]
pub enum RawEnvironmentValue {
    /// A non-secret literal value.
    Literal(String),
    /// A secret obtained at launch time.
    Secret {
        /// Provider-specific reference, never secret material itself.
        secret_ref: String,
    },
}

impl fmt::Debug for RawEnvironmentValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Literal(value) => formatter.debug_tuple("Literal").field(value).finish(),
            Self::Secret { .. } => formatter.write_str("Secret(<redacted>)"),
        }
    }
}

/// Raw process integration selection.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RawProcessIntegration {
    /// Run as an ordinary child process.
    ExecOnly,
    /// Use the authenticated SDK protocol.
    FaultkeepSdk {
        /// Required protocol major version.
        protocol_major: u16,
        /// Oldest accepted protocol minor version.
        minimum_minor: u16,
    },
}

/// Raw operating-system identity configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRunIdentity {
    /// User ID used by the child process.
    pub uid: u32,
    /// Primary group ID used by the child process.
    pub gid: u32,
    /// Additional group IDs used by the child process.
    #[serde(default)]
    pub supplementary_groups: Vec<u32>,
    /// Explicit opt-in required for any root identity component.
    #[serde(default)]
    pub allow_root: bool,
}

/// Raw resource ceiling configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawResourceLimits {
    /// Memory ceiling in mebibytes.
    pub memory_mib: u64,
    /// Process/thread ceiling.
    pub tasks: u32,
    /// CPU quota in microseconds per period.
    pub cpu_quota_micros: u64,
    /// CPU period in microseconds.
    pub cpu_period_micros: u64,
}

/// Raw health policy.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RawHealthPolicy {
    /// Child process existence is the health signal.
    Process {
        /// Maximum time allowed for the process check.
        timeout_ms: u64,
    },
    /// HTTP endpoint health signal.
    Http {
        /// HTTP or HTTPS endpoint.
        url: String,
        /// Time between checks.
        interval_ms: u64,
        /// Maximum time allowed for one check.
        timeout_ms: u64,
    },
    /// TCP connection health signal.
    Tcp {
        /// Socket address used by the check.
        address: String,
        /// Time between checks.
        interval_ms: u64,
        /// Maximum time allowed for one check.
        timeout_ms: u64,
    },
    /// External command health signal.
    Exec {
        /// Command invoked by the health checker.
        command: String,
        /// Time between checks.
        interval_ms: u64,
        /// Maximum time allowed for one check.
        timeout_ms: u64,
    },
    /// Health is reported through the authenticated SDK channel.
    Sdk {
        /// Maximum time without an SDK health report.
        timeout_ms: u64,
    },
}

/// Raw IPC policy.
#[derive(Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RawIpcPolicy {
    /// Do not expose the agent protocol.
    Disabled,
    /// Expose an authenticated Unix-domain socket.
    AuthenticatedUds {
        /// Socket name relative to the runtime directory.
        socket: String,
        /// Indirect authentication secret.
        auth_secret_ref: String,
    },
}

impl fmt::Debug for RawIpcPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => formatter.write_str("Disabled"),
            Self::AuthenticatedUds { socket, .. } => formatter
                .debug_struct("AuthenticatedUds")
                .field("socket", socket)
                .field("auth_secret_ref", &"<redacted>")
                .finish(),
        }
    }
}

/// Raw restart policy.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRestartPolicy {
    /// Attempts allowed during one rolling window.
    pub max_attempts: u32,
    /// Rolling window length.
    pub window_ms: u64,
    /// Initial restart delay.
    pub initial_backoff_ms: u64,
    /// Maximum restart delay.
    pub maximum_backoff_ms: u64,
}

/// The source format of a manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManifestFormat {
    /// TOML text.
    Toml,
    /// JSON text.
    Json,
}

/// A deliberately redacted parsing failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParseError {
    format: ManifestFormat,
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "invalid {:?} manifest", self.format)
    }
}

impl Error for ParseError {}

impl ParseError {
    /// Returns the source format whose decoding failed.
    #[must_use]
    pub const fn format(&self) -> ManifestFormat {
        self.format
    }
}

/// Parses TOML without performing semantic validation.
pub fn parse_toml(input: &str) -> Result<RawManifest, ParseError> {
    toml::from_str(input).map_err(|_| ParseError {
        format: ManifestFormat::Toml,
    })
}

/// Parses JSON without performing semantic validation.
pub fn parse_json(input: &str) -> Result<RawManifest, ParseError> {
    serde_json::from_str(input).map_err(|_| ParseError {
        format: ManifestFormat::Json,
    })
}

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

/// A relative executable path and its verified canonical target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelativeExecutablePath {
    relative: PathBuf,
    canonical: PathBuf,
}

impl RelativeExecutablePath {
    fn verify(root: &Path, value: &str) -> Result<Self, ValidationError> {
        let relative = Path::new(value);
        if value.is_empty()
            || relative.is_absolute()
            || relative.components().any(|component| {
                matches!(
                    component,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(ValidationError::new(
                "executable",
                ValidationKind::InvalidPath,
            ));
        }
        let root = fs::canonicalize(root)
            .map_err(|_| ValidationError::new("executable", ValidationKind::InaccessiblePath))?;
        let canonical = fs::canonicalize(root.join(relative))
            .map_err(|_| ValidationError::new("executable", ValidationKind::InaccessiblePath))?;
        if !canonical.starts_with(&root) {
            return Err(ValidationError::new(
                "executable",
                ValidationKind::EscapingPath,
            ));
        }
        let file = File::open(&canonical)
            .map_err(|_| ValidationError::new("executable", ValidationKind::InaccessiblePath))?;
        let metadata = file
            .metadata()
            .map_err(|_| ValidationError::new("executable", ValidationKind::InaccessiblePath))?;
        if !metadata.is_file() {
            return Err(ValidationError::new(
                "executable",
                ValidationKind::NotRegularFile,
            ));
        }
        Ok(Self {
            relative: relative.to_owned(),
            canonical,
        })
    }

    /// Returns the relative path supplied by the manifest.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.relative
    }

    /// Revalidates containment and opens the executable as a regular file.
    ///
    /// # Errors
    ///
    /// Returns an error if the root or target changed, escapes, or is no longer
    /// a regular file.
    pub fn open(&self, root: &Path) -> Result<File, ValidationError> {
        let verified = Self::verify(
            root,
            self.relative
                .to_str()
                .ok_or_else(|| ValidationError::new("executable", ValidationKind::InvalidPath))?,
        )?;
        if verified.canonical != self.canonical {
            return Err(ValidationError::new(
                "executable",
                ValidationKind::ChangedPath,
            ));
        }
        File::open(&verified.canonical)
            .map_err(|_| ValidationError::new("executable", ValidationKind::InaccessiblePath))
    }
}

/// Validated environment value.
#[derive(Clone, Eq, PartialEq)]
pub enum EnvironmentValue {
    /// Public literal text.
    Literal(OsString),
    /// Indirect secret resolved at process launch.
    Secret(SecretReference),
}

impl fmt::Debug for EnvironmentValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Literal(value) => formatter.debug_tuple("Literal").field(value).finish(),
            Self::Secret(_) => formatter.write_str("Secret(<redacted>)"),
        }
    }
}

/// An opaque, redacted reference to secret material.
#[derive(Clone, Eq, PartialEq)]
pub struct SecretReference(String);

impl SecretReference {
    /// Returns the provider reference for a resolver, but never for logging.
    #[must_use]
    pub fn expose_to_resolver(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretReference(<redacted>)")
    }
}

impl fmt::Display for SecretReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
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

#[cfg(test)]
mod secret_course_tests {
    use super::*;

    #[test]
    fn secret_reference_is_redacted_but_available_to_resolver() {
        let reference = SecretReference("vault://plugins/service/token".into());
        assert_eq!(
            reference.expose_to_resolver(),
            "vault://plugins/service/token"
        );
        assert_eq!(reference.to_string(), "<redacted>");
        assert_eq!(format!("{reference:?}"), "SecretReference(<redacted>)");
        assert_eq!(reference.clone(), reference);
    }

    #[test]
    fn environment_debug_distinguishes_public_literals_and_secrets() {
        let public = EnvironmentValue::Literal(OsString::from("info"));
        assert!(format!("{public:?}").contains("info"));
        let secret = EnvironmentValue::Secret(SecretReference("private-provider-reference".into()));
        assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
        assert_eq!(secret.clone(), secret);
        assert!(!format!("{secret:?}").contains("private-provider-reference"));
    }
}

#[cfg(test)]
mod executable_course_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(1);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let serial = NEXT.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "faultkeep-course-executable-{}-{serial}",
                std::process::id()
            ));
            fs::create_dir(root.clone()).unwrap();
            fs::create_dir(root.join("bin")).unwrap();
            fs::write(root.join("bin/first"), b"first").unwrap();
            fs::write(root.join("bin/second"), b"second").unwrap();
            Self(root)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn verified_relative_file_reopens_under_the_same_root() {
        let fixture = Fixture::new();
        let path = RelativeExecutablePath::verify(&fixture.0, "bin/first").unwrap();
        assert_eq!(path.as_path(), Path::new("bin/first"));
        assert!(path.open(&fixture.0).unwrap().metadata().unwrap().is_file());
    }

    #[test]
    fn invalid_paths_and_non_files_are_rejected() {
        let fixture = Fixture::new();
        for value in ["", "/bin/sh", "../first", "bin/../../first"] {
            let error = RelativeExecutablePath::verify(&fixture.0, value).unwrap_err();
            assert_eq!(error.kind(), ValidationKind::InvalidPath);
            assert_eq!(error.field(), "executable");
        }
        assert_eq!(
            RelativeExecutablePath::verify(&fixture.0, "bin")
                .unwrap_err()
                .kind(),
            ValidationKind::NotRegularFile
        );
        assert_eq!(
            RelativeExecutablePath::verify(&fixture.0, "missing")
                .unwrap_err()
                .kind(),
            ValidationKind::InaccessiblePath
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_and_changed_canonical_target_are_rejected() {
        use std::os::unix::fs::symlink;
        let fixture = Fixture::new();
        symlink("/bin/sh", fixture.0.join("bin/escape")).unwrap();
        assert_eq!(
            RelativeExecutablePath::verify(&fixture.0, "bin/escape")
                .unwrap_err()
                .kind(),
            ValidationKind::EscapingPath
        );
        let link = fixture.0.join("bin/current");
        symlink("first", &link).unwrap();
        let verified = RelativeExecutablePath::verify(&fixture.0, "bin/current").unwrap();
        fs::remove_file(&link).unwrap();
        symlink("second", &link).unwrap();
        assert_eq!(
            verified.open(&fixture.0).unwrap_err().kind(),
            ValidationKind::ChangedPath
        );
    }
}
