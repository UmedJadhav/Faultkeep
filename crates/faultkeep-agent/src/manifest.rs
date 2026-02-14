//! Versioned plugin manifests with a separate validation boundary.

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// The only schema version understood by this build.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;
/// Maximum number of command-line arguments.
pub const MAX_ARGUMENTS: usize = 256;
/// Maximum aggregate encoded bytes in command-line arguments.
pub const MAX_ARGUMENT_BYTES: usize = 64 * 1024;
/// Maximum number of environment entries.
pub const MAX_ENVIRONMENT_ENTRIES: usize = 256;
/// Maximum aggregate encoded bytes in environment names and values.
pub const MAX_ENVIRONMENT_BYTES: usize = 64 * 1024;
/// Maximum number of supplementary groups.
pub const MAX_SUPPLEMENTARY_GROUPS: usize = 32;
/// Maximum memory limit accepted by a manifest.
pub const MAX_MEMORY_BYTES: u64 = 1 << 50;
/// Maximum task limit accepted by a manifest.
pub const MAX_TASKS: u32 = 1_048_576;
/// Maximum CPU period accepted by a manifest.
pub const MAX_CPU_PERIOD: Duration = Duration::from_secs(1);
/// Maximum restart attempts in one restart window.
pub const MAX_RESTART_ATTEMPTS: u32 = 10_000;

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

/// A validated plugin manifest.
#[derive(Debug)]
pub struct ValidatedManifest {
    /// Stable plugin identifier.
    pub id: PluginId,
    /// Executable path proven to reside below its configured root.
    pub executable: RelativeExecutablePath,
    /// Validated process arguments.
    pub arguments: Vec<OsString>,
    /// Validated process environment.
    pub environment: BTreeMap<OsString, EnvironmentValue>,
    /// Process integration contract.
    pub integration: ProcessIntegration,
    /// Operating-system identity.
    pub identity: RunIdentity,
    /// Resource ceilings.
    pub resources: ResourceLimits,
    /// Liveness policy.
    pub health: HealthPolicy,
    /// Agent IPC policy.
    pub ipc: IpcPolicy,
    /// Restart policy.
    pub restart: RestartPolicy,
}

impl ValidatedManifest {
    /// Validates a parsed manifest and verifies its executable beneath `root`.
    ///
    /// # Errors
    ///
    /// Returns a field-addressed error for unsupported schemas, invalid values, or
    /// an executable that cannot be safely opened as a regular file.
    pub fn validate(raw: RawManifest, root: &Path) -> Result<Self, ValidationError> {
        if raw.schema_version != CURRENT_SCHEMA_VERSION {
            return Err(ValidationError::new(
                "schema_version",
                ValidationKind::UnsupportedSchema,
            ));
        }
        let id = PluginId::new(&raw.id)?;
        let executable = RelativeExecutablePath::verify(root, &raw.executable)?;
        let arguments = validate_arguments(raw.arguments)?;
        let environment = validate_environment(raw.environment)?;
        let identity = RunIdentity::validate(raw.identity)?;
        let resources = ResourceLimits::validate(raw.resources)?;
        let integration = ProcessIntegration::from(raw.integration);
        let health = HealthPolicy::validate(raw.health)?;
        let ipc = IpcPolicy::validate(raw.ipc)?;
        validate_integration_contract(&integration, &health, &ipc)?;
        let restart = RestartPolicy::validate(raw.restart)?;
        Ok(Self {
            id,
            executable,
            arguments,
            environment,
            integration,
            identity,
            resources,
            health,
            ipc,
            restart,
        })
    }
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

/// Validated process integration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProcessIntegration {
    /// Ordinary process integration without agent protocol access.
    ExecOnly,
    /// Authenticated SDK integration.
    FaultkeepSdk {
        /// Required protocol range.
        protocol: ProtocolRequirement,
    },
}

impl From<RawProcessIntegration> for ProcessIntegration {
    fn from(raw: RawProcessIntegration) -> Self {
        match raw {
            RawProcessIntegration::ExecOnly => Self::ExecOnly,
            RawProcessIntegration::FaultkeepSdk {
                protocol_major,
                minimum_minor,
            } => Self::FaultkeepSdk {
                protocol: ProtocolRequirement {
                    major: protocol_major,
                    minimum_minor,
                },
            },
        }
    }
}

/// Required SDK protocol range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtocolRequirement {
    /// Required major version.
    pub major: u16,
    /// Minimum minor version.
    pub minimum_minor: u16,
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

/// Validated operating-system identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunIdentity {
    /// User ID.
    pub uid: u32,
    /// Primary group ID.
    pub gid: u32,
    /// Unique supplementary groups, excluding the primary group.
    pub supplementary_groups: Vec<u32>,
}

impl RunIdentity {
    fn validate(raw: RawRunIdentity) -> Result<Self, ValidationError> {
        if (raw.uid == 0 || raw.gid == 0 || raw.supplementary_groups.contains(&0))
            && !raw.allow_root
        {
            return Err(ValidationError::new(
                "identity.allow_root",
                ValidationKind::CrossField,
            ));
        }
        if raw.supplementary_groups.len() > MAX_SUPPLEMENTARY_GROUPS {
            return Err(ValidationError::new(
                "identity.supplementary_groups",
                ValidationKind::TooManyItems,
            ));
        }
        let unique: BTreeSet<_> = raw.supplementary_groups.iter().copied().collect();
        if unique.len() != raw.supplementary_groups.len() || unique.contains(&raw.gid) {
            return Err(ValidationError::new(
                "identity.supplementary_groups",
                ValidationKind::InvalidValue,
            ));
        }
        Ok(Self {
            uid: raw.uid,
            gid: raw.gid,
            supplementary_groups: raw.supplementary_groups,
        })
    }
}

/// Validated resource ceilings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceLimits {
    /// Memory ceiling in bytes.
    pub memory_bytes: u64,
    /// Process/thread ceiling.
    pub tasks: u32,
    /// CPU quota per period.
    pub cpu_quota: Duration,
    /// CPU accounting period.
    pub cpu_period: Duration,
}

impl ResourceLimits {
    fn validate(raw: RawResourceLimits) -> Result<Self, ValidationError> {
        let memory_bytes = raw
            .memory_mib
            .checked_mul(1024 * 1024)
            .filter(|value| (1..=MAX_MEMORY_BYTES).contains(value))
            .ok_or_else(|| {
                ValidationError::new("resources.memory_mib", ValidationKind::OutOfRange)
            })?;
        if !(1..=MAX_TASKS).contains(&raw.tasks) {
            return Err(ValidationError::new(
                "resources.tasks",
                ValidationKind::OutOfRange,
            ));
        }
        if raw.cpu_quota_micros == 0
            || raw.cpu_period_micros == 0
            || raw.cpu_period_micros > MAX_CPU_PERIOD.as_micros() as u64
            || raw.cpu_quota_micros > raw.cpu_period_micros
        {
            return Err(ValidationError::new(
                "resources.cpu_quota_micros",
                ValidationKind::OutOfRange,
            ));
        }
        Ok(Self {
            memory_bytes,
            tasks: raw.tasks,
            cpu_quota: Duration::from_micros(raw.cpu_quota_micros),
            cpu_period: Duration::from_micros(raw.cpu_period_micros),
        })
    }
}

/// Validated health policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HealthPolicy {
    /// Child process existence.
    Process {
        /// Maximum check duration.
        timeout: Duration,
    },
    /// HTTP endpoint.
    Http {
        /// HTTP or HTTPS endpoint.
        url: String,
        /// Time between checks.
        interval: Duration,
        /// Maximum check duration.
        timeout: Duration,
    },
    /// TCP endpoint.
    Tcp {
        /// Socket address used by the check.
        address: String,
        /// Time between checks.
        interval: Duration,
        /// Maximum check duration.
        timeout: Duration,
    },
    /// External command.
    Exec {
        /// Command invoked by the health checker.
        command: String,
        /// Time between checks.
        interval: Duration,
        /// Maximum check duration.
        timeout: Duration,
    },
    /// SDK health operation.
    Sdk {
        /// Maximum time without an SDK report.
        timeout: Duration,
    },
}

impl HealthPolicy {
    fn validate(raw: RawHealthPolicy) -> Result<Self, ValidationError> {
        const MAX: u64 = 3_600_000;
        fn duration(field: &'static str, value: u64) -> Result<Duration, ValidationError> {
            if !(1..=MAX).contains(&value) {
                return Err(ValidationError::new(field, ValidationKind::OutOfRange));
            }
            Ok(Duration::from_millis(value))
        }
        fn checked_pair(
            interval_ms: u64,
            timeout_ms: u64,
        ) -> Result<(Duration, Duration), ValidationError> {
            let interval = duration("health.interval_ms", interval_ms)?;
            let timeout = duration("health.timeout_ms", timeout_ms)?;
            if timeout > interval {
                return Err(ValidationError::new(
                    "health.timeout_ms",
                    ValidationKind::CrossField,
                ));
            }
            Ok((interval, timeout))
        }
        match raw {
            RawHealthPolicy::Process { timeout_ms } => Ok(Self::Process {
                timeout: duration("health.timeout_ms", timeout_ms)?,
            }),
            RawHealthPolicy::Http {
                url,
                interval_ms,
                timeout_ms,
            } => {
                let (interval, timeout) = checked_pair(interval_ms, timeout_ms)?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    return Err(ValidationError::new(
                        "health.url",
                        ValidationKind::InvalidValue,
                    ));
                }
                Ok(Self::Http {
                    url,
                    interval,
                    timeout,
                })
            }
            RawHealthPolicy::Tcp {
                address,
                interval_ms,
                timeout_ms,
            } => {
                let (interval, timeout) = checked_pair(interval_ms, timeout_ms)?;
                if address.is_empty() {
                    return Err(ValidationError::new(
                        "health.address",
                        ValidationKind::InvalidValue,
                    ));
                }
                Ok(Self::Tcp {
                    address,
                    interval,
                    timeout,
                })
            }
            RawHealthPolicy::Exec {
                command,
                interval_ms,
                timeout_ms,
            } => {
                let (interval, timeout) = checked_pair(interval_ms, timeout_ms)?;
                if command.is_empty() {
                    return Err(ValidationError::new(
                        "health.command",
                        ValidationKind::InvalidValue,
                    ));
                }
                Ok(Self::Exec {
                    command,
                    interval,
                    timeout,
                })
            }
            RawHealthPolicy::Sdk { timeout_ms } => Ok(Self::Sdk {
                timeout: duration("health.timeout_ms", timeout_ms)?,
            }),
        }
    }
}

/// Validated IPC policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IpcPolicy {
    /// IPC disabled.
    Disabled,
    /// Authenticated Unix-domain socket.
    AuthenticatedUds {
        /// Single-component socket name.
        socket: OsString,
        /// Indirect authentication secret.
        auth_secret: SecretReference,
    },
}

impl IpcPolicy {
    fn validate(raw: RawIpcPolicy) -> Result<Self, ValidationError> {
        match raw {
            RawIpcPolicy::Disabled => Ok(Self::Disabled),
            RawIpcPolicy::AuthenticatedUds {
                socket,
                auth_secret_ref,
            } => {
                let path = Path::new(&socket);
                if socket.is_empty() || path.components().count() != 1 || socket.len() > 100 {
                    return Err(ValidationError::new(
                        "ipc.socket",
                        ValidationKind::InvalidPath,
                    ));
                }
                let auth_secret = validate_secret("ipc.auth_secret_ref", auth_secret_ref)?;
                Ok(Self::AuthenticatedUds {
                    socket: socket.into(),
                    auth_secret,
                })
            }
        }
    }
}

/// Validated restart policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestartPolicy {
    /// Attempts allowed during one rolling window.
    pub max_attempts: u32,
    /// Rolling window.
    pub window: Duration,
    /// Initial restart delay.
    pub initial_backoff: Duration,
    /// Maximum restart delay.
    pub maximum_backoff: Duration,
}

impl RestartPolicy {
    fn validate(raw: RawRestartPolicy) -> Result<Self, ValidationError> {
        const MAX_WINDOW_MS: u64 = 86_400_000;
        if raw.max_attempts > MAX_RESTART_ATTEMPTS {
            return Err(ValidationError::new(
                "restart.max_attempts",
                ValidationKind::OutOfRange,
            ));
        }
        if !(1..=MAX_WINDOW_MS).contains(&raw.window_ms) {
            return Err(ValidationError::new(
                "restart.window_ms",
                ValidationKind::OutOfRange,
            ));
        }
        if raw.max_attempts == 0 {
            if raw.initial_backoff_ms != 0 || raw.maximum_backoff_ms != 0 {
                return Err(ValidationError::new(
                    "restart.initial_backoff_ms",
                    ValidationKind::CrossField,
                ));
            }
        } else if raw.initial_backoff_ms == 0
            || raw.initial_backoff_ms > raw.maximum_backoff_ms
            || raw.maximum_backoff_ms > raw.window_ms
        {
            return Err(ValidationError::new(
                "restart.maximum_backoff_ms",
                ValidationKind::CrossField,
            ));
        }
        Ok(Self {
            max_attempts: raw.max_attempts,
            window: Duration::from_millis(raw.window_ms),
            initial_backoff: Duration::from_millis(raw.initial_backoff_ms),
            maximum_backoff: Duration::from_millis(raw.maximum_backoff_ms),
        })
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

fn validate_arguments(arguments: Vec<String>) -> Result<Vec<OsString>, ValidationError> {
    if arguments.len() > MAX_ARGUMENTS {
        return Err(ValidationError::new(
            "arguments",
            ValidationKind::TooManyItems,
        ));
    }
    let bytes = arguments.iter().try_fold(0usize, |total, argument| {
        total
            .checked_add(argument.len())
            .and_then(|sum| sum.checked_add(1))
    });
    if bytes.is_none_or(|bytes| bytes > MAX_ARGUMENT_BYTES)
        || arguments
            .iter()
            .any(|argument| argument.as_bytes().contains(&0))
    {
        return Err(ValidationError::new(
            "arguments",
            ValidationKind::TooManyBytes,
        ));
    }
    Ok(arguments.into_iter().map(OsString::from).collect())
}

fn validate_environment(
    environment: BTreeMap<String, RawEnvironmentValue>,
) -> Result<BTreeMap<OsString, EnvironmentValue>, ValidationError> {
    if environment.len() > MAX_ENVIRONMENT_ENTRIES {
        return Err(ValidationError::new(
            "environment",
            ValidationKind::TooManyItems,
        ));
    }
    let mut bytes = 0usize;
    let mut validated = BTreeMap::new();
    for (name, value) in environment {
        if name.is_empty()
            || name.contains('=')
            || name.as_bytes().contains(&0)
            || !name
                .as_bytes()
                .first()
                .is_some_and(|byte| *byte == b'_' || byte.is_ascii_alphabetic())
            || !name
                .bytes()
                .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
        {
            return Err(ValidationError::new(
                "environment.name",
                ValidationKind::InvalidValue,
            ));
        }
        bytes = bytes
            .checked_add(name.len() + 1)
            .ok_or_else(|| ValidationError::new("environment", ValidationKind::TooManyBytes))?;
        let value = match value {
            RawEnvironmentValue::Literal(value) => {
                if value.as_bytes().contains(&0) {
                    return Err(ValidationError::new(
                        "environment.value",
                        ValidationKind::InvalidValue,
                    ));
                }
                bytes = bytes.checked_add(value.len()).ok_or_else(|| {
                    ValidationError::new("environment", ValidationKind::TooManyBytes)
                })?;
                EnvironmentValue::Literal(value.into())
            }
            RawEnvironmentValue::Secret { secret_ref } => {
                bytes = bytes.checked_add(secret_ref.len()).ok_or_else(|| {
                    ValidationError::new("environment", ValidationKind::TooManyBytes)
                })?;
                EnvironmentValue::Secret(validate_secret("environment.secret_ref", secret_ref)?)
            }
        };
        validated.insert(name.into(), value);
    }
    if bytes > MAX_ENVIRONMENT_BYTES {
        return Err(ValidationError::new(
            "environment",
            ValidationKind::TooManyBytes,
        ));
    }
    Ok(validated)
}

fn validate_secret(field: &'static str, value: String) -> Result<SecretReference, ValidationError> {
    if value.is_empty()
        || value.len() > 512
        || value.as_bytes().contains(&0)
        || value.chars().any(char::is_whitespace)
    {
        return Err(ValidationError::new(field, ValidationKind::InvalidValue));
    }
    Ok(SecretReference(value))
}

fn validate_integration_contract(
    integration: &ProcessIntegration,
    health: &HealthPolicy,
    ipc: &IpcPolicy,
) -> Result<(), ValidationError> {
    match integration {
        ProcessIntegration::ExecOnly => {
            if matches!(health, HealthPolicy::Sdk { .. }) {
                return Err(ValidationError::new(
                    "health.kind",
                    ValidationKind::CrossField,
                ));
            }
            if !matches!(ipc, IpcPolicy::Disabled) {
                return Err(ValidationError::new("ipc.kind", ValidationKind::CrossField));
            }
        }
        ProcessIntegration::FaultkeepSdk { protocol } => {
            if protocol.major == 0 {
                return Err(ValidationError::new(
                    "integration.protocol_major",
                    ValidationKind::OutOfRange,
                ));
            }
            if !matches!(ipc, IpcPolicy::AuthenticatedUds { .. }) {
                return Err(ValidationError::new("ipc.kind", ValidationKind::CrossField));
            }
        }
    }
    Ok(())
}
