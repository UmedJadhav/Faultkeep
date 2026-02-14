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

    fn raw_with_identity(identity: RawRunIdentity) -> RawManifest {
        let mut raw = parse_json(
            r#"{
                "schema_version": 1, "id": "worker", "executable": "bin/first",
                "integration": {"kind": "exec_only"},
                "identity": {"uid": 1000, "gid": 1000},
                "resources": {"memory_mib": 64, "tasks": 8,
                    "cpu_quota_micros": 1000, "cpu_period_micros": 10000},
                "health": {"kind": "process", "timeout_ms": 500},
                "ipc": {"kind": "disabled"},
                "restart": {"max_attempts": 0, "window_ms": 1000,
                    "initial_backoff_ms": 0, "maximum_backoff_ms": 0}
            }"#,
        )
        .unwrap();
        raw.identity = identity;
        raw
    }

    fn identity() -> RawRunIdentity {
        RawRunIdentity {
            uid: 1000,
            gid: 1000,
            supplementary_groups: vec![1001, 1002],
            allow_root: false,
        }
    }

    #[test]
    fn public_validation_checks_schema_path_and_identity() {
        let fixture = Fixture::new();
        let validated =
            ValidatedManifest::validate(raw_with_identity(identity()), &fixture.0).unwrap();
        assert_eq!(validated.id.as_str(), "worker");
        assert_eq!(validated.identity.supplementary_groups, [1001, 1002]);
        assert!(validated.executable.open(&fixture.0).is_ok());
        let mut raw = raw_with_identity(identity());
        raw.schema_version = 2;
        raw.executable = "missing".into();
        let error = ValidatedManifest::validate(raw, &fixture.0).unwrap_err();
        assert_eq!(error.field(), "schema_version");
        assert_eq!(error.kind(), ValidationKind::UnsupportedSchema);
    }

    #[test]
    fn root_identity_components_require_explicit_opt_in() {
        for component in 0..3 {
            let mut raw = identity();
            match component {
                0 => raw.uid = 0,
                1 => raw.gid = 0,
                _ => raw.supplementary_groups = vec![0],
            }
            let error = RunIdentity::validate(raw.clone()).unwrap_err();
            assert_eq!(error.field(), "identity.allow_root");
            assert_eq!(error.kind(), ValidationKind::CrossField);
            raw.allow_root = true;
            assert!(RunIdentity::validate(raw).is_ok());
        }
    }

    #[test]
    fn supplementary_groups_are_bounded_unique_and_exclude_primary() {
        let mut raw = identity();
        raw.supplementary_groups = (1..=32).collect();
        assert!(RunIdentity::validate(raw.clone()).is_ok());
        raw.supplementary_groups.push(33);
        assert_eq!(
            RunIdentity::validate(raw).unwrap_err().kind(),
            ValidationKind::TooManyItems
        );
        for groups in [vec![1001, 1001], vec![1000]] {
            let mut raw = identity();
            raw.supplementary_groups = groups;
            let error = RunIdentity::validate(raw).unwrap_err();
            assert_eq!(error.field(), "identity.supplementary_groups");
            assert_eq!(error.kind(), ValidationKind::InvalidValue);
        }
    }

    fn resources() -> RawResourceLimits {
        RawResourceLimits {
            memory_mib: 64,
            tasks: 8,
            cpu_quota_micros: 1000,
            cpu_period_micros: 10000,
        }
    }

    #[test]
    fn resource_units_and_inclusive_limits_are_preserved() {
        let validated = ResourceLimits::validate(resources()).unwrap();
        assert_eq!(validated.memory_bytes, 64 * 1024 * 1024);
        assert_eq!(validated.cpu_quota, Duration::from_micros(1000));
        assert_eq!(validated.cpu_period, Duration::from_micros(10000));
        let mut raw = resources();
        raw.memory_mib = MAX_MEMORY_BYTES / (1024 * 1024);
        raw.tasks = MAX_TASKS;
        raw.cpu_period_micros = 1_000_000;
        raw.cpu_quota_micros = raw.cpu_period_micros;
        assert!(ResourceLimits::validate(raw).is_ok());
    }

    #[test]
    fn health_variants_convert_durations_without_running_checks() {
        let policies = [
            RawHealthPolicy::Process { timeout_ms: 1 },
            RawHealthPolicy::Sdk {
                timeout_ms: 3_600_000,
            },
            RawHealthPolicy::Http {
                url: "https://example.invalid/health".into(),
                interval_ms: 500,
                timeout_ms: 500,
            },
            RawHealthPolicy::Tcp {
                address: "not-a-parsed-socket-address".into(),
                interval_ms: 500,
                timeout_ms: 100,
            },
            RawHealthPolicy::Exec {
                command: "synthetic-command".into(),
                interval_ms: 500,
                timeout_ms: 100,
            },
        ];
        for raw in policies {
            assert!(HealthPolicy::validate(raw).is_ok());
        }
        assert_eq!(
            HealthPolicy::validate(RawHealthPolicy::Process { timeout_ms: 500 }).unwrap(),
            HealthPolicy::Process {
                timeout: Duration::from_millis(500)
            }
        );
    }

    fn authenticated_ipc(socket: &str, secret: &str) -> RawIpcPolicy {
        RawIpcPolicy::AuthenticatedUds {
            socket: socket.into(),
            auth_secret_ref: secret.into(),
        }
    }

    #[test]
    fn ipc_checks_component_count_length_and_reference_grammar() {
        let policy =
            IpcPolicy::validate(authenticated_ipc("agent.sock", "synthetic/provider/ref")).unwrap();
        assert!(matches!(policy, IpcPolicy::AuthenticatedUds { .. }));
        assert!(!format!("{policy:?}").contains("synthetic/provider/ref"));
        assert!(IpcPolicy::validate(authenticated_ipc(&"a".repeat(100), &"s".repeat(512))).is_ok());
        for socket in [String::new(), "nested/agent.sock".into(), "a".repeat(101)] {
            let error =
                IpcPolicy::validate(authenticated_ipc(&socket, "synthetic/ref")).unwrap_err();
            assert_eq!(error.field(), "ipc.socket");
            assert_eq!(error.kind(), ValidationKind::InvalidPath);
        }
        for secret in [
            String::new(),
            "s".repeat(513),
            "with space".into(),
            "with\0nul".into(),
            "with\tseparator".into(),
            "with\u{a0}space".into(),
        ] {
            let error = IpcPolicy::validate(authenticated_ipc("agent.sock", &secret)).unwrap_err();
            assert_eq!(error.field(), "ipc.auth_secret_ref");
            assert_eq!(error.kind(), ValidationKind::InvalidValue);
            assert!(!error.to_string().contains(&secret) || secret.is_empty());
        }
    }

    #[test]
    fn argument_count_and_encoded_byte_limits_are_inclusive() {
        assert!(validate_arguments(vec![String::new(); MAX_ARGUMENTS]).is_ok());
        assert_eq!(
            validate_arguments(vec![String::new(); MAX_ARGUMENTS + 1])
                .unwrap_err()
                .kind(),
            ValidationKind::TooManyItems
        );
        assert!(validate_arguments(vec!["a".repeat(MAX_ARGUMENT_BYTES - 1)]).is_ok());
        for argument in ["a".repeat(MAX_ARGUMENT_BYTES), "contains\0nul".into()] {
            let error = validate_arguments(vec![argument]).unwrap_err();
            assert_eq!(error.field(), "arguments");
            assert_eq!(error.kind(), ValidationKind::TooManyBytes);
        }
        assert_eq!(
            validate_arguments(vec!["public".into()]).unwrap(),
            [OsString::from("public")]
        );
    }

    fn restart() -> RawRestartPolicy {
        RawRestartPolicy {
            max_attempts: 5,
            window_ms: 60_000,
            initial_backoff_ms: 100,
            maximum_backoff_ms: 5000,
        }
    }

    #[test]
    fn restart_disabled_and_inclusive_limits_convert_to_durations() {
        let policy = RestartPolicy::validate(restart()).unwrap();
        assert_eq!(policy.window, Duration::from_secs(60));
        assert_eq!(policy.initial_backoff, Duration::from_millis(100));
        assert_eq!(policy.maximum_backoff, Duration::from_secs(5));
        assert!(
            RestartPolicy::validate(RawRestartPolicy {
                max_attempts: 0,
                window_ms: 1,
                initial_backoff_ms: 0,
                maximum_backoff_ms: 0,
            })
            .is_ok()
        );
        assert!(
            RestartPolicy::validate(RawRestartPolicy {
                max_attempts: MAX_RESTART_ATTEMPTS,
                window_ms: 86_400_000,
                initial_backoff_ms: 86_400_000,
                maximum_backoff_ms: 86_400_000,
            })
            .is_ok()
        );
        let fixture = Fixture::new();
        let raw = raw_with_identity(identity());
        assert_eq!(
            ValidatedManifest::validate(raw, &fixture.0)
                .unwrap()
                .restart
                .max_attempts,
            0
        );
    }

    #[test]
    fn restart_attempt_window_and_backoff_constraints_are_rejected() {
        let mut raw = restart();
        raw.max_attempts = MAX_RESTART_ATTEMPTS + 1;
        assert_eq!(
            RestartPolicy::validate(raw).unwrap_err().field(),
            "restart.max_attempts"
        );
        for window_ms in [0, 86_400_001] {
            let mut raw = restart();
            raw.window_ms = window_ms;
            let error = RestartPolicy::validate(raw).unwrap_err();
            assert_eq!(error.field(), "restart.window_ms");
            assert_eq!(error.kind(), ValidationKind::OutOfRange);
        }
        for (attempts, initial, maximum, field) in [
            (0, 1, 0, "restart.initial_backoff_ms"),
            (0, 0, 1, "restart.initial_backoff_ms"),
            (1, 0, 1, "restart.maximum_backoff_ms"),
            (1, 2, 1, "restart.maximum_backoff_ms"),
            (1, 1, 60_001, "restart.maximum_backoff_ms"),
        ] {
            let mut raw = restart();
            raw.max_attempts = attempts;
            raw.initial_backoff_ms = initial;
            raw.maximum_backoff_ms = maximum;
            let error = RestartPolicy::validate(raw).unwrap_err();
            assert_eq!(error.field(), field);
            assert_eq!(error.kind(), ValidationKind::CrossField);
        }
        let fixture = Fixture::new();
        let mut raw = raw_with_identity(identity());
        raw.restart.window_ms = 0;
        assert_eq!(
            ValidatedManifest::validate(raw, &fixture.0)
                .unwrap_err()
                .field(),
            "restart.window_ms"
        );
    }

    #[test]
    fn environment_names_values_counts_and_bytes_are_bounded() {
        let literal = |name: &str, value: String| {
            BTreeMap::from([(name.to_owned(), RawEnvironmentValue::Literal(value))])
        };
        for name in ["", "1START", "WITH=EQUAL", "WITH-DASH", "WITH\0NUL", "é"] {
            let error = validate_environment(literal(name, "public".into())).unwrap_err();
            assert_eq!(error.field(), "environment.name");
            assert_eq!(error.kind(), ValidationKind::InvalidValue);
        }
        assert!(validate_environment(literal("_VALID_1", "public".into())).is_ok());
        assert_eq!(
            validate_environment(literal("VALID", "with\0nul".into()))
                .unwrap_err()
                .field(),
            "environment.value"
        );
        let entries = (0..MAX_ENVIRONMENT_ENTRIES)
            .map(|index| {
                (
                    format!("NAME_{index}"),
                    RawEnvironmentValue::Literal(String::new()),
                )
            })
            .collect::<BTreeMap<_, _>>();
        assert!(validate_environment(entries.clone()).is_ok());
        let mut excessive = entries;
        excessive.insert("EXTRA".into(), RawEnvironmentValue::Literal(String::new()));
        assert_eq!(
            validate_environment(excessive).unwrap_err().kind(),
            ValidationKind::TooManyItems
        );
        assert!(validate_environment(literal("A", "v".repeat(MAX_ENVIRONMENT_BYTES - 2))).is_ok());
        assert_eq!(
            validate_environment(literal("A", "v".repeat(MAX_ENVIRONMENT_BYTES - 1)))
                .unwrap_err()
                .kind(),
            ValidationKind::TooManyBytes
        );
    }

    #[test]
    fn environment_secrets_use_the_explicit_resolver_boundary() {
        let raw = BTreeMap::from([(
            "SECRET".into(),
            RawEnvironmentValue::Secret {
                secret_ref: "synthetic/provider/ref".into(),
            },
        )]);
        let environment = validate_environment(raw).unwrap();
        let EnvironmentValue::Secret(reference) = &environment[&OsString::from("SECRET")] else {
            panic!("expected secret reference");
        };
        assert_eq!(reference.expose_to_resolver(), "synthetic/provider/ref");
        assert!(!format!("{environment:?}").contains("synthetic/provider/ref"));
        let invalid = BTreeMap::from([(
            "SECRET".into(),
            RawEnvironmentValue::Secret {
                secret_ref: "contains whitespace".into(),
            },
        )]);
        assert_eq!(
            validate_environment(invalid).unwrap_err().field(),
            "environment.secret_ref"
        );
        let fixture = Fixture::new();
        let mut raw = raw_with_identity(identity());
        raw.arguments = vec!["with\0nul".into()];
        assert_eq!(
            ValidatedManifest::validate(raw, &fixture.0)
                .unwrap_err()
                .field(),
            "arguments"
        );
    }

    #[test]
    fn integration_requires_compatible_health_and_authenticated_ipc() {
        let process = HealthPolicy::Process {
            timeout: Duration::from_millis(100),
        };
        let sdk_health = HealthPolicy::Sdk {
            timeout: Duration::from_millis(100),
        };
        let authenticated =
            IpcPolicy::validate(authenticated_ipc("agent.sock", "synthetic/ref")).unwrap();
        let sdk = ProcessIntegration::from(RawProcessIntegration::FaultkeepSdk {
            protocol_major: 1,
            minimum_minor: 7,
        });
        assert!(
            validate_integration_contract(
                &ProcessIntegration::ExecOnly,
                &process,
                &IpcPolicy::Disabled
            )
            .is_ok()
        );
        assert!(validate_integration_contract(&sdk, &process, &authenticated).is_ok());
        assert!(validate_integration_contract(&sdk, &sdk_health, &authenticated).is_ok());
        for (integration, health, ipc, field, kind) in [
            (
                ProcessIntegration::ExecOnly,
                sdk_health,
                IpcPolicy::Disabled,
                "health.kind",
                ValidationKind::CrossField,
            ),
            (
                ProcessIntegration::ExecOnly,
                process.clone(),
                authenticated.clone(),
                "ipc.kind",
                ValidationKind::CrossField,
            ),
            (
                sdk.clone(),
                process.clone(),
                IpcPolicy::Disabled,
                "ipc.kind",
                ValidationKind::CrossField,
            ),
            (
                ProcessIntegration::FaultkeepSdk {
                    protocol: ProtocolRequirement {
                        major: 0,
                        minimum_minor: 7,
                    },
                },
                process,
                authenticated,
                "integration.protocol_major",
                ValidationKind::OutOfRange,
            ),
        ] {
            let error = validate_integration_contract(&integration, &health, &ipc).unwrap_err();
            assert_eq!(error.field(), field);
            assert_eq!(error.kind(), kind);
        }
        let fixture = Fixture::new();
        let mut raw = raw_with_identity(identity());
        raw.integration = RawProcessIntegration::FaultkeepSdk {
            protocol_major: 1,
            minimum_minor: 7,
        };
        assert_eq!(
            ValidatedManifest::validate(raw.clone(), &fixture.0)
                .unwrap_err()
                .field(),
            "ipc.kind"
        );
        raw.ipc = authenticated_ipc("agent.sock", "synthetic/ref");
        assert!(ValidatedManifest::validate(raw, &fixture.0).is_ok());
    }

    #[test]
    fn health_duration_and_cross_field_boundaries_are_rejected() {
        for timeout_ms in [0, 3_600_001] {
            let error = HealthPolicy::validate(RawHealthPolicy::Sdk { timeout_ms }).unwrap_err();
            assert_eq!(error.field(), "health.timeout_ms");
            assert_eq!(error.kind(), ValidationKind::OutOfRange);
        }
        for (interval_ms, timeout_ms, field, kind) in [
            (0, 1, "health.interval_ms", ValidationKind::OutOfRange),
            (1, 0, "health.timeout_ms", ValidationKind::OutOfRange),
            (1, 2, "health.timeout_ms", ValidationKind::CrossField),
        ] {
            let error = HealthPolicy::validate(RawHealthPolicy::Http {
                url: "http://example.invalid".into(),
                interval_ms,
                timeout_ms,
            })
            .unwrap_err();
            assert_eq!(error.field(), field);
            assert_eq!(error.kind(), kind);
        }
        for (raw, field) in [
            (
                RawHealthPolicy::Http {
                    url: "ftp://example.invalid".into(),
                    interval_ms: 100,
                    timeout_ms: 50,
                },
                "health.url",
            ),
            (
                RawHealthPolicy::Tcp {
                    address: String::new(),
                    interval_ms: 100,
                    timeout_ms: 50,
                },
                "health.address",
            ),
            (
                RawHealthPolicy::Exec {
                    command: String::new(),
                    interval_ms: 100,
                    timeout_ms: 50,
                },
                "health.command",
            ),
        ] {
            let error = HealthPolicy::validate(raw).unwrap_err();
            assert_eq!(error.field(), field);
            assert_eq!(error.kind(), ValidationKind::InvalidValue);
        }
        let fixture = Fixture::new();
        let mut raw = raw_with_identity(identity());
        raw.health = RawHealthPolicy::Process { timeout_ms: 0 };
        assert_eq!(
            ValidatedManifest::validate(raw, &fixture.0)
                .unwrap_err()
                .field(),
            "health.timeout_ms"
        );
    }

    #[test]
    fn zero_overflow_and_excessive_resource_limits_are_rejected() {
        for memory_mib in [0, MAX_MEMORY_BYTES / (1024 * 1024) + 1, u64::MAX] {
            let mut raw = resources();
            raw.memory_mib = memory_mib;
            let error = ResourceLimits::validate(raw).unwrap_err();
            assert_eq!(error.field(), "resources.memory_mib");
            assert_eq!(error.kind(), ValidationKind::OutOfRange);
        }
        for tasks in [0, MAX_TASKS + 1] {
            let mut raw = resources();
            raw.tasks = tasks;
            assert_eq!(
                ResourceLimits::validate(raw).unwrap_err().field(),
                "resources.tasks"
            );
        }
        for (quota, period) in [(0, 1000), (1000, 0), (1001, 1000), (1, 1_000_001)] {
            let mut raw = resources();
            raw.cpu_quota_micros = quota;
            raw.cpu_period_micros = period;
            let error = ResourceLimits::validate(raw).unwrap_err();
            assert_eq!(error.field(), "resources.cpu_quota_micros");
            assert_eq!(error.kind(), ValidationKind::OutOfRange);
        }
        let fixture = Fixture::new();
        let mut raw = raw_with_identity(identity());
        raw.resources.memory_mib = u64::MAX;
        assert_eq!(
            ValidatedManifest::validate(raw, &fixture.0)
                .unwrap_err()
                .field(),
            "resources.memory_mib"
        );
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
