//! Executable packaging, service-hardening, health, migration, and backup checks.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    error::Error,
    fmt,
    fs::{self, File},
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

/// Required packaged service.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceRole {
    /// Control-plane API and scheduling.
    Controller,
    /// Node process manager.
    Agent,
    /// Artifact synchronization.
    Syncer,
    /// Endpoint router.
    Router,
    /// Invocation gateway.
    Gateway,
}

/// Parsed system service hardening facts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceHardening {
    /// Service role.
    pub role: ServiceRole,
    /// Restart policy configured.
    pub restart: bool,
    /// Startup ordering configured.
    pub ordered_after_network: bool,
    /// Resource/task limits configured.
    pub resource_limits: bool,
    /// Privilege escalation denied.
    pub no_new_privileges: bool,
    /// System paths protected.
    pub protect_system: bool,
    /// Private temporary directory.
    pub private_tmp: bool,
    /// Address families restricted.
    pub restrict_address_families: bool,
    /// Capability bounding set explicitly present.
    pub capability_bounds: bool,
}

/// Executable references required by service units and operational scripts.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutableInventory {
    /// Absolute executables referenced by packaged artifacts.
    pub referenced: BTreeSet<PathBuf>,
    /// Absolute executables actually staged in the package.
    pub supplied: BTreeSet<PathBuf>,
}

impl ExecutableInventory {
    /// Fails package qualification when any referenced executable is absent.
    ///
    /// # Errors
    ///
    /// Returns every missing absolute executable path.
    pub fn evaluate(&self) -> Result<(), MissingExecutables> {
        let missing = self
            .referenced
            .difference(&self.supplied)
            .cloned()
            .collect::<Vec<_>>();
        let unsafe_paths = self.referenced.iter().chain(&self.supplied).any(|path| {
            !path.is_absolute()
                || path
                    .components()
                    .any(|component| matches!(component, Component::ParentDir))
        });
        if missing.is_empty() && !unsafe_paths {
            Ok(())
        } else {
            Err(MissingExecutables {
                missing,
                unsafe_paths,
            })
        }
    }
}

/// Executable-inventory gate failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MissingExecutables {
    /// Referenced executables absent from the package.
    pub missing: Vec<PathBuf>,
    /// Whether an executable path was relative or traversing.
    pub unsafe_paths: bool,
}

impl fmt::Display for MissingExecutables {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("package omits referenced executables")
    }
}

impl Error for MissingExecutables {}

impl ServiceHardening {
    /// Parses a unit and validates operational hardening directives.
    ///
    /// # Errors
    ///
    /// Returns an error when any required directive is missing.
    pub fn parse(role: ServiceRole, unit: &str) -> Result<Self, PackagingError> {
        let fact = Self {
            role,
            restart: contains_setting(unit, "Restart", "on-failure"),
            ordered_after_network: unit
                .lines()
                .any(|line| line.starts_with("After=") && line.contains("network-online.target")),
            resource_limits: unit.lines().any(|line| line.starts_with("TasksMax="))
                && unit.lines().any(|line| line.starts_with("MemoryMax=")),
            no_new_privileges: contains_setting(unit, "NoNewPrivileges", "true"),
            protect_system: unit
                .lines()
                .any(|line| line.starts_with("ProtectSystem=") && !line.ends_with("false")),
            private_tmp: contains_setting(unit, "PrivateTmp", "true"),
            restrict_address_families: unit.lines().any(|line| {
                line.starts_with("RestrictAddressFamilies=") && line.split_whitespace().count() >= 2
            }),
            capability_bounds: unit
                .lines()
                .any(|line| line.starts_with("CapabilityBoundingSet=")),
        };
        if fact.restart
            && fact.ordered_after_network
            && fact.resource_limits
            && fact.no_new_privileges
            && fact.protect_system
            && fact.private_tmp
            && fact.restrict_address_families
            && fact.capability_bounds
        {
            Ok(fact)
        } else {
            Err(PackagingError::InsufficientHardening(role))
        }
    }
}

fn contains_setting(unit: &str, key: &str, expected: &str) -> bool {
    unit.lines().any(|line| {
        line.split_once('=').is_some_and(|(actual_key, value)| {
            actual_key == key && value.eq_ignore_ascii_case(expected)
        })
    })
}

/// Load-balancer health contract.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoadBalancerHealth {
    /// Configuration schema.
    pub schema_version: u32,
    /// HTTPS health endpoint.
    pub endpoint: String,
    /// Expected ready status.
    pub expected_status: u16,
    /// Check interval.
    pub interval_seconds: u16,
    /// Check timeout.
    pub timeout_seconds: u16,
    /// Failures before eviction.
    pub failure_threshold: u8,
}

impl LoadBalancerHealth {
    /// Validates a bounded fail-closed health check.
    ///
    /// # Errors
    ///
    /// Rejects non-HTTPS, unbounded, or internally inconsistent settings.
    pub fn validate(&self) -> Result<(), PackagingError> {
        if self.schema_version != 1
            || !self.endpoint.starts_with("https://")
            || self.endpoint.len() > 2_048
            || self.expected_status != 200
            || self.interval_seconds == 0
            || self.interval_seconds > 300
            || self.timeout_seconds == 0
            || self.timeout_seconds >= self.interval_seconds
            || self.failure_threshold == 0
        {
            return Err(PackagingError::InvalidHealthConfiguration);
        }
        Ok(())
    }
}

/// Migration and backup operational configuration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DataProtectionPlan {
    /// Schema version expected before migration.
    pub from_schema: u32,
    /// Schema version produced by migration.
    pub to_schema: u32,
    /// Least-privilege migration role.
    pub migration_role: String,
    /// Backup command executable, without shell interpolation.
    pub backup_program: PathBuf,
    /// Backup arguments.
    pub backup_arguments: Vec<String>,
    /// Restore verification command executable.
    pub verify_program: PathBuf,
    /// Maximum acceptable recovery-point age.
    pub maximum_backup_age_seconds: u64,
    /// Whether backups require encryption.
    pub encrypted: bool,
}

impl DataProtectionPlan {
    /// Validates forward-only migration and explicit encrypted backup verification.
    ///
    /// # Errors
    ///
    /// Rejects missing roles, unsafe executables, shell metacharacters, or weak backup policy.
    pub fn validate(&self) -> Result<(), PackagingError> {
        let valid_program = |path: &Path| {
            path.is_absolute()
                && path
                    .components()
                    .all(|component| !matches!(component, Component::ParentDir))
        };
        if self.to_schema != self.from_schema.saturating_add(1)
            || self.migration_role.is_empty()
            || self.migration_role.len() > 63
            || !valid_program(&self.backup_program)
            || !valid_program(&self.verify_program)
            || self.backup_arguments.len() > 32
            || self
                .backup_arguments
                .iter()
                .any(|argument| argument.len() > 512 || argument.contains(['\n', '\0']))
            || self.maximum_backup_age_seconds == 0
            || !self.encrypted
        {
            return Err(PackagingError::InvalidDataProtectionPlan);
        }
        Ok(())
    }
}

/// One file in a reproducible package manifest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageFile {
    /// Relative package path.
    pub path: PathBuf,
    /// File size.
    pub bytes: u64,
    /// SHA-256 checksum.
    pub sha256: String,
}

/// Machine-readable package checksum manifest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageManifest {
    /// Manifest schema.
    pub schema_version: u32,
    /// Package version.
    pub package_version: String,
    /// Sorted file entries.
    pub files: Vec<PackageFile>,
}

impl PackageManifest {
    /// Generates checksums from explicit relative paths without following symlinks.
    ///
    /// # Errors
    ///
    /// Rejects unsafe paths, special files, duplicates, or I/O failures.
    pub fn generate(
        root: &Path,
        package_version: &str,
        paths: &[PathBuf],
    ) -> Result<Self, PackagingError> {
        if package_version.is_empty() || package_version.len() > 64 || paths.len() > 16_384 {
            return Err(PackagingError::InvalidManifest);
        }
        let mut seen = BTreeSet::new();
        let mut files = Vec::with_capacity(paths.len());
        for relative in paths {
            if relative.is_absolute()
                || relative
                    .components()
                    .any(|component| !matches!(component, Component::Normal(_)))
                || !seen.insert(relative.clone())
            {
                return Err(PackagingError::UnsafePackagePath);
            }
            let path = root.join(relative);
            let metadata = fs::symlink_metadata(&path).map_err(PackagingError::Io)?;
            if !metadata.file_type().is_file() {
                return Err(PackagingError::UnsafePackagePath);
            }
            let mut input = File::open(&path).map_err(PackagingError::Io)?;
            let mut hasher = Sha256::new();
            let mut buffer = [0_u8; 16 * 1024];
            loop {
                let count = input.read(&mut buffer).map_err(PackagingError::Io)?;
                if count == 0 {
                    break;
                }
                hasher.update(&buffer[..count]);
            }
            files.push(PackageFile {
                path: relative.clone(),
                bytes: metadata.len(),
                sha256: format!("{:x}", hasher.finalize()),
            });
        }
        files.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(Self {
            schema_version: 1,
            package_version: package_version.to_owned(),
            files,
        })
    }
}

/// Packaging validation failure.
#[derive(Debug)]
pub enum PackagingError {
    /// Service unit lacks required hardening.
    InsufficientHardening(ServiceRole),
    /// Health configuration is unsafe.
    InvalidHealthConfiguration,
    /// Migration or backup plan is unsafe.
    InvalidDataProtectionPlan,
    /// Manifest bounds are invalid.
    InvalidManifest,
    /// Package path escapes, duplicates, or names a special file.
    UnsafePackagePath,
    /// Filesystem operation failed.
    Io(io::Error),
}

impl fmt::Display for PackagingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InsufficientHardening(_) => "service hardening is incomplete",
            Self::InvalidHealthConfiguration => "load-balancer health configuration is invalid",
            Self::InvalidDataProtectionPlan => "migration and backup configuration is invalid",
            Self::InvalidManifest => "package manifest is invalid",
            Self::UnsafePackagePath => "package path is unsafe",
            Self::Io(_) => "package filesystem operation failed",
        })
    }
}

impl Error for PackagingError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(source) => Some(source),
            _ => None,
        }
    }
}
