//! Durable on-disk layout, deterministic discovery, and restart-safe reconciliation.

use crate::manifest::PluginId;
use std::{
    error::Error,
    fmt, fs, io,
    path::{Path, PathBuf},
};

/// Marker requesting that a plugin remain stopped.
pub const DISABLED_MARKER: &str = ".disabled";
/// Marker requesting publication of the release named by its contents.
pub const UPDATE_PENDING_MARKER: &str = ".update-pending";
/// Marker requesting process termination and pointer removal.
pub const REMOVE_PENDING_MARKER: &str = ".remove-pending";

const CURRENT_POINTER: &str = "current";
const PREVIOUS_POINTER: &str = "previous";

/// Configurable roots with intentionally separate trust and lifetime domains.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LayoutRoots {
    config: PathBuf,
    plugins: PathBuf,
    releases: PathBuf,
    runtime: PathBuf,
    logs: Option<PathBuf>,
}

impl LayoutRoots {
    /// Builds a layout from explicit roots.
    #[must_use]
    pub fn new(
        config: impl Into<PathBuf>,
        plugins: impl Into<PathBuf>,
        releases: impl Into<PathBuf>,
        runtime: impl Into<PathBuf>,
        logs: Option<PathBuf>,
    ) -> Self {
        Self {
            config: config.into(),
            plugins: plugins.into(),
            releases: releases.into(),
            runtime: runtime.into(),
            logs,
        }
    }

    /// Creates missing roots without changing existing content.
    ///
    /// # Errors
    ///
    /// Returns an error when a root cannot be created or is not a directory.
    pub fn initialize(&self) -> Result<(), LayoutError> {
        for root in self.required_roots().into_iter().chain(self.logs.iter()) {
            fs::create_dir_all(root).map_err(|source| LayoutError::Io {
                operation: "create layout root",
                path: root.clone(),
                source,
            })?;
            ensure_directory(root, "layout root")?;
        }
        Ok(())
    }

    /// Static configuration root.
    #[must_use]
    pub fn config(&self) -> &Path {
        &self.config
    }

    /// Durable per-plugin state root.
    #[must_use]
    pub fn plugins(&self) -> &Path {
        &self.plugins
    }

    /// Content-addressed immutable release root.
    #[must_use]
    pub fn releases(&self) -> &Path {
        &self.releases
    }

    /// Ephemeral sockets and runtime-data root.
    #[must_use]
    pub fn runtime(&self) -> &Path {
        &self.runtime
    }

    /// Optional file-log root. `None` selects a non-file log sink.
    #[must_use]
    pub fn logs(&self) -> Option<&Path> {
        self.logs.as_deref()
    }

    /// Resolves a validated plugin directory.
    ///
    /// # Errors
    ///
    /// Returns an error when `id` is not a canonical plugin identifier.
    pub fn plugin(&self, id: &str) -> Result<PluginLayout, LayoutError> {
        validate_component(id, ComponentKind::Plugin)?;
        Ok(PluginLayout {
            root: self.plugins.join(id),
        })
    }

    /// Resolves a validated content-addressed release directory.
    ///
    /// # Errors
    ///
    /// Returns an error when `digest` is not a lowercase hexadecimal SHA-256 digest.
    pub fn release(&self, digest: &str) -> Result<PathBuf, LayoutError> {
        validate_component(digest, ComponentKind::Release)?;
        Ok(self.releases.join(digest))
    }

    fn required_roots(&self) -> [&PathBuf; 4] {
        [&self.config, &self.plugins, &self.releases, &self.runtime]
    }
}

/// Paths belonging to one durable plugin record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginLayout {
    root: PathBuf,
}

impl PluginLayout {
    /// Plugin root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Mutable state directory, separate from immutable release content.
    #[must_use]
    pub fn state(&self) -> PathBuf {
        self.root.join("state")
    }

    /// Durable current-release pointer file.
    #[must_use]
    pub fn current(&self) -> PathBuf {
        self.root.join(CURRENT_POINTER)
    }

    /// Durable rollback-release pointer file.
    #[must_use]
    pub fn previous(&self) -> PathBuf {
        self.root.join(PREVIOUS_POINTER)
    }
    fn marker(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
}

/// Ownership check applied during discovery.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OwnershipPolicy {
    /// Accept directories regardless of numeric owner.
    #[default]
    Any,
    /// Require the specified Unix user ID.
    UnixUser(u32),
}

/// Deterministic plugin discovery settings.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DiscoveryPolicy {
    /// Ownership required for every discovered plugin directory.
    pub ownership: OwnershipPolicy,
}

/// Marker requests observed for a plugin.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MarkerRequests {
    /// The plugin must remain stopped.
    pub disabled: bool,
    /// A release change is requested.
    pub update_pending: bool,
    /// Removal is requested.
    pub remove_pending: bool,
}

/// One validated plugin directory found on disk.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveredPlugin {
    /// Canonical plugin identifier.
    pub id: String,
    /// Validated plugin paths.
    pub layout: PluginLayout,
    /// Requests present at scan time. Their presence does not prove completion.
    pub requests: MarkerRequests,
}

/// Scans plugin directories in bytewise identifier order.
///
/// Every entry must be a real directory (not a symlink) with trusted ownership.
/// A malformed entry rejects the scan rather than silently hiding state.
///
/// # Errors
///
/// Returns an error for unreadable roots, invalid identifiers, non-directories,
/// or ownership that violates `policy`.
pub fn discover(
    roots: &LayoutRoots,
    policy: DiscoveryPolicy,
) -> Result<Vec<DiscoveredPlugin>, LayoutError> {
    ensure_directory(roots.plugins(), "plugins root")?;
    let entries = fs::read_dir(roots.plugins()).map_err(|source| LayoutError::Io {
        operation: "scan plugins",
        path: roots.plugins().to_path_buf(),
        source,
    })?;
    let mut paths = entries
        .map(|entry| {
            entry
                .map(|value| value.path())
                .map_err(|source| LayoutError::Io {
                    operation: "read plugin entry",
                    path: roots.plugins().to_path_buf(),
                    source,
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    paths.sort_by(|left, right| left.file_name().cmp(&right.file_name()));

    paths
        .into_iter()
        .map(|path| discover_one(path, policy))
        .collect()
}

fn discover_one(path: PathBuf, policy: DiscoveryPolicy) -> Result<DiscoveredPlugin, LayoutError> {
    let metadata = fs::symlink_metadata(&path).map_err(|source| LayoutError::Io {
        operation: "inspect plugin entry",
        path: path.clone(),
        source,
    })?;
    if !metadata.file_type().is_dir() {
        return Err(LayoutError::NotDirectory { path });
    }
    enforce_ownership(&path, &metadata, policy.ownership)?;
    let id = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| LayoutError::InvalidPluginId {
            value: path.clone(),
        })?
        .to_owned();
    validate_component(&id, ComponentKind::Plugin)?;
    let layout = PluginLayout { root: path };
    let requests = MarkerRequests {
        disabled: regular_file_exists(&layout.marker(DISABLED_MARKER))?,
        update_pending: regular_file_exists(&layout.marker(UPDATE_PENDING_MARKER))?,
        remove_pending: regular_file_exists(&layout.marker(REMOVE_PENDING_MARKER))?,
    };
    Ok(DiscoveredPlugin {
        id,
        layout,
        requests,
    })
}

#[cfg(unix)]
fn enforce_ownership(
    path: &Path,
    metadata: &fs::Metadata,
    policy: OwnershipPolicy,
) -> Result<(), LayoutError> {
    use std::os::unix::fs::MetadataExt;
    match policy {
        OwnershipPolicy::Any => Ok(()),
        OwnershipPolicy::UnixUser(expected) if metadata.uid() == expected => Ok(()),
        OwnershipPolicy::UnixUser(expected) => Err(LayoutError::UntrustedOwner {
            path: path.to_path_buf(),
            expected,
            actual: metadata.uid(),
        }),
    }
}

#[cfg(not(unix))]
fn enforce_ownership(
    path: &Path,
    _metadata: &fs::Metadata,
    policy: OwnershipPolicy,
) -> Result<(), LayoutError> {
    match policy {
        OwnershipPolicy::Any => Ok(()),
        OwnershipPolicy::UnixUser(_) => Err(LayoutError::OwnershipUnsupported {
            path: path.to_path_buf(),
        }),
    }
}

fn regular_file_exists(path: &Path) -> Result<bool, LayoutError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(true),
        Ok(_) => Err(LayoutError::ExpectedRegularFile {
            path: path.to_path_buf(),
        }),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(LayoutError::Io {
            operation: "inspect durable file",
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn ensure_directory(path: &Path, description: &'static str) -> Result<(), LayoutError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| LayoutError::Io {
        operation: "inspect directory",
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_dir() {
        Ok(())
    } else {
        Err(LayoutError::ExpectedDirectory {
            description,
            path: path.to_path_buf(),
        })
    }
}

#[derive(Clone, Copy)]
enum ComponentKind {
    Plugin,
    Release,
}

fn validate_component(value: &str, kind: ComponentKind) -> Result<(), LayoutError> {
    let valid = match kind {
        ComponentKind::Plugin => PluginId::new(value).is_ok(),
        ComponentKind::Release => {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }
    };
    if valid {
        Ok(())
    } else {
        match kind {
            ComponentKind::Plugin => Err(LayoutError::InvalidPluginId {
                value: PathBuf::from(value),
            }),
            ComponentKind::Release => Err(LayoutError::InvalidReleaseId {
                value: value.to_owned(),
            }),
        }
    }
}

/// Durable layout, discovery, or reconciliation failure.
#[derive(Debug)]
pub enum LayoutError {
    /// A plugin identifier was not a single canonical path component.
    InvalidPluginId {
        /// Rejected identifier value.
        value: PathBuf,
    },
    /// A release identifier was not a lowercase SHA-256 digest.
    InvalidReleaseId {
        /// Rejected digest value.
        value: String,
    },
    /// A discovered entry was not a directory.
    NotDirectory {
        /// Rejected directory entry.
        path: PathBuf,
    },
    /// A required path existed but was not a directory.
    ExpectedDirectory {
        /// Role of the expected directory.
        description: &'static str,
        /// Rejected path.
        path: PathBuf,
    },
    /// A marker or pointer existed but was not a regular file.
    ExpectedRegularFile {
        /// Rejected marker or pointer path.
        path: PathBuf,
    },
    /// A Unix directory owner did not match policy.
    UntrustedOwner {
        /// Rejected path.
        path: PathBuf,
        /// Required numeric owner.
        expected: u32,
        /// Observed numeric owner.
        actual: u32,
    },
    /// Numeric Unix ownership cannot be checked on this platform.
    OwnershipUnsupported {
        /// Path whose owner could not be checked.
        path: PathBuf,
    },
    /// A filesystem or runtime operation failed.
    Io {
        /// Operation being attempted.
        operation: &'static str,
        /// Path associated with the operation.
        path: PathBuf,
        /// Underlying error.
        source: io::Error,
    },
}

impl fmt::Display for LayoutError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPluginId { value } => {
                write!(formatter, "invalid plugin identifier {}", value.display())
            }
            Self::InvalidReleaseId { value } => {
                write!(formatter, "invalid release digest {value}")
            }
            Self::NotDirectory { path } => {
                write!(
                    formatter,
                    "plugin entry is not a directory: {}",
                    path.display()
                )
            }
            Self::ExpectedDirectory { description, path } => {
                write!(
                    formatter,
                    "{description} is not a directory: {}",
                    path.display()
                )
            }
            Self::ExpectedRegularFile { path } => write!(
                formatter,
                "durable marker or pointer is not a regular file: {}",
                path.display()
            ),
            Self::UntrustedOwner {
                path,
                expected,
                actual,
            } => write!(
                formatter,
                "untrusted owner for {}: expected {expected}, observed {actual}",
                path.display()
            ),
            Self::OwnershipUnsupported { path } => write!(
                formatter,
                "ownership checking is unsupported for {}",
                path.display()
            ),
            Self::Io {
                operation,
                path,
                source,
            } => write!(
                formatter,
                "{operation} failed for {}: {source}",
                path.display()
            ),
        }
    }
}

impl Error for LayoutError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
