//! Durable on-disk layout, deterministic discovery, and restart-safe reconciliation.

use crate::manifest::PluginId;
use std::{
    error::Error,
    fmt, fs, io,
    path::{Path, PathBuf},
};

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

/// Failure to initialize or resolve a layout path.
#[derive(Debug)]
pub enum LayoutError {
    /// Rejected plugin identifier.
    InvalidPluginId {
        /// Rejected value.
        value: PathBuf,
    },
    /// Rejected release digest.
    InvalidReleaseId {
        /// Rejected value.
        value: String,
    },
    /// Required real directory was absent or had another type.
    ExpectedDirectory {
        /// Directory role.
        description: &'static str,
        /// Rejected path.
        path: PathBuf,
    },
    /// Filesystem operation failed.
    Io {
        /// Attempted operation.
        operation: &'static str,
        /// Associated path.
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
            Self::InvalidReleaseId { value } => write!(formatter, "invalid release digest {value}"),
            Self::ExpectedDirectory { description, path } => write!(
                formatter,
                "{description} is not a directory: {}",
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
