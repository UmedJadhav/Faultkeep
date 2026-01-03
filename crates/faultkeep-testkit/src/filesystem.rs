//! Temporary filesystem layouts with deterministic ownership and cleanup.

use std::{
    error::Error,
    fmt, fs, io,
    path::{Component, Path, PathBuf},
    process,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_LAYOUT: AtomicU64 = AtomicU64::new(1);

/// A temporary root containing standard test directories.
#[derive(Debug)]
pub struct TempLayout {
    root: PathBuf,
}

impl TempLayout {
    /// Creates a unique layout with config, state, runtime, and releases roots.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid prefix, sequence exhaustion, collisions,
    /// or filesystem failure.
    pub fn new(prefix: &str) -> Result<Self, LayoutError> {
        validate_prefix(prefix)?;
        for _ in 0..128 {
            let sequence = NEXT_LAYOUT
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                    value.checked_add(1)
                })
                .map_err(|_| LayoutError::SequenceExhausted)?;
            let root = std::env::temp_dir()
                .join(format!("faultkeep-{prefix}-{}-{sequence}", process::id()));
            match fs::create_dir(&root) {
                Ok(()) => {
                    let layout = Self { root };
                    for directory in ["config", "state", "runtime", "releases"] {
                        fs::create_dir(layout.root.join(directory))?;
                    }
                    return Ok(layout);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(LayoutError::CollisionLimit)
    }

    /// Returns the layout root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the configuration directory.
    #[must_use]
    pub fn config(&self) -> PathBuf {
        self.root.join("config")
    }

    /// Returns the durable state directory.
    #[must_use]
    pub fn state(&self) -> PathBuf {
        self.root.join("state")
    }

    /// Returns the runtime directory.
    #[must_use]
    pub fn runtime(&self) -> PathBuf {
        self.root.join("runtime")
    }

    /// Returns the immutable-release staging directory.
    #[must_use]
    pub fn releases(&self) -> PathBuf {
        self.root.join("releases")
    }

    /// Writes a file beneath the layout root, creating parent directories.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe paths or filesystem failures.
    pub fn write(
        &self,
        relative: impl AsRef<Path>,
        contents: &[u8],
    ) -> Result<PathBuf, LayoutError> {
        let relative = relative.as_ref();
        validate_relative(relative)?;
        let path = self.root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, contents)?;
        Ok(path)
    }
}

impl Drop for TempLayout {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.root)
            && error.kind() != io::ErrorKind::NotFound
        {
            eprintln!("failed to remove temporary layout: {error}");
        }
    }
}

fn validate_prefix(prefix: &str) -> Result<(), LayoutError> {
    if prefix.is_empty()
        || !prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(LayoutError::InvalidPrefix);
    }
    Ok(())
}

fn validate_relative(path: &Path) -> Result<(), LayoutError> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(LayoutError::UnsafePath);
    }
    Ok(())
}

/// Temporary-layout validation or filesystem failure.
#[derive(Debug)]
pub enum LayoutError {
    /// The human-readable layout prefix was invalid.
    InvalidPrefix,
    /// A requested path was absolute or attempted traversal.
    UnsafePath,
    /// The global layout sequence was exhausted.
    SequenceExhausted,
    /// Unique-name collision retries were exhausted.
    CollisionLimit,
    /// A filesystem operation failed.
    Io(io::Error),
}

impl From<io::Error> for LayoutError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl fmt::Display for LayoutError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPrefix => formatter.write_str("temporary layout prefix is invalid"),
            Self::UnsafePath => formatter.write_str("temporary layout path is unsafe"),
            Self::SequenceExhausted => {
                formatter.write_str("temporary layout sequence is exhausted")
            }
            Self::CollisionLimit => formatter.write_str("temporary layout collision limit reached"),
            Self::Io(error) => write!(formatter, "temporary layout I/O failed: {error}"),
        }
    }
}

impl Error for LayoutError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}
