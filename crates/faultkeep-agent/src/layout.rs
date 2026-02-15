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
const SWITCH_JOURNAL: &str = ".switching";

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

/// A durable filesystem mutation boundary used for crash injection and auditing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FilesystemStep {
    /// A temporary pointer or journal file became durable.
    WriteTemporary,
    /// An atomic rename published a pointer or journal.
    PublishRename,
    /// A directory entry deletion completed.
    RemoveEntry,
    /// Parent directory metadata became durable.
    SyncDirectory,
}

/// Observes completed filesystem mutations.
pub trait StepObserver {
    /// Called after a mutation has completed. Returning an error simulates a
    /// process loss immediately after that durable step.
    fn completed(&mut self, step: FilesystemStep, path: &Path) -> io::Result<()>;
}

/// Mutation observer that never injects failure.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopStepObserver;

impl StepObserver for NoopStepObserver {
    fn completed(&mut self, _step: FilesystemStep, _path: &Path) -> io::Result<()> {
        Ok(())
    }
}

/// Runtime facts and idempotent process control used by reconciliation.
pub trait RuntimeState {
    /// Reports whether this exact release is healthy.
    fn is_ready(&mut self, plugin: &str, release: &str) -> io::Result<bool>;

    /// Reports whether a plugin process remains alive.
    fn is_alive(&mut self, plugin: &str) -> io::Result<bool>;

    /// Requests termination. Repeated requests must be harmless.
    fn request_stop(&mut self, plugin: &str) -> io::Result<()>;
}

/// Result of reconciling one plugin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReconcileOutcome {
    /// No durable request was present.
    Unchanged,
    /// The disabled request is active and the plugin is stopped.
    Disabled,
    /// Termination was requested; pointer removal waits for observed exit.
    StopPending,
    /// Removal completed and its request marker was cleared.
    Removed,
    /// The requested release is healthy and published.
    Updated {
        /// Published healthy release digest.
        release: String,
    },
    /// The new release was unhealthy and the previous pointer was restored.
    RolledBack {
        /// Restored digest, or `None` when an initial installation was removed.
        release: Option<String>,
    },
}

/// Restart-safe, idempotent reconciliation over durable plugin records.
#[derive(Debug)]
pub struct Reconciler<'a, R, S = NoopStepObserver> {
    roots: &'a LayoutRoots,
    runtime: R,
    steps: S,
}

impl<'a, R> Reconciler<'a, R, NoopStepObserver>
where
    R: RuntimeState,
{
    /// Creates a reconciler without fault injection.
    #[must_use]
    pub fn new(roots: &'a LayoutRoots, runtime: R) -> Self {
        Self {
            roots,
            runtime,
            steps: NoopStepObserver,
        }
    }
}

impl<'a, R, S> Reconciler<'a, R, S>
where
    R: RuntimeState,
    S: StepObserver,
{
    /// Creates a reconciler with a filesystem-step observer.
    #[must_use]
    pub fn with_step_observer(roots: &'a LayoutRoots, runtime: R, steps: S) -> Self {
        Self {
            roots,
            runtime,
            steps,
        }
    }

    /// Reconciles every discovered plugin in deterministic order.
    ///
    /// # Errors
    ///
    /// Returns the first discovery, runtime, validation, or filesystem error.
    pub fn reconcile_all(
        &mut self,
        policy: DiscoveryPolicy,
    ) -> Result<Vec<(String, ReconcileOutcome)>, LayoutError> {
        discover(self.roots, policy)?
            .into_iter()
            .map(|plugin| {
                let outcome = self.reconcile_discovered(&plugin)?;
                Ok((plugin.id, outcome))
            })
            .collect()
    }

    /// Reconciles one validated plugin record.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid marker content, absent release content,
    /// runtime observation failure, or a filesystem mutation failure.
    pub fn reconcile(&mut self, id: &str) -> Result<ReconcileOutcome, LayoutError> {
        let layout = self.roots.plugin(id)?;
        ensure_directory(layout.root(), "plugin")?;
        let discovered = discover_one(layout.root().to_path_buf(), DiscoveryPolicy::default())?;
        self.reconcile_discovered(&discovered)
    }

    /// Returns the owned runtime observer after reconciliation.
    #[must_use]
    pub fn into_runtime(self) -> R {
        self.runtime
    }

    fn reconcile_discovered(
        &mut self,
        plugin: &DiscoveredPlugin,
    ) -> Result<ReconcileOutcome, LayoutError> {
        if plugin.requests.remove_pending {
            return self.reconcile_removal(plugin);
        }
        if plugin.requests.disabled {
            if self.runtime.is_alive(&plugin.id).map_err(|source| {
                runtime_error("inspect disabled process", plugin.layout.root(), source)
            })? {
                self.runtime.request_stop(&plugin.id).map_err(|source| {
                    runtime_error("stop disabled process", plugin.layout.root(), source)
                })?;
                return Ok(ReconcileOutcome::StopPending);
            }
            return Ok(ReconcileOutcome::Disabled);
        }
        if plugin.requests.update_pending
            || regular_file_exists(&plugin.layout.marker(SWITCH_JOURNAL))?
        {
            return self.reconcile_update(plugin);
        }
        Ok(ReconcileOutcome::Unchanged)
    }

    fn reconcile_removal(
        &mut self,
        plugin: &DiscoveredPlugin,
    ) -> Result<ReconcileOutcome, LayoutError> {
        if self.runtime.is_alive(&plugin.id).map_err(|source| {
            runtime_error("inspect process for removal", plugin.layout.root(), source)
        })? {
            self.runtime.request_stop(&plugin.id).map_err(|source| {
                runtime_error("request process removal", plugin.layout.root(), source)
            })?;
            if self.runtime.is_alive(&plugin.id).map_err(|source| {
                runtime_error("confirm process removal", plugin.layout.root(), source)
            })? {
                return Ok(ReconcileOutcome::StopPending);
            }
        }
        for name in [
            CURRENT_POINTER,
            PREVIOUS_POINTER,
            SWITCH_JOURNAL,
            UPDATE_PENDING_MARKER,
        ] {
            remove_durable(&plugin.layout.marker(name), &mut self.steps)?;
        }
        remove_durable(
            &plugin.layout.marker(REMOVE_PENDING_MARKER),
            &mut self.steps,
        )?;
        Ok(ReconcileOutcome::Removed)
    }
    fn reconcile_update(
        &mut self,
        plugin: &DiscoveredPlugin,
    ) -> Result<ReconcileOutcome, LayoutError> {
        let journal = read_optional_release(&plugin.layout.marker(SWITCH_JOURNAL))?;
        let requested = read_optional_release(&plugin.layout.marker(UPDATE_PENDING_MARKER))?;
        let target = journal
            .as_deref()
            .or(requested.as_deref())
            .ok_or_else(|| LayoutError::MissingUpdateIntent {
                path: plugin.layout.root().to_path_buf(),
            })?
            .to_owned();
        let release = self.roots.release(&target)?;
        ensure_directory(&release, "requested release")?;

        let current = read_optional_release(&plugin.layout.current())?;
        let mut previous = read_optional_release(&plugin.layout.previous())?;
        if journal.is_none() && current.as_deref() != Some(target.as_str()) {
            if let Some(ref current_release) = current {
                write_durable(&plugin.layout.previous(), current_release, &mut self.steps)?;
                previous = Some(current_release.clone());
            }
            write_durable(
                &plugin.layout.marker(SWITCH_JOURNAL),
                &target,
                &mut self.steps,
            )?;
        }
        if current.as_deref() != Some(target.as_str()) {
            write_durable(&plugin.layout.current(), &target, &mut self.steps)?;
        }

        if self
            .runtime
            .is_ready(&plugin.id, &target)
            .map_err(|source| {
                runtime_error("inspect release readiness", plugin.layout.root(), source)
            })?
        {
            remove_durable(&plugin.layout.marker(SWITCH_JOURNAL), &mut self.steps)?;
            remove_durable(
                &plugin.layout.marker(UPDATE_PENDING_MARKER),
                &mut self.steps,
            )?;
            return Ok(ReconcileOutcome::Updated { release: target });
        }

        match previous.as_deref() {
            Some(rollback) => {
                write_durable(&plugin.layout.current(), rollback, &mut self.steps)?;
            }
            None => remove_durable(&plugin.layout.current(), &mut self.steps)?,
        }
        remove_durable(&plugin.layout.marker(SWITCH_JOURNAL), &mut self.steps)?;
        remove_durable(
            &plugin.layout.marker(UPDATE_PENDING_MARKER),
            &mut self.steps,
        )?;
        Ok(ReconcileOutcome::RolledBack { release: previous })
    }
}

fn read_optional_release(path: &Path) -> Result<Option<String>, LayoutError> {
    if !regular_file_exists(path)? {
        return Ok(None);
    }
    let value = match fs::read_to_string(path) {
        Ok(value) => value,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(LayoutError::Io {
                operation: "read durable pointer",
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let value = value.trim();
    validate_component(value, ComponentKind::Release)?;
    Ok(Some(value.to_owned()))
}

fn write_durable<S: StepObserver>(
    path: &Path,
    value: &str,
    steps: &mut S,
) -> Result<(), LayoutError> {
    let parent = path.parent().ok_or_else(|| LayoutError::UnsafePath {
        path: path.to_path_buf(),
    })?;
    let name = path
        .file_name()
        .ok_or_else(|| LayoutError::UnsafePath {
            path: path.to_path_buf(),
        })?
        .to_string_lossy();
    let temporary = parent.join(format!(".{name}.tmp"));
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&temporary)
        .map_err(|source| LayoutError::Io {
            operation: "create temporary durable file",
            path: temporary.clone(),
            source,
        })?;
    writeln!(file, "{value}").map_err(|source| LayoutError::Io {
        operation: "write temporary durable file",
        path: temporary.clone(),
        source,
    })?;
    file.sync_all().map_err(|source| LayoutError::Io {
        operation: "sync temporary durable file",
        path: temporary.clone(),
        source,
    })?;
    observe(steps, FilesystemStep::WriteTemporary, &temporary)?;
    fs::rename(&temporary, path).map_err(|source| LayoutError::Io {
        operation: "publish durable file",
        path: path.to_path_buf(),
        source,
    })?;
    observe(steps, FilesystemStep::PublishRename, path)?;
    sync_directory(parent, steps)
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

fn remove_durable<S: StepObserver>(path: &Path, steps: &mut S) -> Result<(), LayoutError> {
    match fs::remove_file(path) {
        Ok(()) => {
            observe(steps, FilesystemStep::RemoveEntry, path)?;
            if let Some(parent) = path.parent() {
                sync_directory(parent, steps)?;
            }
            Ok(())
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(LayoutError::Io {
            operation: "remove durable file",
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn sync_directory<S: StepObserver>(path: &Path, steps: &mut S) -> Result<(), LayoutError> {
    std::fs::File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| LayoutError::Io {
            operation: "sync directory",
            path: path.to_path_buf(),
            source,
        })?;
    observe(steps, FilesystemStep::SyncDirectory, path)
}

fn observe<S: StepObserver>(
    steps: &mut S,
    step: FilesystemStep,
    path: &Path,
) -> Result<(), LayoutError> {
    steps
        .completed(step, path)
        .map_err(|source| LayoutError::InjectedFailure {
            step,
            path: path.to_path_buf(),
            source,
        })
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

fn runtime_error(operation: &'static str, path: &Path, source: io::Error) -> LayoutError {
    LayoutError::Io {
        operation,
        path: path.to_path_buf(),
        source,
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
    /// A test or audit observer simulated process loss after a durable step.
    InjectedFailure {
        /// Completed durable step.
        step: FilesystemStep,
        /// Path mutated by that step.
        path: PathBuf,
        /// Injected error.
        source: io::Error,
    },
    /// An internal path did not have a safe parent and filename.
    UnsafePath {
        /// Rejected path.
        path: PathBuf,
    },
    /// A switch journal existed without a recoverable target request.
    MissingUpdateIntent {
        /// Plugin record missing a recoverable target.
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
            Self::InjectedFailure { step, path, source } => write!(
                formatter,
                "failure injected after {step:?} for {}: {source}",
                path.display()
            ),
            Self::UnsafePath { path } => {
                write!(formatter, "unsafe internal path {}", path.display())
            }
            Self::MissingUpdateIntent { path } => {
                write!(formatter, "missing update intent for {}", path.display())
            }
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
            Self::Io { source, .. } | Self::InjectedFailure { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[cfg(test)]
mod course_mutation_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    struct Root(PathBuf);
    impl Root {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "faultkeep-mutation-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).expect("owned root");
            Self(path)
        }
    }
    impl Drop for Root {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).expect("owned cleanup");
        }
    }
    #[derive(Default)]
    struct Trace(Vec<FilesystemStep>);
    impl StepObserver for Trace {
        fn completed(&mut self, step: FilesystemStep, _: &Path) -> io::Result<()> {
            self.0.push(step);
            Ok(())
        }
    }
    struct Fail(FilesystemStep);
    impl StepObserver for Fail {
        fn completed(&mut self, step: FilesystemStep, _: &Path) -> io::Result<()> {
            if step == self.0 {
                Err(io::Error::new(io::ErrorKind::Interrupted, "process loss"))
            } else {
                Ok(())
            }
        }
    }
    #[test]
    fn publication_orders_file_sync_rename_and_parent_sync() {
        let root = Root::new();
        let path = root.0.join("current");
        let mut trace = Trace::default();
        write_durable(&path, "digest", &mut trace).expect("publish");
        assert_eq!(
            trace.0,
            [
                FilesystemStep::WriteTemporary,
                FilesystemStep::PublishRename,
                FilesystemStep::SyncDirectory
            ]
        );
        assert_eq!(fs::read_to_string(&path).expect("pointer"), "digest\n");
        assert!(!root.0.join(".current.tmp").exists());
    }
    #[test]
    fn retry_after_each_publication_boundary_restores_the_pointer() {
        for step in [
            FilesystemStep::WriteTemporary,
            FilesystemStep::PublishRename,
            FilesystemStep::SyncDirectory,
        ] {
            let root = Root::new();
            let path = root.0.join("current");
            fs::write(&path, "old").expect("old pointer");
            assert!(matches!(
                write_durable(&path, "new", &mut Fail(step)),
                Err(LayoutError::InjectedFailure { .. })
            ));
            let expected = if step == FilesystemStep::WriteTemporary {
                "old"
            } else {
                "new\n"
            };
            assert_eq!(fs::read_to_string(&path).expect("pointer"), expected);
            write_durable(&path, "new", &mut NoopStepObserver).expect("retry");
            assert_eq!(fs::read_to_string(&path).expect("pointer"), "new\n");
            assert!(!root.0.join(".current.tmp").exists());
        }
    }
    #[test]
    fn deletion_observes_remove_then_parent_sync_and_missing_is_noop() {
        let root = Root::new();
        let path = root.0.join("pointer");
        fs::write(&path, "value").expect("pointer");
        let mut trace = Trace::default();
        remove_durable(&path, &mut trace).expect("remove");
        assert_eq!(
            trace.0,
            [FilesystemStep::RemoveEntry, FilesystemStep::SyncDirectory]
        );
        remove_durable(&path, &mut trace).expect("repeat");
        assert_eq!(trace.0.len(), 2);
    }
    #[test]
    fn observer_failure_happens_after_completed_deletion() {
        let root = Root::new();
        let path = root.0.join("pointer");
        fs::write(&path, "value").expect("pointer");
        let error =
            remove_durable(&path, &mut Fail(FilesystemStep::RemoveEntry)).expect_err("injected");
        assert!(matches!(
            error,
            LayoutError::InjectedFailure {
                step: FilesystemStep::RemoveEntry,
                ..
            }
        ));
        assert!(error.source().is_some());
        assert!(!path.exists());
        remove_durable(&path, &mut NoopStepObserver).expect("restart");
    }
}
