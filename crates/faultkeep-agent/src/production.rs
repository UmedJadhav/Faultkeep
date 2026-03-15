//! Hardened preparation and launcher support for production child processes.

use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fmt, fs, io,
    os::fd::AsRawFd,
    path::{Component, Path, PathBuf},
};

use crate::process::{ChildIdentity, ProcessSpawner, SpawnError, SpawnSpec, SpawnedPlugin};
use crate::resources::{ResourceIsolator, ResourceLimits, ScopeName};

const DEFAULT_MAX_ENVIRONMENT_BYTES: usize = 16 * 1024;
const MAX_SUPPLEMENTARY_GROUPS: usize = 64;
const MAX_LAUNCH_ARGUMENTS: usize = 4_096;

/// A Linux capability that policy may explicitly grant to a child.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub enum LinuxCapability {
    /// Bind Internet-domain sockets below port 1024.
    NetBindService,
    /// Create raw and packet sockets.
    NetRaw,
    /// Lock memory.
    IpcLock,
}

impl LinuxCapability {
    const fn launcher_name(self) -> &'static str {
        match self {
            Self::NetBindService => "net_bind_service",
            Self::NetRaw => "net_raw",
            Self::IpcLock => "ipc_lock",
        }
    }

    #[cfg(target_os = "linux")]
    fn parse(value: &str) -> Option<Self> {
        match value {
            "net_bind_service" => Some(Self::NetBindService),
            "net_raw" => Some(Self::NetRaw),
            "ipc_lock" => Some(Self::IpcLock),
            _ => None,
        }
    }
}

/// Host-level bounds for production process creation.
#[derive(Clone, Debug)]
pub struct ProductionSpawnPolicy {
    /// Canonical release-tree root.
    pub release_root: PathBuf,
    /// Fixed, administrator-installed launcher executable.
    pub launcher: PathBuf,
    /// Owner accepted for release-tree entries, in addition to root.
    pub release_owner: u32,
    /// Environment names accepted from the validated manifest.
    pub allowed_environment: BTreeSet<OsString>,
    /// Maximum combined environment name/value bytes.
    pub max_environment_bytes: usize,
    /// Capabilities the host permits workloads to request.
    pub allowed_capabilities: BTreeSet<LinuxCapability>,
}

impl ProductionSpawnPolicy {
    /// Creates a deny-by-default policy rooted at a release directory.
    #[must_use]
    pub fn deny_by_default(
        release_root: impl Into<PathBuf>,
        launcher: impl Into<PathBuf>,
        release_owner: u32,
    ) -> Self {
        Self {
            release_root: release_root.into(),
            launcher: launcher.into(),
            release_owner,
            allowed_environment: BTreeSet::new(),
            max_environment_bytes: DEFAULT_MAX_ENVIRONMENT_BYTES,
            allowed_capabilities: BTreeSet::new(),
        }
    }
}

/// Manifest-derived privileges for one executable.
#[derive(Clone, Debug, Default)]
pub struct ManifestPrivileges {
    /// Supplementary group IDs, applied before the primary group and user.
    pub supplementary_groups: Vec<u32>,
    /// Named capability requests. Host policy must independently allow each.
    pub capabilities: BTreeSet<LinuxCapability>,
}

/// A rejected production-launch input.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ProductionSpawnError {
    /// Production launches always require an explicit non-root identity.
    MissingIdentity,
    /// A path was absolute, traversed upward, or otherwise unsafe.
    InvalidPath,
    /// Release metadata did not satisfy ownership or permission policy.
    InsecureReleaseTree,
    /// The executable is not a regular executable file.
    InvalidExecutable,
    /// An environment entry was not allowlisted or exceeded the byte cap.
    InvalidEnvironment,
    /// A capability was not independently allowed by host policy.
    CapabilityDenied,
    /// Too many supplementary groups were supplied.
    TooManyGroups,
    /// A required operating-system operation failed.
    Io(io::ErrorKind),
    /// The operation is only implemented for Linux production hosts.
    UnsupportedPlatform,
}

impl fmt::Display for ProductionSpawnError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::MissingIdentity => "production child identity is missing or privileged",
            Self::InvalidPath => "production path is not a safe relative release path",
            Self::InsecureReleaseTree => "release tree has insecure ownership or permissions",
            Self::InvalidExecutable => "release executable is not a regular executable file",
            Self::InvalidEnvironment => "environment violates the production allowlist",
            Self::CapabilityDenied => "capability is not allowed by host policy",
            Self::TooManyGroups => "supplementary group count exceeds the production limit",
            Self::Io(_) => "production process preparation failed",
            Self::UnsupportedPlatform => "production spawning requires Linux",
        })
    }
}

impl std::error::Error for ProductionSpawnError {}

/// Backend allowed to start the reviewed launcher without pre-dropping its identity.
#[allow(async_fn_in_trait)]
pub trait TrustedLauncherSpawner: Send + Sync {
    /// Starts an already validated launcher specification.
    async fn spawn_launcher(&self, spec: SpawnSpec) -> Result<SpawnedPlugin, SpawnError>;
}

/// In-process adapter for spawning the fixed helper under the agent identity.
#[derive(Clone, Copy, Debug, Default)]
pub struct OwnedTrustedLauncherSpawner;

impl TrustedLauncherSpawner for OwnedTrustedLauncherSpawner {
    async fn spawn_launcher(&self, spec: SpawnSpec) -> Result<SpawnedPlugin, SpawnError> {
        crate::process::spawn_trusted_launcher(spec)
    }
}

/// Production spawner that validates policy before invoking a fixed launcher.
#[derive(Clone, Debug)]
pub struct ProductionProcessSpawner<S> {
    policy: ProductionSpawnPolicy,
    manifest: ManifestPrivileges,
    launcher_spawner: S,
}

impl<S> ProductionProcessSpawner<S> {
    /// Constructs a production spawner from independently validated policies.
    #[must_use]
    pub const fn new(
        policy: ProductionSpawnPolicy,
        manifest: ManifestPrivileges,
        launcher_spawner: S,
    ) -> Self {
        Self {
            policy,
            manifest,
            launcher_spawner,
        }
    }

    /// Validates and translates a workload specification into a launcher command.
    ///
    /// # Errors
    ///
    /// Returns an error when paths, identity, environment, permissions, or
    /// capabilities violate policy.
    pub fn prepare(&self, spec: SpawnSpec) -> Result<PreparedLaunch, ProductionSpawnError> {
        prepare_launch(&self.policy, &self.manifest, spec)
    }
}

impl<S> ProductionProcessSpawner<S>
where
    S: TrustedLauncherSpawner,
{
    async fn spawn_prepared(&self, spec: SpawnSpec) -> Result<SpawnedPlugin, SpawnError> {
        let prepared = self.prepare(spec).map_err(map_policy_error)?;
        let PreparedLaunch {
            launcher_spec,
            executable: _executable,
            workdir: _workdir,
        } = prepared;
        self.launcher_spawner.spawn_launcher(launcher_spec).await
    }
}

/// Production spawner that admits a child only after resource placement.
#[derive(Clone, Debug)]
pub struct IsolatedProductionProcessSpawner<S, I> {
    process: ProductionProcessSpawner<S>,
    isolator: I,
    scope: ScopeName,
    limits: ResourceLimits,
}

impl<S, I> IsolatedProductionProcessSpawner<S, I> {
    /// Binds validated spawning to one scope and one resource policy.
    #[must_use]
    pub const fn new(
        process: ProductionProcessSpawner<S>,
        isolator: I,
        scope: ScopeName,
        limits: ResourceLimits,
    ) -> Self {
        Self {
            process,
            isolator,
            scope,
            limits,
        }
    }
}

impl<S, I> ProcessSpawner for IsolatedProductionProcessSpawner<S, I>
where
    S: TrustedLauncherSpawner,
    I: ResourceIsolator,
{
    async fn spawn(&self, spec: SpawnSpec) -> Result<SpawnedPlugin, SpawnError> {
        let child = self.process.spawn_prepared(spec).await?;
        if self
            .isolator
            .isolate(self.scope.clone(), &child, self.limits)
            .is_err()
        {
            let _report = child.termination.terminate(std::time::Instant::now());
            return Err(SpawnError::Io {
                operation: "isolate production process",
                kind: io::ErrorKind::PermissionDenied,
            });
        }
        Ok(child)
    }
}

/// Prepared launcher input retaining the safely opened executable descriptor.
#[derive(Debug)]
pub struct PreparedLaunch {
    /// Specification for the fixed trusted launcher.
    pub launcher_spec: SpawnSpec,
    executable: fs::File,
    workdir: fs::File,
}

fn map_policy_error(error: ProductionSpawnError) -> SpawnError {
    let kind = match error {
        ProductionSpawnError::Io(kind) => kind,
        ProductionSpawnError::UnsupportedPlatform => io::ErrorKind::Unsupported,
        _ => io::ErrorKind::InvalidInput,
    };
    SpawnError::Io {
        operation: "validate production spawn",
        kind,
    }
}

fn prepare_launch(
    policy: &ProductionSpawnPolicy,
    manifest: &ManifestPrivileges,
    spec: SpawnSpec,
) -> Result<PreparedLaunch, ProductionSpawnError> {
    let identity = spec
        .identity
        .filter(|identity| identity.uid != 0 && identity.gid != 0)
        .ok_or(ProductionSpawnError::MissingIdentity)?;
    if manifest.supplementary_groups.len() > MAX_SUPPLEMENTARY_GROUPS {
        return Err(ProductionSpawnError::TooManyGroups);
    }
    if !manifest
        .capabilities
        .is_subset(&policy.allowed_capabilities)
    {
        return Err(ProductionSpawnError::CapabilityDenied);
    }
    validate_environment(policy, &spec.environment)?;
    validate_relative(&spec.executable)?;
    let workdir = spec
        .current_dir
        .as_deref()
        .unwrap_or_else(|| Path::new("."));
    validate_relative(workdir)?;
    validate_release_tree(policy)?;
    validate_release_path(policy, &spec.executable)?;
    validate_release_path(policy, workdir)?;

    let executable = open_release_executable(&policy.release_root, &spec.executable)?;
    let workdir = open_release_directory(&policy.release_root, workdir)?;
    let executable_fd = executable.as_raw_fd();
    let target = PathBuf::from(format!("/proc/self/fd/{executable_fd}"));
    let mut arguments = launcher_arguments(
        &target,
        identity,
        &manifest.supplementary_groups,
        &manifest.capabilities,
        &spec.arguments,
    );
    if arguments.len() > MAX_LAUNCH_ARGUMENTS {
        return Err(ProductionSpawnError::InvalidPath);
    }

    let mut launcher_spec = SpawnSpec::new(&policy.launcher);
    launcher_spec.arguments.append(&mut arguments);
    launcher_spec.current_dir = Some(PathBuf::from(format!(
        "/proc/self/fd/{}",
        workdir.as_raw_fd()
    )));
    launcher_spec.environment = spec.environment;
    launcher_spec.clear_environment = true;
    launcher_spec.identity = None;
    launcher_spec.output_capacity = spec.output_capacity;
    launcher_spec.scope = spec.scope;
    Ok(PreparedLaunch {
        launcher_spec,
        executable,
        workdir,
    })
}

fn validate_relative(path: &Path) -> Result<(), ProductionSpawnError> {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return Err(ProductionSpawnError::InvalidPath);
    }
    if path
        .components()
        .any(|component| !matches!(component, Component::Normal(_) | Component::CurDir))
    {
        return Err(ProductionSpawnError::InvalidPath);
    }
    Ok(())
}

fn validate_environment(
    policy: &ProductionSpawnPolicy,
    environment: &[(OsString, OsString)],
) -> Result<(), ProductionSpawnError> {
    let mut total = 0_usize;
    for (name, value) in environment {
        if !policy.allowed_environment.contains(name) || sensitive_environment(name) {
            return Err(ProductionSpawnError::InvalidEnvironment);
        }
        let name = name
            .to_str()
            .ok_or(ProductionSpawnError::InvalidEnvironment)?;
        let value = value
            .to_str()
            .ok_or(ProductionSpawnError::InvalidEnvironment)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
            || name.as_bytes()[0].is_ascii_digit()
            || name.contains('=')
            || value.contains('\0')
        {
            return Err(ProductionSpawnError::InvalidEnvironment);
        }
        total = total
            .checked_add(name.len().saturating_add(value.len()).saturating_add(2))
            .ok_or(ProductionSpawnError::InvalidEnvironment)?;
        if total > policy.max_environment_bytes {
            return Err(ProductionSpawnError::InvalidEnvironment);
        }
    }
    Ok(())
}

fn sensitive_environment(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return true;
    };
    name.starts_with("LD_")
        || name.starts_with("DYLD_")
        || matches!(name, "HOME" | "SSH_AUTH_SOCK" | "XDG_RUNTIME_DIR")
}

#[cfg(unix)]
fn validate_release_tree(policy: &ProductionSpawnPolicy) -> Result<(), ProductionSpawnError> {
    use std::os::unix::fs::MetadataExt;

    let canonical = policy
        .release_root
        .canonicalize()
        .map_err(|error| ProductionSpawnError::Io(error.kind()))?;
    if canonical != policy.release_root {
        return Err(ProductionSpawnError::InvalidPath);
    }
    for ancestor in canonical
        .ancestors()
        .take_while(|path| !path.as_os_str().is_empty())
    {
        let metadata = fs::symlink_metadata(ancestor)
            .map_err(|error| ProductionSpawnError::Io(error.kind()))?;
        let owner_ok = metadata.uid() == 0 || metadata.uid() == policy.release_owner;
        if metadata.file_type().is_symlink() || !owner_ok || metadata.mode() & 0o022 != 0 {
            return Err(ProductionSpawnError::InsecureReleaseTree);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn validate_release_path(
    policy: &ProductionSpawnPolicy,
    relative: &Path,
) -> Result<(), ProductionSpawnError> {
    use std::os::unix::fs::MetadataExt;

    let mut path = policy.release_root.clone();
    for component in relative.components() {
        if let Component::Normal(component) = component {
            path.push(component);
            let metadata = fs::symlink_metadata(&path)
                .map_err(|error| ProductionSpawnError::Io(error.kind()))?;
            let owner_ok = metadata.uid() == 0 || metadata.uid() == policy.release_owner;
            if metadata.file_type().is_symlink() || !owner_ok || metadata.mode() & 0o022 != 0 {
                return Err(ProductionSpawnError::InsecureReleaseTree);
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_release_path(
    _policy: &ProductionSpawnPolicy,
    _relative: &Path,
) -> Result<(), ProductionSpawnError> {
    Err(ProductionSpawnError::UnsupportedPlatform)
}

#[cfg(not(unix))]
fn validate_release_tree(_policy: &ProductionSpawnPolicy) -> Result<(), ProductionSpawnError> {
    Err(ProductionSpawnError::UnsupportedPlatform)
}

#[cfg(target_os = "linux")]
fn open_release_executable(root: &Path, relative: &Path) -> Result<fs::File, ProductionSpawnError> {
    use rustix::{
        fs::{Mode, OFlags, ResolveFlags, openat2},
        io::{FdFlags, fcntl_setfd},
    };

    let root = fs::File::open(root).map_err(|error| ProductionSpawnError::Io(error.kind()))?;
    let descriptor = openat2(
        &root,
        relative,
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|_| ProductionSpawnError::InvalidExecutable)?;
    let descriptor = fs::File::from(descriptor);
    let metadata = descriptor
        .metadata()
        .map_err(|error| ProductionSpawnError::Io(error.kind()))?;
    use std::os::unix::fs::PermissionsExt;
    if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
        return Err(ProductionSpawnError::InvalidExecutable);
    }
    // This descriptor is the sole explicitly inherited bootstrap descriptor.
    // The launcher opens it again with close-on-exec immediately before exec.
    fcntl_setfd(&descriptor, FdFlags::empty())
        .map_err(|_| ProductionSpawnError::Io(io::ErrorKind::Other))?;
    Ok(descriptor)
}

#[cfg(target_os = "linux")]
fn open_release_directory(root: &Path, relative: &Path) -> Result<fs::File, ProductionSpawnError> {
    use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};

    let root = fs::File::open(root).map_err(|error| ProductionSpawnError::Io(error.kind()))?;
    let descriptor = openat2(
        &root,
        relative,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|_| ProductionSpawnError::InvalidPath)?;
    Ok(fs::File::from(descriptor))
}

#[cfg(not(target_os = "linux"))]
fn open_release_executable(
    _root: &Path,
    _relative: &Path,
) -> Result<fs::File, ProductionSpawnError> {
    Err(ProductionSpawnError::UnsupportedPlatform)
}

#[cfg(not(target_os = "linux"))]
fn open_release_directory(
    _root: &Path,
    _relative: &Path,
) -> Result<fs::File, ProductionSpawnError> {
    Err(ProductionSpawnError::UnsupportedPlatform)
}

fn launcher_arguments(
    target: &Path,
    identity: ChildIdentity,
    groups: &[u32],
    capabilities: &BTreeSet<LinuxCapability>,
    child_arguments: &[OsString],
) -> Vec<OsString> {
    let mut arguments =
        Vec::with_capacity(10 + groups.len() + capabilities.len() + child_arguments.len());
    arguments.extend([
        OsString::from("--target"),
        target.as_os_str().to_owned(),
        OsString::from("--uid"),
        OsString::from(identity.uid.to_string()),
        OsString::from("--gid"),
        OsString::from(identity.gid.to_string()),
        OsString::from("--umask"),
        OsString::from("027"),
    ]);
    for group in groups {
        arguments.extend([OsString::from("--group"), OsString::from(group.to_string())]);
    }
    for capability in capabilities {
        arguments.extend([
            OsString::from("--capability"),
            OsString::from(capability.launcher_name()),
        ]);
    }
    arguments.push(OsString::from("--"));
    arguments.extend(child_arguments.iter().cloned());
    arguments
}

/// Executes the trusted, single-threaded launcher mode.
///
/// This function must be called by a dedicated helper process before it
/// creates threads. It parses only the bounded argument grammar emitted by
/// [`ProductionProcessSpawner`], applies groups before GID before UID, fixes
/// the umask and capability sets, enables no-new-privileges, and replaces
/// itself without constructing a shell command.
///
/// # Errors
///
/// Returns an error for malformed arguments or a failed hardening operation.
#[doc(hidden)]
#[cfg(target_os = "linux")]
pub fn run_launcher(arguments: impl IntoIterator<Item = OsString>) -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    // The helper performs no workload-controlled action before the parent has
    // placed it into its resource scope. SIGSTOP is process-directed and the
    // parent retains the only capability that can resume it.
    rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::STOP)
        .map_err(io::Error::from)?;
    let parsed = ParsedLauncher::parse(arguments)?;
    apply_launcher_security(&parsed)?;
    close_unexpected_descriptors(&parsed.target)?;
    let executable = fs::File::open(&parsed.target)?;
    let executable_path = PathBuf::from(format!("/proc/self/fd/{}", executable.as_raw_fd()));
    let mut command = Command::new(executable_path);
    command.args(parsed.arguments);
    let error = command.exec();
    Err(error)
}

#[cfg(target_os = "linux")]
fn close_unexpected_descriptors(target: &Path) -> io::Result<()> {
    let target_fd = target
        .strip_prefix("/proc/self/fd")
        .ok()
        .and_then(|path| path.file_name())
        .and_then(OsStr::to_str)
        .and_then(|value| value.parse::<i32>().ok())
        .ok_or_else(invalid_launcher)?;
    let descriptors = fs::read_dir("/proc/self/fd")?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
        .filter(|descriptor| *descriptor > 2 && *descriptor != target_fd)
        .collect::<Vec<_>>();
    for descriptor in descriptors {
        if let Err(error) = nix::unistd::close(descriptor) {
            if error != nix::errno::Errno::EBADF {
                return Err(io::Error::from_raw_os_error(error as i32));
            }
        }
    }
    Ok(())
}

/// Non-Linux launcher calls are rejected.
#[doc(hidden)]
#[cfg(not(target_os = "linux"))]
pub fn run_launcher(_arguments: impl IntoIterator<Item = OsString>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "production launcher requires Linux",
    ))
}

#[cfg(target_os = "linux")]
struct ParsedLauncher {
    target: PathBuf,
    uid: u32,
    gid: u32,
    umask: u32,
    groups: Vec<u32>,
    capabilities: BTreeSet<LinuxCapability>,
    arguments: Vec<OsString>,
}

#[cfg(target_os = "linux")]
impl ParsedLauncher {
    fn parse(arguments: impl IntoIterator<Item = OsString>) -> io::Result<Self> {
        let arguments: Vec<_> = arguments.into_iter().collect();
        if arguments.len() > MAX_LAUNCH_ARGUMENTS {
            return Err(invalid_launcher());
        }
        let mut target = None;
        let mut uid = None;
        let mut gid = None;
        let mut umask = None;
        let mut groups = Vec::new();
        let mut capabilities = BTreeSet::new();
        let mut index = 0;
        while index < arguments.len() {
            if arguments[index] == "--" {
                return Ok(Self {
                    target: target.ok_or_else(invalid_launcher)?,
                    uid: uid
                        .filter(|value| *value != 0)
                        .ok_or_else(invalid_launcher)?,
                    gid: gid
                        .filter(|value| *value != 0)
                        .ok_or_else(invalid_launcher)?,
                    umask: umask.ok_or_else(invalid_launcher)?,
                    groups,
                    capabilities,
                    arguments: arguments[index + 1..].to_vec(),
                });
            }
            let value = arguments.get(index + 1).ok_or_else(invalid_launcher)?;
            match arguments[index].to_str() {
                Some("--target") if target.is_none() => target = Some(PathBuf::from(value)),
                Some("--uid") if uid.is_none() => uid = Some(parse_u32(value)?),
                Some("--gid") if gid.is_none() => gid = Some(parse_u32(value)?),
                Some("--umask") if umask.is_none() => {
                    let text = value.to_str().ok_or_else(invalid_launcher)?;
                    let parsed = u32::from_str_radix(text, 8).map_err(|_| invalid_launcher())?;
                    if parsed & !0o777 != 0 {
                        return Err(invalid_launcher());
                    }
                    umask = Some(parsed);
                }
                Some("--group") if groups.len() < MAX_SUPPLEMENTARY_GROUPS => {
                    groups.push(parse_u32(value)?);
                }
                Some("--capability") => {
                    let value = value.to_str().ok_or_else(invalid_launcher)?;
                    capabilities
                        .insert(LinuxCapability::parse(value).ok_or_else(invalid_launcher)?);
                }
                _ => return Err(invalid_launcher()),
            }
            index += 2;
        }
        Err(invalid_launcher())
    }
}

#[cfg(target_os = "linux")]
fn parse_u32(value: &OsStr) -> io::Result<u32> {
    value
        .to_str()
        .ok_or_else(invalid_launcher)?
        .parse()
        .map_err(|_| invalid_launcher())
}

#[cfg(target_os = "linux")]
fn invalid_launcher() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid launcher arguments")
}

#[cfg(target_os = "linux")]
fn apply_launcher_security(parsed: &ParsedLauncher) -> io::Result<()> {
    use rustix::{
        fs::Mode,
        process::umask,
        thread::{
            CapabilitySets, Gid, Uid, clear_ambient_capability_set,
            configure_capability_in_ambient_set, remove_capability_from_bounding_set,
            set_capabilities, set_keep_capabilities, set_no_new_privs, set_thread_groups,
            set_thread_res_gid, set_thread_res_uid,
        },
    };

    let requested = capability_set(&parsed.capabilities);
    umask(Mode::from_raw_mode(parsed.umask));
    set_keep_capabilities(!requested.is_empty()).map_err(io::Error::from)?;
    // Bounding-set changes require privilege and therefore precede the
    // irreversible identity transition.
    for capability in all_named_capabilities() {
        if !requested.contains(capability) {
            remove_capability_from_bounding_set(capability).map_err(io::Error::from)?;
        }
    }
    let groups: Vec<_> = parsed.groups.iter().copied().map(Gid::from_raw).collect();
    set_thread_groups(&groups).map_err(io::Error::from)?;
    let gid = Gid::from_raw(parsed.gid);
    set_thread_res_gid(gid, gid, gid).map_err(io::Error::from)?;
    let uid = Uid::from_raw(parsed.uid);
    set_thread_res_uid(uid, uid, uid).map_err(io::Error::from)?;
    let sets = CapabilitySets {
        effective: requested,
        permitted: requested,
        inheritable: requested,
    };
    set_capabilities(None, sets).map_err(io::Error::from)?;
    clear_ambient_capability_set().map_err(io::Error::from)?;
    for capability in &parsed.capabilities {
        configure_capability_in_ambient_set(capability_bit(*capability), true)
            .map_err(io::Error::from)?;
    }
    set_keep_capabilities(false).map_err(io::Error::from)?;
    set_no_new_privs(true).map_err(io::Error::from)
}

#[cfg(target_os = "linux")]
fn capability_set(capabilities: &BTreeSet<LinuxCapability>) -> rustix::thread::CapabilitySet {
    capabilities
        .iter()
        .copied()
        .fold(rustix::thread::CapabilitySet::empty(), |set, capability| {
            set | capability_bit(capability)
        })
}

#[cfg(target_os = "linux")]
const fn capability_bit(capability: LinuxCapability) -> rustix::thread::CapabilitySet {
    match capability {
        LinuxCapability::NetBindService => rustix::thread::CapabilitySet::NET_BIND_SERVICE,
        LinuxCapability::NetRaw => rustix::thread::CapabilitySet::NET_RAW,
        LinuxCapability::IpcLock => rustix::thread::CapabilitySet::IPC_LOCK,
    }
}

#[cfg(target_os = "linux")]
fn all_named_capabilities() -> impl Iterator<Item = rustix::thread::CapabilitySet> {
    // Linux currently defines capabilities 0 through 40. Keeping the bound
    // explicit makes an unsupported future capability unavailable by default.
    (0..=40).map(|bit| rustix::thread::CapabilitySet::from_bits_retain(1_u64 << bit))
}
