//! Resource-isolation policy and transient service-manager scopes.

use std::{collections::BTreeSet, fmt, num::NonZeroU64};

/// Validated resource limits for one workload scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceLimits {
    /// Maximum resident and anonymous memory in bytes.
    pub memory_max: NonZeroU64,
    /// Maximum number of tasks in the scope.
    pub tasks_max: NonZeroU64,
    /// Relative CPU weight in the service-manager range 1 through 10,000.
    pub cpu_weight: u64,
    /// CPU time available within each quota period, in microseconds.
    pub cpu_quota_per_sec_usec: Option<NonZeroU64>,
}

impl ResourceLimits {
    /// Constructs limits after checking service-manager ranges.
    ///
    /// # Errors
    ///
    /// Returns [`IsolationError::InvalidLimits`] for an invalid CPU weight or
    /// quota greater than one second of CPU time per second.
    pub fn new(
        memory_max: NonZeroU64,
        tasks_max: NonZeroU64,
        cpu_weight: u64,
        cpu_quota_per_sec_usec: Option<NonZeroU64>,
    ) -> Result<Self, IsolationError> {
        if !(1..=10_000).contains(&cpu_weight)
            || cpu_quota_per_sec_usec.is_some_and(|quota| quota.get() > 1_000_000)
        {
            return Err(IsolationError::InvalidLimits);
        }
        Ok(Self {
            memory_max,
            tasks_max,
            cpu_weight,
            cpu_quota_per_sec_usec,
        })
    }
}

/// Stable identifier of a workload scope.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ScopeName(String);

impl ScopeName {
    /// Parses a scope name restricted to a private service-manager namespace.
    ///
    /// # Errors
    ///
    /// Rejects names containing path separators, escapes, or an unexpected
    /// prefix/suffix.
    pub fn parse(value: impl Into<String>) -> Result<Self, IsolationError> {
        let value = value.into();
        let valid = value.starts_with("faultkeep-plugin-")
            && value.ends_with(".scope")
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        if !valid {
            return Err(IsolationError::InvalidScopeName);
        }
        Ok(Self(value))
    }

    /// Returns the service-manager unit name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Typed transient-unit property.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ScopeProperty {
    /// Hard memory limit in bytes.
    MemoryMax(u64),
    /// Hard task limit.
    TasksMax(u64),
    /// Relative CPU weight.
    CpuWeight(u64),
    /// CPU quota in microseconds per second.
    CpuQuotaPerSecUsec(u64),
    /// Process IDs atomically placed into the new scope.
    Pids(Vec<u32>),
    /// Prevent collection while the process is still managed.
    CollectMode(&'static str),
}

/// One atomic `StartTransientUnit` request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransientScopeRequest {
    /// Validated unit name.
    pub name: ScopeName,
    /// Replace an unexpected stale unit with the same name.
    pub mode: &'static str,
    /// Ordered resource and placement properties.
    pub properties: Vec<ScopeProperty>,
}

impl TransientScopeRequest {
    /// Creates the ordered property set required by production isolation.
    #[must_use]
    pub fn new(name: ScopeName, pid: u32, limits: ResourceLimits) -> Self {
        let mut properties = Vec::with_capacity(6);
        // Memory and task limits intentionally precede CPU configuration.
        properties.push(ScopeProperty::MemoryMax(limits.memory_max.get()));
        properties.push(ScopeProperty::TasksMax(limits.tasks_max.get()));
        properties.push(ScopeProperty::CpuWeight(limits.cpu_weight));
        if let Some(quota) = limits.cpu_quota_per_sec_usec {
            properties.push(ScopeProperty::CpuQuotaPerSecUsec(quota.get()));
        }
        // PIDs is part of the same D-Bus transaction as the limits above.
        properties.push(ScopeProperty::Pids(vec![pid]));
        properties.push(ScopeProperty::CollectMode("inactive-or-failed"));
        Self {
            name,
            mode: "replace",
            properties,
        }
    }
}

/// Service-manager transport used by the production implementation.
///
/// A transport adapter maps these calls to the manager's D-Bus methods. The
/// trait keeps tests independent of a running system service manager while
/// preserving the exact atomic request and call ordering.
pub trait SystemManagerTransport: Send + Sync {
    /// Calls `StartTransientUnit` and waits until the unit job completes.
    fn start_transient_scope(&self, request: &TransientScopeRequest) -> Result<(), IsolationError>;

    /// Calls `StopUnit` and waits until the unit job completes.
    fn stop_unit(&self, name: &ScopeName) -> Result<(), IsolationError>;

    /// Lists scope units in the private workload namespace.
    fn list_plugin_scopes(&self) -> Result<Vec<ScopeName>, IsolationError>;
}

/// Blocking production D-Bus transport for the system service manager.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub struct ZbusSystemManager {
    connection: zbus::Connection,
}

#[cfg(target_os = "linux")]
impl ZbusSystemManager {
    /// Connects to the host system bus.
    ///
    /// # Errors
    ///
    /// Returns [`IsolationError::ServiceManager`] when the system bus is not
    /// available or authentication fails.
    pub fn connect_system() -> Result<Self, IsolationError> {
        zbus::block_on(zbus::Connection::system())
            .map(|connection| Self { connection })
            .map_err(|_| IsolationError::ServiceManager)
    }

    fn manager(&self) -> Result<zbus::Proxy<'_>, IsolationError> {
        zbus::block_on(zbus::Proxy::new(
            &self.connection,
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
        ))
        .map_err(|_| IsolationError::ServiceManager)
    }
}

#[cfg(target_os = "linux")]
impl SystemManagerTransport for ZbusSystemManager {
    fn start_transient_scope(&self, request: &TransientScopeRequest) -> Result<(), IsolationError> {
        use zbus::{Array, OwnedObjectPath, OwnedVariant, Str, Variant};

        let mut properties = Vec::<(&str, OwnedVariant)>::with_capacity(request.properties.len());
        for property in &request.properties {
            let (name, value) = match property {
                ScopeProperty::MemoryMax(value) => ("MemoryMax", OwnedVariant::from(*value)),
                ScopeProperty::TasksMax(value) => ("TasksMax", OwnedVariant::from(*value)),
                ScopeProperty::CpuWeight(value) => ("CPUWeight", OwnedVariant::from(*value)),
                ScopeProperty::CpuQuotaPerSecUsec(value) => {
                    ("CPUQuotaPerSecUSec", OwnedVariant::from(*value))
                }
                ScopeProperty::Pids(pids) => {
                    let array = Array::from(pids.clone());
                    let value = OwnedVariant::try_from(Variant::from(array))
                        .map_err(|_| IsolationError::ServiceManager)?;
                    ("PIDs", value)
                }
                ScopeProperty::CollectMode(mode) => {
                    ("CollectMode", OwnedVariant::from(Str::from(*mode)))
                }
            };
            properties.push((name, value));
        }
        let auxiliary = Vec::<(&str, Vec<(&str, OwnedVariant)>)>::new();
        let proxy = self.manager()?;
        let _: OwnedObjectPath = zbus::block_on(proxy.call(
            "StartTransientUnit",
            &(request.name.as_str(), request.mode, properties, auxiliary),
        ))
        .map_err(|_| IsolationError::ServiceManager)?;
        Ok(())
    }

    fn stop_unit(&self, name: &ScopeName) -> Result<(), IsolationError> {
        use zbus::OwnedObjectPath;

        let proxy = self.manager()?;
        let _: OwnedObjectPath =
            zbus::block_on(proxy.call("StopUnit", &(name.as_str(), "replace")))
                .map_err(|_| IsolationError::ServiceManager)?;
        Ok(())
    }

    fn list_plugin_scopes(&self) -> Result<Vec<ScopeName>, IsolationError> {
        use zbus::OwnedObjectPath;

        type UnitRow = (
            String,
            String,
            String,
            String,
            String,
            String,
            OwnedObjectPath,
            u32,
            String,
            OwnedObjectPath,
        );
        let proxy = self.manager()?;
        let rows: Vec<UnitRow> = zbus::block_on(proxy.call(
            "ListUnitsByPatterns",
            &(
                Vec::<String>::new(),
                vec![String::from("faultkeep-plugin-*.scope")],
            ),
        ))
        .map_err(|_| IsolationError::ServiceManager)?;
        rows.into_iter()
            .map(|row| ScopeName::parse(row.0))
            .collect()
    }
}

/// Process control required to preserve freeze/place/thaw ordering.
pub trait FrozenProcess: Send + Sync {
    /// Returns the diagnostic PID bound to this owned control capability.
    fn diagnostic_pid(&self) -> u32;

    /// Stops the child before it can perform useful work.
    fn freeze(&self) -> Result<(), IsolationError>;

    /// Continues the child after successful placement, or after a failure.
    fn thaw(&self) -> Result<(), IsolationError>;
}

impl FrozenProcess for crate::process::SpawnedPlugin {
    fn diagnostic_pid(&self) -> u32 {
        self.pid.get()
    }

    fn freeze(&self) -> Result<(), IsolationError> {
        self.suspend().map_err(|_| IsolationError::ProcessControl)
    }

    fn thaw(&self) -> Result<(), IsolationError> {
        self.resume().map_err(|_| IsolationError::ProcessControl)
    }
}

/// Resource isolation interface used by the process supervisor.
pub trait ResourceIsolator: Send + Sync {
    /// Places a process into its owned resource domain.
    fn isolate<P: FrozenProcess>(
        &self,
        name: ScopeName,
        process: &P,
        limits: ResourceLimits,
    ) -> Result<IsolationLease, IsolationError>;

    /// Removes scopes not represented by current durable state.
    fn reconcile_stale(
        &self,
        expected: &BTreeSet<ScopeName>,
    ) -> Result<Vec<ScopeName>, IsolationError>;

    /// Cleans up a scope after exit or during restart recovery.
    fn cleanup(&self, name: &ScopeName) -> Result<(), IsolationError>;
}

/// Development implementation which deliberately applies no host limits.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopResourceIsolator;

impl ResourceIsolator for NoopResourceIsolator {
    fn isolate<P: FrozenProcess>(
        &self,
        name: ScopeName,
        process: &P,
        _limits: ResourceLimits,
    ) -> Result<IsolationLease, IsolationError> {
        let pid = process.diagnostic_pid();
        if pid == 0 {
            return Err(IsolationError::InvalidProcessId);
        }
        process.freeze()?;
        process.thaw()?;
        Ok(IsolationLease { name, pid })
    }

    fn reconcile_stale(
        &self,
        _expected: &BTreeSet<ScopeName>,
    ) -> Result<Vec<ScopeName>, IsolationError> {
        Ok(Vec::new())
    }

    fn cleanup(&self, _name: &ScopeName) -> Result<(), IsolationError> {
        Ok(())
    }
}

/// Production transient-scope implementation.
#[derive(Clone, Debug)]
pub struct SystemdResourceIsolator<T> {
    transport: T,
}

impl<T> SystemdResourceIsolator<T> {
    /// Creates an isolator using a maintained D-Bus transport adapter.
    #[must_use]
    pub const fn new(transport: T) -> Self {
        Self { transport }
    }
}

impl<T> ResourceIsolator for SystemdResourceIsolator<T>
where
    T: SystemManagerTransport,
{
    fn isolate<C: FrozenProcess>(
        &self,
        name: ScopeName,
        process: &C,
        limits: ResourceLimits,
    ) -> Result<IsolationLease, IsolationError> {
        let pid = process.diagnostic_pid();
        if pid == 0 {
            return Err(IsolationError::InvalidProcessId);
        }
        process.freeze()?;
        let request = TransientScopeRequest::new(name.clone(), pid, limits);
        let placement = self.transport.start_transient_scope(&request);
        let thaw = process.thaw();
        match (placement, thaw) {
            (Ok(()), Ok(())) => Ok(IsolationLease { name, pid }),
            (Err(error), _) => Err(error),
            (Ok(()), Err(error)) => {
                let _cleanup_result = self.transport.stop_unit(&name);
                Err(error)
            }
        }
    }

    fn reconcile_stale(
        &self,
        expected: &BTreeSet<ScopeName>,
    ) -> Result<Vec<ScopeName>, IsolationError> {
        let mut removed = Vec::new();
        for scope in self.transport.list_plugin_scopes()? {
            if !expected.contains(&scope) {
                self.transport.stop_unit(&scope)?;
                removed.push(scope);
            }
        }
        Ok(removed)
    }

    fn cleanup(&self, name: &ScopeName) -> Result<(), IsolationError> {
        self.transport.stop_unit(name)
    }
}

/// Scope ownership returned after successful placement and thaw.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IsolationLease {
    /// Owned scope unit.
    pub name: ScopeName,
    /// Diagnostic process ID placed into the scope.
    pub pid: u32,
}

/// Stable failure categories for isolation and service-manager operations.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum IsolationError {
    /// A resource limit was zero, out of range, or internally inconsistent.
    InvalidLimits,
    /// Scope name was outside the owned namespace.
    InvalidScopeName,
    /// Process identifier was invalid.
    InvalidProcessId,
    /// Freezing or thawing the process failed.
    ProcessControl,
    /// The D-Bus service-manager operation failed.
    ServiceManager,
    /// Kernel accounting input was malformed.
    InvalidAccounting,
}

impl fmt::Display for IsolationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "resource limits are invalid",
            Self::InvalidScopeName => "scope name is invalid",
            Self::InvalidProcessId => "process identifier is invalid",
            Self::ProcessControl => "process freeze or thaw failed",
            Self::ServiceManager => "service-manager operation failed",
            Self::InvalidAccounting => "kernel accounting data is invalid",
        })
    }
}

impl std::error::Error for IsolationError {}

/// Workload outcome derived from cgroup memory accounting and process exit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResourceOutcome {
    /// The kernel killed at least one scope task due to its memory limit.
    OutOfMemory,
    /// No additional OOM kill was recorded.
    ProcessExit,
}

/// Relevant counters parsed from cgroup v2 `memory.events`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemoryEvents {
    /// Number of allocation failures that invoked the OOM killer.
    pub oom: u64,
    /// Number of processes killed by the cgroup OOM killer.
    pub oom_kill: u64,
}

impl MemoryEvents {
    /// Parses bounded cgroup v2 memory event text.
    ///
    /// # Errors
    ///
    /// Returns an error for duplicate counters, invalid integers, or input
    /// larger than 4 KiB.
    pub fn parse(input: &str) -> Result<Self, IsolationError> {
        if input.len() > 4 * 1024 {
            return Err(IsolationError::InvalidAccounting);
        }
        let mut events = Self::default();
        let mut saw_oom = false;
        let mut saw_oom_kill = false;
        for line in input.lines() {
            let mut fields = line.split_ascii_whitespace();
            let Some(name) = fields.next() else { continue };
            let value = fields
                .next()
                .ok_or(IsolationError::InvalidAccounting)?
                .parse()
                .map_err(|_| IsolationError::InvalidAccounting)?;
            if fields.next().is_some() {
                return Err(IsolationError::InvalidAccounting);
            }
            match name {
                "oom" if !saw_oom => {
                    events.oom = value;
                    saw_oom = true;
                }
                "oom_kill" if !saw_oom_kill => {
                    events.oom_kill = value;
                    saw_oom_kill = true;
                }
                "oom" | "oom_kill" => return Err(IsolationError::InvalidAccounting),
                _ => {}
            }
        }
        Ok(events)
    }

    /// Classifies an exit relative to a baseline captured before launch.
    #[must_use]
    pub const fn classify_since(self, baseline: Self) -> ResourceOutcome {
        if self.oom_kill > baseline.oom_kill {
            ResourceOutcome::OutOfMemory
        } else {
            ResourceOutcome::ProcessExit
        }
    }
}

/// Parses the unified cgroup path from `/proc/PID/cgroup`.
///
/// # Errors
///
/// Rejects legacy/hybrid-only input, duplicate unified entries, relative
/// paths, traversal components, and input larger than 16 KiB.
pub fn parse_unified_cgroup(input: &str) -> Result<&str, IsolationError> {
    if input.len() > 16 * 1024 {
        return Err(IsolationError::InvalidAccounting);
    }
    let mut unified = None;
    for line in input.lines() {
        let mut fields = line.splitn(3, ':');
        let hierarchy = fields.next().ok_or(IsolationError::InvalidAccounting)?;
        let controllers = fields.next().ok_or(IsolationError::InvalidAccounting)?;
        let path = fields.next().ok_or(IsolationError::InvalidAccounting)?;
        if hierarchy == "0" && controllers.is_empty() {
            if unified.is_some()
                || !path.starts_with('/')
                || path.split('/').any(|component| component == "..")
            {
                return Err(IsolationError::InvalidAccounting);
            }
            unified = Some(path);
        }
    }
    unified.ok_or(IsolationError::InvalidAccounting)
}
