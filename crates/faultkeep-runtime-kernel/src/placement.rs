//! CPU topology discovery, affinity enforcement, and placement planning.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

/// Logical processor identity reported by the operating system.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CpuId(u32);

impl CpuId {
    /// Creates a logical processor identity.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Returns the operating-system CPU number.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// NUMA node identity from explicit topology data.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NumaNodeId(u32);

impl NumaNodeId {
    /// Creates a node identity.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Returns the operating-system node number.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Sorted, duplicate-free logical processor set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CpuSet(BTreeSet<CpuId>);

impl CpuSet {
    /// Builds a non-empty processor set.
    pub fn new(cpus: impl IntoIterator<Item = CpuId>) -> Result<Self, PlacementError> {
        let cpus: BTreeSet<_> = cpus.into_iter().collect();
        if cpus.is_empty() {
            Err(PlacementError::EmptyCpuSet)
        } else {
            Ok(Self(cpus))
        }
    }

    /// Returns processors in stable numeric order.
    pub fn iter(&self) -> impl Iterator<Item = CpuId> + '_ {
        self.0.iter().copied()
    }

    /// Tests processor membership.
    pub fn contains(&self, cpu: CpuId) -> bool {
        self.0.contains(&cpu)
    }

    /// Returns the processor count.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Reports whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn intersection(&self, other: &Self) -> Option<Self> {
        Self::new(self.0.intersection(&other.0).copied()).ok()
    }
}

/// One NUMA node with CPU membership and relative distances.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NumaNode {
    /// Node identity.
    pub id: NumaNodeId,
    /// Process-allowed CPUs in this node.
    pub cpus: CpuSet,
    /// Distance indexed by peer node identity.
    pub distances: BTreeMap<NumaNodeId, u32>,
}

/// Process-visible machine topology after affinity and cgroup restrictions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineTopology {
    /// CPUs available to this process.
    pub allowed_cpus: CpuSet,
    /// Explicit node membership. Node count is never inferred from core count.
    pub nodes: Vec<NumaNode>,
}

impl MachineTopology {
    /// Validates complete and unique node membership.
    pub fn validate(self) -> Result<Self, PlacementError> {
        if self.nodes.is_empty() {
            return Err(PlacementError::NoNumaNodes);
        }
        let mut seen = BTreeSet::new();
        for node in &self.nodes {
            for cpu in node.cpus.iter() {
                if !self.allowed_cpus.contains(cpu) {
                    return Err(PlacementError::CpuOutsideAllowedSet(cpu));
                }
                if !seen.insert(cpu) {
                    return Err(PlacementError::CpuInMultipleNodes(cpu));
                }
            }
        }
        if seen.len() != self.allowed_cpus.len() {
            return Err(PlacementError::CpuMissingNode);
        }
        Ok(self)
    }

    /// Finds the explicit node containing a CPU.
    pub fn node_for_cpu(&self, cpu: CpuId) -> Option<NumaNodeId> {
        self.nodes
            .iter()
            .find(|node| node.cpus.contains(cpu))
            .map(|node| node.id)
    }
}

/// Platform boundary for discovery and current-thread affinity.
pub trait TopologyProvider: Send + Sync + 'static {
    /// Discovers process-visible topology.
    fn discover(&self) -> Result<MachineTopology, PlacementError>;
    /// Applies a processor set to the calling thread.
    fn bind_current(&self, cpus: &CpuSet) -> Result<(), PlacementError>;
}

/// Deterministic single-node provider with no-op affinity application.
#[derive(Clone, Debug)]
pub struct PortableTopologyProvider {
    topology: MachineTopology,
}

impl PortableTopologyProvider {
    /// Creates CPUs `0..count` in one node.
    pub fn new(count: usize) -> Result<Self, PlacementError> {
        if count == 0 || u32::try_from(count).is_err() {
            return Err(PlacementError::InvalidCpuCount);
        }
        let cpus = CpuSet::new(
            (0..count).map(|cpu| CpuId::new(u32::try_from(cpu).expect("count is validated above"))),
        )?;
        Ok(Self {
            topology: MachineTopology {
                allowed_cpus: cpus.clone(),
                nodes: vec![NumaNode {
                    id: NumaNodeId::new(0),
                    cpus,
                    distances: BTreeMap::from([(NumaNodeId::new(0), 10)]),
                }],
            },
        })
    }

    /// Sizes the portable provider from available parallelism.
    pub fn system() -> Result<Self, PlacementError> {
        Self::new(
            std::thread::available_parallelism()
                .map_err(PlacementError::Io)?
                .get(),
        )
    }
}

impl TopologyProvider for PortableTopologyProvider {
    fn discover(&self) -> Result<MachineTopology, PlacementError> {
        Ok(self.topology.clone())
    }

    fn bind_current(&self, cpus: &CpuSet) -> Result<(), PlacementError> {
        if cpus.intersection(&self.topology.allowed_cpus).as_ref() == Some(cpus) {
            Ok(())
        } else {
            Err(PlacementError::CpuSetNotAllowed)
        }
    }
}

/// Linux provider backed by `sched_getaffinity` and sysfs node data.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub struct LinuxTopologyProvider {
    node_root: PathBuf,
}

#[cfg(target_os = "linux")]
impl Default for LinuxTopologyProvider {
    fn default() -> Self {
        Self {
            node_root: PathBuf::from("/sys/devices/system/node"),
        }
    }
}

#[cfg(target_os = "linux")]
impl LinuxTopologyProvider {
    /// Overrides the sysfs root for deterministic discovery tests.
    pub fn with_node_root(path: impl Into<PathBuf>) -> Self {
        Self {
            node_root: path.into(),
        }
    }
}

#[cfg(target_os = "linux")]
impl TopologyProvider for LinuxTopologyProvider {
    fn discover(&self) -> Result<MachineTopology, PlacementError> {
        let native = rustix::thread::sched_getaffinity(None).map_err(rustix_error)?;
        let allowed = CpuSet::new(
            (0..rustix::thread::CpuSet::MAX_CPU)
                .filter(|cpu| native.is_set(*cpu))
                .map(|cpu| CpuId::new(u32::try_from(cpu).expect("CPU_SETSIZE fits in u32"))),
        )?;
        discover_linux_nodes(&self.node_root, allowed)?.validate()
    }

    fn bind_current(&self, cpus: &CpuSet) -> Result<(), PlacementError> {
        let mut native = rustix::thread::CpuSet::new();
        for cpu in cpus.iter() {
            let cpu = usize::try_from(cpu.get()).map_err(|_| PlacementError::CpuOutOfRange)?;
            if cpu >= rustix::thread::CpuSet::MAX_CPU {
                return Err(PlacementError::CpuOutOfRange);
            }
            native.set(cpu);
        }
        rustix::thread::sched_setaffinity(None, &native).map_err(rustix_error)
    }
}

#[cfg(target_os = "linux")]
fn discover_linux_nodes(root: &Path, allowed: CpuSet) -> Result<MachineTopology, PlacementError> {
    let mut nodes = Vec::new();
    for entry in std::fs::read_dir(root).map_err(PlacementError::Io)? {
        let entry = entry.map_err(PlacementError::Io)?;
        let name = entry.file_name();
        let Some(raw_id) = name.to_str().and_then(|name| name.strip_prefix("node")) else {
            continue;
        };
        let Ok(raw_id) = raw_id.parse::<u32>() else {
            continue;
        };
        let node_cpus = parse_cpu_list(
            &std::fs::read_to_string(entry.path().join("cpulist")).map_err(PlacementError::Io)?,
        )?;
        let Some(cpus) = node_cpus.intersection(&allowed) else {
            continue;
        };
        let distances = std::fs::read_to_string(entry.path().join("distance"))
            .map_err(PlacementError::Io)?
            .split_whitespace()
            .enumerate()
            .map(|(index, value)| {
                Ok((
                    NumaNodeId::new(
                        u32::try_from(index).map_err(|_| PlacementError::InvalidDistance)?,
                    ),
                    value.parse().map_err(|_| PlacementError::InvalidDistance)?,
                ))
            })
            .collect::<Result<_, PlacementError>>()?;
        nodes.push(NumaNode {
            id: NumaNodeId::new(raw_id),
            cpus,
            distances,
        });
    }
    if nodes.is_empty() {
        nodes.push(NumaNode {
            id: NumaNodeId::new(0),
            cpus: allowed.clone(),
            distances: BTreeMap::from([(NumaNodeId::new(0), 10)]),
        });
    }
    nodes.sort_by_key(|node| node.id);
    Ok(MachineTopology {
        allowed_cpus: allowed,
        nodes,
    })
}

/// Parses Linux CPU-list syntax such as `0-3,8,10-11`.
pub fn parse_cpu_list(input: &str) -> Result<CpuSet, PlacementError> {
    let mut cpus = BTreeSet::new();
    for part in input.trim().split(',').filter(|part| !part.is_empty()) {
        if let Some((start, end)) = part.split_once('-') {
            let start: u32 = start.parse().map_err(|_| PlacementError::InvalidCpuList)?;
            let end: u32 = end.parse().map_err(|_| PlacementError::InvalidCpuList)?;
            if start > end {
                return Err(PlacementError::InvalidCpuList);
            }
            cpus.extend((start..=end).map(CpuId::new));
        } else {
            cpus.insert(CpuId::new(
                part.parse().map_err(|_| PlacementError::InvalidCpuList)?,
            ));
        }
    }
    CpuSet::new(cpus)
}

/// Workload placement contract.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlacementPolicy {
    /// Permit any process-visible CPU.
    Any,
    /// Prefer a node and permit observable fallback.
    PreferNode(NumaNodeId),
    /// Require a node or fail readiness.
    RequireNode(NumaNodeId),
    /// Prefer the submitting worker's node.
    PreferLocal,
    /// Require an explicit CPU subset.
    CpuSet(CpuSet),
}

/// Distinguishes workload workers from runtime-critical threads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThreadRole {
    /// Workload execution may follow placement requests.
    Workload,
    /// Runtime-critical threads retain portable placement.
    Critical,
}

/// Validated placement and observable fallback.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementDecision {
    /// Selected processors.
    pub cpus: CpuSet,
    /// Selected node when known.
    pub node: Option<NumaNodeId>,
    /// Reason a preference fell back to portable placement.
    pub fallback_reason: Option<String>,
}

/// Resolves a placement request against process-visible topology.
pub fn resolve_placement(
    topology: &MachineTopology,
    policy: &PlacementPolicy,
    local_node: Option<NumaNodeId>,
    role: ThreadRole,
) -> Result<PlacementDecision, PlacementError> {
    if role == ThreadRole::Critical && !matches!(policy, PlacementPolicy::Any) {
        return Err(PlacementError::CriticalThreadPlacement);
    }
    let any = || PlacementDecision {
        cpus: topology.allowed_cpus.clone(),
        node: None,
        fallback_reason: None,
    };
    match policy {
        PlacementPolicy::Any => Ok(any()),
        PlacementPolicy::CpuSet(cpus) => Ok(PlacementDecision {
            cpus: cpus
                .intersection(&topology.allowed_cpus)
                .filter(|intersection| intersection == cpus)
                .ok_or(PlacementError::CpuSetNotAllowed)?,
            node: cpus
                .iter()
                .next()
                .and_then(|cpu| topology.node_for_cpu(cpu)),
            fallback_reason: None,
        }),
        PlacementPolicy::RequireNode(node) => {
            node_decision(topology, *node).ok_or(PlacementError::NodeUnavailable(*node))
        }
        PlacementPolicy::PreferNode(node) => Ok(node_decision(topology, *node).unwrap_or_else(
            || PlacementDecision {
                fallback_reason: Some(format!("NUMA node {} is unavailable", node.get())),
                ..any()
            },
        )),
        PlacementPolicy::PreferLocal => match local_node {
            Some(node) => {
                resolve_placement(topology, &PlacementPolicy::PreferNode(node), None, role)
            }
            None => Ok(PlacementDecision {
                fallback_reason: Some("submitting worker has no known NUMA node".into()),
                ..any()
            }),
        },
    }
}

fn node_decision(topology: &MachineTopology, node: NumaNodeId) -> Option<PlacementDecision> {
    topology
        .nodes
        .iter()
        .find(|candidate| candidate.id == node)
        .map(|candidate| PlacementDecision {
            cpus: candidate.cpus.clone(),
            node: Some(node),
            fallback_reason: None,
        })
}

/// Produces local-node victims before remote victims after a fairness threshold.
pub fn steal_order(
    worker: usize,
    worker_nodes: &[NumaNodeId],
    failed_local_attempts: usize,
    cross_node_after: usize,
) -> Result<Vec<usize>, PlacementError> {
    let Some(local_node) = worker_nodes.get(worker) else {
        return Err(PlacementError::UnknownWorker);
    };
    let mut order: Vec<_> = worker_nodes
        .iter()
        .enumerate()
        .filter(|(index, node)| *index != worker && *node == local_node)
        .map(|(index, _)| index)
        .collect();
    if failed_local_attempts >= cross_node_after {
        order.extend(
            worker_nodes
                .iter()
                .enumerate()
                .filter(|(_, node)| *node != local_node)
                .map(|(index, _)| index),
        );
    }
    Ok(order)
}

/// Allocates and initializes every element on the calling thread.
///
/// This is first-touch guidance only. Rust allocators and the kernel may move,
/// share, or remap pages; physical NUMA residency is not guaranteed.
pub fn first_touch_vec<T>(length: usize, mut initialize: impl FnMut(usize) -> T) -> Vec<T> {
    let mut values = Vec::with_capacity(length);
    values.extend((0..length).map(&mut initialize));
    values
}

/// Node inventory used to reject incompatible service placement requests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopologyInventory {
    /// NUMA nodes exposed by the service host.
    pub nodes: BTreeSet<NumaNodeId>,
    /// CPUs exposed by the service host.
    pub cpus: CpuSet,
}

impl TopologyInventory {
    /// Checks whether a strict placement request can run on this host.
    pub fn supports(&self, policy: &PlacementPolicy) -> bool {
        match policy {
            PlacementPolicy::RequireNode(node) => self.nodes.contains(node),
            PlacementPolicy::CpuSet(cpus) => cpus.iter().all(|cpu| self.cpus.contains(cpu)),
            _ => true,
        }
    }
}

/// Topology discovery or placement failure.
#[derive(Debug)]
pub enum PlacementError {
    /// A CPU set must not be empty.
    EmptyCpuSet,
    /// Portable CPU count is invalid.
    InvalidCpuCount,
    /// CPU-list syntax is invalid.
    InvalidCpuList,
    /// NUMA distance data is invalid.
    InvalidDistance,
    /// No NUMA node was discovered.
    NoNumaNodes,
    /// A node includes a disallowed CPU.
    CpuOutsideAllowedSet(CpuId),
    /// A CPU appears in multiple nodes.
    CpuInMultipleNodes(CpuId),
    /// An allowed CPU lacks node membership.
    CpuMissingNode,
    /// CPU is outside the platform affinity representation.
    CpuOutOfRange,
    /// Requested CPU set is not allowed.
    CpuSetNotAllowed,
    /// Required node is unavailable.
    NodeUnavailable(NumaNodeId),
    /// Workload policy attempted to pin a critical thread.
    CriticalThreadPlacement,
    /// Worker index is outside the placement plan.
    UnknownWorker,
    /// Operating-system discovery or affinity failed.
    Io(io::Error),
}

impl fmt::Display for PlacementError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for PlacementError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(target_os = "linux")]
fn rustix_error(error: rustix::io::Errno) -> PlacementError {
    PlacementError::Io(io::Error::from_raw_os_error(error.raw_os_error()))
}
