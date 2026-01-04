//! CPU topology discovery, affinity enforcement, and placement planning.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;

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
