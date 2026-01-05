//! Topology discovery and placement policy checks before worker-pool binding.

use faultkeep_runtime_kernel::placement::{
    CpuId, CpuSet, MachineTopology, NumaNode, NumaNodeId, PlacementError, PlacementPolicy,
    PortableTopologyProvider, ThreadRole, TopologyInventory, TopologyProvider, first_touch_vec,
    parse_cpu_list, resolve_placement, steal_order,
};
use std::collections::{BTreeMap, BTreeSet};

fn cpus(values: &[u32]) -> CpuSet {
    CpuSet::new(values.iter().copied().map(CpuId::new)).unwrap()
}

fn topology() -> MachineTopology {
    MachineTopology {
        allowed_cpus: cpus(&[0, 1, 4, 5]),
        nodes: vec![
            NumaNode {
                id: NumaNodeId::new(0),
                cpus: cpus(&[0, 1]),
                distances: BTreeMap::from([(NumaNodeId::new(0), 10), (NumaNodeId::new(1), 20)]),
            },
            NumaNode {
                id: NumaNodeId::new(1),
                cpus: cpus(&[4, 5]),
                distances: BTreeMap::from([(NumaNodeId::new(0), 20), (NumaNodeId::new(1), 10)]),
            },
        ],
    }
    .validate()
    .unwrap()
}

#[test]
fn linux_cpu_list_parser_handles_ranges_and_rejects_reverse_ranges() {
    assert_eq!(
        parse_cpu_list("0-2,5,8-9\n").unwrap(),
        cpus(&[0, 1, 2, 5, 8, 9])
    );
    assert!(matches!(
        parse_cpu_list("4-2"),
        Err(PlacementError::InvalidCpuList)
    ));
}

#[test]
fn portable_provider_is_deterministic_and_validates_bindings() {
    let provider = PortableTopologyProvider::new(2).unwrap();
    assert_eq!(provider.discover().unwrap().allowed_cpus, cpus(&[0, 1]));
    provider.bind_current(&cpus(&[1])).unwrap();
    assert!(provider.bind_current(&cpus(&[2])).is_err());
}

#[test]
fn strict_and_fallback_policies_are_explicit() {
    let topology = topology();
    let required = resolve_placement(
        &topology,
        &PlacementPolicy::RequireNode(NumaNodeId::new(1)),
        None,
        ThreadRole::Workload,
    )
    .unwrap();
    assert_eq!(required.cpus, cpus(&[4, 5]));
    assert!(matches!(
        resolve_placement(
            &topology,
            &PlacementPolicy::RequireNode(NumaNodeId::new(7)),
            None,
            ThreadRole::Workload,
        ),
        Err(PlacementError::NodeUnavailable(_))
    ));
    let preferred = resolve_placement(
        &topology,
        &PlacementPolicy::PreferNode(NumaNodeId::new(7)),
        None,
        ThreadRole::Workload,
    )
    .unwrap();
    assert_eq!(preferred.cpus, topology.allowed_cpus);
    assert!(preferred.fallback_reason.is_some());
    assert!(matches!(
        resolve_placement(
            &topology,
            &PlacementPolicy::CpuSet(cpus(&[0, 7])),
            None,
            ThreadRole::Workload,
        ),
        Err(PlacementError::CpuSetNotAllowed)
    ));
}

#[test]
fn workload_policy_cannot_pin_runtime_critical_threads() {
    assert!(matches!(
        resolve_placement(
            &topology(),
            &PlacementPolicy::PreferLocal,
            Some(NumaNodeId::new(0)),
            ThreadRole::Critical,
        ),
        Err(PlacementError::CriticalThreadPlacement)
    ));
}

#[test]
fn victim_order_crosses_nodes_only_after_the_threshold() {
    let nodes = [
        NumaNodeId::new(0),
        NumaNodeId::new(0),
        NumaNodeId::new(1),
        NumaNodeId::new(1),
    ];
    assert_eq!(steal_order(0, &nodes, 1, 2).unwrap(), [1]);
    assert_eq!(steal_order(0, &nodes, 2, 2).unwrap(), [1, 2, 3]);
}

#[test]
fn service_inventory_rejects_incompatible_strict_requests() {
    let inventory = TopologyInventory {
        nodes: BTreeSet::from([NumaNodeId::new(0)]),
        cpus: cpus(&[0, 1]),
    };
    assert!(inventory.supports(&PlacementPolicy::RequireNode(NumaNodeId::new(0))));
    assert!(!inventory.supports(&PlacementPolicy::RequireNode(NumaNodeId::new(1))));
    assert!(!inventory.supports(&PlacementPolicy::CpuSet(cpus(&[1, 2]))));
}

#[test]
fn first_touch_initializes_each_slot_on_the_calling_thread() {
    assert_eq!(first_touch_vec(4, |index| index * 2), [0, 2, 4, 6]);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_provider_applies_and_observes_current_thread_affinity() {
    let provider = faultkeep_runtime_kernel::placement::LinuxTopologyProvider::default();
    let topology = provider.discover().unwrap();
    let original = topology.allowed_cpus.clone();
    let selected = CpuSet::new(original.iter().take(1)).unwrap();
    provider.bind_current(&selected).unwrap();
    let observed = rustix::thread::sched_getaffinity(None).unwrap();
    assert!(
        selected
            .iter()
            .all(|cpu| observed.is_set(usize::try_from(cpu.get()).unwrap()))
    );
    provider.bind_current(&original).unwrap();
}
