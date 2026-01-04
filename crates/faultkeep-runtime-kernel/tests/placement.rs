//! Frozen parser and portable topology checks before placement planning.

use faultkeep_runtime_kernel::placement::{
    CpuId, CpuSet, PlacementError, PortableTopologyProvider, TopologyProvider, parse_cpu_list,
};

fn cpus(values: &[u32]) -> CpuSet {
    CpuSet::new(values.iter().copied().map(CpuId::new)).unwrap()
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
