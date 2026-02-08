//! Placement comparison that reports environment, latency, throughput, and scheduler movement.

#[cfg(target_os = "linux")]
use faultkeep_runtime_kernel::placement::LinuxTopologyProvider;
#[cfg(not(target_os = "linux"))]
use faultkeep_runtime_kernel::placement::PortableTopologyProvider;
use faultkeep_runtime_kernel::placement::TopologyProvider;
use faultkeep_runtime_kernel::work_stealing::{
    InjectionPriority, LocalOrder, WorkStealingConfig, WorkStealingExecutor, WorkerBinding,
    WorkerPlacement,
};
use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

const TASKS: usize = 10_000;

fn provider() -> Arc<dyn TopologyProvider> {
    #[cfg(target_os = "linux")]
    {
        Arc::new(LinuxTopologyProvider::default())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Arc::new(PortableTopologyProvider::system().unwrap())
    }
}

fn percentile(samples: &mut [Duration], percentile: usize) -> Duration {
    samples.sort_unstable();
    let index = samples.len().saturating_sub(1).saturating_mul(percentile) / 100;
    samples[index]
}

fn run(placed: bool) -> (Duration, [Duration; 3], u64, u64) {
    let provider = provider();
    let topology = provider.discover().unwrap();
    let workers = topology.allowed_cpus.len().min(4);
    let config = WorkStealingConfig {
        workers,
        maximum_backlog: TASKS,
        local_order: LocalOrder::Lifo,
        steal_batch_size: 4,
        fairness_budget: 32,
        injection_priority: InjectionPriority::LocalFirst,
    };
    let executor = if placed {
        let available: Vec<_> = topology.allowed_cpus.iter().collect();
        let bindings = available
            .iter()
            .copied()
            .cycle()
            .take(workers)
            .map(|cpu| WorkerBinding {
                node: topology.node_for_cpu(cpu).unwrap(),
                cpus: faultkeep_runtime_kernel::placement::CpuSet::new([cpu]).unwrap(),
            })
            .collect();
        let apply = Arc::clone(&provider);
        WorkStealingExecutor::new_placed(
            config,
            WorkerPlacement::new(bindings, 8, true, move |cpus| {
                apply.bind_current(cpus).map_err(|error| error.to_string())
            })
            .unwrap(),
        )
        .unwrap()
    } else {
        WorkStealingExecutor::new(config).unwrap()
    };
    let started = Instant::now();
    let mut joins = Vec::with_capacity(TASKS);
    for value in 0..TASKS {
        let submitted = Instant::now();
        joins.push((
            submitted,
            executor
                .spawn(async move { black_box(value.wrapping_mul(31)) })
                .unwrap(),
        ));
    }
    let mut latencies = Vec::with_capacity(TASKS);
    for (submitted, join) in joins {
        black_box(join.join().unwrap());
        latencies.push(submitted.elapsed());
    }
    let elapsed = started.elapsed();
    let metrics = executor.metrics();
    executor.shutdown().unwrap();
    let p50 = percentile(&mut latencies, 50);
    let p95 = percentile(&mut latencies, 95);
    let p99 = percentile(&mut latencies, 99);
    (
        elapsed,
        [p50, p95, p99],
        metrics.migrations,
        metrics.cross_node_steals,
    )
}

fn main() {
    let portable = run(false);
    let placed = run(true);
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_else(|_| "unavailable".into());
    println!(
        "os={} arch={} kernel={} tasks={TASKS}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        kernel.trim()
    );
    println!(
        "portable elapsed={:?} p50={:?} p95={:?} p99={:?} migrations={} cross_node_steals={}",
        portable.0, portable.1[0], portable.1[1], portable.1[2], portable.2, portable.3
    );
    println!(
        "placed elapsed={:?} p50={:?} p95={:?} p99={:?} migrations={} cross_node_steals={}",
        placed.0, placed.1[0], placed.1[1], placed.1[2], placed.2, placed.3
    );
}
