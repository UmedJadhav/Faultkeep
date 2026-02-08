//! Criterion scheduler throughput comparison for controlled hardware.

#![allow(missing_docs)]

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use faultkeep_runtime_kernel::multi_executor::{MultiExecutor, MultiExecutorConfig};
use faultkeep_runtime_kernel::work_stealing::{
    InjectionPriority, LocalOrder, WorkStealingConfig, WorkStealingExecutor,
};
use std::hint::black_box;

const TASKS: usize = 10_000;

fn shared_queue() {
    let executor = MultiExecutor::new(MultiExecutorConfig {
        workers: 4,
        max_tasks: TASKS,
        ready_capacity: TASKS,
    })
    .expect("valid benchmark configuration");
    let joins: Vec<_> = (0..TASKS)
        .map(|value| {
            executor
                .spawn(async move { black_box(value + 1) })
                .expect("bounded benchmark submission")
        })
        .collect();
    for join in joins {
        black_box(join.join().expect("benchmark task completes"));
    }
    executor.shutdown().expect("benchmark shutdown");
}

fn work_stealing() {
    let executor = WorkStealingExecutor::new(WorkStealingConfig {
        workers: 4,
        maximum_backlog: TASKS,
        local_order: LocalOrder::Lifo,
        steal_batch_size: 4,
        fairness_budget: 32,
        injection_priority: InjectionPriority::LocalFirst,
    })
    .expect("valid benchmark configuration");
    let joins: Vec<_> = (0..TASKS)
        .map(|value| {
            executor
                .spawn(async move { black_box(value + 1) })
                .expect("bounded benchmark submission")
        })
        .collect();
    for join in joins {
        black_box(join.join().expect("benchmark task completes"));
    }
    executor.shutdown().expect("benchmark shutdown");
}

fn scheduler_throughput(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("scheduler-throughput");
    group.throughput(Throughput::Elements(TASKS as u64));
    group.bench_function(BenchmarkId::new("shared-queue", TASKS), |bencher| {
        bencher.iter(shared_queue);
    });
    group.bench_function(BenchmarkId::new("work-stealing", TASKS), |bencher| {
        bencher.iter(work_stealing);
    });
    group.finish();
}

criterion_group!(benches, scheduler_throughput);
criterion_main!(benches);
