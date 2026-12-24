use std::hint::black_box;
use std::time::Duration;

use bench_transaction::batch_benchmarks::BatchBenchmark;
use criterion::{BatchSize, Criterion, SamplingMode, criterion_group, criterion_main};
use miden_tx_batch::BatchExecutor;

/// Measures how long the batch kernel takes to execute over each benchmarked batch. Building the
/// batch is excluded from the measured duration.
fn batch_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("Execute batch");
    group
        .sampling_mode(SamplingMode::Flat)
        .sample_size(10)
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(10));

    for &bench in BatchBenchmark::all() {
        let batch = bench.build().expect("failed to build batch");
        group.bench_function(bench.id(), |b| {
            b.iter_batched(
                || batch.clone(),
                |batch| black_box(BatchExecutor::new().execute(batch).expect("execution failed")),
                BatchSize::LargeInput,
            )
        });
    }
    group.finish();
}

criterion_group!(benches, batch_benchmarks);
criterion_main!(benches);
