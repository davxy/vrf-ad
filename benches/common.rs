#[macro_use]
mod bench_utils;

use bench_utils::bench_id;
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use vrf_ad::{Input, SecretKey, Suite};

fn bench_vrf_output<S: Suite>(c: &mut Criterion) {
    let sk = SecretKey::<S>::from_seed([0; 32]);
    let input = Input::<S>::new(b"bench input data").unwrap();
    c.bench_function(&bench_id::<S>("vrf_output"), |b| {
        b.iter(|| sk.output(black_box(input)));
    });
}

fn bench_hash_to_group<S: Suite>(c: &mut Criterion) {
    c.bench_function(&bench_id::<S>("hash_to_group"), |b| {
        b.iter(|| Input::<S>::new(black_box(b"bench input data")).unwrap());
    });
}

fn bench_output_hash<S: Suite>(c: &mut Criterion) {
    let sk = SecretKey::<S>::from_seed([0; 32]);
    let output = sk.output(Input::<S>::new(b"bench input data").unwrap());
    c.bench_function(&bench_id::<S>("output_hash"), |b| {
        b.iter(|| black_box(output).hash::<32>());
    });
}

fn bench_common_suite<S: Suite>(c: &mut Criterion) {
    bench_vrf_output::<S>(c);
    bench_hash_to_group::<S>(c);
    bench_output_hash::<S>(c);
}

fn bench_common(c: &mut Criterion) {
    for_each_suite!(c, bench_common_suite);
}

criterion_group!(benches, bench_common);

criterion_main!(benches);
