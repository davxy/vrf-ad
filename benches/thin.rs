#[macro_use]
mod bench_utils;

use bench_utils::bench_id;
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use vrf_ad::thin::{BatchItem, Proof, verify_batch};
use vrf_ad::{Input, IoPair, SecretKey, Suite};

fn bench_thin_prove<S: Suite>(c: &mut Criterion) {
    let sk = SecretKey::<S>::from_seed([0; 32]);
    let io = sk.io_pair(Input::<S>::new(b"bench input data").unwrap());
    c.bench_function(&bench_id::<S>("thin_prove"), |b| {
        b.iter(|| Proof::prove(black_box(io), b"ad", &sk));
    });
}

fn bench_thin_verify<S: Suite>(c: &mut Criterion) {
    let sk = SecretKey::<S>::from_seed([0; 32]);
    let pk = sk.public_key();
    let io = sk.io_pair(Input::<S>::new(b"bench input data").unwrap());
    let proof = Proof::prove(io, b"ad", &sk);
    c.bench_function(&bench_id::<S>("thin_verify"), |b| {
        b.iter(|| black_box(&proof).verify(black_box(io), b"ad", &pk).unwrap());
    });
}

const BATCH_SIZES: [usize; 9] = [1, 2, 4, 8, 16, 32, 64, 128, 256];

fn bench_thin_batch<S: Suite>(c: &mut Criterion) {
    let sk = SecretKey::<S>::from_seed([0; 32]);
    let pk = sk.public_key();
    let proofs: Vec<(IoPair<S>, Vec<u8>, Proof<S>)> = (0..BATCH_SIZES[BATCH_SIZES.len() - 1])
        .map(|index| {
            let io = sk.io_pair(Input::<S>::new(format!("input-{index}").as_bytes()).unwrap());
            let ad = format!("ad-{index}").into_bytes();
            let proof = Proof::prove(io, &ad, &sk);
            (io, ad, proof)
        })
        .collect();
    let prepare = |proofs: &[(IoPair<S>, Vec<u8>, Proof<S>)]| -> Vec<BatchItem<S>> {
        proofs
            .iter()
            .map(|(io, ad, proof)| BatchItem::new(*io, ad, proof, &pk))
            .collect()
    };

    let mut group = c.benchmark_group(bench_id::<S>("thin_batch_prepare"));
    group.sample_size(10);
    for size in BATCH_SIZES {
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter(|| prepare(black_box(&proofs[..size])));
        });
    }
    group.finish();

    let mut group = c.benchmark_group(bench_id::<S>("thin_batch_verify"));
    group.sample_size(10);
    for size in BATCH_SIZES {
        let items = prepare(&proofs[..size]);
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter(|| verify_batch(black_box(&items)).unwrap());
        });
    }
    group.finish();
}

fn bench_thin_suite<S: Suite>(c: &mut Criterion) {
    bench_thin_prove::<S>(c);
    bench_thin_verify::<S>(c);
    bench_thin_batch::<S>(c);
}

fn bench_thin(c: &mut Criterion) {
    for_each_suite!(c, bench_thin_suite);
}

criterion_group!(benches, bench_thin);

criterion_main!(benches);
