#[macro_use]
mod bench_utils;

use bench_utils::bench_id;
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use vrf_ad::ring::oom::{self, Ring};
use vrf_ad::ring::{BatchItem, Proof, verify_batch};
use vrf_ad::{Input, IoPair, PublicKey, SecretKey, Suite};

type RingProof<S> = Proof<S, oom::Proof<S>>;

const RING_SIZES: [usize; 5] = [16, 64, 256, 1024, 4096];
const BATCH_RING_SIZE: usize = 1024;
const BATCH_SIZES: [usize; 9] = [1, 2, 4, 8, 16, 32, 64, 128, 256];

fn secret_key<S: Suite>(index: usize) -> SecretKey<S> {
    let mut seed = [0; 32];
    seed[..8].copy_from_slice(&(index as u64).to_le_bytes());
    SecretKey::from_seed(seed)
}

fn bench_ring_new<S: Suite>(c: &mut Criterion, keys: &[PublicKey<S>]) {
    let mut group = c.benchmark_group(bench_id::<S>("ring_new"));
    group.sample_size(10);
    for size in RING_SIZES {
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter(|| Ring::new(black_box(&keys[..size])).unwrap());
        });
    }
    group.finish();
}

fn bench_ring_prove<S: Suite>(c: &mut Criterion, keys: &[PublicKey<S>]) {
    let mut group = c.benchmark_group(bench_id::<S>("ring_prove"));
    group.sample_size(10);
    for size in RING_SIZES {
        let ring = Ring::new(&keys[..size]).unwrap();
        let sk = secret_key::<S>(size / 2);
        let io = sk.io_pair(Input::<S>::new(b"bench input data").unwrap());
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter(|| RingProof::prove(black_box(io), b"ad", &sk, &ring).unwrap());
        });
    }
    group.finish();
}

fn bench_ring_verify<S: Suite>(c: &mut Criterion, keys: &[PublicKey<S>]) {
    let mut group = c.benchmark_group(bench_id::<S>("ring_verify"));
    group.sample_size(10);
    for size in RING_SIZES {
        let ring = Ring::new(&keys[..size]).unwrap();
        let sk = secret_key::<S>(size / 2);
        let io = sk.io_pair(Input::<S>::new(b"bench input data").unwrap());
        let proof = RingProof::prove(io, b"ad", &sk, &ring).unwrap();
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter(|| {
                black_box(&proof)
                    .verify(black_box(io), b"ad", &ring)
                    .unwrap()
            });
        });
    }
    group.finish();
}

fn bench_ring_batch<S: Suite>(c: &mut Criterion, keys: &[PublicKey<S>]) {
    let ring = Ring::new(&keys[..BATCH_RING_SIZE]).unwrap();
    let proofs: Vec<(IoPair<S>, Vec<u8>, RingProof<S>)> = (0..BATCH_SIZES[BATCH_SIZES.len() - 1])
        .map(|index| {
            let sk = secret_key::<S>(index);
            let io = sk.io_pair(Input::<S>::new(format!("input-{index}").as_bytes()).unwrap());
            let ad = format!("ad-{index}").into_bytes();
            let proof = RingProof::prove(io, &ad, &sk, &ring).unwrap();
            (io, ad, proof)
        })
        .collect();
    let prepare =
        |proofs: &[(IoPair<S>, Vec<u8>, RingProof<S>)]| -> Vec<BatchItem<'_, S, oom::Proof<S>>> {
            proofs
                .iter()
                .map(|(io, ad, proof)| BatchItem::new(*io, ad, proof, &ring))
                .collect()
        };

    let mut group = c.benchmark_group(bench_id::<S>("ring_batch_prepare"));
    group.sample_size(10);
    for size in BATCH_SIZES {
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter(|| prepare(black_box(&proofs[..size])));
        });
    }
    group.finish();

    let mut group = c.benchmark_group(bench_id::<S>("ring_batch_verify"));
    group.sample_size(10);
    for size in BATCH_SIZES {
        let items = prepare(&proofs[..size]);
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter(|| verify_batch(black_box(&items)).unwrap());
        });
    }
    group.finish();
}

fn bench_ring_suite<S: Suite>(c: &mut Criterion) {
    let keys: Vec<PublicKey<S>> = (0..RING_SIZES[RING_SIZES.len() - 1])
        .map(|index| secret_key::<S>(index).public_key())
        .collect();
    bench_ring_new(c, &keys);
    bench_ring_prove(c, &keys);
    bench_ring_verify(c, &keys);
    bench_ring_batch(c, &keys);
}

fn bench_ring(c: &mut Criterion) {
    for_each_suite!(c, bench_ring_suite);
}

criterion_group!(benches, bench_ring);

criterion_main!(benches);
