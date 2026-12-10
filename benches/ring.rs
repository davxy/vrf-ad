#[macro_use]
mod bench_utils;

use bench_utils::bench_id;
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use vrf_ad::oom::{self, Ring};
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

/// The rings of the `ring_*` benches, and of the `ring_tables_*` benches.
type NewRing<S> = fn(&[PublicKey<S>]) -> Ring<S>;

fn without_tables<S: Suite>(keys: &[PublicKey<S>]) -> Ring<S> {
    Ring::new(keys).unwrap()
}

fn with_tables<S: Suite>(keys: &[PublicKey<S>]) -> Ring<S> {
    Ring::new(keys).unwrap().with_tables()
}

fn bench_ring_new<S: Suite>(
    c: &mut Criterion,
    keys: &[PublicKey<S>],
    prefix: &str,
    new_ring: NewRing<S>,
) {
    let mut group = c.benchmark_group(bench_id::<S>(&format!("{prefix}_new")));
    group.sample_size(10);
    for size in RING_SIZES {
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter(|| new_ring(black_box(&keys[..size])));
        });
    }
    group.finish();
}

fn bench_ring_prove<S: Suite>(
    c: &mut Criterion,
    keys: &[PublicKey<S>],
    prefix: &str,
    new_ring: NewRing<S>,
) {
    let mut group = c.benchmark_group(bench_id::<S>(&format!("{prefix}_prove")));
    group.sample_size(10);
    for size in RING_SIZES {
        let ring = new_ring(&keys[..size]);
        let sk = secret_key::<S>(size / 2);
        let io = sk.io_pair(Input::<S>::new(b"bench input data").unwrap());
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter(|| RingProof::prove(black_box(io), b"ad", &sk, &ring).unwrap());
        });
    }
    group.finish();
}

fn bench_ring_verify<S: Suite>(
    c: &mut Criterion,
    keys: &[PublicKey<S>],
    prefix: &str,
    new_ring: NewRing<S>,
) {
    let mut group = c.benchmark_group(bench_id::<S>(&format!("{prefix}_verify")));
    group.sample_size(10);
    for size in RING_SIZES {
        let ring = new_ring(&keys[..size]);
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

type BatchProof<S> = (IoPair<S>, Vec<u8>, RingProof<S>);

fn batch_proofs<S: Suite>(ring: &Ring<S>) -> Vec<BatchProof<S>> {
    (0..BATCH_SIZES[BATCH_SIZES.len() - 1])
        .map(|index| {
            let sk = secret_key::<S>(index);
            let io = sk.io_pair(Input::<S>::new(format!("input-{index}").as_bytes()).unwrap());
            let ad = format!("ad-{index}").into_bytes();
            let proof = RingProof::prove(io, &ad, &sk, ring).unwrap();
            (io, ad, proof)
        })
        .collect()
}

fn prepare<'a, S: Suite>(
    proofs: &'a [BatchProof<S>],
    ring: &'a Ring<S>,
) -> Vec<BatchItem<'a, S, oom::Proof<S>>> {
    proofs
        .iter()
        .map(|(io, ad, proof)| BatchItem::new(*io, ad, proof, ring))
        .collect()
}

fn bench_ring_batch_prepare<S: Suite>(c: &mut Criterion, proofs: &[BatchProof<S>], ring: &Ring<S>) {
    let mut group = c.benchmark_group(bench_id::<S>("ring_batch_prepare"));
    group.sample_size(10);
    for size in BATCH_SIZES {
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter(|| prepare(black_box(&proofs[..size]), ring));
        });
    }
    group.finish();
}

fn bench_ring_batch_verify<S: Suite>(
    c: &mut Criterion,
    proofs: &[BatchProof<S>],
    ring: &Ring<S>,
    prefix: &str,
) {
    let mut group = c.benchmark_group(bench_id::<S>(&format!("{prefix}_batch_verify")));
    group.sample_size(10);
    for size in BATCH_SIZES {
        let items = prepare(&proofs[..size], ring);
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
    bench_ring_new(c, &keys, "ring", without_tables);
    bench_ring_prove(c, &keys, "ring", without_tables);
    bench_ring_verify(c, &keys, "ring", without_tables);
    let ring = without_tables(&keys[..BATCH_RING_SIZE]);
    let proofs = batch_proofs(&ring);
    bench_ring_batch_prepare(c, &proofs, &ring);
    bench_ring_batch_verify(c, &proofs, &ring, "ring");

    bench_ring_new(c, &keys, "ring_tables", with_tables);
    bench_ring_prove(c, &keys, "ring_tables", with_tables);
    bench_ring_verify(c, &keys, "ring_tables", with_tables);
    bench_ring_batch_verify(c, &proofs, &ring.with_tables(), "ring_tables");
}

fn bench_ring(c: &mut Criterion) {
    for_each_suite!(c, bench_ring_suite);
}

criterion_group!(benches, bench_ring);

criterion_main!(benches);
