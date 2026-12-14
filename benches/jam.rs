//! Ring VRF and Thin VRF for three ring options: the SNARK membership proof
//! on Bandersnatch, and the one-out-of-many (OOM) membership proof on
//! Bandersnatch and on Decaf448. `JAM-COMPARISON.md` has the results.

#[macro_use]
mod bench_utils;

use bench_utils::bench_id;
use criterion::measurement::WallTime;
use criterion::{BenchmarkGroup, BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use vrf_ad::ring::{BatchItem, MembershipProof, Proof, verify_batch};
use vrf_ad::{Input, PublicKey, SecretKey, Suite, oom, thin};
use vrf_ad_bandersnatch::BandersnatchSha512Ell2;
use vrf_ad_bandersnatch::snark::{self, Setup};

const RING_SIZES: [usize; 4] = [16, 64, 256, 1024];
const BATCH_SIZE: usize = 16;

fn secret_key<S: Suite>(index: usize) -> SecretKey<S> {
    let mut seed = [0; 32];
    seed[..8].copy_from_slice(&(index as u64).to_le_bytes());
    SecretKey::from_seed(seed)
}

fn ring_keys<S: Suite>() -> Vec<PublicKey<S>> {
    (0..RING_SIZES[RING_SIZES.len() - 1])
        .map(|index| secret_key::<S>(index).public_key())
        .collect()
}

fn benchmark_group<'a, S: Suite>(
    c: &'a mut Criterion,
    scheme: &str,
    operation: &str,
) -> BenchmarkGroup<'a, WallTime> {
    let mut group = c.benchmark_group(bench_id::<S>(&format!("{scheme}_{operation}")));
    group.sample_size(10);
    group
}

/// The prover and the verifier of the ring of the first `size` keys.
struct RingData<S: Suite, M: MembershipProof<S>> {
    size: usize,
    prover: M::Prover,
    verifier: M::Verifier,
}

/// Ring VRF prove, verify, and verify of a batch of `BATCH_SIZE` proofs with
/// their `BatchItem::new`. Each proof has one I/O pair.
fn bench_ring_vrf<S: Suite, M: MembershipProof<S>>(
    c: &mut Criterion,
    scheme: &str,
    rings: &[RingData<S, M>],
) {
    let key_and_pair = |ring: &RingData<S, M>| {
        let secret = secret_key::<S>(ring.size / 2);
        let io = secret.io_pair(Input::new(b"bench input data").unwrap());
        (secret, io)
    };

    let mut group = benchmark_group::<S>(c, scheme, "prove");
    for ring in rings {
        let (secret, io) = key_and_pair(ring);
        let proof = Proof::<S, M>::prove(io, b"ad", &secret, &ring.prover).unwrap();
        println!(
            "{}/{}: {} bytes",
            bench_id::<S>(&format!("{scheme}_proof_size")),
            ring.size,
            proof.encoded_len()
        );
        group.bench_function(BenchmarkId::from_parameter(ring.size), |b| {
            b.iter(|| Proof::<S, M>::prove(black_box(io), b"ad", &secret, &ring.prover).unwrap());
        });
    }
    group.finish();

    let mut group = benchmark_group::<S>(c, scheme, "verify");
    for ring in rings {
        let (secret, io) = key_and_pair(ring);
        let proof = Proof::<S, M>::prove(io, b"ad", &secret, &ring.prover).unwrap();
        group.bench_function(BenchmarkId::from_parameter(ring.size), |b| {
            b.iter(|| {
                black_box(&proof)
                    .verify(black_box(io), b"ad", &ring.verifier)
                    .unwrap()
            });
        });
    }
    group.finish();

    let mut group = benchmark_group::<S>(c, scheme, &format!("batch{BATCH_SIZE}_verify"));
    for ring in rings {
        let proofs: Vec<_> = (0..BATCH_SIZE)
            .map(|index| {
                let secret = secret_key::<S>(index);
                let io = secret.io_pair(Input::new(format!("input-{index}").as_bytes()).unwrap());
                let ad = format!("ad-{index}").into_bytes();
                let proof = Proof::<S, M>::prove(io, &ad, &secret, &ring.prover).unwrap();
                (io, ad, proof)
            })
            .collect();
        group.bench_function(BenchmarkId::from_parameter(ring.size), |b| {
            b.iter(|| {
                let items: Vec<_> = black_box(&proofs)
                    .iter()
                    .map(|(io, ad, proof)| BatchItem::new(*io, ad, proof, &ring.verifier))
                    .collect();
                verify_batch(&items).unwrap()
            });
        });
    }
    group.finish();
}

fn bench_oom<S: Suite>(c: &mut Criterion) {
    let keys = ring_keys::<S>();
    let mut group = benchmark_group::<S>(c, "oom", "ring_setup");
    for size in RING_SIZES {
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter(|| oom::Ring::new(black_box(&keys[..size])).unwrap());
        });
    }
    group.finish();

    let mut group = benchmark_group::<S>(c, "oom", "ring_tables_setup");
    for size in RING_SIZES {
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter(|| {
                oom::Ring::new(black_box(&keys[..size]))
                    .unwrap()
                    .with_tables()
            });
        });
    }
    group.finish();

    let rings: Vec<RingData<S, oom::Proof<S>>> = RING_SIZES
        .into_iter()
        .map(|size| RingData {
            size,
            prover: oom::Ring::new(&keys[..size]).unwrap().with_tables(),
            verifier: oom::Ring::new(&keys[..size]).unwrap().with_tables(),
        })
        .collect();
    bench_ring_vrf(c, "oom", &rings);
}

/// The setup of each ring comes from a seed, with the smallest domain for
/// its keys. A chain takes it from a ceremony once, so it is not timed.
fn bench_snark(c: &mut Criterion) {
    type S = BandersnatchSha512Ell2;
    let keys = ring_keys::<S>();
    let setups: Vec<Setup<S>> = RING_SIZES
        .into_iter()
        .map(|size| Setup::from_seed_insecure(size, [0; 32]))
        .collect();

    let mut group = benchmark_group::<S>(c, "snark", "ring_setup");
    for (size, setup) in RING_SIZES.into_iter().zip(&setups) {
        let keys = &keys[..size];
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter(|| {
                let (prover_key, verifier_key) = setup.keys(black_box(keys)).unwrap();
                let prover = setup.context().prover(prover_key, keys).unwrap();
                (prover, setup.context().verifier(verifier_key))
            });
        });
    }
    group.finish();

    let rings: Vec<RingData<S, snark::Proof<S>>> = RING_SIZES
        .into_iter()
        .zip(&setups)
        .map(|(size, setup)| {
            let keys = &keys[..size];
            let (prover_key, verifier_key) = setup.keys(keys).unwrap();
            RingData {
                size,
                prover: setup.context().prover(prover_key, keys).unwrap(),
                verifier: setup.context().verifier(verifier_key),
            }
        })
        .collect();
    bench_ring_vrf(c, "snark", &rings);
}

fn bench_thin<S: Suite>(c: &mut Criterion) {
    let secret = SecretKey::<S>::from_seed([0; 32]);
    let public = secret.public_key();
    let io = secret.io_pair(Input::<S>::new(b"bench input data").unwrap());
    let proof = thin::Proof::prove(io, b"ad", &secret);
    println!(
        "{}: {} bytes",
        bench_id::<S>("thin_proof_size"),
        thin::Proof::<S>::encoded_len()
    );
    c.bench_function(&bench_id::<S>("thin_prove"), |b| {
        b.iter(|| thin::Proof::prove(black_box(io), b"ad", &secret));
    });
    c.bench_function(&bench_id::<S>("thin_verify"), |b| {
        b.iter(|| {
            black_box(&proof)
                .verify(black_box(io), b"ad", &public)
                .unwrap()
        });
    });
}

fn bench_jam(c: &mut Criterion) {
    bench_snark(c);
    for_each_suite!(c, bench_oom);
    for_each_suite!(c, bench_thin);
}

criterion_group!(benches, bench_jam);

criterion_main!(benches);
