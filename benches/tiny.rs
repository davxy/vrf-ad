#[macro_use]
mod bench_utils;

use bench_utils::bench_id;
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use vrf_ad::tiny::Proof;
use vrf_ad::{Input, SecretKey, Suite};

fn bench_tiny_prove<S: Suite>(c: &mut Criterion) {
    let sk = SecretKey::<S>::from_seed([0; 32]);
    let io = sk.io_pair(Input::<S>::new(b"bench input data").unwrap());
    c.bench_function(&bench_id::<S>("tiny_prove"), |b| {
        b.iter(|| Proof::prove(black_box(io), b"ad", &sk));
    });
}

fn bench_tiny_verify<S: Suite>(c: &mut Criterion) {
    let sk = SecretKey::<S>::from_seed([0; 32]);
    let pk = sk.public_key();
    let io = sk.io_pair(Input::<S>::new(b"bench input data").unwrap());
    let proof = Proof::prove(io, b"ad", &sk);
    c.bench_function(&bench_id::<S>("tiny_verify"), |b| {
        b.iter(|| black_box(&proof).verify(black_box(io), b"ad", &pk).unwrap());
    });
}

fn bench_tiny_suite<S: Suite>(c: &mut Criterion) {
    bench_tiny_prove::<S>(c);
    bench_tiny_verify::<S>(c);
}

fn bench_tiny(c: &mut Criterion) {
    for_each_suite!(c, bench_tiny_suite);
}

criterion_group!(benches, bench_tiny);

criterion_main!(benches);
