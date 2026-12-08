# Benchmark Baseline

Date: 2026-12-07, after `48bcfae`, with 8-byte scalar steps and cached encodings of `G` and `Y`
Features: `bandersnatch`, `decaf448`
Backends: arkworks 0.6 (no `asm`), `ed448-goldilocks` 0.14.0-pre.15
Criterion: 0.8.2, `--quick` mode. Each value is the median of five runs.

```sh
cargo bench --all-features --bench common --bench tiny -- --quick
```

## Machine

- CPU: AMD Ryzen Threadripper 3970X 32-Core (64 threads)
- RAM: 64 GB
- OS: Arch Linux, kernel 7.3.6
- Rust: 1.98.1 (48a229cea 2026-09-01)

## Common Operations (`common.rs`)

| Benchmark     | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:--------------|----------------------------:|---------------------:|
| vrf_output    |                    75.36 us |             680.1 us |
| hash_to_group |                    75.38 us |             77.14 us |
| output_hash   |                    3.425 us |             37.51 us |

## Tiny VRF Operations (`tiny.rs`)

One I/O pair.

| Benchmark   | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:------------|----------------------------:|---------------------:|
| tiny_prove  |                    137.9 us |             1.097 ms |
| tiny_verify |                    122.1 us |             836.8 us |

## Pedersen VRF Operations (`pedersen.rs`)

Measured 2026-12-07 on the working tree after `93697e6`, with the same setup.

```sh
cargo bench --all-features --bench pedersen -- --quick
```

One I/O pair.

| Benchmark       | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:----------------|----------------------------:|---------------------:|
| pedersen_prove  |                    385.6 us |             2.800 ms |
| pedersen_verify |                    244.7 us |             1.510 ms |

A batch of N proofs, each with one I/O pair, its own input and its own `ad`. `prepare` is
`BatchItem::new` for each proof, and `verify` is `verify_batch`.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             19.42 us |            226.3 us |         192.5 us |        1.630 ms |
|   2 |             40.12 us |            372.9 us |         385.5 us |        2.550 ms |
|   4 |             115.0 us |            770.3 us |         770.4 us |        4.921 ms |
|   8 |             256.8 us |            1.265 ms |         1.543 ms |        7.510 ms |
|  16 |             538.3 us |            2.080 ms |         3.083 ms |        12.27 ms |
|  32 |             1.091 ms |            3.306 ms |         6.771 ms |        19.66 ms |
|  64 |             2.196 ms |            5.865 ms |         13.50 ms |        34.58 ms |
| 128 |             4.392 ms |            10.51 ms |         27.10 ms |        68.29 ms |
| 256 |             8.393 ms |            19.26 ms |         54.23 ms |        126.3 ms |
