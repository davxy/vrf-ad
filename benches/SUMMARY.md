# Benchmark Baseline

Date: 2026-12-10, working tree after `e4aaf1e`, with one Straus chain (`PERFS.md` item 3)
Suite crates: `vrf-ad-bandersnatch`, `vrf-ad-decaf448`
Backends: arkworks 0.6 (no `asm`), `ed448-goldilocks` 0.14.0-pre.15
Criterion: 0.8.2, `--quick` mode. Each value is the median of five runs.

```sh
cargo bench --all-features --bench common --bench tiny --bench pedersen --bench ring -- --quick
```

## Machine

- CPU: AMD Ryzen Threadripper 3970X 32-Core (64 threads)
- RAM: 64 GB
- OS: Arch Linux, kernel 7.3.6
- Rust: 1.98.1 (48a229cea 2026-09-01)

## Common Operations (`common.rs`)

| Benchmark     | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:--------------|----------------------------:|---------------------:|
| vrf_output    |                    80.54 us |             732.0 us |
| hash_to_group |                    77.68 us |             122.7 us |
| output_hash   |                    526.1 ns |             383.5 ns |

`hash_to_group` is `Input::new`, and `vrf_output` is `SecretKey::output`. Each encodes its
result one time. `output_hash` and the proofs read these bytes.

## Tiny VRF Operations (`tiny.rs`)

One I/O pair.

| Benchmark   | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:------------|----------------------------:|---------------------:|
| tiny_prove  |                    132.0 us |             978.5 us |
| tiny_verify |                    125.5 us |             699.0 us |

## Pedersen VRF Operations (`pedersen.rs`)

One I/O pair.

| Benchmark       | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:----------------|----------------------------:|---------------------:|
| pedersen_prove  |                    398.1 us |             2.795 ms |
| pedersen_verify |                    206.9 us |             1.135 ms |

A batch of N proofs, each with one I/O pair, its own input and its own `ad`. `prepare` is
`BatchItem::new` for each proof, and `verify` is `verify_batch`. With one pair, a batch encodes
no element.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.038 us |            161.9 us |         3.379 us |        966.5 us |
|   2 |             2.102 us |            235.1 us |         6.739 us |        1.333 ms |
|   4 |             4.157 us |            396.4 us |         13.35 us |        2.085 ms |
|   8 |             8.273 us |            706.3 us |         26.70 us |        3.468 ms |
|  16 |             16.57 us |            1.340 ms |         53.32 us |        6.047 ms |
|  32 |             33.11 us |            2.301 ms |         106.1 us |        11.86 ms |
|  64 |             65.43 us |            3.844 ms |         213.0 us |        19.97 ms |
| 128 |             123.1 us |            6.525 ms |         426.2 us |        36.77 ms |
| 256 |             264.4 us |            11.40 ms |         854.4 us |        64.39 ms |

## Ring VRF Operations (`ring.rs`)

One I/O pair, and a ring of `Keys` keys. `new` is `oom::Ring::new`, and `prove` and `verify` are
the ones of `ring::Proof` with `oom::Proof`. The prover has the key `Keys / 2`.

| Keys | Bandersnatch new | Bandersnatch prove | Bandersnatch verify | Decaf448 new | Decaf448 prove | Decaf448 verify |
|-----:|-----------------:|-------------------:|--------------------:|-------------:|---------------:|----------------:|
|   16 |         754.9 us |           1.918 ms |            846.9 us |     826.8 us |       10.87 ms |        4.160 ms |
|   64 |         1.143 ms |           3.838 ms |            1.793 ms |     1.164 ms |       20.21 ms |        8.872 ms |
|  256 |         1.532 ms |           10.22 ms |            4.211 ms |     1.527 ms |       54.89 ms |        23.15 ms |
| 1024 |         1.958 ms |           30.62 ms |            10.91 ms |     1.972 ms |       164.2 ms |        63.68 ms |
| 4096 |         2.539 ms |           103.8 ms |            34.80 ms |     2.764 ms |       535.0 ms |        200.8 ms |

With `Ring::with_tables` (`ring_tables_*`): the same operations on a ring with tables of the
keys. `new` is `oom::Ring::new` and `Ring::with_tables`.

| Keys | Bandersnatch new | Bandersnatch prove | Bandersnatch verify | Decaf448 new | Decaf448 prove | Decaf448 verify |
|-----:|-----------------:|-------------------:|--------------------:|-------------:|---------------:|----------------:|
|   16 |         1.769 ms |           1.661 ms |            763.0 us |     6.918 ms |       9.599 ms |        3.791 ms |
|   64 |         4.782 ms |           2.830 ms |            1.290 ms |     23.24 ms |       15.28 ms |        6.450 ms |
|  256 |         15.73 ms |           6.983 ms |            2.921 ms |     87.89 ms |       34.47 ms |        14.37 ms |
| 1024 |         59.99 ms |           22.08 ms |            8.458 ms |     326.8 ms |       106.3 ms |        41.17 ms |
| 4096 |         231.6 ms |           82.96 ms |            28.69 ms |      1.336 s |       384.7 ms |        135.2 ms |

A batch of N proofs on one ring of 1024 keys, each with one I/O pair, its own key, its own input
and its own `ad`. `prepare` is `BatchItem::new` for each proof, and `verify` is `verify_batch`.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.173 us |            10.86 ms |         3.577 us |        60.08 ms |
|   2 |             2.341 us |            11.06 ms |         7.114 us |        64.07 ms |
|   4 |             4.639 us |            11.51 ms |         13.39 us |        67.79 ms |
|   8 |             8.625 us |            12.71 ms |         28.50 us |        71.35 ms |
|  16 |             17.52 us |            14.60 ms |         56.91 us |        79.19 ms |
|  32 |             35.46 us |            16.72 ms |         108.3 us |        100.7 ms |
|  64 |             71.12 us |            22.22 ms |         214.6 us |        138.7 ms |
| 128 |             143.9 us |            33.97 ms |         446.1 us |        231.1 ms |
| 256 |             291.1 us |            56.86 ms |         866.5 us |        386.4 ms |

The same batches on the ring of 1024 keys with tables (`ring_tables_batch_verify`).

|   N | Bandersnatch verify | Decaf448 verify |
|----:|--------------------:|----------------:|
|   1 |            8.402 ms |        41.94 ms |
|   2 |            8.776 ms |        43.52 ms |
|   4 |            9.304 ms |        46.51 ms |
|   8 |            10.53 ms |        53.88 ms |
|  16 |            12.73 ms |        67.61 ms |
|  32 |            16.13 ms |        92.79 ms |
|  64 |            22.35 ms |        137.3 ms |
| 128 |            33.95 ms |        219.3 ms |
| 256 |            55.98 ms |        370.4 ms |
