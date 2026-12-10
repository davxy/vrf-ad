# Benchmark Baseline

Date: 2026-12-10, working tree after `6574e94`, with the Solinas field of `ed448-goldilocks` (`PERFS.md` item 5)
Suite crates: `vrf-ad-bandersnatch`, `vrf-ad-decaf448`
Backends: arkworks 0.6 (no `asm`), `ed448-goldilocks` 0.14.0-pre.15 with the Solinas field of davxy/elliptic-curves#1 (`82352abb`, git dependency of `vrf-ad-decaf448`)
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
| vrf_output    |                    77.97 us |             468.3 us |
| hash_to_group |                    78.94 us |             54.95 us |
| output_hash   |                    518.1 ns |             383.1 ns |

`hash_to_group` is `Input::new`, and `vrf_output` is `SecretKey::output`. Each encodes its
result one time. `output_hash` and the proofs read these bytes.

## Tiny VRF Operations (`tiny.rs`)

One I/O pair.

| Benchmark   | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:------------|----------------------------:|---------------------:|
| tiny_prove  |                    132.9 us |             627.5 us |
| tiny_verify |                    123.2 us |             461.1 us |

## Pedersen VRF Operations (`pedersen.rs`)

One I/O pair.

| Benchmark       | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:----------------|----------------------------:|---------------------:|
| pedersen_prove  |                    390.0 us |             1.922 ms |
| pedersen_verify |                    197.6 us |             716.7 us |

A batch of N proofs, each with one I/O pair, its own input and its own `ad`. `prepare` is
`BatchItem::new` for each proof, and `verify` is `verify_batch`. With one pair, a batch encodes
no element.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.049 us |            163.2 us |         2.148 us |        660.8 us |
|   2 |             2.103 us |            245.2 us |         4.244 us |        927.2 us |
|   4 |             4.157 us |            411.9 us |         8.404 us |        1.558 ms |
|   8 |             8.303 us |            733.2 us |         16.77 us |        2.710 ms |
|  16 |             16.56 us |            1.404 ms |         33.77 us |        5.101 ms |
|  32 |             32.95 us |            2.413 ms |         67.59 us |        10.04 ms |
|  64 |             65.87 us |            4.044 ms |         135.0 us |        16.69 ms |
| 128 |             131.6 us |            6.974 ms |         269.6 us |        28.66 ms |
| 256 |             264.5 us |            12.21 ms |         542.5 us |        50.77 ms |

## Ring VRF Operations (`ring.rs`)

One I/O pair, and a ring of `Keys` keys. `new` is `oom::Ring::new`, and `prove` and `verify` are
the ones of `ring::Proof` with `oom::Proof`. The prover has the key `Keys / 2`.

| Keys | Bandersnatch new | Bandersnatch prove | Bandersnatch verify | Decaf448 new | Decaf448 prove | Decaf448 verify |
|-----:|-----------------:|-------------------:|--------------------:|-------------:|---------------:|----------------:|
|   16 |         753.8 us |           1.880 ms |            842.7 us |     368.2 us |       7.455 ms |        2.797 ms |
|   64 |         1.148 ms |           3.786 ms |            1.785 ms |     524.4 us |       14.79 ms |        6.262 ms |
|  256 |         1.518 ms |           10.08 ms |            4.039 ms |     701.0 us |       42.18 ms |        16.66 ms |
| 1024 |         1.942 ms |           30.51 ms |            11.10 ms |     963.1 us |       129.6 ms |        50.44 ms |
| 4096 |         2.520 ms |           104.8 ms |            35.19 ms |     1.586 ms |       430.7 ms |        159.6 ms |

With `Ring::with_tables` (`ring_tables_*`): the same operations on a ring with tables of the
keys. `new` is `oom::Ring::new` and `Ring::with_tables`.

| Keys | Bandersnatch new | Bandersnatch prove | Bandersnatch verify | Decaf448 new | Decaf448 prove | Decaf448 verify |
|-----:|-----------------:|-------------------:|--------------------:|-------------:|---------------:|----------------:|
|   16 |         1.752 ms |           1.657 ms |            758.2 us |     3.755 ms |       6.323 ms |        2.682 ms |
|   64 |         4.745 ms |           2.838 ms |            1.286 ms |     12.95 ms |       10.28 ms |        4.476 ms |
|  256 |         15.73 ms |           6.825 ms |            2.972 ms |     49.15 ms |       26.13 ms |        10.45 ms |
| 1024 |         59.16 ms |           22.06 ms |            8.791 ms |     196.2 ms |       82.41 ms |        30.25 ms |
| 4096 |         230.3 ms |           83.06 ms |            28.91 ms |     740.6 ms |       301.8 ms |        106.4 ms |

A batch of N proofs on one ring of 1024 keys, each with one I/O pair, its own key, its own input
and its own `ad`. `prepare` is `BatchItem::new` for each proof, and `verify` is `verify_batch`.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.179 us |            11.76 ms |         2.196 us |        50.51 ms |
|   2 |             2.368 us |            11.98 ms |         4.340 us |        51.84 ms |
|   4 |             4.738 us |            12.47 ms |         8.778 us |        53.35 ms |
|   8 |             9.343 us |            13.37 ms |         17.25 us |        56.82 ms |
|  16 |             18.72 us |            15.13 ms |         34.54 us |        63.91 ms |
|  32 |             38.51 us |            18.13 ms |         70.36 us |        78.36 ms |
|  64 |             77.82 us |            23.99 ms |         146.4 us |        104.2 ms |
| 128 |             156.5 us |            35.28 ms |         316.2 us |        142.3 ms |
| 256 |             314.4 us |            56.85 ms |         625.0 us |        234.5 ms |

The same batches on the ring of 1024 keys with tables (`ring_tables_batch_verify`).

|   N | Bandersnatch verify | Decaf448 verify |
|----:|--------------------:|----------------:|
|   1 |            8.597 ms |        30.13 ms |
|   2 |            8.880 ms |        33.58 ms |
|   4 |            9.490 ms |        36.44 ms |
|   8 |            10.70 ms |        41.03 ms |
|  16 |            12.73 ms |        50.76 ms |
|  32 |            16.24 ms |        66.04 ms |
|  64 |            22.59 ms |        89.57 ms |
| 128 |            34.02 ms |        146.2 ms |
| 256 |            56.21 ms |        243.8 ms |
