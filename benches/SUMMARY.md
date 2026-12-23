# Benchmark Baseline

Date: 2026-12-10, merge of `main` (`ca5b07b`, Thin VRF) into `perfs` after `5f6ec59`
Suite crates: `vrf-ad-bandersnatch`, `vrf-ad-decaf448`
Backends: arkworks 0.6 (no `asm`), `ed448-goldilocks` 0.14.0-pre.15 with the Solinas field of davxy/elliptic-curves#1 (`82352abb`, git dependency of `vrf-ad-decaf448`)
Criterion: 0.8.2, `--quick` mode. Each value is the median of five runs.

A release of `vrf-ad-decaf448` uses `ed448-goldilocks` 0.14.0-pre.15 of crates.io, which does not
have the Solinas field. The Decaf448 operations with one proof then take 1.6 to 1.7 times as long,
and `hash_to_group` takes 2.3 times as long.

```sh
cargo bench --all-features --bench common --bench tiny --bench thin --bench pedersen --bench ring -- --quick
```

## Machine

- CPU: AMD Ryzen Threadripper 3970X 32-Core (64 threads)
- RAM: 64 GB
- OS: Arch Linux, kernel 7.3.6
- Rust: 1.98.1 (48a229cea 2026-09-01)

## Common Operations (`common.rs`)

| Benchmark     | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:--------------|----------------------------:|---------------------:|
| vrf_output    |                    80.83 us |             473.8 us |
| hash_to_group |                    77.98 us |             54.70 us |
| output_hash   |                    515.5 ns |             383.8 ns |

`hash_to_group` is `Input::new`, and `vrf_output` is `SecretKey::output`. Each encodes its
result one time. `output_hash` and the proofs read these bytes.

## Tiny VRF Operations (`tiny.rs`)

One I/O pair.

| Benchmark   | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:------------|----------------------------:|---------------------:|
| tiny_prove  |                    129.6 us |             627.6 us |
| tiny_verify |                    121.6 us |             461.5 us |

## Thin VRF Operations (`thin.rs`)

One I/O pair.

| Benchmark   | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:------------|----------------------------:|---------------------:|
| thin_prove  |                    129.4 us |             578.3 us |
| thin_verify |                    120.5 us |             414.3 us |

A batch of N proofs, each with one I/O pair, its own input and its own `ad`. `prepare` is
`BatchItem::new` for each proof, and `verify` is `verify_batch`. With one pair, a batch encodes
no element.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.808 us |            124.0 us |         3.473 us |        473.2 us |
|   2 |             3.615 us |            200.3 us |         6.376 us |        697.3 us |
|   4 |             7.166 us |            342.2 us |         12.70 us |        1.150 ms |
|   8 |             14.33 us |            613.9 us |         25.23 us |        2.063 ms |
|  16 |             27.88 us |            1.156 ms |         54.49 us |        3.860 ms |
|  32 |             52.51 us |            2.083 ms |         105.1 us |        8.113 ms |
|  64 |             107.2 us |            3.490 ms |         201.8 us |        13.78 ms |
| 128 |             213.0 us |            5.779 ms |         403.0 us |        24.12 ms |
| 256 |             423.7 us |            9.778 ms |         873.8 us |        44.68 ms |

## Pedersen VRF Operations (`pedersen.rs`)

One I/O pair.

| Benchmark       | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:----------------|----------------------------:|---------------------:|
| pedersen_prove  |                    389.5 us |             1.911 ms |
| pedersen_verify |                    199.9 us |             660.6 us |

A batch of N proofs, each with one I/O pair, its own input and its own `ad`. `prepare` is
`BatchItem::new` for each proof, and `verify` is `verify_batch`. With one pair, a batch encodes
no element.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.058 us |            163.9 us |         2.226 us |        660.3 us |
|   2 |             2.099 us |            245.6 us |         4.297 us |        924.3 us |
|   4 |             4.135 us |            409.2 us |         8.549 us |        1.549 ms |
|   8 |             8.263 us |            672.2 us |         17.05 us |        2.718 ms |
|  16 |             16.54 us |            1.370 ms |         33.86 us |        5.068 ms |
|  32 |             32.76 us |            2.339 ms |         67.78 us |        10.05 ms |
|  64 |             65.29 us |            3.942 ms |         135.6 us |        16.71 ms |
| 128 |             131.7 us |            6.319 ms |         272.5 us |        28.63 ms |
| 256 |             263.8 us |            11.93 ms |         548.5 us |        50.35 ms |

## Ring VRF Operations (`ring.rs`)

One I/O pair, and a ring of `Keys` keys. `new` is `oom::Ring::new`, and `prove` and `verify` are
the ones of `ring::Proof` with `oom::Proof`. The prover has the key `Keys / 2`.

| Keys | Bandersnatch new | Bandersnatch prove | Bandersnatch verify | Decaf448 new | Decaf448 prove | Decaf448 verify |
|-----:|-----------------:|-------------------:|--------------------:|-------------:|---------------:|----------------:|
|   16 |         750.4 us |           1.875 ms |            837.6 us |     369.7 us |       7.448 ms |        2.793 ms |
|   64 |         1.135 ms |           3.789 ms |            1.782 ms |     523.6 us |       14.81 ms |        6.757 ms |
|  256 |         1.527 ms |           10.23 ms |            4.270 ms |     698.2 us |       42.16 ms |        17.23 ms |
| 1024 |         1.966 ms |           30.45 ms |            11.75 ms |     962.6 us |       129.1 ms |        47.27 ms |
| 4096 |         2.534 ms |           103.7 ms |            37.50 ms |     1.583 ms |       432.1 ms |        159.4 ms |

With `Ring::with_tables` (`ring_tables_*`): the same operations on a ring with tables of the
keys. `new` is `oom::Ring::new` and `Ring::with_tables`.

| Keys | Bandersnatch new | Bandersnatch prove | Bandersnatch verify | Decaf448 new | Decaf448 prove | Decaf448 verify |
|-----:|-----------------:|-------------------:|--------------------:|-------------:|---------------:|----------------:|
|   16 |         1.745 ms |           1.646 ms |            759.8 us |     3.488 ms |       6.373 ms |        2.763 ms |
|   64 |         4.751 ms |           2.834 ms |            1.296 ms |     11.90 ms |       10.26 ms |        4.876 ms |
|  256 |         15.74 ms |           6.830 ms |            2.956 ms |     49.40 ms |       23.95 ms |        11.21 ms |
| 1024 |         59.71 ms |           22.19 ms |            8.165 ms |     197.2 ms |       75.28 ms |        32.71 ms |
| 4096 |         231.8 ms |           83.03 ms |            26.68 ms |     734.3 ms |       278.3 ms |        106.8 ms |

A batch of N proofs on one ring of 1024 keys, each with one I/O pair, its own key, its own input
and its own `ad`. `prepare` is `BatchItem::new` for each proof, and `verify` is `verify_batch`.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.189 us |            11.71 ms |         2.392 us |        50.55 ms |
|   2 |             2.355 us |            11.94 ms |         4.728 us |        51.50 ms |
|   4 |             4.349 us |            12.38 ms |         9.451 us |        53.61 ms |
|   8 |             8.663 us |            13.21 ms |         18.84 us |        56.89 ms |
|  16 |             17.32 us |            13.81 ms |         37.62 us |        64.04 ms |
|  32 |             35.48 us |            17.01 ms |         76.78 us |        78.60 ms |
|  64 |             75.67 us |            24.15 ms |         156.9 us |        104.7 ms |
| 128 |             156.6 us |            34.44 ms |         314.8 us |        154.6 ms |
| 256 |             313.6 us |            54.61 ms |         630.2 us |        248.8 ms |

The same batches on the ring of 1024 keys with tables (`ring_tables_batch_verify`).

|   N | Bandersnatch verify | Decaf448 verify |
|----:|--------------------:|----------------:|
|   1 |            7.945 ms |        32.98 ms |
|   2 |            8.790 ms |        33.78 ms |
|   4 |            8.748 ms |        36.38 ms |
|   8 |            10.68 ms |        41.04 ms |
|  16 |            12.78 ms |        50.99 ms |
|  32 |            16.37 ms |        67.03 ms |
|  64 |            22.53 ms |        94.36 ms |
| 128 |            34.04 ms |        146.0 ms |
| 256 |            56.17 ms |        244.1 ms |
