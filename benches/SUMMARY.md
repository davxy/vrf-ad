# Benchmark Baseline

Date: 2026-12-10, commit `eb371cb`
Suite crates: `vrf-ad-bandersnatch`, `vrf-ad-decaf448`
Backends: arkworks 0.6 (no `asm`), `ed448-goldilocks` 0.14.0-pre.15
Criterion: 0.8.2, `--quick` mode. Each value is the median of five runs.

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
| vrf_output    |                    80.37 us |             732.1 us |
| hash_to_group |                    77.93 us |             122.2 us |
| output_hash   |                    531.1 ns |             383.9 ns |

`hash_to_group` is `Input::new`, and `vrf_output` is `SecretKey::output`. Each encodes its
result one time. `output_hash` and the proofs read these bytes.

## Tiny VRF Operations (`tiny.rs`)

One I/O pair.

| Benchmark   | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:------------|----------------------------:|---------------------:|
| tiny_prove  |                    131.6 us |             1.027 ms |
| tiny_verify |                    116.7 us |             759.8 us |

## Thin VRF Operations (`thin.rs`)

One I/O pair.

| Benchmark   | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:------------|----------------------------:|---------------------:|
| thin_prove  |                    123.7 us |             1.016 ms |
| thin_verify |                    111.0 us |             713.1 us |

A batch of N proofs, each with one I/O pair, its own input and its own `ad`. `prepare` is
`BatchItem::new` for each proof, and `verify` is `verify_batch`. With one pair, a batch encodes
no element.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.871 us |            200.3 us |         5.436 us |        1.224 ms |
|   2 |             3.732 us |            330.2 us |         11.13 us |        1.925 ms |
|   4 |             7.423 us |            575.3 us |         22.00 us |        3.322 ms |
|   8 |             14.84 us |            930.9 us |         43.23 us |        5.232 ms |
|  16 |             29.61 us |            1.479 ms |         93.12 us |        8.313 ms |
|  32 |             59.29 us |            2.381 ms |         186.2 us |        13.39 ms |
|  64 |             118.7 us |            3.995 ms |         372.5 us |        22.53 ms |
| 128 |             237.1 us |            7.028 ms |         745.4 us |        38.77 ms |
| 256 |             474.5 us |            12.38 ms |         1.501 ms |        68.40 ms |

## Pedersen VRF Operations (`pedersen.rs`)

One I/O pair.

| Benchmark       | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:----------------|----------------------------:|---------------------:|
| pedersen_prove  |                    379.8 us |             3.006 ms |
| pedersen_verify |                    214.4 us |             1.468 ms |

A batch of N proofs, each with one I/O pair, its own input and its own `ad`. `prepare` is
`BatchItem::new` for each proof, and `verify` is `verify_batch`. With one pair, a batch encodes
no element.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.028 us |            225.6 us |         3.352 us |        1.441 ms |
|   2 |             2.083 us |            358.5 us |         6.734 us |        2.252 ms |
|   4 |             4.145 us |            706.2 us |         13.30 us |        4.164 ms |
|   8 |             8.210 us |            1.035 ms |         26.77 us |        5.920 ms |
|  16 |             16.43 us |            1.614 ms |         53.14 us |        9.114 ms |
|  32 |             32.44 us |            2.634 ms |         106.9 us |        14.79 ms |
|  64 |             64.59 us |            4.442 ms |         212.8 us |        24.96 ms |
| 128 |             131.3 us |            7.715 ms |         424.4 us |        43.69 ms |
| 256 |             263.0 us |            13.52 ms |         842.6 us |        75.88 ms |

## Ring VRF Operations (`ring.rs`)

One I/O pair, and a ring of `Keys` keys. `new` is `oom::Ring::new`, and `prove` and `verify` are
the ones of `ring::Proof` with `oom::Proof`. The prover has the key `Keys / 2`.

| Keys | Bandersnatch new | Bandersnatch prove | Bandersnatch verify | Decaf448 new | Decaf448 prove | Decaf448 verify |
|-----:|-----------------:|-------------------:|--------------------:|-------------:|---------------:|----------------:|
|   16 |         758.0 us |           2.490 ms |            1.487 ms |     796.5 us |       14.45 ms |        9.126 ms |
|   64 |         1.144 ms |           4.848 ms |            2.939 ms |     1.164 ms |       29.71 ms |        16.14 ms |
|  256 |         1.532 ms |           11.41 ms |            5.960 ms |     1.505 ms |       68.96 ms |        32.90 ms |
| 1024 |         1.958 ms |           33.49 ms |            14.71 ms |     1.948 ms |       182.2 ms |        78.89 ms |
| 4096 |         2.524 ms |           108.6 ms |            44.77 ms |     2.707 ms |       638.3 ms |        247.7 ms |

A batch of N proofs on one ring of 1024 keys, each with one I/O pair, its own key, its own input
and its own `ad`. `prepare` is `BatchItem::new` for each proof, and `verify` is `verify_batch`.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.105 us |            13.63 ms |         3.592 us |        75.17 ms |
|   2 |             2.365 us |            13.86 ms |         7.136 us |        77.13 ms |
|   4 |             4.727 us |            14.32 ms |         14.28 us |        81.39 ms |
|   8 |             9.464 us |            15.14 ms |         28.46 us |        87.75 ms |
|  16 |             18.91 us |            16.83 ms |         57.10 us |        99.29 ms |
|  32 |             38.55 us |            19.94 ms |         115.2 us |        123.3 ms |
|  64 |             77.45 us |            26.09 ms |         231.3 us |        168.6 ms |
| 128 |             157.4 us |            39.02 ms |         466.5 us |        265.6 ms |
| 256 |             316.1 us |            60.77 ms |         933.9 us |        419.4 ms |
