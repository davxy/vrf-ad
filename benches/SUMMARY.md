# Benchmark Baseline

Date: 2026-12-10, working tree after `c5ad03f`, with tables of the ring keys (`PERFS.md` item 4)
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
| vrf_output    |                    80.97 us |             731.2 us |
| hash_to_group |                    77.70 us |             122.7 us |
| output_hash   |                    528.5 ns |             388.1 ns |

`hash_to_group` is `Input::new`, and `vrf_output` is `SecretKey::output`. Each encodes its
result one time. `output_hash` and the proofs read these bytes.

## Tiny VRF Operations (`tiny.rs`)

One I/O pair.

| Benchmark   | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:------------|----------------------------:|---------------------:|
| tiny_prove  |                    132.1 us |             1.023 ms |
| tiny_verify |                    116.4 us |             755.0 us |

## Pedersen VRF Operations (`pedersen.rs`)

One I/O pair.

| Benchmark       | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:----------------|----------------------------:|---------------------:|
| pedersen_prove  |                    376.2 us |             2.878 ms |
| pedersen_verify |                    214.8 us |             1.424 ms |

A batch of N proofs, each with one I/O pair, its own input and its own `ad`. `prepare` is
`BatchItem::new` for each proof, and `verify` is `verify_batch`. With one pair, a batch encodes
no element.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.035 us |            210.9 us |         3.337 us |        1.435 ms |
|   2 |             2.087 us |            339.2 us |         6.613 us |        2.158 ms |
|   4 |             4.112 us |            655.5 us |         13.16 us |        4.139 ms |
|   8 |             8.223 us |            890.7 us |         26.25 us |        5.377 ms |
|  16 |             15.81 us |            1.364 ms |         52.86 us |        8.022 ms |
|  32 |             30.40 us |            2.171 ms |         104.9 us |        12.74 ms |
|  64 |             60.47 us |            3.779 ms |         212.1 us |        21.46 ms |
| 128 |             128.8 us |            6.806 ms |         421.3 us |        36.72 ms |
| 256 |             263.9 us |            11.09 ms |         853.1 us |        64.69 ms |

## Ring VRF Operations (`ring.rs`)

One I/O pair, and a ring of `Keys` keys. `new` is `oom::Ring::new`, and `prove` and `verify` are
the ones of `ring::Proof` with `oom::Proof`. The prover has the key `Keys / 2`.

| Keys | Bandersnatch new | Bandersnatch prove | Bandersnatch verify | Decaf448 new | Decaf448 prove | Decaf448 verify |
|-----:|-----------------:|-------------------:|--------------------:|-------------:|---------------:|----------------:|
|   16 |         758.5 us |           2.490 ms |            1.127 ms |     829.1 us |       15.19 ms |        6.264 ms |
|   64 |         1.140 ms |           4.855 ms |            1.958 ms |     1.165 ms |       28.09 ms |        10.76 ms |
|  256 |         1.527 ms |           11.07 ms |            4.285 ms |     1.525 ms |       62.53 ms |        23.41 ms |
| 1024 |         1.972 ms |           31.59 ms |            11.80 ms |     1.972 ms |       175.1 ms |        64.15 ms |
| 4096 |         2.522 ms |           105.8 ms |            37.80 ms |     2.780 ms |       557.6 ms |        203.5 ms |

With `Ring::with_tables` (`ring_tables_*`): the same operations on a ring with tables of the
keys. `new` is `oom::Ring::new` and `Ring::with_tables`.

| Keys | Bandersnatch new | Bandersnatch prove | Bandersnatch verify | Decaf448 new | Decaf448 prove | Decaf448 verify |
|-----:|-----------------:|-------------------:|--------------------:|-------------:|---------------:|----------------:|
|   16 |         1.750 ms |           1.992 ms |            921.0 us |     6.917 ms |       12.13 ms |        5.000 ms |
|   64 |         4.761 ms |           3.308 ms |            1.496 ms |     23.28 ms |       19.03 ms |        7.931 ms |
|  256 |         15.88 ms |           7.577 ms |            3.275 ms |     89.52 ms |       39.10 ms |        15.87 ms |
| 1024 |         59.22 ms |           22.93 ms |            8.532 ms |     341.6 ms |       109.6 ms |        44.63 ms |
| 4096 |         231.0 ms |           84.00 ms |            28.45 ms |      1.348 s |       376.6 ms |        128.2 ms |

A batch of N proofs on one ring of 1024 keys, each with one I/O pair, its own key, its own input
and its own `ad`. `prepare` is `BatchItem::new` for each proof, and `verify` is `verify_batch`.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.165 us |            11.84 ms |         3.592 us |        64.09 ms |
|   2 |             2.351 us |            12.33 ms |         7.152 us |        66.09 ms |
|   4 |             4.653 us |            12.75 ms |         14.28 us |        70.42 ms |
|   8 |             9.269 us |            13.48 ms |         28.40 us |        75.79 ms |
|  16 |             18.80 us |            15.08 ms |         56.81 us |        86.44 ms |
|  32 |             38.52 us |            18.51 ms |         115.3 us |        106.3 ms |
|  64 |             77.45 us |            24.07 ms |         231.9 us |        151.0 ms |
| 128 |             154.9 us |            35.51 ms |         464.4 us |        230.6 ms |
| 256 |             312.6 us |            57.35 ms |         932.0 us |        387.0 ms |

The same batches on the ring of 1024 keys with tables (`ring_tables_batch_verify`).

|   N | Bandersnatch verify | Decaf448 verify |
|----:|--------------------:|----------------:|
|   1 |            8.384 ms |        41.61 ms |
|   2 |            8.504 ms |        42.37 ms |
|   4 |            9.331 ms |        47.52 ms |
|   8 |            10.39 ms |        57.23 ms |
|  16 |            13.12 ms |        70.50 ms |
|  32 |            16.30 ms |        91.25 ms |
|  64 |            22.51 ms |        138.2 ms |
| 128 |            34.11 ms |        208.5 ms |
| 256 |            56.38 ms |        366.8 ms |
