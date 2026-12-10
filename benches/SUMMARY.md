# Benchmark Baseline

Date: 2026-12-10, working tree after `41cc30d`, with one MSM in OOM `verify` (`PERFS.md` item 2)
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
| vrf_output    |                    81.07 us |             732.6 us |
| hash_to_group |                    78.12 us |             122.1 us |
| output_hash   |                    530.8 ns |             382.9 ns |

`hash_to_group` is `Input::new`, and `vrf_output` is `SecretKey::output`. Each encodes its
result one time. `output_hash` and the proofs read these bytes.

## Tiny VRF Operations (`tiny.rs`)

One I/O pair.

| Benchmark   | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:------------|----------------------------:|---------------------:|
| tiny_prove  |                    135.8 us |             1.022 ms |
| tiny_verify |                    120.8 us |             757.3 us |

## Pedersen VRF Operations (`pedersen.rs`)

One I/O pair.

| Benchmark       | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:----------------|----------------------------:|---------------------:|
| pedersen_prove  |                    385.4 us |             3.011 ms |
| pedersen_verify |                    226.1 us |             1.462 ms |

A batch of N proofs, each with one I/O pair, its own input and its own `ad`. `prepare` is
`BatchItem::new` for each proof, and `verify` is `verify_batch`. With one pair, a batch encodes
no element.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.025 us |            237.5 us |         3.125 us |        1.452 ms |
|   2 |             2.086 us |            376.4 us |         6.346 us |        2.154 ms |
|   4 |             4.098 us |            743.1 us |         13.39 us |        4.145 ms |
|   8 |             8.183 us |            900.8 us |         26.64 us |        5.230 ms |
|  16 |             16.46 us |            1.426 ms |         53.30 us |        7.901 ms |
|  32 |             32.74 us |            2.210 ms |         107.0 us |        12.69 ms |
|  64 |             66.01 us |            3.949 ms |         213.8 us |        21.13 ms |
| 128 |             130.2 us |            6.877 ms |         427.1 us |        36.22 ms |
| 256 |             261.5 us |            12.05 ms |         857.6 us |        63.59 ms |

## Ring VRF Operations (`ring.rs`)

One I/O pair, and a ring of `Keys` keys. `new` is `oom::Ring::new`, and `prove` and `verify` are
the ones of `ring::Proof` with `oom::Proof`. The prover has the key `Keys / 2`.

| Keys | Bandersnatch new | Bandersnatch prove | Bandersnatch verify | Decaf448 new | Decaf448 prove | Decaf448 verify |
|-----:|-----------------:|-------------------:|--------------------:|-------------:|---------------:|----------------:|
|   16 |         755.4 us |           2.559 ms |            1.112 ms |     829.9 us |       15.14 ms |        6.115 ms |
|   64 |         1.146 ms |           4.880 ms |            1.948 ms |     1.164 ms |       27.86 ms |        10.74 ms |
|  256 |         1.549 ms |           11.13 ms |            4.310 ms |     1.516 ms |       62.28 ms |        23.42 ms |
| 1024 |         1.962 ms |           32.12 ms |            11.77 ms |     1.957 ms |       173.9 ms |        64.00 ms |
| 4096 |         2.554 ms |           107.3 ms |            37.51 ms |     2.790 ms |       568.0 ms |        200.0 ms |

A batch of N proofs on one ring of 1024 keys, each with one I/O pair, its own key, its own input
and its own `ad`. `prepare` is `BatchItem::new` for each proof, and `verify` is `verify_batch`.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.186 us |            11.78 ms |         3.686 us |        63.85 ms |
|   2 |             2.385 us |            12.17 ms |         7.196 us |        65.56 ms |
|   4 |             4.737 us |            12.69 ms |         14.39 us |        69.72 ms |
|   8 |             9.369 us |            13.45 ms |         28.22 us |        70.87 ms |
|  16 |             18.72 us |            14.95 ms |         56.21 us |        86.66 ms |
|  32 |             38.39 us |            18.16 ms |         117.0 us |        107.3 ms |
|  64 |             78.45 us |            24.17 ms |         232.7 us |        149.5 ms |
| 128 |             155.8 us |            35.34 ms |         466.3 us |        230.2 ms |
| 256 |             315.9 us |            56.83 ms |         940.5 us |        385.4 ms |
