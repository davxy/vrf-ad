# Benchmark Baseline

Date: 2026-12-08, working tree after `bc7acba`, with `Element` in the keys, pairs and proofs
Features: `bandersnatch`, `decaf448`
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
| vrf_output    |                    82.26 us |             721.4 us |
| hash_to_group |                    76.10 us |             118.1 us |
| output_hash   |                    505.1 ns |             377.2 ns |

`hash_to_group` is `Input::new`, and `vrf_output` is `SecretKey::output`. Each encodes its
result one time. `output_hash` and the proofs read these bytes.

## Tiny VRF Operations (`tiny.rs`)

One I/O pair.

| Benchmark   | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:------------|----------------------------:|---------------------:|
| tiny_prove  |                    132.4 us |             1.032 ms |
| tiny_verify |                    115.3 us |             755.8 us |

## Pedersen VRF Operations (`pedersen.rs`)

One I/O pair.

| Benchmark       | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:----------------|----------------------------:|---------------------:|
| pedersen_prove  |                    376.4 us |             2.932 ms |
| pedersen_verify |                    213.1 us |             1.464 ms |

A batch of N proofs, each with one I/O pair, its own input and its own `ad`. `prepare` is
`BatchItem::new` for each proof, and `verify` is `verify_batch`. With one pair, a batch encodes
no element.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             977.3 ns |            229.7 us |         3.304 us |        1.454 ms |
|   2 |             1.980 us |            356.1 us |         6.598 us |        2.144 ms |
|   4 |             3.975 us |            698.2 us |         13.46 us |        4.037 ms |
|   8 |             8.057 us |            1.021 ms |         26.51 us |        5.752 ms |
|  16 |             15.66 us |            1.588 ms |         53.60 us |        8.902 ms |
|  32 |             32.51 us |            2.576 ms |         107.2 us |        14.42 ms |
|  64 |             65.00 us |            4.425 ms |         206.8 us |        24.55 ms |
| 128 |             128.5 us |            7.385 ms |         442.1 us |        41.06 ms |
| 256 |             253.7 us |            13.05 ms |         973.0 us |        71.78 ms |

## Ring VRF Operations (`ring.rs`)

One I/O pair, and a ring of `Keys` keys. `new` is `oom::Ring::new`, and `prove` and `verify` are
the ones of `ring::Proof` with `oom::Proof`. The prover has the key `Keys / 2`.

| Keys | Bandersnatch new | Bandersnatch prove | Bandersnatch verify | Decaf448 new | Decaf448 prove | Decaf448 verify |
|-----:|-----------------:|-------------------:|--------------------:|-------------:|---------------:|----------------:|
|   16 |         702.4 us |           2.301 ms |            1.459 ms |     746.0 us |       14.45 ms |        8.367 ms |
|   64 |         1.062 ms |           4.726 ms |            2.664 ms |     1.067 ms |       29.00 ms |        14.80 ms |
|  256 |         1.416 ms |           11.46 ms |            5.572 ms |     1.425 ms |       68.27 ms |        29.80 ms |
| 1024 |         1.805 ms |           32.62 ms |            13.58 ms |     1.904 ms |       189.4 ms |        79.08 ms |
| 4096 |         2.324 ms |           109.5 ms |            41.22 ms |     2.687 ms |       618.8 ms |        227.3 ms |

A batch of N proofs on one ring of 1024 keys, each with one I/O pair, its own key, its own input
and its own `ad`. `prepare` is `BatchItem::new` for each proof, and `verify` is `verify_batch`.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.173 us |            13.50 ms |         3.337 us |        68.77 ms |
|   2 |             2.330 us |            12.84 ms |         6.519 us |        70.19 ms |
|   4 |             4.571 us |            13.09 ms |         13.13 us |        74.70 ms |
|   8 |             8.693 us |            14.13 ms |         26.05 us |        80.31 ms |
|  16 |             17.63 us |            15.69 ms |         51.99 us |        91.31 ms |
|  32 |             35.73 us |            18.42 ms |         105.2 us |        112.5 ms |
|  64 |             72.13 us |            24.26 ms |         212.4 us |        155.3 ms |
| 128 |             146.0 us |            36.56 ms |         426.4 us |        241.1 ms |
| 256 |             293.4 us |            61.32 ms |         852.8 us |        400.2 ms |
