# Benchmark Baseline

Date: 2026-12-10, working tree after `2d90754`, with signed digits in Pippenger (`PERFS.md` item 1)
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
| vrf_output    |                    81.21 us |             735.2 us |
| hash_to_group |                    78.10 us |             122.4 us |
| output_hash   |                    535.3 ns |             383.4 ns |

`hash_to_group` is `Input::new`, and `vrf_output` is `SecretKey::output`. Each encodes its
result one time. `output_hash` and the proofs read these bytes.

## Tiny VRF Operations (`tiny.rs`)

One I/O pair.

| Benchmark   | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:------------|----------------------------:|---------------------:|
| tiny_prove  |                    134.7 us |             1.023 ms |
| tiny_verify |                    121.0 us |             758.2 us |

## Pedersen VRF Operations (`pedersen.rs`)

One I/O pair.

| Benchmark       | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:----------------|----------------------------:|---------------------:|
| pedersen_prove  |                    387.7 us |             3.016 ms |
| pedersen_verify |                    226.2 us |             1.476 ms |

A batch of N proofs, each with one I/O pair, its own input and its own `ad`. `prepare` is
`BatchItem::new` for each proof, and `verify` is `verify_batch`. With one pair, a batch encodes
no element.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.037 us |            235.3 us |         3.372 us |        1.435 ms |
|   2 |             2.065 us |            375.3 us |         6.704 us |        2.148 ms |
|   4 |             4.099 us |            743.0 us |         13.33 us |        4.122 ms |
|   8 |             8.165 us |            940.5 us |         26.60 us |        5.208 ms |
|  16 |             16.33 us |            1.450 ms |         52.53 us |        7.903 ms |
|  32 |             32.37 us |            2.326 ms |         106.1 us |        12.65 ms |
|  64 |             64.99 us |            3.832 ms |         212.6 us |        20.18 ms |
| 128 |             130.0 us |            6.771 ms |         394.9 us |        33.77 ms |
| 256 |             262.3 us |            12.17 ms |         847.0 us |        60.55 ms |

## Ring VRF Operations (`ring.rs`)

One I/O pair, and a ring of `Keys` keys. `new` is `oom::Ring::new`, and `prove` and `verify` are
the ones of `ring::Proof` with `oom::Proof`. The prover has the key `Keys / 2`.

| Keys | Bandersnatch new | Bandersnatch prove | Bandersnatch verify | Decaf448 new | Decaf448 prove | Decaf448 verify |
|-----:|-----------------:|-------------------:|--------------------:|-------------:|---------------:|----------------:|
|   16 |         749.4 us |           2.541 ms |            1.561 ms |     829.9 us |       15.17 ms |        9.152 ms |
|   64 |         1.135 ms |           4.899 ms |            2.662 ms |     1.166 ms |       27.85 ms |        14.84 ms |
|  256 |         1.532 ms |           11.13 ms |            5.215 ms |     1.531 ms |       61.69 ms |        28.91 ms |
| 1024 |         1.949 ms |           31.70 ms |            12.92 ms |     1.971 ms |       172.9 ms |        67.99 ms |
| 4096 |         2.524 ms |           105.5 ms |            36.59 ms |     2.771 ms |       563.2 ms |        208.1 ms |

A batch of N proofs on one ring of 1024 keys, each with one I/O pair, its own key, its own input
and its own `ad`. `prepare` is `BatchItem::new` for each proof, and `verify` is `verify_batch`.

|   N | Bandersnatch prepare | Bandersnatch verify | Decaf448 prepare | Decaf448 verify |
|----:|---------------------:|--------------------:|-----------------:|----------------:|
|   1 |             1.183 us |            11.78 ms |         3.544 us |        64.13 ms |
|   2 |             2.331 us |            11.09 ms |         6.745 us |        65.40 ms |
|   4 |             4.727 us |            11.63 ms |         13.62 us |        70.12 ms |
|   8 |             9.464 us |            13.46 ms |         26.92 us |        70.70 ms |
|  16 |             19.15 us |            14.87 ms |         54.37 us |        85.88 ms |
|  32 |             38.47 us |            18.17 ms |         108.9 us |        102.0 ms |
|  64 |             76.02 us |            23.77 ms |         236.2 us |        147.1 ms |
| 128 |             146.8 us |            35.20 ms |         465.2 us |        215.1 ms |
| 256 |             305.9 us |            56.55 ms |         951.9 us |        386.0 ms |
