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
