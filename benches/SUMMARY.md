# Benchmark Baseline

Date: 2026-12-07, at `71d924e` with Straus in Tiny VRF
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
| vrf_output    |                    75.37 us |             688.7 us |
| hash_to_group |                    74.62 us |             75.94 us |
| output_hash   |                    3.421 us |             37.35 us |

## Tiny VRF Operations (`tiny.rs`)

One I/O pair.

| Benchmark   | Bandersnatch-SHA512-ELL2-v1 | Decaf448-SHAKE256-v1 |
|:------------|----------------------------:|---------------------:|
| tiny_prove  |                    153.5 us |             1.235 ms |
| tiny_verify |                    133.6 us |             930.4 us |
