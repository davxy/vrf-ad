# Ring VRF and Thin VRF for JAM: Bandersnatch SNARK and Decaf448 OOM

Two options for JAM:

1. Bandersnatch with the SNARK ring proof (the option that JAM uses now).
2. Decaf448 with the one-out-of-many (OOM) ring proof.

Bandersnatch with the OOM ring proof is not an option. It has the same scheme as option 2, so it
shows the cost of Decaf448 against Bandersnatch.

Each option also uses the Thin VRF of its suite. The OOM rings have tables of their keys
(`Ring::with_tables`): the fastest prove and verify of this crate, for a slower setup and more
memory. Date: 2026-12-10, commit `124b106` with `benches/jam.rs`. The method is at the end.

## Machine

- CPU: AMD Ryzen Threadripper 3970X 32-Core (64 threads)
- RAM: 64 GB
- OS: Arch Linux, kernel 7.3.6
- Rust: 1.98.1 (48a229cea 2026-09-01)

## Summary for 1024 Keys

JAM has 1023 validators. For 1023 keys the SNARK domain (2048) and the OOM slots (1024) are the
same as for 1024 keys.

|                                       | Bandersnatch SNARK | Bandersnatch OOM |   Decaf448 OOM |
|:--------------------------------------|-------------------:|-----------------:|---------------:|
| Ring VRF prove                        |           393.5 ms |         19.84 ms |       76.96 ms |
| Ring VRF verify, one proof            |           3.089 ms |         7.752 ms |       30.55 ms |
| Ring VRF verify, batch of 16          |           11.10 ms |         11.77 ms |       47.12 ms |
| Ring VRF verify, batch of 16, a proof |            0.69 ms |          0.74 ms |        2.94 ms |
| Ring setup, for each new ring         |           125.0 ms |         54.56 ms |       185.1 ms |
| OOM ring setup without tables         |                  - |         1.833 ms |       907.7 us |
| Ring VRF proof size                   |              752 B |           1024 B |         1792 B |
| Thin VRF prove                        |           122.2 us |         122.2 us |       587.5 us |
| Thin VRF verify                       |           112.2 us |         112.2 us |       420.9 us |
| Thin VRF proof size                   |               64 B |             64 B |          112 B |
| Ring data of the verifier             |  144 B, commitment |    32768 B, keys |  57344 B, keys |
| Memory of the key tables              |                  - |          2.89 MB |        9.98 MB |
| Trusted setup                         |                Yes |               No |             No |
| Security level of the suite           |     about 128 bits |   about 128 bits | about 224 bits |

Decaf448 OOM against the option of now (Bandersnatch SNARK), for 1024 keys:

- Ring VRF prove is 5.1 times faster.
- Ring VRF verify is 9.9 times slower for one proof, and 4.2 times slower in a batch of 16.
- The ring setup is 1.5 times slower with the tables, and 138 times faster without them.
- The Ring VRF proof is 2.4 times larger.
- Thin VRF is 4.8 times slower to prove and 3.8 times slower to verify, and its proof is 1.75
  times larger.
- There is no trusted setup, and the security level is about 224 bits in place of 128 bits.
- The verifier reads each key of the ring (57344 bytes), not a commitment of 144 bytes, and
  keeps tables of 9.98 MB.

Decaf448 against Bandersnatch, with the same OOM scheme, for all ring sizes: prove, verify and
batch verify cost 3.5 to 4.0 times as much, and the setup with tables 2.2 to 3.4 times as much.
The proof and the keys are 1.75 times larger, and the tables 3.5 times larger.

## Ring VRF for Each Ring Size

The SNARK setup of each ring has the smallest domain for its keys. If one setup of domain 2048
serves all rings, each SNARK value is the value of the row of 1024 keys. An OOM ring of `n` keys
has `4^m >= n` slots and a proof with `m` digits. Each slot after the keys holds a padding
element.

Shape and proof size:

| Keys | OOM digits (slots) | SNARK domain | Bandersnatch SNARK | Bandersnatch OOM | Decaf448 OOM |
|-----:|-------------------:|-------------:|-------------------:|-----------------:|-------------:|
|   16 |             2 (16) |          512 |              752 B |            640 B |       1120 B |
|   64 |             3 (64) |          512 |              752 B |            768 B |       1344 B |
|  256 |            4 (256) |         1024 |              752 B |            896 B |       1568 B |
| 1024 |           5 (1024) |         2048 |              752 B |           1024 B |       1792 B |

Prove:

| Keys | Bandersnatch SNARK | Bandersnatch OOM | Decaf448 OOM |
|-----:|-------------------:|-----------------:|-------------:|
|   16 |           123.0 ms |         1.555 ms |     6.271 ms |
|   64 |           122.9 ms |         2.655 ms |     10.41 ms |
|  256 |           216.7 ms |         6.205 ms |     24.41 ms |
| 1024 |           393.5 ms |         19.84 ms |     76.96 ms |

Verify, one proof:

| Keys | Bandersnatch SNARK | Bandersnatch OOM | Decaf448 OOM |
|-----:|-------------------:|-----------------:|-------------:|
|   16 |           3.103 ms |         709.5 us |     2.583 ms |
|   64 |           3.087 ms |         1.186 ms |     4.569 ms |
|  256 |           3.095 ms |         2.669 ms |     10.46 ms |
| 1024 |           3.089 ms |         7.752 ms |     30.55 ms |

Verify a batch of 16 proofs on one ring (total, and for each proof in ms):

| Keys | Bandersnatch SNARK | Bandersnatch OOM |     Decaf448 OOM |
|-----:|-------------------:|-----------------:|-----------------:|
|   16 |   11.06 ms (0.691) | 3.595 ms (0.225) | 12.61 ms (0.788) |
|   64 |   11.08 ms (0.692) | 4.273 ms (0.267) | 16.14 ms (1.009) |
|  256 |   11.06 ms (0.692) | 6.082 ms (0.380) | 23.61 ms (1.476) |
| 1024 |   11.10 ms (0.693) | 11.77 ms (0.735) | 47.12 ms (2.945) |

Ring setup, for each new ring (OOM with and without the tables):

| Keys | Bandersnatch SNARK | Bandersnatch OOM | Decaf448 OOM | Bandersnatch OOM, no tables | Decaf448 OOM, no tables |
|-----:|-------------------:|-----------------:|-------------:|----------------------------:|------------------------:|
|   16 |           36.72 ms |         1.649 ms |     3.573 ms |                    698.1 us |                346.5 us |
|   64 |           37.31 ms |         4.465 ms |     12.20 ms |                    1.060 ms |                493.7 us |
|  256 |           64.94 ms |         14.63 ms |     46.49 ms |                    1.434 ms |                660.2 us |
| 1024 |           125.0 ms |         54.56 ms |     185.1 ms |                    1.833 ms |                907.7 us |

Memory of the OOM key tables:

| Keys | Bandersnatch OOM | Decaf448 OOM |
|-----:|-----------------:|-------------:|
|   16 |          0.10 MB |      0.35 MB |
|   64 |          0.27 MB |      0.95 MB |
|  256 |          0.86 MB |      2.97 MB |
| 1024 |          2.89 MB |      9.98 MB |

## Facts That the Numbers Do Not Show

- Trusted setup. The SNARK needs a structured reference string (SRS) from a ceremony, on the
  pairing group BLS12-381. A person who knows the trapdoor of the SRS can forge proofs. The
  OOM proof needs no setup.
- Data of the verifier. The SNARK verifier needs the ring commitment (3 KZG commitments, 144
  bytes) and the fixed KZG parameters, so a chain can keep only the commitment. The OOM verifier
  reads each key of the ring.
- Tables of the keys. They are optional: `oom::Ring::new` makes a ring without them, and
  `Ring::with_tables` adds them. A proof is the same with and without tables, so each node can
  choose. For each key, the padding element and the blinding base `B`, the tables hold the
  multiples `2^(w i) * Y`, one for each window `i` of `w` bits of a scalar. The sum of the keys
  with their scalars, the largest part of prove and verify, then needs no doubles: one pass of
  Pippenger buckets for all windows. Each node makes them from the keys, so they are not data of
  the chain, but they take memory and time once for each ring. Without them, prove and verify
  are slower: see `ring` and `ring_tables` in `benches/SUMMARY.md`.
- Growth with the ring. The SNARK costs depend only on the domain, a power of 2. The OOM prove
  and verify have a term for each key, and each digit adds 128 bytes (Bandersnatch) or 224 bytes
  (Decaf448) to the proof.
- Security level. Bandersnatch has a group order of about 2^253 and a challenge of 16 bytes.
  Decaf448 has a group order of about 2^446 and a challenge of 28 bytes. The SNARK also depends
  on BLS12-381 and on the setup.
- Timing of the prover. The OOM prover of this crate runs in variable time: its time can show
  the position of the prover key in the ring.
- Threads. All values are for one thread. The SNARK backend (`w3f-ring-proof`, arkworks) has a
  `parallel` feature, which this bench does not turn on.
- Decaf448 has no pairing, so the SNARK of option 1 is not available on Decaf448.
- The Decaf448 values use the Solinas field of a fork of `ed448-goldilocks` (see Method). No
  release has it yet. With the release 0.14.0-pre.15, the Decaf448 OOM prove and verify with
  tables take 1.3 to 1.5 times as long, and the setup with tables 1.7 to 1.8 times
  (`benches/SUMMARY.md` at `6574e94` and at `5f6ec59`).

## Method

```sh
cargo bench --all-features --bench jam -- --quick
```

- Five runs, one after the other, pinned to one core (`taskset -c 8`), with no other bench,
  build or test at the same time. Each value is the median of the five runs. The values of one
  benchmark differ by up to 7 % between the runs (half of them by less than 1 %).
- Code: commit `124b106` of the branch `perfs`. A multi-scalar multiplication of less than 128
  terms uses Straus with one chain and signed 5-bit digits, and a larger one uses Pippenger with
  signed digits.
- Backends: arkworks 0.6 (no `asm`), `w3f-ring-proof` 0.0.11, `ed448-goldilocks` 0.14.0-pre.15
  with the Solinas field of davxy/elliptic-curves#1 (`82352abb`, a git dependency of
  `vrf-ad-decaf448`). Criterion 0.8.2.
- Each Ring VRF proof and each Thin VRF proof has one I/O pair. The Ring VRF prove makes a
  Pedersen VRF proof and a membership proof, and the verify checks both. The prover has the key
  `keys / 2`.
- The batch has the proofs of the keys 0 to 15, on one ring, each with its own input and
  additional data. The time includes `BatchItem::new` of each proof and `verify_batch`.
- Ring setup: OOM is `oom::Ring::new` and `Ring::with_tables`, and without tables only
  `oom::Ring::new`. SNARK is `Setup::keys` (prover key, and verifier key with the ring
  commitment), `Context::prover` and `Context::verifier`. The SRS is not timed: each ring gets
  one from `Setup::from_seed_insecure`.
- The memory of the tables is `(n + 2) * ceil((NUM_BITS + 1) / w)` elements of 128 bytes
  (Bandersnatch) or 256 bytes (Decaf448) in memory, with `w = floor(log2(n + 2)) + 2`.
- The OOM prove and verify values agree with the `ring_tables` rows of `benches/SUMMARY.md` (16,
  64, 256 and 1024 keys) within 11 % (-10.6 to +2.2 %). The runs of the summary are not pinned
  to one core.
