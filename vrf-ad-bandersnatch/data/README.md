# Data

Copies from the `data/` directory of ark-vrf 0.7.0, with no change:

- `srs/bls12-381-srs-2-11-uncompressed-zcash.bin`: the KZG parameters of the SNARK membership
  proof (`snark::PcsParams`), in the uncompressed arkworks encoding. Derived from the
  [Zcash powers of tau ceremony](https://zfnd.org/conclusion-of-the-powers-of-tau-ceremony):
  6145 G1 and 2 G2 powers, a domain of 2^11, for 1791 Bandersnatch keys.
- `vectors/ark-vrf/bandersnatch_sha-512_ell2_ring.json` and
  `vectors/ark-vrf/bandersnatch_v2_sha-512_ell2_ring.json`: the Ring VRF vectors of ark-vrf for the
  Bandersnatch suites v1 and v2. They use the SRS above and provers that do not blind.
  `tests/ark_vrf_compat.rs` checks them.

Not from ark-vrf:

- `vectors/bandersnatch_sha-512_ell2.json` and `vectors/bandersnatch_v2_sha-512_ell2.json`: vectors
  of the suites v1 and v2, with the two membership proofs. They come from
  [`scripts/vectors/bandersnatch.py`](https://github.com/davxy/vrf-ad/blob/main/scripts/vectors/bandersnatch.py),
  a second implementation, and have the fields of the
  [Decaf448 vectors](https://github.com/davxy/vrf-ad/blob/main/vrf-ad-decaf448/data/README.md)
  and two more. `tests/vectors.rs` checks them.
  - `ring_pks_com`: the commitment to the ring, for the SRS above and a domain of 512 rows.
  - `snark_proof`: the SNARK proof for the key commitment of `pedersen_proof`, from a prover that
    does not blind.
