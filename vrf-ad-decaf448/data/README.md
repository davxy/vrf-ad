# Data

`vectors/decaf448_shake256.json` has the fixed vectors of the suite `Decaf448-SHAKE256-v1`. They
come from
[`scripts/vectors/decaf448.py`](https://github.com/davxy/vrf-ad/blob/main/scripts/vectors/decaf448.py),
a second implementation of the suite and of the schemes. `tests/vectors.rs` checks them.

The values are hex strings. A field with more than one element has their encodings with no
separator.

- `seed`, `sk`, `pk`: the seed, the secret scalar and the public key of the prover.
- `alpha`: the data of the inputs, with a comma between two inputs. It is empty for no input and
  for one empty input: `h` shows the number of inputs.
- `ad`: the additional data.
- `h`, `gamma`, `beta`: the inputs, the outputs, and the 32-byte hashes of the outputs.
- `tiny_proof`, `thin_proof`, `pedersen_proof`: the proofs.
- `blinding`: the blinding factor of `pedersen_proof`.
- `ring_pks`: the keys of the ring.
- `oom_proof`: the one-out-of-many proof for the key commitment of `pedersen_proof`. The Ring VRF
  proof is `pedersen_proof || oom_proof`.
