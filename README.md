# vrf-ad

Verifiable random functions with additional data (VRF-AD), generic over a cipher suite on a
prime-order group of the [`group`](https://docs.rs/group) crate, with `no_std` support.

A proof shows that each VRF output is its input times one secret key, and it binds the additional
data. One proof can have many I/O pairs.

## Schemes

- `tiny`: Schnorr proof `(c, s)`, the shortest proof.
- `thin`: Schnorr proof `(R, s)`, with batch verification.
- `pedersen`: the proof has a Pedersen commitment to the public key in place of the key
  ([BCHSV23](https://eprint.iacr.org/2023/002)), with batch verification.
- `ring`: a Pedersen VRF proof, and a membership proof that the committed key is in a ring, with
  batch verification. The membership proof is a type parameter:
  - `oom::Proof`, a one-out-of-many proof ([GK15](https://eprint.iacr.org/2014/764),
    [BCC+15](https://eprint.iacr.org/2015/643)) for each suite. It has no setup, and the verifier
    reads each key of the ring.
  - `snark::Proof` of `vrf-ad-bandersnatch` ([CSSV22](https://eprint.iacr.org/2022/1205)). It
    needs a KZG setup, and the verifier reads only a commitment to the ring.

## Crates

- `vrf-ad`: the schemes and the `Suite` trait, with no suite.
- [`vrf-ad-bandersnatch`](https://github.com/davxy/vrf-ad/tree/main/vrf-ad-bandersnatch): suites
  on Bandersnatch, with arkworks as the backend.
- [`vrf-ad-decaf448`](https://github.com/davxy/vrf-ad/tree/main/vrf-ad-decaf448): suite on
  Decaf448, with `ed448-goldilocks` as the backend.

## Example

A suite crate has the same types for its suite, without the parameter `S`.

```rust
use vrf_ad::{Error, Input, SecretKey, Suite, thin};

fn prove_and_verify<S: Suite>(seed: [u8; 32]) -> Result<[u8; 32], Error> {
    let secret = SecretKey::<S>::from_seed(seed);
    let io = secret.io_pair(Input::new(b"input")?);
    let proof = thin::Proof::prove(io, b"additional data", &secret);

    proof.verify(io, b"additional data", &secret.public_key())?;
    Ok(io.output.hash())
}
```

## Features

Both are on by default.

- `alloc`: the `ring` module, and faster proofs with many I/O pairs.
- `oom`: the `oom` module. It turns on `alloc`.

## Security

This code has no audit. Use it at your own risk.

- The one-out-of-many proof is new code. Its fixed vectors come from a Python implementation of the
  same author, not from an independent one.
- The backend of the suite multiplies the secrets, so the suite decides if the time depends on
  them. See the README of the suite crate.
- The time of the `oom` prover depends on the position of its key in the ring.
- The proofs are deterministic. Two Pedersen or Ring VRF proofs of one key for the same I/O pairs
  and additional data have the same key commitment. Thus they are linkable, also with no I/O pair.
- Secret scalars are erased on drop. The temporaries of the backend are not.

## License

[MIT](https://github.com/davxy/vrf-ad/blob/main/LICENSE)
