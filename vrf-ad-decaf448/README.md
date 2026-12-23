# vrf-ad-decaf448

Suite for [`vrf-ad`](https://github.com/davxy/vrf-ad) on the Decaf448 group
([RFC 9496](https://www.rfc-editor.org/rfc/rfc9496)), with `ed448-goldilocks` as the backend. The
crate is `no_std`.

The suite is `Decaf448Shake256`, with the identifier `Decaf448-SHAKE256-v1`. Its XOF is SHAKE256,
and its hash-to-group is the RFC 9380 suite `decaf448_XOF:SHAKE256_D448MAP_RO_`.

The backend is the pre-release 0.14.0-pre.15. The dependency has this exact version, because a
later pre-release can change the API.

## Example

```rust
use vrf_ad_decaf448::{Error, Input, IoPair, Output, PublicKey, SecretKey, tiny};

fn main() -> Result<(), Error> {
    // Use a random secret seed.
    let secret = SecretKey::from_seed([1; 32]);
    let io = secret.io_pair(Input::new(b"input")?);
    let proof = tiny::Proof::prove(io, b"additional data", &secret);

    let public_bytes = secret.public_key().to_bytes();
    let output_bytes = io.output.to_bytes();
    let mut proof_bytes = [0; 84];
    proof.encode(&mut proof_bytes)?;

    // The verifier hashes the input data.
    let public = PublicKey::from_bytes(&public_bytes)?;
    let io = IoPair {
        input: Input::new(b"input")?,
        output: Output::from_bytes(&output_bytes)?,
    };
    let proof = tiny::Proof::decode(&proof_bytes)?;
    proof.verify(io, b"additional data", &public)?;
    let _random: [u8; 32] = io.output.hash();
    Ok(())
}
```

## Features

Both are on by default.

- `alloc`: faster proofs with many I/O pairs.
- `oom`: the `oom` and `ring` modules, a Ring VRF with a one-out-of-many membership proof and no
  setup. It turns on `alloc`.

## Security

This code has no audit, and `ed448-goldilocks` also has none. Use it at your own risk.

The backend does not branch on the bits of a secret scalar when it multiplies.

The [Security section of `vrf-ad`](https://github.com/davxy/vrf-ad#security) also applies.

## License

[MIT](https://github.com/davxy/vrf-ad/blob/main/LICENSE)
