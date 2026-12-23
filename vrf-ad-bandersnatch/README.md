# vrf-ad-bandersnatch

Suites for [`vrf-ad`](https://github.com/davxy/vrf-ad) on the Bandersnatch curve
([ePrint 2021/1152](https://eprint.iacr.org/2021/1152)), with arkworks as the backend. The crate
is `no_std` and needs `alloc`.

## Suites

- `v1::BandersnatchSha512Ell2`, with the identifier `Bandersnatch-SHA512-ELL2-v1`. Its
  hash-to-curve has the `Z_pad` length of arkworks 0.6. This is the default suite: the crate root
  has the items of `v1`.
- `v2::BandersnatchSha512Ell2`, with the identifier `Bandersnatch-SHA512-ELL2-v2`. Its
  hash-to-curve has the `Z_pad` length of RFC 9380.

The keys, the outputs and the proofs of both suites are compatible with
[ark-vrf](https://github.com/davxy/ark-vrf) 0.7.0.

## Example

```rust
use vrf_ad_bandersnatch::{Error, Input, IoPair, Output, PublicKey, SecretKey, thin};

fn main() -> Result<(), Error> {
    // Use a random secret seed.
    let secret = SecretKey::from_seed([1; 32]);
    let io = secret.io_pair(Input::new(b"input")?);
    let proof = thin::Proof::prove(io, b"additional data", &secret);

    let public_bytes = secret.public_key().to_bytes();
    let output_bytes = io.output.to_bytes();
    let mut proof_bytes = [0; 64];
    proof.encode(&mut proof_bytes)?;

    // The verifier hashes the input data.
    let public = PublicKey::from_bytes(&public_bytes)?;
    let io = IoPair {
        input: Input::new(b"input")?,
        output: Output::from_bytes(&output_bytes)?,
    };
    let proof = thin::Proof::decode(&proof_bytes)?;
    proof.verify(io, b"additional data", &public)?;
    let _random: [u8; 32] = io.output.hash();
    Ok(())
}
```

## Features

No feature is on by default.

- `snark`: the `snark` module, a membership proof for the Ring VRF with a KZG setup
  ([CSSV22](https://eprint.iacr.org/2022/1205)), and the `ring` types of both suites.
- `getrandom`: gives the `snark` prover the random source of the system. It turns on `snark`.
  With no random source, the prover panics.

## Security

This code has no audit. The arkworks crates and `w3f-ring-proof` also have none. Use it at your
own risk.

- arkworks multiplies the secret scalars in variable time. An attacker who can measure the time of
  a prover can get data about its secret key.
- The KZG setup must come from a ceremony. Anybody who knows its trapdoor can forge Ring VRF
  proofs. `Setup::from_seed_insecure` and `Setup::from_rand_insecure` are only for tests.
- Each key of a ring must come with a proof of possession of its secret key. `Setup::keys` does
  not check this.
- The proofs of `Context::new_insecure` show the prover. Use it only for test vectors.

The [Security section of `vrf-ad`](https://github.com/davxy/vrf-ad#security) also applies.

## License

[MIT](https://github.com/davxy/vrf-ad/blob/main/LICENSE)
