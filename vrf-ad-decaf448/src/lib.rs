//! Suite on the Decaf448 group
//! ([RFC 9496](https://www.rfc-editor.org/rfc/rfc9496)), with the pre-release
//! `ed448-goldilocks` 0.14.0-pre.15 as the backend.
//!
//! The types of `vrf-ad` are here for the suite. The `alloc` feature makes the
//! proofs with many I/O pairs faster. The `oom` feature adds the `oom` and
//! `ring` modules and turns on `alloc`. Both are on by default.

#![no_std]
#![deny(unsafe_code)]
#![warn(missing_docs)]

use ed448_goldilocks::hash2curve::GroupDigest;
use ed448_goldilocks::{Decaf448, DecafPoint};
use group::GroupEncoding;
use shake::Shake256;
use vrf_ad::HASH_TO_GROUP_TAG;

/// Suite `Decaf448-SHAKE256-v1`.
///
/// - XOF: SHAKE256.
/// - Hash-to-group: the RFC 9380 suite `decaf448_XOF:SHAKE256_D448MAP_RO_`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decaf448Shake256;

impl Suite for Decaf448Shake256 {
    const SUITE_ID: &'static [u8] = b"Decaf448-SHAKE256-v1";
    const SECURITY_LEN: usize = 28;
    type Group = DecafPoint;
    type Xof = Shake256;

    fn hash_to_group(data: &[u8]) -> DecafPoint {
        let dst = [Self::SUITE_ID, &[HASH_TO_GROUP_TAG]];
        Decaf448::hash_from_bytes(&[data], &dst).expect("the DST is not empty")
    }

    /// The encoding of the generator in RFC 9496.
    fn generator_bytes() -> <DecafPoint as GroupEncoding>::Repr {
        let mut bytes = [0x33; 56];
        bytes[..28].fill(0x66);
        bytes.into()
    }
}

vrf_ad::suite_types!(Decaf448Shake256);
#[cfg(feature = "oom")]
vrf_ad::ring_suite_types!(Decaf448Shake256);

#[cfg(test)]
mod tests {
    use super::*;
    use digest::{ExtendableOutput, Update};
    use ed448_goldilocks::elliptic_curve::bigint::U448;
    use ed448_goldilocks::{DecafScalar, ORDER};
    use group::ff::PrimeField;
    use group::{Group, GroupEncoding};

    vrf_ad::suite_tests!(Decaf448Shake256);

    /// Another implementation of the suite must get the same input from the
    /// same data: `expand_message_xof` of RFC 9380 with SHAKE256 to 112 bytes
    /// and the DST `SUITE_ID || 0x60`, then the element derivation of RFC 9496.
    #[test]
    fn input_follows_rfc9380() {
        let data = b"input";
        let mut uniform_bytes = [0; 112];
        Shake256::default()
            .chain(data)
            .chain(112u16.to_be_bytes())
            .chain(Decaf448Shake256::SUITE_ID)
            .chain([0x60, Decaf448Shake256::SUITE_ID.len() as u8 + 1])
            .finalize_xof_into(&mut uniform_bytes);
        assert_eq!(
            Decaf448Shake256::hash_to_group(data),
            DecafPoint::from_uniform_bytes(&uniform_bytes)
        );
    }

    /// The bytes of a public key, an output or a proof must identify it, so
    /// each decoder must accept one encoding for each value. An element is
    /// encoded as a field element `s`, and `p - s` is the same element for a
    /// decoder that does not check the sign. For the identity, `p - 0` is the
    /// identity for a decoder that does not check the range. The alias of a
    /// scalar `x` is `x + q`.
    #[test]
    fn one_value_has_one_encoding() {
        let le_bytes = |value: U448| {
            let mut bytes = <DecafPoint as GroupEncoding>::Repr::default();
            bytes.copy_from_slice(value.to_le_bytes().as_ref());
            bytes
        };

        let mut field_modulus = [0xff; 56];
        field_modulus[28] = 0xfe;
        let field_modulus = U448::from_le_slice(&field_modulus);
        let generator = DecafPoint::generator();
        for element in [DecafPoint::identity(), generator, generator.double()] {
            let alias =
                le_bytes(field_modulus.wrapping_sub(&U448::from_le_slice(&element.to_bytes())));
            assert!(bool::from(DecafPoint::from_bytes(&alias).is_none()));
        }

        for scalar in [DecafScalar::ZERO, DecafScalar::ONE, -DecafScalar::ONE] {
            let alias = le_bytes(U448::from_le_slice(&scalar.to_repr()).wrapping_add(&ORDER));
            assert_eq!(DecafScalar::from_bytes_mod_order(&alias), scalar);
            assert!(bool::from(DecafScalar::from_repr(alias).is_none()));
        }
    }

    /// The const assertions on `SECURITY_LEN` run only when a scheme is
    /// compiled for the suite. The encoding is part of the protocol: a
    /// challenge of 28 bytes, then a scalar of 56 bytes.
    #[test]
    fn tiny_proof_round_trip() {
        let key = SecretKey::from_seed([1; 32]);
        let io = key.io_pair(Input::new(b"input").unwrap());
        let proof = tiny::Proof::prove(io, b"ad", &key);
        assert_eq!(proof.verify(io, b"ad", &key.public_key()), Ok(()));

        let mut bytes = [0; 84];
        proof.encode(&mut bytes).unwrap();
        assert_eq!(tiny::Proof::decode(&bytes), Ok(proof));
    }

    /// No other test runs Thin VRF on this group. The encoding is part of the
    /// protocol: an element, then a scalar, each of 56 bytes.
    #[test]
    fn thin_proof_round_trip() {
        let key = SecretKey::from_seed([1; 32]);
        let io = key.io_pair(Input::new(b"input").unwrap());
        let proof = thin::Proof::prove(io, b"ad", &key);
        assert_eq!(proof.verify(io, b"ad", &key.public_key()), Ok(()));

        let mut bytes = [0; 112];
        proof.encode(&mut bytes).unwrap();
        assert_eq!(thin::Proof::decode(&bytes), Ok(proof));
    }

    /// An element and a scalar have 56 bytes.
    #[test]
    fn ring_proof_round_trip() {
        vrf_ad::test_utils::proof_round_trip::<Decaf448Shake256>(20 * 56);
    }
}
