//! Compatibility with ark-vrf: each test runs this crate and ark-vrf on the
//! same inputs, and the bytes must be equal.

#![cfg(feature = "bandersnatch")]

use ark_vrf::reexports::ark_ec::CurveGroup;
use ark_vrf::reexports::ark_ff::PrimeField as _;
use ark_vrf::reexports::ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_vrf::utils::Transcript;
use digest::{ExtendableOutput, Update, XofReader};
use group::ff::PrimeField;
use group::{Group, GroupEncoding};
use vrf_ad::Suite;
use vrf_ad::suites::bandersnatch::{
    BandersnatchPoint, BandersnatchScalar, BandersnatchSha512Ell2, BandersnatchSha512Ell2V2,
};

type ArkSuite = ark_vrf::suites::bandersnatch::BandersnatchSha512Ell2;
type ArkSuiteV2 = ark_vrf::suites::bandersnatch_v2::BandersnatchSha512Ell2;
type ArkPoint = ark_vrf::AffinePoint<ArkSuite>;
type ArkScalar = ark_vrf::ScalarField<ArkSuite>;

/// Bytes that are different for each length and each position.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|index| (31 * len + 7 * index) as u8).collect()
}

fn ark_bytes(value: &impl CanonicalSerialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    value.serialize_compressed(&mut bytes).unwrap();
    bytes
}

/// The two libraries put the suite identifier and the security level into
/// each hash. A difference changes all the bytes that a scheme gives.
fn suite_constants_agree<S: Suite, A: ark_vrf::Suite>() {
    assert_eq!(S::SUITE_ID, A::SUITE_ID);
    assert_eq!(8 * S::SECURITY_LEN, A::SECURITY_PARAMETER);
}

/// The input point of a proof is the hash of the input data, so a proof of
/// one library verifies in the other only with the same hash-to-group. The
/// data lengths go across two SHA-512 blocks.
fn hash_to_group_agrees<S: Suite, A: ark_vrf::Suite>() {
    for len in 0..=300 {
        let data = pattern(len);
        let ours = S::hash_to_group(&data);
        let theirs = A::data_to_point(&data).unwrap();
        assert_eq!(
            ours.to_bytes().as_ref(),
            ark_bytes(&theirs),
            "data length {len}"
        );
    }
}

/// Each challenge, nonce and output hash of a scheme is an output of the
/// XOF. The transcript of an ark-vrf suite with an empty label is its XOF
/// with no frame. The input lengths go across the SHA-512 block length, and
/// the pieces of the output go across the SHA-512 output length.
fn xof_agrees<S: Suite, A: ark_vrf::Suite>() {
    for input_len in [0, 1, 63, 64, 65, 127, 128, 129, 300] {
        let input = pattern(input_len);
        let mut ours = S::Xof::default();
        ours.update(&input);
        let mut ours = ours.finalize_xof();
        let mut theirs = A::Transcript::new(&[]);
        theirs.absorb_raw(&input);

        for piece_len in [1, 31, 32, 64, 65, 200] {
            let mut our_piece = vec![0; piece_len];
            ours.read(&mut our_piece);
            let mut their_piece = vec![0; piece_len];
            theirs.squeeze_raw(&mut their_piece);
            assert_eq!(
                our_piece, their_piece,
                "input length {input_len}, piece length {piece_len}"
            );
        }
    }
}

macro_rules! suite_tests {
    ($name:ident, $ours:ty, $theirs:ty) => {
        mod $name {
            use super::*;

            #[test]
            fn suite_constants_agree() {
                super::suite_constants_agree::<$ours, $theirs>();
            }

            #[test]
            fn hash_to_group_agrees() {
                super::hash_to_group_agrees::<$ours, $theirs>();
            }

            #[test]
            fn xof_agrees() {
                super::xof_agrees::<$ours, $theirs>();
            }
        }
    };
}

suite_tests!(bandersnatch_v1, BandersnatchSha512Ell2, ArkSuite);
suite_tests!(bandersnatch_v2, BandersnatchSha512Ell2V2, ArkSuiteV2);

/// A public key is a multiple of the generator, so the two libraries give
/// the same key for a secret only with the same generator.
#[test]
fn generator_agrees() {
    let generator = <ArkSuite as ark_vrf::Suite>::GENERATOR;
    assert_eq!(
        BandersnatchPoint::generator().to_bytes().as_ref(),
        ark_bytes(&generator)
    );
}

/// Keys, proofs and outputs go from one library to the other as bytes. Thus
/// a scalar and a point must have the same bytes in the two libraries, and
/// each library must decode the bytes of the other to the same value.
#[test]
fn encodings_agree() {
    let edge_scalars = [0u64, 1, 2].map(ArkScalar::from).into_iter();
    let scalars = edge_scalars
        .chain([-ArkScalar::from(1u64)])
        .chain((64..128).map(|len| ArkScalar::from_le_bytes_mod_order(&pattern(len))));

    for their_scalar in scalars {
        let scalar_bytes: [u8; 32] = ark_bytes(&their_scalar).try_into().unwrap();
        let our_scalar = BandersnatchScalar::from_repr(scalar_bytes).unwrap();
        assert_eq!(our_scalar.to_repr(), scalar_bytes);
        assert_eq!(
            ArkScalar::deserialize_compressed(&our_scalar.to_repr()[..]).unwrap(),
            their_scalar
        );

        let generator = <ArkSuite as ark_vrf::Suite>::GENERATOR;
        let their_point = (generator * their_scalar).into_affine();
        let our_point = BandersnatchPoint::generator() * our_scalar;
        let point_bytes: [u8; 32] = ark_bytes(&their_point).try_into().unwrap();
        assert_eq!(our_point.to_bytes(), point_bytes);
        assert_eq!(
            BandersnatchPoint::from_bytes(&point_bytes).unwrap(),
            our_point
        );
        assert_eq!(
            ArkPoint::deserialize_compressed(&our_point.to_bytes()[..]).unwrap(),
            their_point
        );
    }
}
