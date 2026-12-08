//! Compatibility with ark-vrf: each test runs this crate and ark-vrf on the
//! same inputs, and the bytes must be equal.
//!
//! Tested, for the Bandersnatch suites v1 and v2:
//!
//! - `SUITE_ID` and the security level.
//! - `hash_to_group` against `data_to_point`.
//! - `Suite::Xof` against the ark-vrf transcript with an empty label,
//!   through `absorb_raw` and `squeeze_raw`.
//! - `SecretKey::from_seed`: the scalar and the public key. The derivation
//!   uses the nonce function of the proofs.
//! - `Input::new`, `SecretKey::io_pair` and `Output::hash`.
//! - Tiny VRF: the proof bytes with zero to three I/O pairs, and the
//!   verification of the proofs of the other library.
//! - `Suite::blinding_base` against `BLINDING_BASE`.
//! - Pedersen VRF: the proof bytes and the blinding factor with zero to
//!   three I/O pairs, and the verification of the proofs of the other
//!   library.
//!
//! Tested for the group, which v1 and v2 share:
//!
//! - The generator, and the bytes of scalars and of their multiples of the
//!   generator, which each library decodes.
//! - `SecretScalar`: the bytes of each library, which the other decodes,
//!   and `mul_element` against `mul_point`.
//! - The strings that each library accepts as an element or a scalar, with
//!   the decoders of an ark-vrf proof: bit flips of valid encodings, the
//!   moduli, and pseudo-random strings.
//! - The same strings as a public key and as an output, with the ark-vrf
//!   `PublicKey` and `Output` decoders.
//! - The strings that each library accepts as a Tiny VRF proof, with the
//!   scalar strings as `s`.
//! - The strings that each library accepts as a Pedersen VRF proof, with one
//!   string of each class in each part. ark-vrf decodes a key commitment
//!   that is the identity and rejects it in `verify`. This crate rejects it
//!   in the decoder.
//!
//! Not tested:
//!
//! - `SecretKey::from_rand`: ark-vrf takes an RNG of `rand_core` 0.6. A unit
//!   test checks that it is `from_seed` of 32 bytes of the RNG, as in ark-vrf.
//! - `Input::new` of data that hashes to the identity: no such data is known.
//!   A unit test checks the rejection with a toy suite.
//! - A Tiny or Pedersen VRF proof with trailing bytes: ark-vrf accepts it,
//!   and this crate rejects it.
//! - The Pedersen VRF batch verifier. It gives only accept or reject, and its
//!   weights stay in the verifier. The tests of the proof bytes and of the
//!   cross verification cover its inputs.
//! - Thin and Ring VRF, and the hedged nonce. This crate does not have them
//!   yet.

#![cfg(feature = "bandersnatch")]

use ark_vrf::pedersen::PedersenSuite;
use ark_vrf::reexports::ark_ec::CurveGroup;
use ark_vrf::reexports::ark_ff::{BigInteger, PrimeField as _};
use ark_vrf::reexports::ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_vrf::utils::Transcript;
use digest::{ExtendableOutput, Update, XofReader};
use group::ff::PrimeField;
use group::{Group, GroupEncoding};
use std::collections::BTreeSet;
use vrf_ad::suites::bandersnatch::{
    BandersnatchPoint, BandersnatchScalar, BandersnatchSha512Ell2, BandersnatchSha512Ell2V2,
};
use vrf_ad::{Input, Output, PublicKey, SecretKey, SecretScalar, Suite, pedersen, tiny};

type ArkSuite = ark_vrf::suites::bandersnatch::BandersnatchSha512Ell2;
type ArkSuiteV2 = ark_vrf::suites::bandersnatch_v2::BandersnatchSha512Ell2;
type ArkPoint = ark_vrf::AffinePoint<ArkSuite>;
type ArkScalar = ark_vrf::ScalarField<ArkSuite>;
type ArkBase = ark_vrf::BaseField<ArkSuite>;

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

/// A user who stores only the seed must get the same key from the two
/// libraries. The derivation uses the nonce function of the proofs.
fn secret_keys_agree<S: Suite, A: ark_vrf::Suite>() {
    let seeds = [[0; 32], [0xff; 32]]
        .into_iter()
        .chain(random_strings(16).map(|bytes| bytes.try_into().unwrap()));
    for seed in seeds {
        let ours = SecretKey::<S>::from_seed(seed);
        let theirs = ark_vrf::SecretKey::<A>::from_seed(seed);
        assert_eq!(
            ours.scalar().expose_secret().to_repr().as_ref(),
            ark_bytes(theirs.scalar().expose_secret()),
            "seed {seed:02x?}"
        );
        assert_eq!(
            ours.public_key().to_bytes().as_ref(),
            ark_bytes(&theirs.public_key()),
            "seed {seed:02x?}"
        );
    }
}

/// The application uses the hash of the output as its random value, so the
/// two libraries must give the same output and hash for one key and one
/// input. The input lengths go across the SHA-512 block length.
fn io_pairs_agree<S: Suite, A: ark_vrf::Suite>() {
    for seed in [[0; 32], [0xff; 32]] {
        let ours = SecretKey::<S>::from_seed(seed);
        let theirs = ark_vrf::SecretKey::<A>::from_seed(seed);
        for len in [0, 1, 32, 200] {
            let data = pattern(len);
            let our_pair = ours.io_pair(Input::new(&data).unwrap());
            let their_pair = theirs.io_pair(ark_vrf::Input::new(&data).unwrap());
            let context = format!("seed {seed:02x?}, data length {len}");
            assert_eq!(
                our_pair.input.into_element().to_bytes().as_ref(),
                ark_bytes(&their_pair.input.into_affine()),
                "{context}"
            );
            assert_eq!(
                our_pair.output.to_bytes().as_ref(),
                ark_bytes(&their_pair.output),
                "{context}"
            );
            assert_eq!(
                our_pair.output.hash::<32>(),
                their_pair.output.hash::<32>(),
                "{context}"
            );
            assert_eq!(
                our_pair.output.hash::<64>(),
                their_pair.output.hash::<64>(),
                "{context}"
            );
        }
    }
}

/// The two libraries must give the same proof bytes, because the proof is
/// deterministic, and each must verify the proofs of the other. The pair
/// counts go from none, a proof of the key alone, to more than one, where
/// the weights merge the pairs.
fn tiny_proofs_agree<S: Suite, A: ark_vrf::Suite>() {
    for seed in [[0; 32], [0xff; 32]] {
        let ours = SecretKey::<S>::from_seed(seed);
        let theirs = ark_vrf::SecretKey::<A>::from_seed(seed);
        let inputs: Vec<_> = (0..3).map(pattern).collect();
        let our_ios: Vec<_> = inputs
            .iter()
            .map(|data| ours.io_pair(Input::new(data).unwrap()))
            .collect();
        let their_ios: Vec<_> = inputs
            .iter()
            .map(|data| theirs.io_pair(ark_vrf::Input::new(data).unwrap()))
            .collect();

        for count in 0..=inputs.len() {
            for ad in [vec![], pattern(200)] {
                let context = format!("seed {seed:02x?}, {count} pairs, ad length {}", ad.len());
                let our_ios = &our_ios[..count];
                let their_ios = &their_ios[..count];

                let our_proof = tiny::Proof::<S>::prove(our_ios, &ad, &ours);
                let mut our_bytes = vec![0; tiny::Proof::<S>::encoded_len()];
                our_proof.encode(&mut our_bytes).unwrap();
                let their_bytes =
                    ark_bytes(&ark_vrf::tiny::Proof::<A>::prove(their_ios, &ad, &theirs));
                assert_eq!(our_bytes, their_bytes, "{context}");

                let their_proof = tiny::Proof::<S>::decode(&their_bytes).unwrap();
                assert_eq!(
                    their_proof.verify(our_ios, &ad, &ours.public_key()),
                    Ok(()),
                    "{context}"
                );
                let our_proof =
                    ark_vrf::tiny::Proof::<A>::deserialize_compressed(&our_bytes[..]).unwrap();
                assert!(
                    our_proof
                        .verify(their_ios, &ad, &theirs.public_key())
                        .is_ok(),
                    "{context}"
                );
            }
        }
    }
}

/// Each key commitment is `Y + b * B`, so the two libraries give the same
/// Pedersen VRF proofs only with the same blinding base.
fn blinding_bases_agree<S: Suite, A: PedersenSuite>() {
    assert_eq!(
        S::blinding_base().to_bytes().as_ref(),
        ark_bytes(&A::BLINDING_BASE)
    );
}

/// The two libraries must give the same proof bytes and the same blinding
/// factor, because both are deterministic, and each must verify the proofs
/// of the other. With no pair `Ok` is the identity, and from two pairs the
/// weights merge them.
fn pedersen_proofs_agree<S: Suite, A: PedersenSuite>() {
    for seed in [[0; 32], [0xff; 32]] {
        let ours = SecretKey::<S>::from_seed(seed);
        let theirs = ark_vrf::SecretKey::<A>::from_seed(seed);
        let inputs: Vec<_> = (0..3).map(pattern).collect();
        let our_ios: Vec<_> = inputs
            .iter()
            .map(|data| ours.io_pair(Input::new(data).unwrap()))
            .collect();
        let their_ios: Vec<_> = inputs
            .iter()
            .map(|data| theirs.io_pair(ark_vrf::Input::new(data).unwrap()))
            .collect();

        for count in 0..=inputs.len() {
            for ad in [vec![], pattern(200)] {
                let context = format!("seed {seed:02x?}, {count} pairs, ad length {}", ad.len());
                let our_ios = &our_ios[..count];
                let their_ios = &their_ios[..count];

                let (our_proof, our_blinding) = pedersen::Proof::<S>::prove(our_ios, &ad, &ours);
                let mut our_bytes = vec![0; pedersen::Proof::<S>::encoded_len()];
                our_proof.encode(&mut our_bytes).unwrap();
                let (their_proof, their_blinding) =
                    ark_vrf::pedersen::Proof::<A>::prove(their_ios, &ad, &theirs);
                let their_bytes = ark_bytes(&their_proof);
                assert_eq!(our_bytes, their_bytes, "{context}");
                assert_eq!(
                    our_blinding.expose_secret().to_repr().as_ref(),
                    ark_bytes(their_blinding.expose_secret()),
                    "{context}"
                );

                let their_proof = pedersen::Proof::<S>::decode(&their_bytes).unwrap();
                assert_eq!(their_proof.verify(our_ios, &ad), Ok(()), "{context}");
                let our_proof =
                    ark_vrf::pedersen::Proof::<A>::deserialize_compressed(&our_bytes[..]).unwrap();
                assert!(our_proof.verify(their_ios, &ad).is_ok(), "{context}");
            }
        }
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

            #[test]
            fn secret_keys_agree() {
                super::secret_keys_agree::<$ours, $theirs>();
            }

            #[test]
            fn io_pairs_agree() {
                super::io_pairs_agree::<$ours, $theirs>();
            }

            #[test]
            fn tiny_proofs_agree() {
                super::tiny_proofs_agree::<$ours, $theirs>();
            }

            #[test]
            fn blinding_bases_agree() {
                super::blinding_bases_agree::<$ours, $theirs>();
            }

            #[test]
            fn pedersen_proofs_agree() {
                super::pedersen_proofs_agree::<$ours, $theirs>();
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

/// A secret key or a blinding factor that one library stores must give the
/// same products in the other. ark-vrf encodes `SecretScalar` with its own
/// derive, so the test uses those bytes and not the scalar bytes.
#[test]
fn secret_scalars_agree() {
    let generator = <ArkSuite as ark_vrf::Suite>::GENERATOR;
    let scalars = [ArkScalar::from(1u64), -ArkScalar::from(1u64)]
        .into_iter()
        .chain((64..128).map(|len| ArkScalar::from_le_bytes_mod_order(&pattern(len))));

    for scalar in scalars {
        let their_secret = ark_vrf::SecretScalar::<ArkSuite>::new(scalar);
        let bytes: [u8; 32] = ark_bytes(&their_secret).try_into().unwrap();
        let our_secret = SecretScalar::<BandersnatchSha512Ell2>::new(
            BandersnatchScalar::from_repr(bytes).unwrap(),
        );
        assert_eq!(
            our_secret
                .mul_element(BandersnatchPoint::generator())
                .to_bytes()
                .as_ref(),
            ark_bytes(&their_secret.mul_point(generator).into_affine())
        );

        let our_bytes = our_secret.expose_secret().to_repr();
        let decoded =
            ark_vrf::SecretScalar::<ArkSuite>::deserialize_compressed(&our_bytes[..]).unwrap();
        assert_eq!(decoded.expose_secret(), &scalar);
    }
}

/// Each string with one bit flipped.
fn bit_flips(bytes: Vec<u8>) -> impl Iterator<Item = Vec<u8>> {
    (0..8 * bytes.len()).map(move |bit| {
        let mut flipped = bytes.clone();
        flipped[bit / 8] ^= 1 << (bit % 8);
        flipped
    })
}

fn random_strings(count: usize) -> impl Iterator<Item = Vec<u8>> {
    let mut xof = <BandersnatchSha512Ell2 as Suite>::Xof::default().finalize_xof();
    (0..count).map(move |_| {
        let mut bytes = vec![0; 32];
        xof.read(&mut bytes);
        bytes
    })
}

fn modulus_and_next<B: BigInteger>(modulus: B) -> [Vec<u8>; 2] {
    let mut next = modulus;
    next.add_with_carry(&B::from(1u64));
    [modulus.to_bytes_le(), next.to_bytes_le()]
}

/// A thin VRF proof is a point and a scalar, and ark-vrf decodes them as in
/// its other proofs. Its point decoder is private, and it rejects strings
/// that the arkworks decoder accepts.
fn ark_vrf_proof_decodes(point: &[u8], scalar: &[u8]) -> bool {
    let proof = [point, scalar].concat();
    ark_vrf::thin::Proof::<ArkSuite>::deserialize_compressed(&proof[..]).is_ok()
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PointBytes {
    NoCurvePoint,
    SecondEncoding,
    OutsideSubgroup,
    Valid,
}

/// The class of a string, from the arkworks decoder with no subgroup check.
fn point_bytes(bytes: &[u8]) -> PointBytes {
    match ArkPoint::deserialize_compressed_unchecked(bytes) {
        Err(_) => PointBytes::NoCurvePoint,
        Ok(point) if ark_bytes(&point) != bytes => PointBytes::SecondEncoding,
        Ok(point) if !point.is_in_correct_subgroup_assuming_on_curve() => {
            PointBytes::OutsideSubgroup
        }
        Ok(_) => PointBytes::Valid,
    }
}

/// Strings of 32 bytes, with each class of `PointBytes`.
fn element_strings() -> impl Iterator<Item = Vec<u8>> {
    let identity = ark_bytes(&ArkPoint::zero());
    let generator = ark_bytes(&<ArkSuite as ark_vrf::Suite>::GENERATOR);
    let [modulus, modulus_next] = modulus_and_next(ArkBase::MODULUS);
    let unreduced = [modulus, modulus_next, vec![0xff; 32]];
    let unreduced_with_sign_flipped = unreduced.clone().map(|mut bytes| {
        bytes[31] ^= 0x80;
        bytes
    });
    [identity.clone()]
        .into_iter()
        .chain(bit_flips(identity))
        .chain(bit_flips(generator))
        .chain(unreduced)
        .chain(unreduced_with_sign_flipped)
        .chain(random_strings(64))
}

/// A proof that one library decodes and the other rejects verifies only in
/// one of them. Thus the element decoder of this crate must accept the same
/// strings as the point decoder of an ark-vrf proof.
#[test]
fn element_decoders_agree() {
    let scalar = ark_bytes(&ArkScalar::from(1u64));
    let mut classes = BTreeSet::new();
    for bytes in element_strings() {
        let ours = BandersnatchPoint::from_bytes(&bytes.as_slice().try_into().unwrap());
        assert_eq!(
            bool::from(ours.is_some()),
            ark_vrf_proof_decodes(&bytes, &scalar),
            "{bytes:02x?}"
        );
        classes.insert(point_bytes(&bytes));
    }
    use PointBytes::*;
    assert_eq!(
        classes,
        BTreeSet::from([NoCurvePoint, SecondEncoding, OutsideSubgroup, Valid])
    );
}

/// A public key or an output that one library decodes and the other rejects
/// gives proofs that verify only in one of them. The identity is an element,
/// but not a public key or an output.
#[test]
fn public_key_and_output_decoders_agree() {
    for bytes in element_strings() {
        let repr = bytes.as_slice().try_into().unwrap();
        let ours = PublicKey::<BandersnatchSha512Ell2>::from_bytes(&repr);
        let theirs = ark_vrf::PublicKey::<ArkSuite>::deserialize_compressed(&bytes[..]);
        assert_eq!(ours.is_ok(), theirs.is_ok(), "public key {bytes:02x?}");

        let ours = Output::<BandersnatchSha512Ell2>::from_bytes(&repr);
        let theirs = ark_vrf::Output::<ArkSuite>::deserialize_compressed(&bytes[..]);
        assert_eq!(ours.is_ok(), theirs.is_ok(), "output {bytes:02x?}");
    }
}

/// Strings of 32 bytes, below and above the order.
fn scalar_strings() -> impl Iterator<Item = Vec<u8>> {
    let [order, order_next] = modulus_and_next(ArkScalar::MODULUS);
    let minus_one = -ArkScalar::from(1u64);
    [ArkScalar::from(0u64), ArkScalar::from(1u64), minus_one]
        .into_iter()
        .flat_map(|scalar| bit_flips(ark_bytes(&scalar)))
        .chain([order, order_next, vec![0xff; 32]])
        .chain(random_strings(64))
}

/// The scalar decoder of this crate must accept the same strings as the
/// scalar decoder of an ark-vrf proof, for the reason of
/// `element_decoders_agree`.
#[test]
fn scalar_decoders_agree() {
    let [order, _] = modulus_and_next(ArkScalar::MODULUS);
    let generator = ark_bytes(&<ArkSuite as ark_vrf::Suite>::GENERATOR);
    let mut below_order = BTreeSet::new();
    for bytes in scalar_strings() {
        let ours = BandersnatchScalar::from_repr(bytes.as_slice().try_into().unwrap());
        assert_eq!(
            bool::from(ours.is_some()),
            ark_vrf_proof_decodes(&generator, &bytes),
            "{bytes:02x?}"
        );
        below_order.insert(bytes.iter().rev().lt(order.iter().rev()));
    }
    assert_eq!(below_order, BTreeSet::from([false, true]));
}

/// A Tiny VRF proof that one library decodes and the other rejects verifies
/// only in one of them. Each string of `SECURITY_LEN` bytes is a challenge
/// in the two libraries, so the strings change mostly `s`.
#[test]
fn tiny_proof_decoders_agree() {
    let challenge_len = BandersnatchSha512Ell2::SECURITY_LEN;
    let challenges = [vec![0; challenge_len], vec![0xff; challenge_len]]
        .into_iter()
        .chain(random_strings(2).map(|bytes| bytes[..challenge_len].to_vec()));
    let mut accepted = BTreeSet::new();
    for challenge in challenges {
        for s in scalar_strings() {
            let bytes = [challenge.as_slice(), &s].concat();
            let ours = tiny::Proof::<BandersnatchSha512Ell2>::decode(&bytes);
            let theirs = ark_vrf::tiny::Proof::<ArkSuite>::deserialize_compressed(&bytes[..]);
            assert_eq!(ours.is_ok(), theirs.is_ok(), "{bytes:02x?}");
            accepted.insert(ours.is_ok());
        }
    }
    assert_eq!(accepted, BTreeSet::from([false, true]));
}

/// A Pedersen VRF proof that one library decodes and the other rejects
/// verifies only in one of them. `element_decoders_agree` and
/// `scalar_decoders_agree` compare the decoders of one part on all the
/// strings, so each part here takes one string of each class, with valid
/// values in the other parts. The one difference is a key commitment that is
/// the identity.
#[test]
fn pedersen_proof_decoders_agree() {
    let generator = ark_bytes(&<ArkSuite as ark_vrf::Suite>::GENERATOR);
    let identity = ark_bytes(&ArkPoint::zero());
    let one = ark_bytes(&ArkScalar::from(1u64));
    let mut classes = BTreeSet::new();
    let element_samples: Vec<_> = element_strings()
        .filter(|bytes| classes.insert(point_bytes(bytes)))
        .chain([identity.clone(), generator.clone()])
        .collect();
    let [order, _] = modulus_and_next(ArkScalar::MODULUS);
    let scalar_samples = [ark_bytes(&-ArkScalar::from(1u64)), order];
    let valid = [&generator, &generator, &generator, &one, &one].map(|part| part.to_vec());
    let changed_parts = (0..3)
        .flat_map(|part| element_samples.iter().map(move |bytes| (part, bytes)))
        .chain((3..5).flat_map(|part| scalar_samples.iter().map(move |bytes| (part, bytes))));
    let mut accepted = BTreeSet::new();
    for (part, bytes) in changed_parts {
        let mut parts = valid.clone();
        parts[part] = bytes.clone();
        let identity_commitment = parts[0] == identity;
        let proof = parts.concat();
        let ours = pedersen::Proof::<BandersnatchSha512Ell2>::decode(&proof);
        let theirs = ark_vrf::pedersen::Proof::<ArkSuite>::deserialize_compressed(&proof[..]);
        assert_eq!(
            ours.is_ok(),
            theirs.is_ok() && !identity_commitment,
            "part {part}: {proof:02x?}"
        );
        accepted.insert(ours.is_ok());
    }
    assert_eq!(accepted, BTreeSet::from([false, true]));
}
