//! Suites on the Bandersnatch curve
//! ([ePrint 2021/1152](https://eprint.iacr.org/2021/1152)), with arkworks as
//! the backend. It needs `alloc`.
//!
//! The `snark` feature adds the `snark` module, a membership proof for the
//! Ring VRF with a KZG setup, and the `getrandom` feature gives its prover the
//! system random source. No feature is on by default.
//!
//! The modules `v1` and `v2` have the suites and the types of `vrf-ad` for
//! each. With the `snark` feature, their `ring` types use the `snark`
//! membership proof. The crate root has the items of `v1`, the default.

#![no_std]
#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "snark")]
extern crate alloc;

mod arkworks;
#[cfg(feature = "snark")]
pub mod snark;

pub use v1::*;

use ark_ed_on_bls12_381_bandersnatch::{EdwardsProjective, Fr};
use ark_ff::MontFp;
use arkworks::{ArkCurve, ArkPoint, ArkScalar};

/// Bandersnatch curve: the parameter of the point and scalar types.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bandersnatch;

impl ArkCurve for Bandersnatch {
    type Group = EdwardsProjective;
    type PointBytes = [u8; 32];
    type ScalarBytes = [u8; 32];

    const MODULUS: &'static str =
        "0x1cfb69d4ca675f520cce760202687600ff8f87007419047174fd06b52876e7e1";
    const TWO_INV: Fr =
        MontFp!("6554484396890773809930967563523245729654577946720285125893201653364843836401");
    const ROOT_OF_UNITY_INV: Fr =
        MontFp!("8475819150965427530518943927044816042716886812168672656795784280729298047488");
    const DELTA: Fr = MontFp!("1104427674243920646305299201");
}

/// Point of the Bandersnatch prime-order subgroup.
pub type BandersnatchPoint = ArkPoint<Bandersnatch>;

/// Scalar of the Bandersnatch prime-order subgroup.
pub type BandersnatchScalar = ArkScalar<Bandersnatch>;

/// Compressed arkworks encoding of the generator of [`BandersnatchPoint`].
const GENERATOR_BYTES: [u8; 32] = [
    0x66, 0x41, 0x97, 0xcc, 0xb6, 0x67, 0x31, 0x5e, 0x60, 0x64, 0xe4, 0xee, 0x81, 0xad, 0x8c, 0x35,
    0x86, 0xd5, 0xdc, 0xba, 0x50, 0x8b, 0x7d, 0x15, 0x0f, 0x3e, 0x12, 0xda, 0x9e, 0x66, 0x6c, 0x2a,
];

/// Suite `Bandersnatch-SHA512-ELL2-v1` and its types. The crate root has
/// the same items.
pub mod v1 {
    use crate::{BandersnatchPoint, GENERATOR_BYTES};
    use ark_ed_on_bls12_381_bandersnatch::EdwardsAffine;
    use ark_ff::MontFp;
    use sha2::Sha512;
    use vrf_ad::hash_to_curve;
    use vrf_ad::xof::DigestXof;

    /// Suite `Bandersnatch-SHA512-ELL2-v1`.
    ///
    /// - XOF: SHA-512 in counter mode.
    /// - Hash-to-group: Elligator2 with `expand_message_xmd` and SHA-512, with
    ///   the `Z_pad` length of arkworks 0.6.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BandersnatchSha512Ell2;

    impl Suite for BandersnatchSha512Ell2 {
        const SUITE_ID: &'static [u8] = b"Bandersnatch-SHA512-ELL2-v1";
        const SECURITY_LEN: usize = 16;
        type Group = BandersnatchPoint;
        type Xof = DigestXof<Sha512>;

        fn hash_to_group(data: &[u8]) -> BandersnatchPoint {
            hash_to_curve::ell2_xmd_element_pad::<Self, Sha512>(data)
        }

        fn generator_bytes() -> [u8; 32] {
            GENERATOR_BYTES
        }

        fn blinding_base() -> BandersnatchPoint {
            const BLINDING_BASE: EdwardsAffine = EdwardsAffine::new_unchecked(
                MontFp!(
                    "23335687741101763108036518445642207119627658113885888016488710494487028845889"
                ),
                MontFp!(
                    "5552214580375038693022409684979828600325210968745774080859660443337357929963"
                ),
            );
            BandersnatchPoint::from_subgroup_point(BLINDING_BASE)
        }

        fn padding() -> BandersnatchPoint {
            const PADDING: EdwardsAffine = EdwardsAffine::new_unchecked(
                MontFp!(
                    "26913883415342152801331916189968962157924271221160514298872262294143390094043"
                ),
                MontFp!(
                    "30874728313203001508631936119690348239461579770372782660098261717479009115354"
                ),
            );
            BandersnatchPoint::from_subgroup_point(PADDING)
        }
    }

    #[cfg(feature = "snark")]
    impl crate::snark::SnarkSuite for BandersnatchSha512Ell2 {
        type Pairing = ark_bls12_381::Bls12_381;

        fn accumulator_base() -> BandersnatchPoint {
            const ACCUMULATOR_BASE: EdwardsAffine = EdwardsAffine::new_unchecked(
                MontFp!(
                    "14056632001415368875257708737821299882600475929746323097150942355715730684350"
                ),
                MontFp!(
                    "10322661992765989500407719465917595459409463902187386706652408883505670839210"
                ),
            );
            BandersnatchPoint::from_subgroup_point(ACCUMULATOR_BASE)
        }
    }

    vrf_ad::suite_types!(BandersnatchSha512Ell2);
    #[cfg(feature = "snark")]
    vrf_ad::ring_suite_types!(
        BandersnatchSha512Ell2,
        crate::snark::Proof<BandersnatchSha512Ell2>
    );
}

/// Suite `Bandersnatch-SHA512-ELL2-v2` and its types.
pub mod v2 {
    use crate::{BandersnatchPoint, GENERATOR_BYTES};
    use ark_ed_on_bls12_381_bandersnatch::EdwardsAffine;
    use ark_ff::MontFp;
    use sha2::Sha512;
    use vrf_ad::hash_to_curve;
    use vrf_ad::xof::DigestXof;

    /// Suite `Bandersnatch-SHA512-ELL2-v2`.
    ///
    /// - XOF: SHA-512 in counter mode.
    /// - Hash-to-group: Elligator2 with `expand_message_xmd` and SHA-512, with
    ///   the `Z_pad` length of RFC 9380.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BandersnatchSha512Ell2;

    impl Suite for BandersnatchSha512Ell2 {
        const SUITE_ID: &'static [u8] = b"Bandersnatch-SHA512-ELL2-v2";
        const SECURITY_LEN: usize = 16;
        type Group = BandersnatchPoint;
        type Xof = DigestXof<Sha512>;

        fn hash_to_group(data: &[u8]) -> BandersnatchPoint {
            hash_to_curve::ell2_xmd::<Self, Sha512>(data)
        }

        fn generator_bytes() -> [u8; 32] {
            GENERATOR_BYTES
        }

        fn blinding_base() -> BandersnatchPoint {
            const BLINDING_BASE: EdwardsAffine = EdwardsAffine::new_unchecked(
                MontFp!(
                    "22118296430398992055659154342014487674511290404553062345415468198994042557513"
                ),
                MontFp!(
                    "18459022064371835405469327450010492648577157228683351878003831466280791690623"
                ),
            );
            BandersnatchPoint::from_subgroup_point(BLINDING_BASE)
        }

        fn padding() -> BandersnatchPoint {
            const PADDING: EdwardsAffine = EdwardsAffine::new_unchecked(
                MontFp!(
                    "18789570585008552774270602428553056801045807996334418548416712705681035018569"
                ),
                MontFp!(
                    "14678106766635305884560840136502131745233404248640991555472450068125753994317"
                ),
            );
            BandersnatchPoint::from_subgroup_point(PADDING)
        }
    }

    #[cfg(feature = "snark")]
    impl crate::snark::SnarkSuite for BandersnatchSha512Ell2 {
        type Pairing = ark_bls12_381::Bls12_381;

        fn accumulator_base() -> BandersnatchPoint {
            const ACCUMULATOR_BASE: EdwardsAffine = EdwardsAffine::new_unchecked(
                MontFp!(
                    "13464469348211009478996801625416047694368983200892816868679829969586642297960"
                ),
                MontFp!(
                    "3798694867683671293969902550342975803355534254442652542336263418633380224327"
                ),
            );
            BandersnatchPoint::from_subgroup_point(ACCUMULATOR_BASE)
        }
    }

    vrf_ad::suite_types!(BandersnatchSha512Ell2);
    #[cfg(feature = "snark")]
    vrf_ad::ring_suite_types!(
        BandersnatchSha512Ell2,
        crate::snark::Proof<BandersnatchSha512Ell2>
    );
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::format;

    crate::arkworks::tests::curve_tests!(Bandersnatch);
    vrf_ad::suite_tests!(BandersnatchSha512Ell2);

    /// An element and a scalar have 32 bytes.
    #[test]
    fn ring_proof_round_trip() {
        vrf_ad::test_utils::proof_round_trip::<BandersnatchSha512Ell2>(20 * 32);
    }

    /// One `{:?}` on a key in the log of an application must not disclose
    /// the scalar. The output shows the public key, which is the scalar in the
    /// toy group of the `vrf-ad` tests, so the test is in a suite crate.
    #[test]
    fn key_debug_redacts_scalar() {
        let key = SecretKey::from_seed([1; 32]);
        let output = format!("{key:?}");
        assert!(!output.contains(&format!("{:?}", key.scalar().expose_secret())));
    }

    #[cfg(feature = "snark")]
    mod snark {
        use super::*;

        crate::snark::tests::snark_tests!(BandersnatchSha512Ell2);

        #[test]
        #[should_panic(expected = "the PIOP domain size fits in a usize")]
        fn huge_ring_size_panics() {
            crate::snark::tests::huge_ring_size_panics::<BandersnatchSha512Ell2>();
        }
    }

    mod v2 {
        use crate::v2::BandersnatchSha512Ell2;

        vrf_ad::suite_tests!(BandersnatchSha512Ell2);

        #[cfg(feature = "snark")]
        crate::snark::tests::snark_tests!(
            BandersnatchSha512Ell2:
            accumulator_base_is_the_hash,
            no_element_gives_an_exceptional_sum,
            proofs_verify_and_bind_the_statement,
        );
    }
}
