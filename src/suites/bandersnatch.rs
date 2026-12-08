//! Suites on the Bandersnatch curve
//! ([ePrint 2021/1152](https://eprint.iacr.org/2021/1152)), with arkworks as
//! the backend.

use crate::Suite;
use crate::arkworks::{ArkCurve, ArkPoint, ArkScalar};
use crate::hash_to_curve;
use crate::xof::DigestXof;
use ark_ed_on_bls12_381_bandersnatch::{EdwardsAffine, EdwardsProjective, Fr};
use ark_ff::MontFp;
use sha2::Sha512;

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
            MontFp!("5552214580375038693022409684979828600325210968745774080859660443337357929963"),
        );
        BandersnatchPoint::from_subgroup_point(BLINDING_BASE)
    }
}

/// Suite `Bandersnatch-SHA512-ELL2-v2`.
///
/// - XOF: SHA-512 in counter mode.
/// - Hash-to-group: Elligator2 with `expand_message_xmd` and SHA-512, with
///   the `Z_pad` length of RFC 9380.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BandersnatchSha512Ell2V2;

impl Suite for BandersnatchSha512Ell2V2 {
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
}

#[cfg(test)]
mod tests {
    use super::*;

    crate::arkworks::tests::curve_tests!(Bandersnatch);
    crate::tests::suite_tests!(BandersnatchSha512Ell2);

    /// An element and a scalar have 32 bytes.
    #[cfg(feature = "alloc")]
    #[test]
    fn ring_proof_round_trip() {
        crate::ring::tests::proof_round_trip::<BandersnatchSha512Ell2>(15 * 32);
    }

    mod v2 {
        use super::*;

        crate::tests::suite_tests!(BandersnatchSha512Ell2V2);
    }
}
