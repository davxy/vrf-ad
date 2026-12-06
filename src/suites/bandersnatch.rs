//! Suites on the Bandersnatch curve
//! ([ePrint 2021/1152](https://eprint.iacr.org/2021/1152)), with arkworks as
//! the backend.

use crate::Suite;
use crate::arkworks::{ArkCurve, ArkPoint, ArkScalar};
use crate::xof::DigestXof;
use ark_ec::CurveGroup;
use ark_ec::hashing::curve_maps::elligator2::Elligator2Map;
use ark_ec::hashing::map_to_curve_hasher::MapToCurve;
use ark_ed_on_bls12_381_bandersnatch::{BandersnatchConfig, EdwardsProjective, Fq, Fr};
use ark_ff::{MontFp, PrimeField};
use sha2::{Digest, Sha512};

/// Bytes for one field element of the hash-to-group: 255 bits of the field
/// and 128 bits of security.
const FIELD_ELEMENT_LEN: usize = 48;

/// Tag of the hash-to-group in ark-vrf. With the suite identifier it makes
/// the DST.
const HASH_TO_GROUP: u8 = 0x60;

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

/// Suite `Bandersnatch-SHA512-ELL2-v1` of ark-vrf.
///
/// - XOF: SHA-512 in counter mode.
/// - Hash-to-group: Elligator2 on two field elements, their sum, then the
///   multiplication by the cofactor. The elements come from
///   `expand_message_xmd` with SHA-512 and the DST `SUITE_ID || 0x60`. As in
///   arkworks 0.6, `Z_pad` has the length of one element (48 bytes) and not
///   of a SHA-512 block, so this is not a suite of RFC 9380.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BandersnatchSha512Ell2;

impl Suite for BandersnatchSha512Ell2 {
    const SUITE_ID: &'static [u8] = b"Bandersnatch-SHA512-ELL2-v1";
    const SECURITY_LEN: usize = 16;
    type Group = BandersnatchPoint;
    type Xof = DigestXof<Sha512>;

    fn hash_to_group(data: &[u8]) -> BandersnatchPoint {
        let uniform_bytes = expand_message(data);
        let map_to_curve = |bytes: &[u8]| {
            Elligator2Map::<BandersnatchConfig>::map_to_curve(Fq::from_be_bytes_mod_order(bytes))
                .expect("Elligator2 maps each field element")
        };
        let (first, rest) = uniform_bytes.split_at(FIELD_ELEMENT_LEN);
        let point = map_to_curve(first) + map_to_curve(&rest[..FIELD_ELEMENT_LEN]);
        BandersnatchPoint::clear_cofactor(point.into_affine())
    }
}

/// `expand_message_xmd` of RFC 9380 with SHA-512, for two hash blocks of
/// output, but with the `Z_pad` length of arkworks 0.6.
fn expand_message(data: &[u8]) -> [u8; 128] {
    let suite_id = BandersnatchSha512Ell2::SUITE_ID;
    let dst_len = suite_id.len() as u8 + 1;
    let finalize_with_dst = |hasher: Sha512| {
        hasher
            .chain_update(suite_id)
            .chain_update([HASH_TO_GROUP, dst_len])
            .finalize()
    };

    let block_0 = finalize_with_dst(
        Sha512::new()
            .chain_update([0; FIELD_ELEMENT_LEN])
            .chain_update(data)
            .chain_update((2 * FIELD_ELEMENT_LEN as u16).to_be_bytes())
            .chain_update([0]),
    );
    let block_1 = finalize_with_dst(Sha512::new().chain_update(block_0).chain_update([1]));
    let mut mixed = block_0;
    mixed
        .iter_mut()
        .zip(&block_1)
        .for_each(|(byte, other)| *byte ^= other);
    let block_2 = finalize_with_dst(Sha512::new().chain_update(mixed).chain_update([2]));
    block_1.concat(block_2).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::decode_hex;
    use group::ff::PrimeField;
    use group::{Group, GroupEncoding};

    crate::arkworks::tests::curve_tests!(Bandersnatch);
    crate::tests::suite_tests!(BandersnatchSha512Ell2);

    /// The crate must give the bytes of ark-vrf. Thus the secret scalar and
    /// the points of an ark-vrf vector must decode to values with the
    /// relations of that vector: `pk = sk * G` and `gamma = sk * h`.
    ///
    /// The values are from vector-1 of `bandersnatch_sha-512_ell2_thin.json`
    /// in ark-vrf 0.7.0.
    #[test]
    fn decodes_ark_vrf_vector() {
        let scalar = |hex| BandersnatchScalar::from_repr(decode_hex(hex)).unwrap();
        let point = |hex| BandersnatchPoint::from_bytes(&decode_hex(hex)).unwrap();

        let secret = scalar("c9922b7a9849b9928e15c655dd2f22ceef737cc355024f43d4b04bf4398c270d");
        let public = point("5a538209ff1fc7b1c9c8e1da05b3e169acf10a8b1591b3af029fe4eede0bbc71");
        let input = point("f508a4e84812ee3dce73ef72bb9064308128384b4801f81ef8616a7dffc486bc");
        let output = point("54421f7ffc399872f1cb868efbb7eef4034178f1e369cebfb964ca61e4f3f256");

        assert_eq!(BandersnatchPoint::generator() * secret, public);
        assert_eq!(input * secret, output);
    }

    /// The input point of a proof is the hash of the input data, so the crate
    /// gives the proofs of ark-vrf only with the hash-to-group of ark-vrf.
    ///
    /// The first four pairs are each `alpha` and `h` of
    /// `bandersnatch_sha-512_ell2_thin.json` in ark-vrf 0.7.0. The last pair
    /// is from a run of ark-vrf 0.7.0, for data longer than a SHA-512 block.
    #[test]
    fn hash_to_group_follows_ark_vrf() {
        let pairs: [(&[u8], &str); 5] = [
            (
                b"",
                "f508a4e84812ee3dce73ef72bb9064308128384b4801f81ef8616a7dffc486bc",
            ),
            (
                &[0x0a],
                "8ec04d55a790d47cd32c5062cb44517f164515dac88a8ea6d972db1a7da08abf",
            ),
            (
                b"sample",
                "fa6a45172b622ddaccbcf7a3b2d91a36ba504598a83d5a4ed23b416063e4e039",
            ),
            (
                b"Bandersnatch vector",
                "832414b806b4dd6f98117818f1518667c8bb2bd625dfe353b1f2d22d4f32ead6",
            ),
            (
                &[0xab; 200],
                "680c534a9ac5ef949e5498233e83ba518e058fd9239cdc47c74d19b901b11a42",
            ),
        ];
        for (data, expected) in pairs {
            let point = BandersnatchSha512Ell2::hash_to_group(data);
            assert_eq!(point.to_bytes(), decode_hex(expected));
        }
    }
}
