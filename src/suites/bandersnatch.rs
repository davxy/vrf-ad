//! Bandersnatch curve ([ePrint 2021/1152](https://eprint.iacr.org/2021/1152)),
//! with arkworks as the backend.

use crate::arkworks::{ArkCurve, ArkPoint, ArkScalar};
use ark_ed_on_bls12_381_bandersnatch::{EdwardsProjective, Fr};
use ark_ff::MontFp;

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

#[cfg(test)]
mod tests {
    use super::*;
    use group::ff::PrimeField;
    use group::{Group, GroupEncoding};

    crate::arkworks::tests::curve_tests!(Bandersnatch);

    fn decode_hex(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64);
        core::array::from_fn(|index| u8::from_str_radix(&hex[2 * index..][..2], 16).unwrap())
    }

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
}
