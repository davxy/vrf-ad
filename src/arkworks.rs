//! Adaptor for the arkworks curves: the traits of `group` and `ff` on the
//! points and the scalars of an `ark-ec` curve.
//!
//! The encodings are the compressed encodings of arkworks, and a decoder
//! accepts only the bytes that its result encodes to. The arkworks operations
//! are not in constant time.

use crate::hash_to_curve::Elligator2;
use ark_ec::hashing::curve_maps::elligator2::{Elligator2Config, Elligator2Map};
use ark_ec::hashing::map_to_curve_hasher::MapToCurve;
use ark_ec::twisted_edwards::Projective;
use ark_ec::{AffineRepr, CurveGroup, PrimeGroup as _};
use ark_ff::{AdditiveGroup, FftField, Field as _, PrimeField as _, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use core::fmt::Debug;
use core::iter::{Product, Sum};
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};
use group::ff::{Field, PrimeField, helpers};
use group::prime::PrimeGroup;
use group::{Group, GroupEncoding};
use rand_core::TryRng;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
use zeroize::Zeroize;

/// Scalar field of the curve `C`, as an arkworks type.
pub type ArkField<C> = <<C as ArkCurve>::Group as ark_ec::PrimeGroup>::ScalarField;

/// Affine point of the curve `C`, as an arkworks type.
pub type ArkAffine<C> = <<C as ArkCurve>::Group as CurveGroup>::Affine;

/// An arkworks curve, with the data that `ff` needs at compile time and that
/// the arkworks traits do not supply.
pub trait ArkCurve: Copy + Eq + Default + Debug + 'static {
    /// Projective point of the curve.
    type Group: CurveGroup;

    /// Byte array with the length of a compressed point. With a different
    /// length the encoder panics.
    ///
    /// `[u8; N]` has a `Default` only up to 32 bytes.
    type PointBytes: Copy + Default + Send + Sync + 'static + AsRef<[u8]> + AsMut<[u8]>;

    /// Byte array with the length of a scalar. With a different length the
    /// encoder panics.
    type ScalarBytes: Copy + Default + Send + Sync + 'static + AsRef<[u8]> + AsMut<[u8]>;

    /// Modulus of the scalar field: `0x`, then the hexadecimal digits.
    const MODULUS: &'static str;

    /// Inverse of 2 in the scalar field.
    const TWO_INV: ArkField<Self>;

    /// Inverse of `TWO_ADIC_ROOT_OF_UNITY` in the scalar field.
    const ROOT_OF_UNITY_INV: ArkField<Self>;

    /// `GENERATOR^(2^TWO_ADICITY)` in the scalar field.
    const DELTA: ArkField<Self>;
}

/// Scalar of the curve `C`: the arkworks scalar with the traits of `ff`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArkScalar<C: ArkCurve>(ArkField<C>);

/// Point of the prime-order subgroup of the curve `C`, with the traits of
/// `group`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArkPoint<C: ArkCurve>(C::Group);

macro_rules! wrapper_operators {
    ($(
        $wrapper:ident, $rhs:ident: $operator:ident::$method:ident,
        $assign:ident::$assign_method:ident;
    )*) => {$(
        impl<C: ArkCurve> $operator<$rhs<C>> for $wrapper<C> {
            type Output = Self;

            fn $method(self, rhs: $rhs<C>) -> Self {
                Self(self.0.$method(rhs.0))
            }
        }

        impl<C: ArkCurve> $operator<&$rhs<C>> for $wrapper<C> {
            type Output = Self;

            fn $method(self, rhs: &$rhs<C>) -> Self {
                Self(self.0.$method(rhs.0))
            }
        }

        impl<C: ArkCurve> $assign<$rhs<C>> for $wrapper<C> {
            fn $assign_method(&mut self, rhs: $rhs<C>) {
                self.0.$assign_method(rhs.0);
            }
        }

        impl<C: ArkCurve> $assign<&$rhs<C>> for $wrapper<C> {
            fn $assign_method(&mut self, rhs: &$rhs<C>) {
                self.0.$assign_method(rhs.0);
            }
        }
    )*};
}

wrapper_operators! {
    ArkScalar, ArkScalar: Add::add, AddAssign::add_assign;
    ArkScalar, ArkScalar: Sub::sub, SubAssign::sub_assign;
    ArkScalar, ArkScalar: Mul::mul, MulAssign::mul_assign;
    ArkPoint, ArkPoint: Add::add, AddAssign::add_assign;
    ArkPoint, ArkPoint: Sub::sub, SubAssign::sub_assign;
    ArkPoint, ArkScalar: Mul::mul, MulAssign::mul_assign;
}

macro_rules! wrapper_fold {
    ($wrapper:ident, $fold:ident, $fold_method:ident, $start:expr, $operator:path) => {
        impl<C: ArkCurve> $fold for $wrapper<C> {
            fn $fold_method<I: Iterator<Item = Self>>(iter: I) -> Self {
                iter.fold($start, $operator)
            }
        }

        impl<'a, C: ArkCurve> $fold<&'a Self> for $wrapper<C> {
            fn $fold_method<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
                iter.fold($start, $operator)
            }
        }
    };
}

wrapper_fold!(ArkScalar, Sum, sum, Self::ZERO, Add::add);
wrapper_fold!(ArkScalar, Product, product, Self::ONE, Mul::mul);
wrapper_fold!(ArkPoint, Sum, sum, Self::identity(), Add::add);

impl<C: ArkCurve> Neg for ArkScalar<C> {
    type Output = Self;

    fn neg(self) -> Self {
        Self(-self.0)
    }
}

impl<C: ArkCurve> Neg for ArkPoint<C> {
    type Output = Self;

    fn neg(self) -> Self {
        Self(-self.0)
    }
}

fn ct_option<T: Default>(option: Option<T>) -> CtOption<T> {
    let is_some = Choice::from(u8::from(option.is_some()));
    CtOption::new(option.unwrap_or_default(), is_some)
}

fn encode<B: Default + AsMut<[u8]>>(value: &impl CanonicalSerialize) -> B {
    let mut bytes = B::default();
    let mut unused = bytes.as_mut();
    value
        .serialize_compressed(&mut unused)
        .expect("the byte array of `ArkCurve` has the length of the encoding");
    assert!(
        unused.is_empty(),
        "the byte array of `ArkCurve` has the length of the encoding"
    );
    bytes
}

fn decode<T, B>(bytes: &B) -> Option<T>
where
    T: CanonicalSerialize + CanonicalDeserialize,
    B: Default + AsRef<[u8]> + AsMut<[u8]>,
{
    T::deserialize_compressed(bytes.as_ref())
        .ok()
        // arkworks can accept more than one byte string for a value.
        .filter(|value| encode::<B>(value).as_ref() == bytes.as_ref())
}

impl<C: ArkCurve> Zeroize for ArkScalar<C> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<C: ArkCurve> From<u64> for ArkScalar<C> {
    fn from(value: u64) -> Self {
        Self(ArkField::<C>::from(value))
    }
}

impl<C: ArkCurve> ConstantTimeEq for ArkScalar<C> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.to_repr().as_ref().ct_eq(other.to_repr().as_ref())
    }
}

impl<C: ArkCurve> ConditionallySelectable for ArkScalar<C> {
    fn conditional_select(left: &Self, right: &Self, choice: Choice) -> Self {
        let mut bytes = left.to_repr();
        for (byte, other) in bytes.as_mut().iter_mut().zip(right.to_repr().as_ref()) {
            byte.conditional_assign(other, choice);
        }
        Self(ArkField::<C>::from_le_bytes_mod_order(bytes.as_ref()))
    }
}

impl<C: ArkCurve> Field for ArkScalar<C> {
    const ZERO: Self = Self(ArkField::<C>::ZERO);
    const ONE: Self = Self(ArkField::<C>::ONE);

    fn try_random<R: TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let mut repr = C::ScalarBytes::default();
        let unused_bits = 8 * repr.as_ref().len() - Self::NUM_BITS as usize;
        loop {
            rng.try_fill_bytes(repr.as_mut())?;
            // A draw with one of these bits set is never less than the modulus.
            if let Some(top_byte) = repr.as_mut().last_mut() {
                *top_byte &= 0xff >> unused_bits;
            }
            if let Some(scalar) = Self::from_repr(repr).into_option() {
                return Ok(scalar);
            }
        }
    }

    fn square(&self) -> Self {
        Self(self.0.square())
    }

    fn double(&self) -> Self {
        Self(self.0.double())
    }

    fn invert(&self) -> CtOption<Self> {
        ct_option(self.0.inverse().map(Self))
    }

    fn sqrt_ratio(num: &Self, div: &Self) -> (Choice, Self) {
        helpers::sqrt_ratio_generic(num, div)
    }

    // `sqrt_ratio_generic` calls `sqrt`, and the default `sqrt` calls `sqrt_ratio`.
    fn sqrt(&self) -> CtOption<Self> {
        ct_option(self.0.sqrt().map(Self))
    }
}

impl<C: ArkCurve> PrimeField for ArkScalar<C> {
    type Repr = C::ScalarBytes;

    fn from_repr(repr: Self::Repr) -> CtOption<Self> {
        ct_option(decode(&repr).map(Self))
    }

    fn to_repr(&self) -> Self::Repr {
        encode(&self.0)
    }

    fn is_odd(&self) -> Choice {
        Choice::from(self.to_repr().as_ref()[0] & 1)
    }

    const MODULUS: &'static str = C::MODULUS;
    const NUM_BITS: u32 = ArkField::<C>::MODULUS_BIT_SIZE;
    const CAPACITY: u32 = Self::NUM_BITS - 1;
    const TWO_INV: Self = Self(C::TWO_INV);
    const MULTIPLICATIVE_GENERATOR: Self = Self(ArkField::<C>::GENERATOR);
    const S: u32 = ArkField::<C>::TWO_ADICITY;
    const ROOT_OF_UNITY: Self = Self(ArkField::<C>::TWO_ADIC_ROOT_OF_UNITY);
    const ROOT_OF_UNITY_INV: Self = Self(C::ROOT_OF_UNITY_INV);
    const DELTA: Self = Self(C::DELTA);
}

impl<C: ArkCurve> ArkPoint<C> {
    /// Multiply a point of the curve by the cofactor.
    pub fn clear_cofactor(point: ArkAffine<C>) -> Self {
        Self(point.clear_cofactor().into())
    }

    /// Wrap a point of the prime-order subgroup, with no check.
    pub fn from_subgroup_point(point: ArkAffine<C>) -> Self {
        Self(point.into())
    }
}

impl<C: ArkCurve> Group for ArkPoint<C> {
    type Scalar = ArkScalar<C>;

    fn try_random<R: TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        // The `group` contract excludes the identity.
        loop {
            let scalar = ArkScalar::try_random(rng)?;
            if !scalar.is_zero_vartime() {
                return Ok(Self::generator() * scalar);
            }
        }
    }

    fn identity() -> Self {
        Self(C::Group::zero())
    }

    fn generator() -> Self {
        Self(C::Group::generator())
    }

    fn is_identity(&self) -> Choice {
        Choice::from(u8::from(self.0.is_zero()))
    }

    fn double(&self) -> Self {
        Self(self.0.double())
    }
}

impl<C: ArkCurve> GroupEncoding for ArkPoint<C> {
    type Repr = C::PointBytes;

    fn from_bytes(bytes: &Self::Repr) -> CtOption<Self> {
        let point = decode::<ArkAffine<C>, _>(bytes).map(|point| Self(point.into()));
        ct_option(point)
    }

    fn from_bytes_unchecked(bytes: &Self::Repr) -> CtOption<Self> {
        // A point with no check can be outside the subgroup.
        Self::from_bytes(bytes)
    }

    fn to_bytes(&self) -> Self::Repr {
        encode(&self.0.into_affine())
    }
}

impl<C: ArkCurve> PrimeGroup for ArkPoint<C> {}

#[cfg(feature = "snark")]
impl<C, P> crate::ring::snark::backend::TwistedEdwards for ArkPoint<C>
where
    C: ArkCurve<Group = Projective<P>>,
    P: ark_ec::twisted_edwards::TECurveConfig<
            BaseField: ark_ff::PrimeField + w3f_ring_proof::CondSelect,
        > + Clone,
{
    type Curve = P;

    fn to_affine(&self) -> ark_ec::twisted_edwards::Affine<P> {
        self.0.into_affine()
    }

    fn to_ark_scalar(scalar: &ArkScalar<C>) -> P::ScalarField {
        scalar.0
    }
}

impl<C, P> Elligator2 for ArkPoint<C>
where
    C: ArkCurve<Group = Projective<P>>,
    P: Elligator2Config<BaseField: ark_ff::PrimeField>,
{
    const FIELD_BITS: usize = P::BaseField::MODULUS_BIT_SIZE as usize;

    fn map(bytes: &[u8]) -> Self {
        let radix = P::BaseField::from(256u64);
        let element = bytes.iter().fold(P::BaseField::ZERO, |element, byte| {
            element * radix + P::BaseField::from(*byte)
        });
        let point =
            Elligator2Map::<P>::map_to_curve(element).expect("Elligator2 maps each field element");
        Self::clear_cofactor(point)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    extern crate std;

    use super::*;
    use ark_ec::CurveConfig;
    use ark_ff::BigInteger;
    use core::convert::Infallible;
    use std::{format, string::String};

    /// Run the generic tests of the adaptor for a curve.
    macro_rules! curve_tests {
        ($curve:ty) => {
            $crate::arkworks::tests::curve_tests!(
                $curve:
                scalar_constants_follow_definitions,
                one_value_has_one_encoding,
                point_outside_subgroup_rejected,
                clear_cofactor_multiplies_by_cofactor,
                random_scalar_is_first_valid_draw,
                random_point_is_not_identity,
            );
        };
        ($curve:ty: $($name:ident),* $(,)?) => {$(
            #[test]
            fn $name() {
                $crate::arkworks::tests::$name::<$curve>();
            }
        )*};
    }
    pub(crate) use curve_tests;

    /// The generic code of `ff` uses the constants of the field, for example
    /// for a square root. A wrong constant gives a wrong result with no error.
    pub(crate) fn scalar_constants_follow_definitions<C: ArkCurve>() {
        let generator = ArkScalar::<C>::MULTIPLICATIVE_GENERATOR;
        let one = ArkScalar::<C>::ONE;

        let modulus = ArkField::<C>::MODULUS.to_bytes_be();
        let modulus: String = modulus.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            C::MODULUS.strip_prefix("0x"),
            Some(modulus.trim_start_matches('0'))
        );
        assert_eq!(ArkScalar::<C>::TWO_INV * ArkScalar::from(2), one);
        assert_eq!(
            generator.pow_vartime(ArkField::<C>::TRACE),
            ArkScalar::<C>::ROOT_OF_UNITY
        );
        assert_eq!(
            ArkScalar::<C>::ROOT_OF_UNITY * ArkScalar::<C>::ROOT_OF_UNITY_INV,
            one
        );
        assert_eq!(
            generator.pow_vartime([1 << ArkScalar::<C>::S]),
            ArkScalar::<C>::DELTA
        );

        let square = ArkScalar::<C>::from(1234567).square();
        assert_eq!(square.sqrt().unwrap().square(), square);
        assert!(bool::from(generator.sqrt().is_none()));
    }

    /// A suite promises one byte string for each element, and the arkworks
    /// decoders accept more: for example the identity of a twisted Edwards
    /// curve with the sign bit set.
    pub(crate) fn one_value_has_one_encoding<C: ArkCurve>() {
        let generator = ArkPoint::<C>::generator();
        for point in [ArkPoint::identity(), generator, generator.double()] {
            let bytes = point.to_bytes();
            for bit in 0..8 * bytes.as_ref().len() {
                let mut changed = bytes;
                changed.as_mut()[bit / 8] ^= 1 << (bit % 8);
                let decoded = ArkPoint::<C>::from_bytes(&changed).into_option();
                assert_ne!(decoded, Some(point));
            }
        }

        let one = ArkScalar::<C>::ONE;
        for scalar in [ArkScalar::ZERO, one, -one] {
            let bytes = scalar.to_repr();
            for bit in 0..8 * bytes.as_ref().len() {
                let mut changed = bytes;
                changed.as_mut()[bit / 8] ^= 1 << (bit % 8);
                let decoded = ArkScalar::<C>::from_repr(changed).into_option();
                assert_ne!(decoded, Some(scalar));
            }
        }

        // The modulus is zero for a decoder that reduces.
        let mut modulus = C::ScalarBytes::default();
        let modulus_len = modulus.as_ref().len();
        modulus
            .as_mut()
            .copy_from_slice(&ArkField::<C>::MODULUS.to_bytes_le()[..modulus_len]);
        assert!(bool::from(ArkScalar::<C>::from_repr(modulus).is_none()));
    }

    /// A suite promises a group of prime order, and the schemes do no
    /// subgroup checks. Thus the decoder must reject each curve point outside
    /// the subgroup.
    pub(crate) fn point_outside_subgroup_rejected<C: ArkCurve>() {
        let Some(outside) = point_outside_subgroup::<C>() else {
            return;
        };

        let bytes: C::PointBytes = encode(&outside);
        assert!(bool::from(ArkPoint::<C>::from_bytes(&bytes).is_none()));
        assert!(bool::from(
            ArkPoint::<C>::from_bytes_unchecked(&bytes).is_none()
        ));
    }

    /// `clear_cofactor` makes an `ArkPoint` from a curve point with no
    /// decoder. A suite uses it for the hash-to-group, where most of the
    /// curve points are outside the subgroup.
    pub(crate) fn clear_cofactor_multiplies_by_cofactor<C: ArkCurve>() {
        let Some(outside) = point_outside_subgroup::<C>() else {
            return;
        };

        let cleared = ArkPoint::<C>::clear_cofactor(outside);
        let cofactor = <ArkAffine<C> as AffineRepr>::Config::COFACTOR;
        assert_eq!(cleared.0, outside.mul_bigint(cofactor));
        assert_eq!(
            ArkPoint::<C>::from_bytes(&cleared.to_bytes()).into_option(),
            Some(cleared)
        );
    }

    /// Random number generator that gives the draws of a list.
    struct Draws<I>(I);

    impl<I: Iterator<Item: AsRef<[u8]>>> TryRng for Draws<I> {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            unimplemented!()
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            unimplemented!()
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            dst.copy_from_slice(self.0.next().expect("one more draw").as_ref());
            Ok(())
        }
    }

    /// A reduction of bytes with the length of a scalar has a bias, so
    /// `try_random` must reject a draw that is not less than the modulus. The
    /// bits above the modulus are no reason to reject: else most draws fail.
    pub(crate) fn random_scalar_is_first_valid_draw<C: ArkCurve>() {
        let mut too_large = C::ScalarBytes::default();
        too_large.as_mut().fill(0xff);

        let scalar = -ArkScalar::<C>::ONE;
        let mut unused_bits_set = scalar.to_repr();
        let unused_bits = 8 * unused_bits_set.as_ref().len() - ArkScalar::<C>::NUM_BITS as usize;
        *unused_bits_set.as_mut().last_mut().unwrap() |= !(0xff >> unused_bits);

        let mut rng = Draws([too_large, unused_bits_set].into_iter());
        let Ok(random) = ArkScalar::<C>::try_random(&mut rng);
        assert_eq!(random, scalar);
    }

    /// `Group::try_random` promises an element that is not the identity, so a
    /// zero scalar must give a new draw.
    pub(crate) fn random_point_is_not_identity<C: ArkCurve>() {
        let scalar = ArkScalar::<C>::from(2);
        let mut rng = Draws(
            [ArkScalar::<C>::ZERO, scalar]
                .map(|draw| draw.to_repr())
                .into_iter(),
        );
        let Ok(random) = ArkPoint::<C>::try_random(&mut rng);
        assert_eq!(random, ArkPoint::generator() * scalar);
    }

    /// A curve point outside the prime-order subgroup. `None` for a curve of
    /// prime order.
    fn point_outside_subgroup<C: ArkCurve>() -> Option<ArkAffine<C>> {
        if <ArkAffine<C> as AffineRepr>::Config::COFACTOR == [1] {
            return None;
        }
        let outside = (0..=u8::MAX)
            .filter_map(|seed| ArkAffine::<C>::from_random_bytes(&[seed; 128]))
            .find(|point| point.clear_cofactor().mul_by_cofactor_inv() != *point)
            .expect("a curve point outside the subgroup");
        Some(outside)
    }

    /// The tests of the adaptor on a small curve, so that they need no curve
    /// crate. The curve is `-x^2 + y^2 = 1 + 14 x^2 y^2` over the field with
    /// 100049 elements. Its order is `4 * 24989`.
    mod toy {
        use super::*;
        use ark_ec::twisted_edwards::{Affine, MontCurveConfig, Projective, TECurveConfig};
        use ark_ff::{Fp64, MontBackend, MontConfig, MontFp};

        #[derive(MontConfig)]
        #[modulus = "100049"]
        #[generator = "6"]
        struct BaseConfig;
        type BaseField = Fp64<MontBackend<BaseConfig, 1>>;

        #[derive(MontConfig)]
        #[modulus = "24989"]
        #[generator = "2"]
        struct ScalarConfig;
        type ScalarField = Fp64<MontBackend<ScalarConfig, 1>>;

        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
        struct ToyCurve;

        impl CurveConfig for ToyCurve {
            type BaseField = BaseField;
            type ScalarField = ScalarField;

            const COFACTOR: &'static [u64] = &[4];
            const COFACTOR_INV: ScalarField = MontFp!("18742");
        }

        impl TECurveConfig for ToyCurve {
            const COEFF_A: BaseField = MontFp!("-1");
            const COEFF_D: BaseField = MontFp!("14");
            const GENERATOR: Affine<Self> =
                Affine::new_unchecked(MontFp!("99226"), MontFp!("19652"));

            type MontCurveConfig = Self;
        }

        impl MontCurveConfig for ToyCurve {
            const COEFF_A: BaseField = MontFp!("26678");
            const COEFF_B: BaseField = MontFp!("73369");

            type TECurveConfig = Self;
        }

        impl ArkCurve for ToyCurve {
            type Group = Projective<Self>;
            type PointBytes = [u8; 3];
            type ScalarBytes = [u8; 2];

            const MODULUS: &'static str = "0x619d";
            const TWO_INV: ScalarField = MontFp!("12495");
            const ROOT_OF_UNITY_INV: ScalarField = MontFp!("15025");
            const DELTA: ScalarField = MontFp!("16");
        }

        curve_tests!(ToyCurve);

        /// The parameters of the small curve must agree: a generator that is
        /// not on the curve, or with a different order, makes the other
        /// tests of no value.
        #[test]
        fn curve_parameters_agree() {
            let generator = <ToyCurve as TECurveConfig>::GENERATOR;
            assert!(generator.is_on_curve());
            assert!(generator.is_in_correct_subgroup_assuming_on_curve());
            assert!(!generator.is_zero());
        }
    }
}
