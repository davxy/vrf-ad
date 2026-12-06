//! Test support: a suite on a toy group, with no backend, and a hex decoder.

use crate::Suite;
use digest::{ExtendableOutput, Update};
use ff::derive::rand_core::TryRng;
use ff::derive::subtle::{Choice, CtOption};
use ff::{Field, PrimeField};
use group::prime::PrimeGroup;
use group::{Group, GroupEncoding};
use shake::Shake256;
use zeroize::DefaultIsZeroes;

#[cfg(feature = "bandersnatch")]
pub(crate) fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N);
    core::array::from_fn(|index| u8::from_str_radix(&hex[2 * index..][..2], 16).unwrap())
}

/// Element and scalar of the additive group of the field with `2^61 - 1`
/// elements. The discrete log is one field division.
#[derive(PrimeField)]
#[PrimeFieldModulus = "2305843009213693951"]
#[PrimeFieldGenerator = "37"]
#[PrimeFieldReprEndianness = "little"]
pub(crate) struct ToyGroup([u64; 1]);

impl DefaultIsZeroes for ToyGroup {}

impl Group for ToyGroup {
    type Scalar = Self;

    fn try_random<R: TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        <Self as Field>::try_random(rng)
    }

    fn identity() -> Self {
        Self::ZERO
    }

    fn generator() -> Self {
        Self::ONE
    }

    fn is_identity(&self) -> Choice {
        self.is_zero()
    }

    fn double(&self) -> Self {
        Field::double(self)
    }
}

impl GroupEncoding for ToyGroup {
    type Repr = <Self as PrimeField>::Repr;

    fn from_bytes(bytes: &Self::Repr) -> CtOption<Self> {
        Self::from_repr(*bytes)
    }

    fn from_bytes_unchecked(bytes: &Self::Repr) -> CtOption<Self> {
        Self::from_repr(*bytes)
    }

    fn to_bytes(&self) -> Self::Repr {
        self.to_repr()
    }
}

impl PrimeGroup for ToyGroup {}

/// Suite on [`ToyGroup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TestSuite;

impl Suite for TestSuite {
    const SUITE_ID: &'static [u8] = b"Toy-SHAKE256-v0";
    const SECURITY_LEN: usize = 4;
    type Group = ToyGroup;
    type Xof = Shake256;

    fn hash_to_group(data: &[u8]) -> ToyGroup {
        let mut xof = Shake256::default();
        xof.update(b"Toy-SHAKE256-v0 hash-to-group");
        xof.update(data);
        let mut uniform_bytes = [0; 16];
        xof.finalize_xof_into(&mut uniform_bytes);
        ToyGroup::from_u128(u128::from_le_bytes(uniform_bytes))
    }
}
