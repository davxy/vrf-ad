//! Verifiable random functions with additional data (VRF-AD), generic over a
//! [`Suite`] on a prime-order group of the [`group`] crate.
//!
//! The `bandersnatch` feature adds the `suites::bandersnatch` module, with
//! arkworks as the backend. It needs `alloc`. The `decaf448` feature adds the
//! `suites::decaf448` module, with `ed448-goldilocks` as the backend. The
//! `alloc` feature adds the [`ring`] module and makes the proofs with many
//! I/O pairs faster. The `snark` feature adds the `ring::snark` module, for
//! the Bandersnatch suites, and the `getrandom` feature gives its prover the
//! system random source. No feature is on by default.

#![no_std]
#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "bandersnatch")]
mod arkworks;
mod common;
mod element;
pub mod hash_to_curve;
mod io;
mod msm;
pub mod pedersen;
mod public;
#[cfg(feature = "alloc")]
pub mod ring;
mod secret;
pub mod suites;
pub mod tiny;
pub mod xof;

#[cfg(test)]
mod testing;

pub use element::Element;
pub use io::{Input, IoPair, Output};
pub use public::PublicKey;
pub use secret::{SecretKey, SecretScalar};

use core::fmt::{self, Debug};
use digest::ExtendableOutput;
use group::{Group, GroupEncoding, prime::PrimeGroup};
use zeroize::Zeroize;

/// Scalar of a suite.
pub type Scalar<S> = <<S as Suite>::Group as Group>::Scalar;

/// Last byte of the domain separation tag (DST) of [`Suite::hash_to_group`]
/// in the suites of this project: the DST is `SUITE_ID || HASH_TO_GROUP_TAG`.
pub const HASH_TO_GROUP_TAG: u8 = common::Tag::HashToCurve as u8;

/// Error of the crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Invalid input data, for example the identity as a public key.
    InvalidData,
    /// Proof verification failed.
    VerificationFailure,
    /// The ring has more keys than the capacity of the setup.
    RingCapacityExceeded,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidData => f.write_str("invalid data"),
            Error::VerificationFailure => f.write_str("proof verification failed"),
            Error::RingCapacityExceeded => f.write_str("ring capacity exceeded"),
        }
    }
}

impl core::error::Error for Error {}

/// Cipher suite: a group, an extendable-output function and a hash-to-group
/// function.
pub trait Suite: Copy + Eq + Debug + Send + Sync + 'static {
    /// Suite identifier, for domain separation.
    ///
    /// Two suites with the same identifier must have the same group, XOF and
    /// hash-to-group function.
    const SUITE_ID: &'static [u8];

    /// Security level in bytes: the length of the challenge and of each
    /// delinearization scalar. At most 64, and at most `CAPACITY / 8` of the
    /// scalar field, so that each challenge is a scalar.
    const SECURITY_LEN: usize;

    /// Group of prime order.
    ///
    /// [`PrimeGroup`] is only a marker and the schemes do no subgroup checks,
    /// so each value of the type must be in the prime-order group. The
    /// decoder must accept one byte string for each element, which
    /// [`GroupEncoding`] does not promise.
    type Group: PrimeGroup<Scalar: Zeroize>;

    /// Extendable-output function (XOF) of the schemes, with a security of
    /// `8 * SECURITY_LEN` bits or more.
    type Xof: Default + Clone + ExtendableOutput;

    /// Hash data to a group element.
    ///
    /// It must be a random oracle onto the group, and it must not panic:
    /// `data` can come from an attacker. Its hash domain must be separate
    /// from the hashes of the schemes, which use [`Self::Xof`].
    fn hash_to_group(data: &[u8]) -> Self::Group;

    /// The encoding of the generator, which the transcript of each proof
    /// absorbs. A suite can return a literal, so that no proof encodes the
    /// generator.
    fn generator_bytes() -> <Self::Group as GroupEncoding>::Repr {
        Self::Group::generator().to_bytes()
    }

    /// Blinding base `B` of Pedersen VRF: the hash of `b"pedersen-blinding"`.
    /// A suite can return a literal, so that no proof hashes it.
    fn blinding_base() -> Self::Group {
        Self::hash_to_group(b"pedersen-blinding")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{MAX_INTEGER_LEN, scalar_to_le_bytes};
    use core::marker::PhantomData;
    use digest::Update;
    use group::GroupEncoding;
    use group::ff::{Field, PrimeField};

    /// Run the generic tests of the `Suite` trait for a suite.
    macro_rules! suite_tests {
        ($suite:ty) => {
            $crate::tests::suite_tests!(
                $suite:
                suite_value_has_value_traits,
                scalar_is_erasable,
                xof_is_a_function_and_forks,
                scalar_bytes_follow_is_odd,
                generator_bytes_encode_the_generator,
                blinding_base_is_the_hash,
            );
        };
        ($suite:ty: $($name:ident),* $(,)?) => {$(
            #[test]
            fn $name() {
                $crate::tests::$name::<$suite>();
            }
        )*};
    }
    pub(crate) use suite_tests;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct SuiteValue<S: Suite>(S::Group, PhantomData<S>);

    fn assert_value_traits<T: Copy + Eq + Debug + Send + Sync + 'static>() {}

    /// A derive on a type that is generic over `S` puts its bound on `S`, and
    /// `PhantomData<S>` has the auto traits of `S`. The supertraits of `Suite`
    /// supply these bounds.
    pub(crate) fn suite_value_has_value_traits<S: Suite>() {
        assert_value_traits::<SuiteValue<S>>();
    }

    /// The schemes erase the secret scalar and each nonce, so generic code
    /// needs `Zeroize` on the scalar.
    pub(crate) fn scalar_is_erasable<S: Suite>() {
        let mut scalar = Scalar::<S>::ONE;
        scalar.zeroize();
        assert_eq!(scalar, Scalar::<S>::ZERO);
    }

    /// The verifier derives the challenge again from a new state, so the
    /// output must depend only on the input. The nonce and the challenge come
    /// from copies of one state, and a copy that loses the input does not
    /// bind the statement.
    pub(crate) fn xof_is_a_function_and_forks<S: Suite>() {
        let output = |xof: S::Xof| {
            let mut output = [0; 32];
            xof.finalize_xof_into(&mut output);
            output
        };
        let absorb = |inputs: &[&[u8]]| {
            let mut xof = S::Xof::default();
            inputs.iter().for_each(|input| xof.update(input));
            xof
        };
        let statement = absorb(&[b"statement"]);
        assert_eq!(output(statement.clone()), output(absorb(&[b"statement"])));

        let mut fork = statement.clone();
        fork.update(b"tag");
        assert_eq!(output(fork), output(absorb(&[b"statement", b"tag"])));
        assert_ne!(output(absorb(&[b"statement", b"tag"])), output(statement));
    }

    /// Straus reads the bits of the scalars from `scalar_to_le_bytes`, which
    /// trusts the byte order that `to_repr` gives for `ONE`. `is_odd` and
    /// `TWO_INV` give the bits of the integer with no assumption on `to_repr`.
    pub(crate) fn scalar_bytes_follow_is_odd<S: Suite>() {
        let large = -Scalar::<S>::from(0x5eed).invert().unwrap();
        for scalar in [
            Scalar::<S>::ZERO,
            Scalar::<S>::ONE,
            -Scalar::<S>::ONE,
            large,
        ] {
            let mut rest = scalar;
            let mut expected = [0; MAX_INTEGER_LEN];
            for bit in 0..Scalar::<S>::NUM_BITS as usize {
                let odd = rest.is_odd().unwrap_u8();
                expected[bit / 8] |= odd << (bit % 8);
                rest = (rest - Scalar::<S>::from(u64::from(odd))) * Scalar::<S>::TWO_INV;
            }
            assert_eq!(scalar_to_le_bytes(&scalar), expected);
        }
    }

    /// The transcript of a proof absorbs `generator_bytes`, and another
    /// implementation of the suite encodes the generator. A suite that
    /// returns a literal must return this encoding.
    pub(crate) fn generator_bytes_encode_the_generator<S: Suite>() {
        assert_eq!(
            S::generator_bytes().as_ref(),
            S::Group::generator().to_bytes().as_ref()
        );
    }

    /// Nobody knows the discrete log of a hash to the generator, and another
    /// implementation of the suite computes the same base. A suite that
    /// returns a literal must return this element.
    pub(crate) fn blinding_base_is_the_hash<S: Suite>() {
        assert_eq!(S::blinding_base(), S::hash_to_group(b"pedersen-blinding"));
    }

    mod toy {
        use crate::testing::TestSuite;

        suite_tests!(TestSuite);
    }
}
