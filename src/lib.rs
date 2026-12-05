//! Verifiable random functions with additional data (VRF-AD), generic over a
//! [`Suite`] on a prime-order group of the [`group`] crate.
//!
//! The `bandersnatch` feature adds the `suites::bandersnatch` module, with
//! arkworks as the backend. It needs `alloc`. No feature is on by default.

#![no_std]
#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "bandersnatch")]
mod arkworks;
pub mod suites;

#[cfg(test)]
mod testing;

use core::fmt::Debug;
use digest::ExtendableOutput;
use group::{Group, prime::PrimeGroup};
use zeroize::Zeroize;

/// Group element of a suite.
pub type Element<S> = <S as Suite>::Group;

/// Scalar of a suite.
pub type Scalar<S> = <Element<S> as Group>::Scalar;

/// Cipher suite: a group, an extendable-output function and a hash-to-group
/// function.
pub trait Suite: Copy + Eq + Debug + Send + Sync + 'static {
    /// Suite identifier, for domain separation.
    ///
    /// Two suites with the same identifier must have the same group, XOF and
    /// hash-to-group function.
    const SUITE_ID: &'static [u8];

    /// Security level in bytes: the length of the challenge and of each
    /// delinearization scalar.
    const SECURITY_LEN: usize;

    /// Group of prime order.
    ///
    /// [`PrimeGroup`] is only a marker and the schemes do no subgroup checks,
    /// so each value of the type must be in the prime-order group. The
    /// decoder must accept one byte string for each element, which
    /// [`GroupEncoding`](group::GroupEncoding) does not promise.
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestSuite;
    use core::marker::PhantomData;
    use digest::Update;
    use group::ff::Field;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct SuiteValue<S: Suite>(Element<S>, PhantomData<S>);

    fn assert_value_traits<T: Copy + Eq + Debug + Send + Sync + 'static>() {}

    /// A derive on a type that is generic over `S` puts its bound on `S`, and
    /// `PhantomData<S>` has the auto traits of `S`. The supertraits of `Suite`
    /// supply these bounds.
    fn suite_value_has_value_traits<S: Suite>() {
        assert_value_traits::<SuiteValue<S>>();
    }

    /// The schemes erase the secret scalar and each nonce, so generic code
    /// needs `Zeroize` on the scalar.
    fn scalar_is_erasable<S: Suite>() {
        let mut scalar = Scalar::<S>::ONE;
        scalar.zeroize();
        assert_eq!(scalar, Scalar::<S>::ZERO);
    }

    /// The verifier derives the challenge again from a new state, so the
    /// output must depend only on the input. The nonce and the challenge come
    /// from copies of one state, and a copy that loses the input does not
    /// bind the statement.
    fn xof_is_a_function_and_forks<S: Suite>() {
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

    #[test]
    fn test_suite_value_has_value_traits() {
        suite_value_has_value_traits::<TestSuite>();
    }

    #[test]
    fn test_suite_xof_is_a_function_and_forks() {
        xof_is_a_function_and_forks::<TestSuite>();
    }

    #[test]
    fn test_suite_scalar_is_erasable() {
        scalar_is_erasable::<TestSuite>();
    }
}
