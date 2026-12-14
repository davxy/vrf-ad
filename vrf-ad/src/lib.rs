//! Verifiable random functions with additional data (VRF-AD), generic over a
//! [`Suite`] on a prime-order group of the [`group`] crate.
//!
//! The suites are in other crates: `vrf-ad-bandersnatch`, with arkworks as
//! the backend and a SNARK membership proof, and `vrf-ad-decaf448`, with
//! `ed448-goldilocks` as the backend.
//!
//! The `alloc` feature adds the `ring` module and makes the proofs with many
//! I/O pairs faster. The `oom` feature adds the `oom` module and turns on
//! `alloc`. Both are on by default.

#![no_std]
#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

mod common;
mod element;
pub mod hash_to_curve;
mod io;
mod msm;
#[cfg(feature = "oom")]
pub mod oom;
pub mod pedersen;
mod public;
#[cfg(feature = "alloc")]
pub mod ring;
mod secret;
#[cfg(any(test, feature = "test-utils"))]
#[doc(hidden)]
pub mod test_utils;
pub mod thin;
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

    /// Element that fills a ring after its keys: the hash of
    /// `b"ring-padding"`. Nobody may know its discrete logarithm to the
    /// generator, so it can replace a key. A suite can return a literal.
    fn padding() -> Self::Group {
        Self::hash_to_group(b"ring-padding")
    }
}

/// Define the types of this crate for the suite `$suite`, in the module of
/// the call. `$suite` must be in scope there.
#[macro_export]
macro_rules! suite_types {
    ($suite:ident) => {
        pub use $crate::{Error, Suite};

        /// Group element with its encoding.
        pub type Element = $crate::Element<$suite>;
        /// Scalar of the suite.
        pub type Scalar = $crate::Scalar<$suite>;
        /// Secret scalar.
        pub type SecretScalar = $crate::SecretScalar<$suite>;
        /// Secret key.
        pub type SecretKey = $crate::SecretKey<$suite>;
        /// Public key.
        pub type PublicKey = $crate::PublicKey<$suite>;
        /// VRF input.
        pub type Input = $crate::Input<$suite>;
        /// VRF output.
        pub type Output = $crate::Output<$suite>;
        /// VRF input and output.
        pub type IoPair = $crate::IoPair<$suite>;

        /// Tiny VRF.
        pub mod tiny {
            /// Tiny VRF proof.
            pub type Proof = $crate::tiny::Proof<super::$suite>;
        }

        /// Thin VRF.
        pub mod thin {
            pub use $crate::thin::verify_batch;

            /// Thin VRF proof.
            pub type Proof = $crate::thin::Proof<super::$suite>;
            /// Thin VRF proof prepared for `verify_batch`.
            pub type BatchItem = $crate::thin::BatchItem<super::$suite>;
        }

        /// Pedersen VRF.
        pub mod pedersen {
            pub use $crate::pedersen::verify_batch;

            /// Pedersen VRF proof.
            pub type Proof = $crate::pedersen::Proof<super::$suite>;
            /// Pedersen VRF proof prepared for `verify_batch`.
            pub type BatchItem = $crate::pedersen::BatchItem<super::$suite>;
        }
    };
}

#[cfg(test)]
mod tests {
    mod toy {
        use crate::testing::TestSuite;

        crate::suite_tests!(TestSuite);
    }

    /// A crate with more than one suite calls the macros in one module for
    /// each suite, with the suite imported, and the generated modules must
    /// find it there.
    #[allow(dead_code, unused_imports, reason = "the tests use some of the types")]
    mod generated_types {
        use crate::testing::TestSuite;

        crate::suite_types!(TestSuite);
        #[cfg(feature = "oom")]
        crate::ring_suite_types!(TestSuite);

        #[test]
        fn thin_proof_verifies() {
            let secret = SecretKey::from_seed([1; 32]);
            let public = secret.public_key();
            let ios = [secret.io_pair(Input::new(b"input").unwrap())];
            let proof = thin::Proof::prove(ios, b"ad", &secret);
            assert_eq!(proof.verify(ios, b"ad", &public), Ok(()));
            let items = [thin::BatchItem::new(ios, b"ad", &proof, &public)];
            assert_eq!(thin::verify_batch(&items), Ok(()));
        }

        #[cfg(feature = "oom")]
        #[test]
        fn ring_proof_verifies() {
            let secrets = [1, 2].map(|seed| SecretKey::from_seed([seed; 32]));
            let ring = oom::Ring::new(&secrets.each_ref().map(SecretKey::public_key)).unwrap();
            let ios = [secrets[1].io_pair(Input::new(b"input").unwrap())];
            let proof = ring::Proof::prove(ios, b"ad", &secrets[1], &ring).unwrap();
            assert_eq!(proof.verify(ios, b"ad", &ring), Ok(()));
            let items = [ring::BatchItem::new(ios, b"ad", &proof, &ring)];
            assert_eq!(ring::verify_batch(&items), Ok(()));
        }
    }

    /// A suite crate with its own membership proof, such as the SNARK of
    /// Bandersnatch, gives its type with a path from the module of the call.
    #[cfg(feature = "oom")]
    #[allow(dead_code, unused_imports, reason = "the test uses some of the types")]
    mod generated_ring_types {
        use crate::testing::TestSuite;
        use crate::{Input, SecretKey, oom};

        crate::ring_suite_types!(TestSuite, oom::Proof<TestSuite>);

        #[test]
        fn ring_proof_verifies() {
            let secrets = [1, 2].map(|seed| SecretKey::<TestSuite>::from_seed([seed; 32]));
            let ring = oom::Ring::new(&secrets.each_ref().map(SecretKey::public_key)).unwrap();
            let ios = [secrets[1].io_pair(Input::new(b"input").unwrap())];
            let proof = ring::Proof::prove(ios, b"ad", &secrets[1], &ring).unwrap();
            assert_eq!(proof.verify(ios, b"ad", &ring), Ok(()));
            let items = [ring::BatchItem::new(ios, b"ad", &proof, &ring)];
            assert_eq!(ring::verify_batch(&items), Ok(()));
        }
    }
}
