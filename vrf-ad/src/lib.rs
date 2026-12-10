//! Verifiable random functions with additional data (VRF-AD), generic over a
//! [`Suite`] on a prime-order group of the [`group`] crate.
//!
//! The suites are in other crates: `vrf-ad-bandersnatch`, with arkworks as
//! the backend and a SNARK membership proof, and `vrf-ad-decaf448`, with
//! `ed448-goldilocks` as the backend.
//!
//! The `alloc` feature adds the `ring` module and makes the proofs with many
//! I/O pairs faster. No feature is on by default.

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
#[cfg(feature = "alloc")]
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

#[cfg(test)]
mod tests {
    mod toy {
        use crate::testing::TestSuite;

        crate::suite_tests!(TestSuite);
    }
}
