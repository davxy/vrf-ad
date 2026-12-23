//! Ring VRF: a Pedersen VRF proof, and a proof that its key commitment `Yb =
//! Y + b * B` opens to a key `Y` of a ring. The scheme of the membership
//! proof is a type parameter (see [`MembershipProof`]).

use crate::{Element, Error, IoPair, PublicKey, SecretKey, SecretScalar, Suite, pedersen};
use alloc::vec::Vec;
use core::fmt::{self, Debug};

/// Proof that a key commitment `Yb = Y + b * B` opens to a key `Y` of a
/// ring, with `B` = [`Suite::blinding_base`]: the second part of a
/// [`Proof`].
///
/// An implementation must be a zero-knowledge argument of knowledge of an
/// index `k` and of `b` with `Yb = Y_k + b * B`, with a challenge that binds
/// the ring and `Yb`. It can fill the ring with [`Suite::padding`] after the
/// keys: nobody knows its secret scalar, so no Pedersen VRF proof is for a
/// `Yb` that opens to it. [`Self::decode`] must accept at most one encoding
/// for each proof, and no method may panic on decoded data.
///
/// The crate implements [`oom::Proof`](crate::oom::Proof), a
/// one-out-of-many proof for each suite, with no setup and a verifier that
/// reads each key of the ring. The crate `vrf-ad-bandersnatch` implements
/// `snark::Proof` with its `snark` feature: the SNARK of
/// [CSSV22](https://eprint.iacr.org/2022/1205), for a suite with a base field
/// that is the scalar field of a pairing group, such as Bandersnatch and
/// BLS12-381. It needs a KZG setup, and its verifier needs only a commitment
/// to the ring. Other schemes can implement it, for example:
///
/// - Curve Trees (Campanelli, Hall-Andersen and Kamp) on a curve cycle.
/// - A general SNARK that emulates the base field of the suite.
pub trait MembershipProof<S: Suite>: Clone {
    /// Ring data of the prover.
    type Prover;
    /// Ring data of the verifier.
    type Verifier;

    /// Prove that `Yb = key + blinding * B` opens to a key of the ring of
    /// `prover`. Returns [`Error::InvalidData`] if the ring has not `key`.
    fn prove(
        prover: &Self::Prover,
        key: &PublicKey<S>,
        blinding: &SecretScalar<S>,
    ) -> Result<Self, Error>;

    /// Verify the proof for the ring of `verifier` and `Yb =
    /// key_commitment`. Returns an error if it is not valid.
    fn verify(&self, verifier: &Self::Verifier, key_commitment: Element<S>) -> Result<(), Error>;

    /// Verify the membership proofs of `items`, each for the ring of its
    /// verifier. The items can have different rings. Returns an error if a
    /// proof is not valid.
    fn verify_batch(items: &[BatchItem<'_, S, Self>]) -> Result<(), Error>;

    /// Length of the encoding.
    fn encoded_len(&self) -> usize;

    /// Write the encoding into `out`. Returns [`Error::InvalidData`] if the
    /// length of `out` is not [`Self::encoded_len`].
    fn encode(&self, out: &mut [u8]) -> Result<(), Error>;

    /// Decode a proof. Returns [`Error::InvalidData`] if `bytes` is not the
    /// encoding of a proof.
    fn decode(bytes: &[u8]) -> Result<Self, Error>;
}

/// Ring VRF proof: a [Pedersen VRF proof](pedersen::Proof), and a
/// [`MembershipProof`] `M` that its key commitment `Yb` opens to a key of a
/// ring. Only `Yb` joins the two: the membership proof does not bind the
/// pairs and the additional data, and the Pedersen VRF proof does not bind
/// the ring. The encoding is `pedersen || membership`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof<S: Suite, M> {
    pub(crate) pedersen: pedersen::Proof<S>,
    pub(crate) membership: M,
}

impl<S: Suite, M: MembershipProof<S>> Proof<S, M> {
    /// Prove that each output of `ios` is its input times the secret scalar
    /// of a key of the ring of `prover`, with the additional data `ad`.
    /// Returns the errors of [`MembershipProof::prove`].
    pub fn prove(
        ios: impl AsRef<[IoPair<S>]>,
        ad: impl AsRef<[u8]>,
        secret: &SecretKey<S>,
        prover: &M::Prover,
    ) -> Result<Self, Error> {
        let (pedersen, blinding) = pedersen::Proof::prove(ios, ad, secret);
        let membership = M::prove(prover, &secret.public_key(), &blinding)?;
        Ok(Self {
            pedersen,
            membership,
        })
    }

    /// Verify the proof for `ios`, `ad` and the ring of `verifier`. Returns
    /// an error if it is not valid.
    pub fn verify(
        &self,
        ios: impl AsRef<[IoPair<S>]>,
        ad: impl AsRef<[u8]>,
        verifier: &M::Verifier,
    ) -> Result<(), Error> {
        self.pedersen.verify(ios, ad)?;
        self.membership
            .verify(verifier, self.pedersen.key_commitment())
    }

    /// Length of the encoding.
    pub fn encoded_len(&self) -> usize {
        pedersen::Proof::<S>::encoded_len() + self.membership.encoded_len()
    }

    /// Write the encoding into `out`. Returns [`Error::InvalidData`] if the
    /// length of `out` is not [`Self::encoded_len`].
    pub fn encode(&self, out: &mut [u8]) -> Result<(), Error> {
        if out.len() != self.encoded_len() {
            return Err(Error::InvalidData);
        }
        let (pedersen, membership) = out.split_at_mut(pedersen::Proof::<S>::encoded_len());
        self.pedersen.encode(pedersen)?;
        self.membership.encode(membership)
    }

    /// Decode a proof. Returns [`Error::InvalidData`] if `bytes` is shorter
    /// than a Pedersen VRF proof, or if the decoder of a part rejects it
    /// ([`pedersen::Proof::decode`], [`MembershipProof::decode`]).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (pedersen, membership) = bytes
            .split_at_checked(pedersen::Proof::<S>::encoded_len())
            .ok_or(Error::InvalidData)?;
        Ok(Self {
            pedersen: pedersen::Proof::decode(pedersen)?,
            membership: M::decode(membership)?,
        })
    }
}

/// Ring VRF proof with the hashes of its Pedersen VRF statement and the
/// verifier of its ring, for [`verify_batch`].
#[derive(Clone)]
pub struct BatchItem<'a, S: Suite, M: MembershipProof<S>> {
    pub(crate) pedersen: pedersen::BatchItem<S>,
    pub(crate) key_commitment: Element<S>,
    pub(crate) membership: M,
    pub(crate) verifier: &'a M::Verifier,
}

impl<'a, S: Suite, M: MembershipProof<S>> BatchItem<'a, S, M> {
    /// Prepare `proof` for `ios`, `ad` and the ring of `verifier` (see
    /// [`pedersen::BatchItem::new`]).
    pub fn new(
        ios: impl AsRef<[IoPair<S>]>,
        ad: impl AsRef<[u8]>,
        proof: &Proof<S, M>,
        verifier: &'a M::Verifier,
    ) -> Self {
        Self {
            pedersen: pedersen::BatchItem::new(ios, ad, &proof.pedersen),
            key_commitment: proof.pedersen.key_commitment(),
            membership: proof.membership.clone(),
            verifier,
        }
    }

    /// The key commitment `Yb` of the Pedersen VRF proof.
    pub fn key_commitment(&self) -> Element<S> {
        self.key_commitment
    }

    /// The membership proof.
    pub fn membership(&self) -> &M {
        &self.membership
    }

    /// The verifier of the ring.
    pub fn verifier(&self) -> &'a M::Verifier {
        self.verifier
    }
}

impl<S: Suite, M: MembershipProof<S> + Debug> Debug for BatchItem<'_, S, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchItem")
            .field("pedersen", &self.pedersen)
            .field("key_commitment", &self.key_commitment)
            .field("membership", &self.membership)
            .finish_non_exhaustive()
    }
}

/// Verify the proofs of `items`, each for the ring of its verifier:
/// [`pedersen::verify_batch`], then [`MembershipProof::verify_batch`]. The
/// items can have different rings. Returns an error if a proof is not valid,
/// except with the error probability of the two batches.
pub fn verify_batch<S: Suite, M: MembershipProof<S>>(
    items: &[BatchItem<'_, S, M>],
) -> Result<(), Error> {
    let pedersen_items: Vec<_> = items.iter().map(|item| item.pedersen).collect();
    pedersen::verify_batch(&pedersen_items)?;
    M::verify_batch(items)
}

/// Define the `ring` types of this crate for the suite `$suite`, in the
/// module of the call. `$suite` must be in scope there.
///
/// With one argument, the membership proof is [`oom::Proof`](crate::oom::Proof),
/// and the macro also defines the `oom` types: this form needs the `oom`
/// feature. A second argument gives the membership proof type, with paths
/// from the module of the call.
#[macro_export]
macro_rules! ring_suite_types {
    ($suite:ident) => {
        /// One-out-of-many membership proof.
        pub mod oom {
            /// Ring of public keys, prepared for the proofs.
            pub type Ring = $crate::oom::Ring<super::$suite>;
            /// One-out-of-many membership proof.
            pub type Proof = $crate::oom::Proof<super::$suite>;
        }

        $crate::ring_suite_types!($suite, oom::Proof);
    };
    ($suite:ident, $membership:ty) => {
        /// Ring VRF.
        pub mod ring {
            use super::*;

            pub use $crate::ring::{MembershipProof, verify_batch};

            /// Ring VRF proof.
            pub type Proof = $crate::ring::Proof<$suite, $membership>;
            /// Ring VRF proof prepared for `verify_batch`.
            pub type BatchItem<'a> = $crate::ring::BatchItem<'a, $suite, $membership>;
        }
    };
}
