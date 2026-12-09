//! Ring VRF: a Pedersen VRF proof, and a proof that its key commitment `Yb =
//! Y + b * B` opens to a key `Y` of a ring. The scheme of the membership
//! proof is a type parameter (see [`MembershipProof`]).

pub mod oom;
#[cfg(feature = "snark")]
pub mod snark;

use crate::{Element, Error, IoPair, PublicKey, SecretKey, SecretScalar, Suite, pedersen};
use alloc::vec::Vec;
use core::fmt::{self, Debug};

/// Proof that a key commitment `Yb = Y + b * B` opens to a key `Y` of a
/// ring, with `B` = [`Suite::blinding_base`]: the second part of a
/// [`Proof`].
///
/// An implementation must be a zero-knowledge argument of knowledge of an
/// index `k` and of `b` with `Yb = Y_k + b * B`, with a challenge that binds
/// the ring and `Yb`. [`Self::decode`] must accept at most one encoding for
/// each proof, and no method may panic on decoded data.
///
/// The crate implements [`oom::Proof`], a one-out-of-many proof for each
/// suite, with no setup and a verifier that reads each key of the ring. With
/// the `snark` feature, it implements `snark::Proof`, the SNARK of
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
    pedersen: pedersen::Proof<S>,
    membership: M,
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
    pedersen: pedersen::BatchItem<S>,
    key_commitment: Element<S>,
    membership: M,
    verifier: &'a M::Verifier,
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::Input;
    use alloc::vec;

    type RingProof<S> = Proof<S, oom::Proof<S>>;

    const AD: &[u8] = b"additional data";

    /// The toy group is its own scalar field, and its hash to the group is
    /// not the hash of a suite. A suite calls this test, so that the Ring VRF
    /// proof and its batch run on its group, and the proof has the length
    /// that its users expect. A ring of 5 keys has 2 digits: the Pedersen VRF
    /// proof has 3 elements and 2 scalars, and the membership proof has 6
    /// elements and 9 scalars.
    #[allow(dead_code, reason = "only the suites call it, and each has a feature")]
    pub(crate) fn proof_round_trip<S: Suite>(encoded_len: usize) {
        let secrets: Vec<_> = (1..=5)
            .map(|seed| SecretKey::<S>::from_seed([seed; 32]))
            .collect();
        let mut keys: Vec<_> = secrets.iter().map(SecretKey::public_key).collect();
        let ring = oom::Ring::new(&keys).unwrap();
        keys.swap(1, 2);
        let other_ring = oom::Ring::new(&keys).unwrap();
        let mut items = Vec::new();
        let mut other_ring_items = Vec::new();
        for secret in [&secrets[0], &secrets[4]] {
            let ios = [secret.io_pair(Input::new(b"input").unwrap())];
            let proof = RingProof::prove(ios, AD, secret, &ring).unwrap();
            assert_eq!(proof.verify(ios, AD, &ring), Ok(()));
            assert_eq!(
                proof.verify(ios, b"other data", &ring),
                Err(Error::VerificationFailure)
            );
            assert_eq!(
                proof.verify(ios, AD, &other_ring),
                Err(Error::VerificationFailure)
            );

            assert_eq!(proof.encoded_len(), encoded_len);
            let mut bytes = vec![0; encoded_len];
            proof.encode(&mut bytes).unwrap();
            assert_eq!(RingProof::decode(&bytes).as_ref(), Ok(&proof));
            items.push(BatchItem::new(ios, AD, &proof, &ring));
            other_ring_items.push(BatchItem::new(ios, AD, &proof, &other_ring));
        }
        assert_eq!(verify_batch(&items), Ok(()));
        assert_eq!(
            verify_batch(&other_ring_items),
            Err(Error::VerificationFailure)
        );
    }
}
