//! Tiny VRF: a Schnorr proof `(c, s)` that each output is the input times
//! the secret scalar of a public key. Weights from the statement merge the
//! I/O pairs and the pair `(G, Y)` of the key into one pair.

use crate::common::{
    MAX_SECURITY_LEN, Tag, challenge, nonce, pairs, scalar_from_le_bytes, statement, weights,
};
use crate::msm::linear_combination;
use crate::{Element, Error, IoPair, PublicKey, Scalar, SecretKey, Suite};
use group::ff::PrimeField;

/// Tiny VRF proof. The encoding is `c` as `SECURITY_LEN` little-endian bytes,
/// then `s`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proof<S: Suite> {
    c: [u8; MAX_SECURITY_LEN],
    s: Scalar<S>,
}

impl<S: Suite> Proof<S> {
    /// Prove that each output of `ios` is its input times the secret scalar
    /// of `secret`, with the additional data `ad`. The proof is
    /// deterministic.
    pub fn prove(
        ios: impl AsRef<[IoPair<S>]>,
        ad: impl AsRef<[u8]>,
        secret: &SecretKey<S>,
    ) -> Self {
        let (public, ios) = (secret.public_key(), ios.as_ref());
        let transcript = statement(Tag::TinyVrf, Some(public), ios, ad.as_ref());
        let nonce = nonce::<S>(secret.scalar(), transcript.clone());
        let weighted_inputs = pairs(Some(public), ios)
            .zip(weights::<S>(&transcript))
            .map(|((input, _), weight)| (input, weight));
        let merged_input = linear_combination::<S>(weighted_inputs);
        let commitment = Element::new(nonce.mul_element(merged_input));
        let c = challenge::<S>(transcript, &[commitment]);
        let s = nonce.response(
            scalar_from_le_bytes::<S>(&c[..S::SECURITY_LEN]),
            secret.scalar(),
        );
        Self { c, s }
    }

    /// Verify the proof for `ios`, `ad` and `public`. Returns
    /// [`Error::VerificationFailure`] if it is not valid.
    pub fn verify(
        &self,
        ios: impl AsRef<[IoPair<S>]>,
        ad: impl AsRef<[u8]>,
        public: &PublicKey<S>,
    ) -> Result<(), Error> {
        let ios = ios.as_ref();
        let transcript = statement(Tag::TinyVrf, Some(*public), ios, ad.as_ref());
        let c = scalar_from_le_bytes::<S>(&self.c[..S::SECURITY_LEN]);
        let terms = pairs(Some(*public), ios)
            .zip(weights::<S>(&transcript))
            .flat_map(|((input, output), weight)| {
                [(input, weight * self.s), (output, -(weight * c))]
            });
        let commitment = Element::new(linear_combination::<S>(terms));
        if challenge::<S>(transcript, &[commitment]) != self.c {
            return Err(Error::VerificationFailure);
        }
        Ok(())
    }

    /// Length of the encoding: `SECURITY_LEN` and the length of a scalar.
    pub fn encoded_len() -> usize {
        S::SECURITY_LEN + <Scalar<S> as PrimeField>::Repr::default().as_ref().len()
    }

    /// Write the encoding into `out`. Returns [`Error::InvalidData`] if the
    /// length of `out` is not [`Self::encoded_len`].
    pub fn encode(&self, out: &mut [u8]) -> Result<(), Error> {
        if out.len() != Self::encoded_len() {
            return Err(Error::InvalidData);
        }
        let (c, s) = out.split_at_mut(S::SECURITY_LEN);
        c.copy_from_slice(&self.c[..S::SECURITY_LEN]);
        s.copy_from_slice(self.s.to_repr().as_ref());
        Ok(())
    }

    /// Decode a proof. Returns [`Error::InvalidData`] if the length of `bytes`
    /// is not [`Self::encoded_len`], or if the scalar decoder rejects `s`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::encoded_len() {
            return Err(Error::InvalidData);
        }
        let (c_bytes, s_bytes) = bytes.split_at(S::SECURITY_LEN);
        let mut c = [0; MAX_SECURITY_LEN];
        c[..S::SECURITY_LEN].copy_from_slice(c_bytes);
        let mut s = <Scalar<S> as PrimeField>::Repr::default();
        s.as_mut().copy_from_slice(s_bytes);
        let s = Option::from(Scalar::<S>::from_repr(s)).ok_or(Error::InvalidData)?;
        Ok(Self { c, s })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TestSuite, ToyGroup};
    use crate::{Input, Output};
    use group::Group;
    use group::ff::Field;

    const AD: &[u8] = b"additional data";

    fn key() -> SecretKey<TestSuite> {
        SecretKey::from_seed([1; 32])
    }

    fn io_pairs(key: &SecretKey<TestSuite>) -> [IoPair<TestSuite>; 3] {
        core::array::from_fn(|index| key.io_pair(Input::new(&[index as u8]).unwrap()))
    }

    /// A key must prove its own outputs for each number of pairs. The
    /// statement has the pair of the key first, and the merge of the pairs
    /// changes with their number.
    #[test]
    fn honest_proofs_verify() {
        let key = key();
        let ios = io_pairs(&key);
        for count in 0..=ios.len() {
            let proof = Proof::prove(&ios[..count], AD, &key);
            assert_eq!(
                proof.verify(&ios[..count], AD, &key.public_key()),
                Ok(()),
                "{count} pairs"
            );
        }
    }

    /// A proof must bind each part of its statement and each part of the
    /// proof. Else a proof for one statement is also valid for another.
    #[test]
    fn changed_statement_or_proof_fails() {
        let key = key();
        let public = key.public_key();
        let ios = io_pairs(&key);
        let proof = Proof::prove(ios, AD, &key);
        let fails = |ios: &[IoPair<TestSuite>],
                     ad: &[u8],
                     public: &PublicKey<TestSuite>,
                     proof: Proof<TestSuite>| {
            assert_eq!(
                proof.verify(ios, ad, public),
                Err(Error::VerificationFailure)
            );
        };

        fails(&ios, b"other data", &public, proof);

        let other_key = SecretKey::<TestSuite>::from_seed([2; 32]);
        fails(&ios, AD, &other_key.public_key(), proof);

        let mut other_output = ios;
        other_output[1].output = other_key.output(ios[1].input);
        fails(&other_output, AD, &public, proof);

        let mut other_order = ios;
        other_order.swap(0, 1);
        fails(&other_order, AD, &public, proof);

        let mut other_c = proof;
        other_c.c[0] ^= 1;
        fails(&ios, AD, &public, other_c);

        let mut other_s = proof;
        other_s.s += Scalar::<TestSuite>::ONE;
        fails(&ios, AD, &public, other_s);
    }

    /// With the weight 1 for each pair, the owner of a key can prove the
    /// outputs `O1 + D` and `O2 - D`, because their sum is the sum of the
    /// true outputs. Thus the weights must come from the statement.
    #[test]
    fn outputs_with_the_true_sum_fail() {
        let scalar = Scalar::<TestSuite>::from(0x5eed);
        let key = SecretKey::<TestSuite>::from_scalar(scalar).unwrap();
        let public = key.public_key();
        let [first, second, _] = io_pairs(&key);
        let difference = ToyGroup::generator();
        let first_output = first.output.into_element().into_item();
        let second_output = second.output.into_element().into_item();
        let forged = [
            IoPair {
                input: first.input,
                output: Output::from_element(Element::new(first_output + difference)).unwrap(),
            },
            IoPair {
                input: second.input,
                output: Output::from_element(Element::new(second_output - difference)).unwrap(),
            },
        ];

        let transcript = statement::<TestSuite>(Tag::TinyVrf, Some(public), &forged, AD);
        let nonce = Scalar::<TestSuite>::from(7);
        let unweighted_input: ToyGroup = pairs(Some(public), &forged).map(|(input, _)| input).sum();
        let commitment = Element::new(unweighted_input * nonce);
        let c = challenge::<TestSuite>(transcript, &[commitment]);
        let s = nonce + scalar_from_le_bytes::<TestSuite>(&c[..TestSuite::SECURITY_LEN]) * scalar;
        assert_eq!(
            Proof { c, s }.verify(forged, AD, &public),
            Err(Error::VerificationFailure)
        );
    }

    /// The bytes of a proof must decode to the same proof. The encoder
    /// rejects a buffer of another length, so that no byte is left unset.
    #[test]
    fn encoding_round_trip() {
        let key = key();
        let proof = Proof::prove(io_pairs(&key)[0], AD, &key);
        let len = Proof::<TestSuite>::encoded_len();
        assert_eq!(len, TestSuite::SECURITY_LEN + 8);

        let mut bytes = [0; 13];
        assert_eq!(proof.encode(&mut bytes[..len - 1]), Err(Error::InvalidData));
        assert_eq!(proof.encode(&mut bytes), Err(Error::InvalidData));
        proof.encode(&mut bytes[..len]).unwrap();
        assert_eq!(Proof::decode(&bytes[..len]), Ok(proof));
    }

    /// Each proof must have one encoding, so that its bytes identify it. Thus
    /// the decoder rejects trailing bytes and an `s` that is not reduced.
    #[test]
    fn decoder_accepts_one_encoding() {
        let len = Proof::<TestSuite>::encoded_len();
        let mut bytes = [0; 13];
        assert!(Proof::<TestSuite>::decode(&bytes[..len]).is_ok());
        assert_eq!(
            Proof::<TestSuite>::decode(&bytes[..len - 1]),
            Err(Error::InvalidData)
        );
        assert_eq!(Proof::<TestSuite>::decode(&bytes), Err(Error::InvalidData));

        bytes[TestSuite::SECURITY_LEN..len].fill(0xff);
        assert_eq!(
            Proof::<TestSuite>::decode(&bytes[..len]),
            Err(Error::InvalidData)
        );
    }
}
