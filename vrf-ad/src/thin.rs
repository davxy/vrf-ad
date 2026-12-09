//! Thin VRF: a Schnorr proof `(R, s)` that each output is the input times
//! the secret scalar of a public key. It is Tiny VRF with the commitment `R`
//! in place of the challenge `c`, so that [`verify_batch`] can check many
//! proofs in one linear combination.

use crate::common::{
    Tag, Transcript, challenge, nonce, pairs, scalar_from_le_bytes, short_scalars, statement,
    weights,
};
use crate::msm::linear_combination;
use crate::pedersen::{decode_element, decode_scalar, element_len, scalar_len};
use crate::{Element, Error, IoPair, PublicKey, Scalar, SecretKey, Suite};
use group::Group;
use group::ff::{Field, PrimeField};

/// Thin VRF proof: the nonce commitment `R = k * I_m` for the weighted sum
/// `I_m` of `G` and the inputs, and the response `s = k + c * x`. The
/// encoding is `R || s`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proof<S: Suite> {
    r: Element<S>,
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
        let transcript = statement(Tag::ThinVrf, Some(public), ios, ad.as_ref());
        let nonce = nonce::<S>(secret.scalar(), transcript.clone());
        let weighted_inputs = pairs(Some(public), ios)
            .zip(weights::<S>(&transcript))
            .map(|((input, _), weight)| (input, weight));
        let merged_input = linear_combination::<S>(weighted_inputs);
        let r = Element::new(nonce.mul_element(merged_input));
        let c = challenge::<S>(transcript, &[r]);
        let s = nonce.response(
            scalar_from_le_bytes::<S>(&c[..S::SECURITY_LEN]),
            secret.scalar(),
        );
        Self { r, s }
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
        let (transcript, c) = self.transcript_and_challenge(ios, ad.as_ref(), public);
        let terms = pairs(Some(*public), ios)
            .zip(weights::<S>(&transcript))
            .flat_map(|((input, output), weight)| {
                [(input, weight * self.s), (output, -(weight * c))]
            });
        if linear_combination::<S>(terms) != self.r.into_item() {
            return Err(Error::VerificationFailure);
        }
        Ok(())
    }

    /// The statement and the challenge.
    fn transcript_and_challenge(
        &self,
        ios: &[IoPair<S>],
        ad: &[u8],
        public: &PublicKey<S>,
    ) -> (Transcript<S>, Scalar<S>) {
        let transcript = statement(Tag::ThinVrf, Some(*public), ios, ad);
        let c = challenge::<S>(transcript.clone(), &[self.r]);
        (transcript, scalar_from_le_bytes::<S>(&c[..S::SECURITY_LEN]))
    }

    /// Length of the encoding: an element and a scalar.
    pub fn encoded_len() -> usize {
        element_len::<S>() + scalar_len::<S>()
    }

    /// Write the encoding into `out`. Returns [`Error::InvalidData`] if the
    /// length of `out` is not [`Self::encoded_len`].
    pub fn encode(&self, out: &mut [u8]) -> Result<(), Error> {
        if out.len() != Self::encoded_len() {
            return Err(Error::InvalidData);
        }
        let (r, s) = out.split_at_mut(element_len::<S>());
        r.copy_from_slice(self.r.to_bytes().as_ref());
        s.copy_from_slice(self.s.to_repr().as_ref());
        Ok(())
    }

    /// Decode a proof. Returns [`Error::InvalidData`] if the length of `bytes`
    /// is not [`Self::encoded_len`], or if a decoder of the suite rejects a
    /// part.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::encoded_len() {
            return Err(Error::InvalidData);
        }
        let (r, s) = bytes.split_at(element_len::<S>());
        Ok(Self {
            r: decode_element::<S>(r)?,
            s: decode_scalar::<S>(s)?,
        })
    }
}

/// Thin VRF proof with its public key `Y`, its challenge `c`, and its I/O
/// pairs as one pair `(I, O)` with the weight `z`, for [`verify_batch`]:
/// `z * I` and `z * O` are the weighted sums of the inputs and of the
/// outputs.
#[derive(Debug, Clone, Copy)]
pub struct BatchItem<S: Suite> {
    proof: Proof<S>,
    public: PublicKey<S>,
    challenge: Scalar<S>,
    merged_input: Element<S>,
    merged_output: Element<S>,
    merged_weight: Scalar<S>,
}

impl<S: Suite> BatchItem<S> {
    /// Hash the statement of `proof` for `ios`, `ad` and `public`, and merge
    /// the pairs. With one pair this only hashes.
    pub fn new(
        ios: impl AsRef<[IoPair<S>]>,
        ad: impl AsRef<[u8]>,
        proof: &Proof<S>,
        public: &PublicKey<S>,
    ) -> Self {
        let ios = ios.as_ref();
        let (transcript, challenge) = proof.transcript_and_challenge(ios, ad.as_ref(), public);
        let weighted_pairs = || pairs(None, ios).zip(weights::<S>(&transcript).skip(1));
        let (merged_input, merged_output, merged_weight) = match ios {
            [pair] => {
                let (_, weight) = weighted_pairs().next().expect("one pair");
                (
                    pair.input.into_element(),
                    pair.output.into_element(),
                    weight,
                )
            }
            _ => {
                let inputs = weighted_pairs().map(|((input, _), weight)| (input, weight));
                let outputs = weighted_pairs().map(|((_, output), weight)| (output, weight));
                (
                    Element::new(linear_combination::<S>(inputs)),
                    Element::new(linear_combination::<S>(outputs)),
                    Scalar::<S>::ONE,
                )
            }
        };
        Self {
            proof: *proof,
            public: *public,
            challenge,
            merged_input,
            merged_output,
            merged_weight,
        }
    }
}

/// Verify the proofs of `items` with one linear combination of `4n + 1`
/// terms: the sum of `t * (R + c * Y + c * z * O - s * z * I - s * G)` over
/// the proofs, with the weight `t` of each proof, must be the identity.
/// Returns [`Error::VerificationFailure`] if a proof is not valid, except
/// with a probability of about `2^-(8 * SECURITY_LEN)`.
pub fn verify_batch<S: Suite>(items: &[BatchItem<S>]) -> Result<(), Error> {
    let transcript = batch_transcript(items);
    let weighted_items = || items.iter().zip(short_scalars(transcript.clone()));
    let generator_scalar: Scalar<S> = weighted_items()
        .map(|(item, weight)| weight * item.proof.s)
        .sum();
    let item_terms = weighted_items().flat_map(|(item, weight)| {
        let (weighted_c, weighted_s) = (weight * item.challenge, weight * item.proof.s);
        [
            (item.proof.r.into_item(), weight),
            (item.public.into_element().into_item(), weighted_c),
            (
                item.merged_output.into_item(),
                weighted_c * item.merged_weight,
            ),
            (
                item.merged_input.into_item(),
                -(weighted_s * item.merged_weight),
            ),
        ]
    });
    let terms = item_terms.chain([(S::Group::generator(), -generator_scalar)]);
    if !bool::from(linear_combination::<S>(terms).is_identity()) {
        return Err(Error::VerificationFailure);
    }
    Ok(())
}

/// `SUITE_ID || Tag::ThinVrf || Tag::BatchVerify`, then `c || s || z || Y ||
/// R || I || O` of each item.
fn batch_transcript<S: Suite>(items: &[BatchItem<S>]) -> Transcript<S> {
    let mut transcript = Transcript::new();
    transcript.tag(Tag::ThinVrf);
    transcript.tag(Tag::BatchVerify);
    for item in items {
        for scalar in [item.challenge, item.proof.s, item.merged_weight] {
            transcript.absorb(scalar.to_repr().as_ref());
        }
        let elements = [
            item.public.into_element(),
            item.proof.r,
            item.merged_input,
            item.merged_output,
        ];
        for element in elements {
            transcript.absorb_element(&element);
        }
    }
    transcript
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

    /// Proofs of eight keys with zero to three pairs, and with other `ad`.
    /// They give 33 terms, so with `alloc` the batch takes the Pippenger path.
    fn honest_items() -> [BatchItem<TestSuite>; 8] {
        core::array::from_fn(|index| {
            let key = SecretKey::from_seed([index as u8; 32]);
            let ios = io_pairs(&key);
            let ios = &ios[..index % 4];
            let proof = Proof::prove(ios, [index as u8], &key);
            BatchItem::new(ios, [index as u8], &proof, &key.public_key())
        })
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
        fails(&ios[..2], AD, &public, proof);

        let other_key = SecretKey::<TestSuite>::from_seed([2; 32]);
        fails(&ios, AD, &other_key.public_key(), proof);

        let mut other_output = ios;
        other_output[1].output = other_key.output(ios[1].input);
        fails(&other_output, AD, &public, proof);

        let mut other_order = ios;
        other_order.swap(0, 1);
        fails(&other_order, AD, &public, proof);

        let mut other_r = proof;
        other_r.r += ToyGroup::generator();
        fails(&ios, AD, &public, other_r);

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

        let transcript = statement::<TestSuite>(Tag::ThinVrf, Some(public), &forged, AD);
        let nonce = Scalar::<TestSuite>::from(7);
        let unweighted_input: ToyGroup = pairs(Some(public), &forged).map(|(input, _)| input).sum();
        let r = Element::new(unweighted_input * nonce);
        let c = challenge::<TestSuite>(transcript, &[r]);
        let s = nonce + scalar_from_le_bytes::<TestSuite>(&c[..TestSuite::SECURITY_LEN]) * scalar;
        assert_eq!(
            Proof { r, s }.verify(forged, AD, &public),
            Err(Error::VerificationFailure)
        );
    }

    /// The bytes of a proof must decode to the same proof. The encoder
    /// rejects a buffer of another length, so that no byte is left unset.
    #[test]
    fn encoding_round_trip() {
        let key = key();
        let proof = Proof::prove(io_pairs(&key), AD, &key);
        let len = Proof::<TestSuite>::encoded_len();
        assert_eq!(len, 2 * 8);

        let mut bytes = [0; 17];
        assert_eq!(proof.encode(&mut bytes[..len - 1]), Err(Error::InvalidData));
        assert_eq!(proof.encode(&mut bytes), Err(Error::InvalidData));
        proof.encode(&mut bytes[..len]).unwrap();
        assert_eq!(Proof::decode(&bytes[..len]), Ok(proof));
    }

    /// Each proof must have one encoding, so that its bytes identify it. Thus
    /// the decoder rejects trailing bytes, and each part that is not reduced.
    #[test]
    fn decoder_accepts_one_encoding() {
        let key = key();
        let proof = Proof::prove(io_pairs(&key), AD, &key);
        let mut bytes = [0; 17];
        proof.encode(&mut bytes[..16]).unwrap();
        assert!(Proof::<TestSuite>::decode(&bytes[..16]).is_ok());
        assert_eq!(
            Proof::<TestSuite>::decode(&bytes[..15]),
            Err(Error::InvalidData)
        );
        assert_eq!(Proof::<TestSuite>::decode(&bytes), Err(Error::InvalidData));

        for part in 0..2 {
            let mut unreduced = bytes;
            unreduced[8 * part..8 * part + 8].fill(0xff);
            assert_eq!(
                Proof::<TestSuite>::decode(&unreduced[..16]),
                Err(Error::InvalidData),
                "part {part}"
            );
        }
    }

    /// The batch must accept what `verify` accepts, for each count of
    /// proofs.
    #[test]
    fn honest_batches_verify() {
        let items = honest_items();
        for count in [0, 1, 2, items.len()] {
            assert_eq!(verify_batch(&items[..count]), Ok(()), "{count} proofs");
        }
    }

    /// One invalid proof must fail the batch at each position. The item keeps
    /// one pair with its weight and merges more pairs, so the invalid proofs
    /// have three pairs and one pair.
    #[test]
    fn one_bad_proof_fails_the_batch() {
        let key = key();
        let public = key.public_key();
        let ios = io_pairs(&key);
        let mut other_s = Proof::prove(ios, AD, &key);
        other_s.s += Scalar::<TestSuite>::ONE;

        let [other_pair, ..] = io_pairs(&SecretKey::from_seed([2; 32]));
        let other_output = Proof::prove(other_pair, AD, &key);

        for bad_item in [
            BatchItem::new(ios, AD, &other_s, &public),
            BatchItem::new(other_pair, AD, &other_output, &public),
        ] {
            for position in 0..8 {
                let mut items = honest_items();
                items[position] = bad_item;
                assert_eq!(
                    verify_batch(&items),
                    Err(Error::VerificationFailure),
                    "position {position}"
                );
            }
        }
    }

    /// The challenge binds the other values only at the collision level of
    /// its length. If a prover can change a value of the batch and keep a
    /// weight, it can fit invalid proofs to the weights, so that their errors
    /// cancel. Thus each weight depends on each value of each proof.
    #[test]
    fn batch_weights_depend_on_each_value() {
        let honest = honest_items();
        let items = [honest[1], honest[3]];
        let weights = |items: &[BatchItem<TestSuite>]| -> [ToyGroup; 2] {
            let mut weights = short_scalars(batch_transcript(items));
            core::array::from_fn(|_| weights.next().unwrap())
        };
        let check = |name: &str, change: fn(&mut BatchItem<TestSuite>)| {
            for position in 0..items.len() {
                let mut changed = items;
                change(&mut changed[position]);
                let pairs = weights(&items).into_iter().zip(weights(&changed));
                for (index, (old, new)) in pairs.enumerate() {
                    assert_ne!(old, new, "{name} of proof {position}, weight {index}");
                }
            }
        };
        check("c", |item| item.challenge += ToyGroup::ONE);
        check("s", |item| item.proof.s += ToyGroup::ONE);
        check("z", |item| item.merged_weight += ToyGroup::ONE);
        check("Y", |item| item.public = PublicKey::padding());
        check("R", |item| item.proof.r += ToyGroup::ONE);
        check("I", |item| item.merged_input += ToyGroup::ONE);
        check("O", |item| item.merged_output += ToyGroup::ONE);
    }

    /// The weights must differ between the proofs. Else the errors of
    /// invalid proofs cancel: in two proofs with no pair, `s + d` and `s - d`
    /// add `-d * G` and `d * G`.
    #[test]
    fn cancelling_errors_fail_the_batch() {
        let difference = ToyGroup::from(5);
        let mut items = honest_items();
        items[0].proof.s += difference;
        items[4].proof.s -= difference;
        assert_eq!(verify_batch(&items), Err(Error::VerificationFailure));
    }

    /// With one pair the item keeps the pair, so that a batch of such proofs
    /// encodes no element. A pair with the bytes of two other elements shows
    /// it.
    #[test]
    fn batch_item_of_one_pair_takes_its_bytes() {
        let key = key();
        let [pair, shown, _] = io_pairs(&key);
        let (input, output) = (pair.input.into_element(), pair.output.into_element());
        let (shown_input, shown_output) = (shown.input.into_element(), shown.output.into_element());
        let ios = [IoPair {
            input: Input::from_element(Element::with_bytes(
                input.into_item(),
                shown_input.to_bytes(),
            )),
            output: Output(Element::with_bytes(
                output.into_item(),
                shown_output.to_bytes(),
            )),
        }];
        let proof = Proof::prove(pair, AD, &key);
        let item = BatchItem::new(ios, AD, &proof, &key.public_key());
        assert_eq!(item.merged_input, input);
        assert_eq!(item.merged_input.to_bytes(), shown_input.to_bytes());
        assert_eq!(item.merged_output, output);
        assert_eq!(item.merged_output.to_bytes(), shown_output.to_bytes());
    }
}
