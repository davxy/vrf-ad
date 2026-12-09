//! Pedersen VRF: a proof that each output is its input times the secret
//! scalar of a key commitment `Yb = Y + b * B`, after section 4 of
//! [BCHSV23](https://eprint.iacr.org/2023/002). The statement has no public
//! key, and the blinding factor `b` opens `Yb` to `Y`.

use crate::common::{
    Tag, Transcript, challenge, nonce, pairs, scalar_from_le_bytes, short_scalars, statement,
    weights,
};
use crate::msm::linear_combination;
use crate::{Element, Error, IoPair, Scalar, SecretKey, SecretScalar, Suite};
use core::iter;
use group::ff::{Field, PrimeField};
use group::{Group, GroupEncoding};

/// Pedersen VRF proof: the key commitment `Yb`, the nonce commitments
/// `R = k * G + kb * B` and `Ok = k * I_m` for the weighted sum `I_m` of the
/// inputs, and the responses `s = k + c * x` and `sb = kb + c * b`. The
/// encoding is `Yb || R || Ok || s || sb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proof<S: Suite> {
    key_commitment: Element<S>,
    r: Element<S>,
    ok: Element<S>,
    s: Scalar<S>,
    sb: Scalar<S>,
}

impl<S: Suite> Proof<S> {
    /// Prove that each output of `ios` is its input times the secret scalar
    /// of `secret`, with the additional data `ad`. Also returns the blinding
    /// factor `b`. The proof is deterministic.
    pub fn prove(
        ios: impl AsRef<[IoPair<S>]>,
        ad: impl AsRef<[u8]>,
        secret: &SecretKey<S>,
    ) -> (Self, SecretScalar<S>) {
        let ios = ios.as_ref();
        let mut transcript = statement(Tag::PedersenVrf, None, ios, ad.as_ref());
        let mut blinding_input = transcript.clone();
        blinding_input.tag(Tag::PedersenBlinding);
        let blinding = nonce::<S>(secret.scalar(), blinding_input);
        let blinding_base = S::blinding_base();
        let key_commitment = Element::new(
            secret.public_key().into_element().into_item() + blinding.mul_element(blinding_base),
        );
        transcript.absorb_element(&key_commitment);

        let weighted_inputs = pairs(None, ios)
            .zip(weights::<S>(&transcript))
            .map(|((input, _), weight)| (input, weight));
        let merged_input = linear_combination::<S>(weighted_inputs);
        let key_nonce = nonce::<S>(secret.scalar(), transcript.clone());
        let blinding_nonce = nonce::<S>(&blinding, transcript.clone());
        let r = Element::new(
            key_nonce.mul_element(S::Group::generator())
                + blinding_nonce.mul_element(blinding_base),
        );
        let ok = Element::new(key_nonce.mul_element(merged_input));
        let c = challenge::<S>(transcript, &[r, ok]);
        let c = scalar_from_le_bytes::<S>(&c[..S::SECURITY_LEN]);
        let proof = Self {
            key_commitment,
            r,
            ok,
            s: key_nonce.response(c, secret.scalar()),
            sb: blinding_nonce.response(c, &blinding),
        };
        (proof, blinding)
    }

    /// Verify the proof for `ios` and `ad`. Returns
    /// [`Error::VerificationFailure`] if it is not valid.
    pub fn verify(&self, ios: impl AsRef<[IoPair<S>]>, ad: impl AsRef<[u8]>) -> Result<(), Error> {
        let ios = ios.as_ref();
        let (transcript, c) = self.transcript_and_challenge(ios, ad.as_ref());
        let output_terms = pairs(None, ios).zip(weights::<S>(&transcript)).flat_map(
            |((input, output), weight)| [(input, weight * self.s), (output, -(weight * c))],
        );
        let key_terms = [
            (S::Group::generator(), self.s),
            (S::blinding_base(), self.sb),
            (self.key_commitment.into_item(), -c),
        ];
        if linear_combination::<S>(output_terms) != self.ok.into_item()
            || linear_combination::<S>(key_terms) != self.r.into_item()
        {
            return Err(Error::VerificationFailure);
        }
        Ok(())
    }

    /// The statement with `Yb`, and the challenge.
    fn transcript_and_challenge(&self, ios: &[IoPair<S>], ad: &[u8]) -> (Transcript<S>, Scalar<S>) {
        let mut transcript = statement(Tag::PedersenVrf, None, ios, ad);
        transcript.absorb_element(&self.key_commitment);
        let c = challenge::<S>(transcript.clone(), &[self.r, self.ok]);
        (transcript, scalar_from_le_bytes::<S>(&c[..S::SECURITY_LEN]))
    }

    /// The key commitment `Yb`.
    pub fn key_commitment(&self) -> Element<S> {
        self.key_commitment
    }

    /// Length of the encoding: three elements and two scalars.
    pub fn encoded_len() -> usize {
        3 * element_len::<S>() + 2 * scalar_len::<S>()
    }

    /// Write the encoding into `out`. Returns [`Error::InvalidData`] if the
    /// length of `out` is not [`Self::encoded_len`].
    pub fn encode(&self, out: &mut [u8]) -> Result<(), Error> {
        if out.len() != Self::encoded_len() {
            return Err(Error::InvalidData);
        }
        let (elements, scalars) = out.split_at_mut(3 * element_len::<S>());
        let element_parts = elements.chunks_exact_mut(element_len::<S>());
        for (out, element) in element_parts.zip([self.key_commitment, self.r, self.ok]) {
            out.copy_from_slice(element.to_bytes().as_ref());
        }
        let scalar_parts = scalars.chunks_exact_mut(scalar_len::<S>());
        for (out, scalar) in scalar_parts.zip([self.s, self.sb]) {
            out.copy_from_slice(scalar.to_repr().as_ref());
        }
        Ok(())
    }

    /// Decode a proof. Returns [`Error::InvalidData`] if the length of `bytes`
    /// is not [`Self::encoded_len`], if a decoder of the suite rejects a
    /// part, or if `Yb` is the identity.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::encoded_len() {
            return Err(Error::InvalidData);
        }
        let (key_commitment, bytes) = bytes.split_at(element_len::<S>());
        let (r, bytes) = bytes.split_at(element_len::<S>());
        let (ok, bytes) = bytes.split_at(element_len::<S>());
        let (s, sb) = bytes.split_at(scalar_len::<S>());
        let key_commitment = decode_element::<S>(key_commitment)?;
        if bool::from(key_commitment.into_item().is_identity()) {
            return Err(Error::InvalidData);
        }
        Ok(Self {
            key_commitment,
            r: decode_element::<S>(r)?,
            ok: decode_element::<S>(ok)?,
            s: decode_scalar::<S>(s)?,
            sb: decode_scalar::<S>(sb)?,
        })
    }
}

/// Pedersen VRF proof with its challenge `c` and its merged pair `(I_m, O_m)`,
/// for [`verify_batch`].
#[derive(Debug, Clone, Copy)]
pub struct BatchItem<S: Suite> {
    proof: Proof<S>,
    challenge: Scalar<S>,
    merged_input: Element<S>,
    merged_output: Element<S>,
}

impl<S: Suite> BatchItem<S> {
    /// Hash the statement of `proof` for `ios` and `ad`, and merge the pairs.
    /// With one pair this only hashes.
    pub fn new(ios: impl AsRef<[IoPair<S>]>, ad: impl AsRef<[u8]>, proof: &Proof<S>) -> Self {
        let ios = ios.as_ref();
        let (transcript, challenge) = proof.transcript_and_challenge(ios, ad.as_ref());
        let (merged_input, merged_output) = match ios {
            [pair] => (pair.input.into_element(), pair.output.into_element()),
            _ => {
                let weighted_pairs = || pairs(None, ios).zip(weights::<S>(&transcript));
                let inputs = weighted_pairs().map(|((input, _), weight)| (input, weight));
                let outputs = weighted_pairs().map(|((_, output), weight)| (output, weight));
                (
                    Element::new(linear_combination::<S>(inputs)),
                    Element::new(linear_combination::<S>(outputs)),
                )
            }
        };
        Self {
            proof: *proof,
            challenge,
            merged_input,
            merged_output,
        }
    }
}

/// Verify the proofs of `items` with one linear combination of `5n + 2`
/// terms: the sum of `t * (c * O_m + Ok - s * I_m) + u * (c * Yb + R - s * G -
/// sb * B)` over the proofs, with the weights `(t, u)` of each proof, must be
/// the identity. Returns [`Error::VerificationFailure`] if a proof is not
/// valid, except with a probability of about `2^-(8 * SECURITY_LEN)`.
pub fn verify_batch<S: Suite>(items: &[BatchItem<S>]) -> Result<(), Error> {
    let transcript = batch_transcript(items);
    let weighted_items = || items.iter().zip(batch_weights(&transcript));
    let (generator_scalar, blinding_base_scalar) = weighted_items().fold(
        (Scalar::<S>::ZERO, Scalar::<S>::ZERO),
        |(generator_scalar, blinding_base_scalar), (item, (_, key_weight))| {
            (
                generator_scalar + key_weight * item.proof.s,
                blinding_base_scalar + key_weight * item.proof.sb,
            )
        },
    );
    let item_terms = weighted_items().flat_map(|(item, (output_weight, key_weight))| {
        let proof = &item.proof;
        [
            (
                item.merged_output.into_item(),
                output_weight * item.challenge,
            ),
            (proof.ok.into_item(), output_weight),
            (item.merged_input.into_item(), -(output_weight * proof.s)),
            (
                proof.key_commitment.into_item(),
                key_weight * item.challenge,
            ),
            (proof.r.into_item(), key_weight),
        ]
    });
    let shared_terms = [
        (S::Group::generator(), -generator_scalar),
        (S::blinding_base(), -blinding_base_scalar),
    ];
    if !bool::from(linear_combination::<S>(item_terms.chain(shared_terms)).is_identity()) {
        return Err(Error::VerificationFailure);
    }
    Ok(())
}

/// `SUITE_ID || Tag::PedersenVrf || Tag::BatchVerify`, then `c || s || sb ||
/// Yb || R || Ok || I_m || O_m` of each item.
fn batch_transcript<S: Suite>(items: &[BatchItem<S>]) -> Transcript<S> {
    let mut transcript = Transcript::new();
    transcript.tag(Tag::PedersenVrf);
    transcript.tag(Tag::BatchVerify);
    for item in items {
        let proof = &item.proof;
        for scalar in [item.challenge, proof.s, proof.sb] {
            transcript.absorb(scalar.to_repr().as_ref());
        }
        let elements = [
            proof.key_commitment,
            proof.r,
            proof.ok,
            item.merged_input,
            item.merged_output,
        ];
        for element in elements {
            transcript.absorb_element(&element);
        }
    }
    transcript
}

/// The weights `(t, u)` of the output and the key equation of each item.
fn batch_weights<S: Suite>(
    transcript: &Transcript<S>,
) -> impl Iterator<Item = (Scalar<S>, Scalar<S>)> + use<S> {
    let mut scalars = short_scalars(transcript.clone());
    iter::from_fn(move || Some((scalars.next()?, scalars.next()?)))
}

pub(crate) fn element_len<S: Suite>() -> usize {
    <S::Group as GroupEncoding>::Repr::default().as_ref().len()
}

pub(crate) fn scalar_len<S: Suite>() -> usize {
    <Scalar<S> as PrimeField>::Repr::default().as_ref().len()
}

pub(crate) fn decode_element<S: Suite>(bytes: &[u8]) -> Result<Element<S>, Error> {
    let mut repr = <S::Group as GroupEncoding>::Repr::default();
    repr.as_mut().copy_from_slice(bytes);
    Element::from_bytes(&repr)
}

pub(crate) fn decode_scalar<S: Suite>(bytes: &[u8]) -> Result<Scalar<S>, Error> {
    let mut repr = <Scalar<S> as PrimeField>::Repr::default();
    repr.as_mut().copy_from_slice(bytes);
    Option::from(Scalar::<S>::from_repr(repr)).ok_or(Error::InvalidData)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TestSuite, ToyGroup};
    use crate::{Input, Output};
    use group::ff::Field;

    const AD: &[u8] = b"additional data";

    fn key() -> SecretKey<TestSuite> {
        SecretKey::from_seed([1; 32])
    }

    fn io_pairs(key: &SecretKey<TestSuite>) -> [IoPair<TestSuite>; 3] {
        core::array::from_fn(|index| key.io_pair(Input::new(&[index as u8]).unwrap()))
    }

    /// Proofs of eight keys with zero to three pairs, and with other `ad`.
    /// They give 42 terms, so with `alloc` the batch takes the Pippenger path.
    fn honest_items() -> [BatchItem<TestSuite>; 8] {
        core::array::from_fn(|index| {
            let key = SecretKey::from_seed([index as u8; 32]);
            let ios = io_pairs(&key);
            let ios = &ios[..index % 4];
            let (proof, _) = Proof::prove(ios, [index as u8], &key);
            BatchItem::new(ios, [index as u8], &proof)
        })
    }

    /// A key must prove its own outputs for each number of pairs. With no
    /// pair `Ok` is the identity, and from two pairs the weights merge them.
    #[test]
    fn honest_proofs_verify() {
        let key = key();
        let ios = io_pairs(&key);
        for count in 0..=ios.len() {
            let (proof, _) = Proof::prove(&ios[..count], AD, &key);
            assert_eq!(proof.verify(&ios[..count], AD), Ok(()), "{count} pairs");
        }
    }

    /// The proof must not show the public key, and the blinding factor must
    /// open the key commitment to it. Ring VRF proves that `Yb - b * B` is a
    /// key of the ring.
    #[test]
    fn blinding_opens_key_commitment() {
        let key = key();
        let (proof, blinding) = Proof::prove(io_pairs(&key), AD, &key);
        let public = key.public_key().into_element().into_item();
        let key_commitment = proof.key_commitment().into_item();
        assert_ne!(key_commitment, public);
        assert_eq!(
            key_commitment,
            public + blinding.mul_element(TestSuite::blinding_base())
        );
    }

    /// A proof must bind each part of its statement and each part of the
    /// proof. Else a proof for one statement is also valid for another.
    #[test]
    fn changed_statement_or_proof_fails() {
        let key = key();
        let ios = io_pairs(&key);
        let (proof, _) = Proof::prove(ios, AD, &key);
        let fails = |ios: &[IoPair<TestSuite>], ad: &[u8], proof: Proof<TestSuite>| {
            assert_eq!(proof.verify(ios, ad), Err(Error::VerificationFailure));
        };

        fails(&ios, b"other data", proof);
        fails(&ios[..2], AD, proof);

        let other_key = SecretKey::<TestSuite>::from_seed([2; 32]);
        let mut other_output = ios;
        other_output[1].output = other_key.output(ios[1].input);
        fails(&other_output, AD, proof);

        let mut other_order = ios;
        other_order.swap(0, 1);
        fails(&other_order, AD, proof);

        let difference = ToyGroup::generator();
        let mut other_key_commitment = proof;
        other_key_commitment.key_commitment += difference;
        fails(&ios, AD, other_key_commitment);

        let mut other_r = proof;
        other_r.r += difference;
        fails(&ios, AD, other_r);

        let mut other_ok = proof;
        other_ok.ok += difference;
        fails(&ios, AD, other_ok);

        let mut other_s = proof;
        other_s.s += Scalar::<TestSuite>::ONE;
        fails(&ios, AD, other_s);

        let mut other_sb = proof;
        other_sb.sb += Scalar::<TestSuite>::ONE;
        fails(&ios, AD, other_sb);
    }

    /// `Yb` is the only binding to a key, so the weights must depend on it.
    /// With weights from the pairs and `ad` alone, a key chosen after the
    /// weights proves two outputs for one input.
    #[test]
    fn key_chosen_after_weights_fails() {
        let input = Input::<TestSuite>::new(b"input").unwrap();
        let factors = [1111, 2222].map(Scalar::<TestSuite>::from);
        let ios = factors.map(|factor| IoPair {
            input,
            output: Output::from_element(Element::new(input.into_element().into_item() * factor))
                .unwrap(),
        });
        let transcript = statement::<TestSuite>(Tag::PedersenVrf, None, &ios, AD);
        let mut weights = weights::<TestSuite>(&transcript);
        let [first, second] = [(); 2].map(|_| weights.next().unwrap());

        let scalar =
            (first * factors[0] + second * factors[1]) * (first + second).invert().unwrap();
        let (proof, _) = Proof::prove(ios, AD, &SecretKey::from_scalar(scalar).unwrap());
        assert_eq!(proof.verify(ios, AD), Err(Error::VerificationFailure));
    }

    /// `Yb` = identity opens to the key zero with the blinding factor zero,
    /// so anybody can prove the empty statement with it for each `ad`. Both
    /// equations hold, so the decoder must reject it.
    #[test]
    fn identity_key_commitment_rejected() {
        let ios: [IoPair<TestSuite>; 0] = [];
        let (key_nonce, blinding_nonce) = (ToyGroup::from(7), ToyGroup::from(11));
        let forged = Proof::<TestSuite> {
            key_commitment: Element::new(ToyGroup::identity()),
            r: Element::new(
                ToyGroup::generator() * key_nonce + TestSuite::blinding_base() * blinding_nonce,
            ),
            ok: Element::new(ToyGroup::identity()),
            s: key_nonce,
            sb: blinding_nonce,
        };
        assert_eq!(forged.verify(ios, AD), Ok(()));

        let mut bytes = [0; 40];
        forged.encode(&mut bytes).unwrap();
        assert_eq!(Proof::<TestSuite>::decode(&bytes), Err(Error::InvalidData));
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

    /// One invalid proof must fail the batch at each position. With `sb + 1`
    /// only the key equation fails. With the pairs of another key only the
    /// output equation fails. Thus the batch must check both equations.
    #[test]
    fn one_bad_proof_fails_the_batch() {
        let key = key();
        let ios = io_pairs(&key);
        let (proof, _) = Proof::prove(ios, AD, &key);
        let mut other_sb = proof;
        other_sb.sb += Scalar::<TestSuite>::ONE;

        let other_ios = io_pairs(&SecretKey::from_seed([2; 32]));
        let (other_pairs, _) = Proof::prove(other_ios, AD, &key);

        for bad_item in [
            BatchItem::new(ios, AD, &other_sb),
            BatchItem::new(other_ios, AD, &other_pairs),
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
        let items = [honest[2], honest[3]];
        let weights = |items: &[BatchItem<TestSuite>]| -> [ToyGroup; 4] {
            let mut weights = batch_weights(&batch_transcript(items)).flat_map(|(t, u)| [t, u]);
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
        check("sb", |item| item.proof.sb += ToyGroup::ONE);
        check("Yb", |item| item.proof.key_commitment += ToyGroup::ONE);
        check("R", |item| item.proof.r += ToyGroup::ONE);
        check("Ok", |item| item.proof.ok += ToyGroup::ONE);
        check("I_m", |item| item.merged_input += ToyGroup::ONE);
        check("O_m", |item| item.merged_output += ToyGroup::ONE);
    }

    /// The weights must differ between the proofs and between the two
    /// equations of a proof. Else the errors of invalid proofs cancel:
    /// `sb + d` and `sb - d` in two proofs, or `s + d` and `sb + e` in one
    /// proof, with `d * (I_m + G) + e * B = 0`. The toy group gives `e`.
    #[test]
    fn cancelling_errors_fail_the_batch() {
        let difference = ToyGroup::from(5);
        let mut items = honest_items();
        items[1].proof.sb += difference;
        items[2].proof.sb -= difference;
        assert_eq!(verify_batch(&items), Err(Error::VerificationFailure));

        let mut items = honest_items();
        let item = &mut items[3];
        item.proof.s += difference;
        item.proof.sb -= difference
            * (item.merged_input.into_item() + ToyGroup::generator())
            * TestSuite::blinding_base().invert().unwrap();
        assert_eq!(verify_batch(&items), Err(Error::VerificationFailure));
    }

    /// `element` with the bytes of `shown`.
    fn with_bytes_of(element: Element<TestSuite>, shown: Element<TestSuite>) -> Element<TestSuite> {
        Element::with_bytes(element.into_item(), shown.to_bytes())
    }

    /// A decoded proof has the bytes of each of its elements. A hash or an
    /// encoder that encodes an element again gives the same value, and it
    /// costs one encoding. A proof with the bytes of the elements of another
    /// proof shows that the challenge, the encoder and the hash of the batch
    /// weights read the stored bytes.
    #[test]
    fn hashes_and_encoder_read_the_stored_bytes() {
        let key = key();
        let ios = io_pairs(&key);
        let (proof, _) = Proof::prove(ios, AD, &key);
        let mut shown = proof;
        shown.key_commitment += ToyGroup::from(1);
        shown.r += ToyGroup::from(2);
        shown.ok += ToyGroup::from(3);
        let other_bytes = Proof {
            key_commitment: with_bytes_of(proof.key_commitment, shown.key_commitment),
            r: with_bytes_of(proof.r, shown.r),
            ok: with_bytes_of(proof.ok, shown.ok),
            ..proof
        };

        let challenge = |proof: &Proof<TestSuite>| proof.transcript_and_challenge(&ios, AD).1;
        assert_eq!(challenge(&other_bytes), challenge(&shown));

        let encoded = |proof: &Proof<TestSuite>| {
            let mut bytes = [0; 40];
            proof.encode(&mut bytes).unwrap();
            bytes
        };
        assert_eq!(encoded(&other_bytes), encoded(&shown));

        let weights = |proof: &Proof<TestSuite>| {
            let items = [BatchItem::new(ios, AD, proof)];
            batch_weights(&batch_transcript(&items)).next().unwrap()
        };
        assert_eq!(weights(&other_bytes), weights(&shown));
    }

    /// With one pair the merged pair is the pair itself. The batch item must
    /// take it with its bytes, so that a batch of such proofs encodes no
    /// element. A pair with the bytes of two other elements shows it.
    #[test]
    fn batch_item_of_one_pair_takes_its_bytes() {
        let key = key();
        let [pair, shown, _] = io_pairs(&key);
        let (input, output) = (pair.input.into_element(), pair.output.into_element());
        let (shown_input, shown_output) = (shown.input.into_element(), shown.output.into_element());
        let ios = [IoPair {
            input: Input::from_element(with_bytes_of(input, shown_input)),
            output: Output(with_bytes_of(output, shown_output)),
        }];
        let (proof, _) = Proof::prove(pair, AD, &key);
        let item = BatchItem::new(ios, AD, &proof);
        assert_eq!(item.merged_input, input);
        assert_eq!(item.merged_input.to_bytes(), shown_input.to_bytes());
        assert_eq!(item.merged_output, output);
        assert_eq!(item.merged_output.to_bytes(), shown_output.to_bytes());
    }

    /// The bytes of a proof must decode to the same proof, also with no pair,
    /// where `Ok` is the identity. The encoder rejects a buffer of another
    /// length, so that no byte is left unset.
    #[test]
    fn encoding_round_trip() {
        let key = key();
        let ios = io_pairs(&key);
        let len = Proof::<TestSuite>::encoded_len();
        assert_eq!(len, 5 * 8);

        for count in [0, ios.len()] {
            let (proof, _) = Proof::prove(&ios[..count], AD, &key);
            let mut bytes = [0; 41];
            assert_eq!(proof.encode(&mut bytes[..len - 1]), Err(Error::InvalidData));
            assert_eq!(proof.encode(&mut bytes), Err(Error::InvalidData));
            proof.encode(&mut bytes[..len]).unwrap();
            assert_eq!(Proof::decode(&bytes[..len]), Ok(proof), "{count} pairs");
        }
    }

    /// Each proof must have one encoding, so that its bytes identify it. Thus
    /// the decoder rejects trailing bytes, and each part that is not reduced.
    #[test]
    fn decoder_accepts_one_encoding() {
        let key = key();
        let (proof, _) = Proof::prove(io_pairs(&key), AD, &key);
        let mut bytes = [0; 41];
        proof.encode(&mut bytes[..40]).unwrap();
        assert!(Proof::<TestSuite>::decode(&bytes[..40]).is_ok());
        assert_eq!(
            Proof::<TestSuite>::decode(&bytes[..39]),
            Err(Error::InvalidData)
        );
        assert_eq!(Proof::<TestSuite>::decode(&bytes), Err(Error::InvalidData));

        for part in 0..5 {
            let mut unreduced = bytes;
            unreduced[8 * part..8 * part + 8].fill(0xff);
            assert_eq!(
                Proof::<TestSuite>::decode(&unreduced[..40]),
                Err(Error::InvalidData),
                "part {part}"
            );
        }
    }
}
