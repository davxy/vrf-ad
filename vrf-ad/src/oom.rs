//! Membership proof with no setup: the one-out-of-many proof of
//! [GK15](https://eprint.iacr.org/2014/764) in the form of
//! [BCC+15](https://eprint.iacr.org/2015/643) with digits in base 4. The
//! verifier reads each key of the ring.

use crate::common::{Tag, Transcript, challenge, nonce, scalar_from_le_bytes, short_scalars};
use crate::msm::{Tables, linear_combination};
use crate::pedersen::{decode_element, decode_scalar, element_len, scalar_len};
use crate::ring::{BatchItem, MembershipProof};
use crate::{Element, Error, PublicKey, Scalar, SecretScalar, Suite};
use alloc::vec;
use alloc::vec::Vec;
use core::{array, iter, ptr};
use group::Group;
use group::ff::{Field, PrimeField};

/// Base of the digits of a slot.
const BASE: usize = 4;

/// Row of a matrix: one value for each value of a digit.
type Row<S> = [Scalar<S>; BASE];

/// Ring of public keys, prepared for the proofs.
///
/// A ring of `n` keys has `4^m >= n` slots, with `m >= 1` digits. Slot `k`
/// holds the key `k`, and each slot `k >= n` holds [`Suite::padding`].
#[derive(Clone)]
pub struct Ring<S: Suite> {
    keys: Vec<S::Group>,
    /// Commitment bases `G[j][i]`, `BASE` for each digit `j`.
    bases: Vec<S::Group>,
    /// [`Suite::blinding_base`] and [`Suite::padding`] are stored, because a
    /// suite with no literal for them (Decaf448) hashes to the group on each
    /// call, and one ring serves many proofs.
    blinding_base: S::Group,
    padding: S::Group,
    /// Multiples of each key, of the padding and of `B`, after
    /// [`Self::with_tables`].
    tables: Option<Tables<S>>,
    /// `SUITE_ID || Tag::RingProof || n || Y_0 .. Y_{n-1}`.
    transcript: Transcript<S>,
}

impl<S: Suite> Ring<S> {
    /// Prepare the ring `keys`. Returns [`Error::InvalidData`] for an empty
    /// ring.
    pub fn new(keys: &[PublicKey<S>]) -> Result<Self, Error> {
        let last = keys.len().checked_sub(1).ok_or(Error::InvalidData)?;
        let digits = last.checked_ilog(BASE).map_or(1, |log| log as usize + 1);
        let mut transcript = Transcript::new();
        transcript.tag(Tag::RingProof);
        transcript.absorb_len(keys.len());
        for key in keys {
            transcript.absorb(key.to_bytes().as_ref());
        }
        Ok(Self {
            keys: keys
                .iter()
                .map(|key| key.into_element().into_item())
                .collect(),
            bases: (0..BASE * digits).map(base::<S>).collect(),
            blinding_base: S::blinding_base(),
            padding: S::padding(),
            tables: None,
            transcript,
        })
    }

    /// Add tables of multiples of the keys, of the padding and of `B`. The
    /// tables hold `(n + 2) * ceil((NUM_BITS + 1) / w)` elements, with `w =
    /// floor(log2(n + 2)) + 2`, and they cost about `(n + 2) * NUM_BITS`
    /// doubles. For 1024 Decaf448 keys: about 10 MB and 0.2 s, then about
    /// 40 % less time for `prove` and a third less for `verify`. The gain of
    /// `verify_batch` gets smaller with more proofs of one ring: for 256
    /// proofs and 1024 keys it is at most 2 %. [`Clone`] copies the tables.
    pub fn with_tables(mut self) -> Self {
        let elements: Vec<_> = self.key_elements().collect();
        self.tables = Some(Tables::new(&elements));
        self
    }

    fn digits(&self) -> usize {
        self.bases.len() / BASE
    }

    /// Transcript of the statement: the ring, then `Yb`.
    fn statement(&self, key_commitment: &Element<S>) -> Transcript<S> {
        let mut transcript = self.transcript.clone();
        transcript.absorb_element(key_commitment);
        transcript
    }

    /// Terms of `Com(values; nonce) = sum_{j,i} values[j][i] * G[j][i] +
    /// nonce * B`.
    fn commitment_terms(
        &self,
        values: impl IntoIterator<Item = Scalar<S>>,
        nonce: Scalar<S>,
    ) -> impl Iterator<Item = (S::Group, Scalar<S>)> {
        let value_terms = self.bases.iter().copied().zip(values);
        value_terms.chain([(self.blinding_base, nonce)])
    }

    /// Each key, the padding and `B`.
    fn key_elements(&self) -> impl Iterator<Item = S::Group> {
        let others = [self.padding, self.blinding_base];
        self.keys.iter().copied().chain(others)
    }

    /// `sum_k slot_values[k] * Y_k + blinding * B + sum(terms)`, with the
    /// padding as `Y_k` for each slot `k >= n`.
    fn key_combination(
        &self,
        slot_values: impl IntoIterator<Item = Scalar<S>>,
        blinding: Scalar<S>,
        terms: impl IntoIterator<Item = (S::Group, Scalar<S>)>,
    ) -> S::Group {
        let len = self.keys.len();
        let mut scalars = vec![Scalar::<S>::ZERO; len + 2];
        for (slot, value) in slot_values.into_iter().enumerate() {
            scalars[slot.min(len)] += value;
        }
        scalars[len + 1] = blinding;
        match &self.tables {
            Some(tables) => tables.linear_combination(scalars) + linear_combination::<S>(terms),
            None => {
                // The degree of `p_k` is the number of digits that `k` shares
                // with the index, so most sums of a high degree in `prove` are
                // zero.
                let key_terms = self.key_elements().zip(scalars);
                let key_terms = key_terms.filter(|(_, scalar)| !scalar.is_zero_vartime());
                linear_combination::<S>(key_terms.chain(terms))
            }
        }
    }
}

/// Commitment base `position`: the hash of `b"ring-generator"` and of
/// `position` as a 64-bit little-endian integer.
fn base<S: Suite>(position: usize) -> S::Group {
    const LABEL: &[u8] = b"ring-generator";
    let mut data = [0; LABEL.len() + 8];
    data[..LABEL.len()].copy_from_slice(LABEL);
    data[LABEL.len()..].copy_from_slice(&(position as u64).to_le_bytes());
    S::hash_to_group(&data)
}

/// Digit `position` of `slot`, from the lowest.
fn digit(slot: usize, position: usize) -> usize {
    slot / BASE.pow(position as u32) % BASE
}

/// `1, c, c^2, ..`: `count` values.
fn powers<S: Suite>(c: Scalar<S>, count: usize) -> Vec<Scalar<S>> {
    iter::successors(Some(Scalar::<S>::ONE), |power| Some(*power * c))
        .take(count)
        .collect()
}

/// Nonces of a proof: the [`nonce`] of the blinding factor for `statement ||
/// Tag::RingNonce || index || counter`, with the counters from 0.
struct Nonces<S: Suite> {
    /// Rows of the masks `a`. The first value of a row is minus the sum of
    /// its three nonces, so that each row sums to zero.
    masks: Vec<Row<S>>,
    /// `ra`, `rd`, `rp`, `rq`.
    commitments: [Scalar<S>; 4],
    /// `t_j`.
    coefficients: Vec<Scalar<S>>,
}

impl<S: Suite> Nonces<S> {
    fn new(
        statement: &Transcript<S>,
        digits: usize,
        index: usize,
        blinding: &SecretScalar<S>,
    ) -> Self {
        let mut input = statement.clone();
        input.tag(Tag::RingNonce);
        input.absorb_len(index);
        let mut counter = 0;
        let mut next = || {
            let mut input = input.clone();
            input.absorb_len(counter);
            counter += 1;
            *nonce::<S>(blinding, input).expose_secret()
        };
        let masks = (0..digits)
            .map(|_| {
                let mut row: Row<S> = array::from_fn(|value| match value {
                    0 => Scalar::<S>::ZERO,
                    _ => next(),
                });
                row[0] = -row.iter().sum::<Scalar<S>>();
                row
            })
            .collect();
        Self {
            masks,
            commitments: array::from_fn(|_| next()),
            coefficients: (0..digits).map(|_| next()).collect(),
        }
    }
}

/// Coefficients of `p_k(c) = prod_j (d[j][k_j] * c + a[j][k_j])` for each
/// slot `k` in turn: `masks.len() + 1` values, from the degree 0.
fn slot_polynomials<S: Suite>(index: usize, masks: &[Row<S>]) -> Vec<Scalar<S>> {
    let stride = masks.len() + 1;
    let mut polynomials = vec![Scalar::<S>::ZERO; stride];
    polynomials[0] = Scalar::<S>::ONE;
    for (position, row) in masks.iter().enumerate() {
        let mut products = Vec::with_capacity(BASE * polynomials.len());
        for (value, mask) in row.iter().enumerate() {
            let selected = digit(index, position) == value;
            for polynomial in polynomials.chunks_exact(stride) {
                let mut lower = Scalar::<S>::ZERO;
                for coefficient in polynomial {
                    let shifted = if selected { lower } else { Scalar::<S>::ZERO };
                    products.push(*coefficient * mask + shifted);
                    lower = *coefficient;
                }
            }
        }
        polynomials = products;
    }
    polynomials
}

/// Challenge of a proof: `SECURITY_LEN` bytes of `XOF(statement ||
/// Tag::Challenge || Ca || Cd || Cp || Cq || X_0 .. X_{m-1})`.
fn challenge_scalar<S: Suite>(
    statement: Transcript<S>,
    commitments: [Element<S>; 4],
    coefficients: &[Element<S>],
) -> Scalar<S> {
    let elements: Vec<_> = commitments.iter().chain(coefficients).copied().collect();
    let c = challenge::<S>(statement, &elements);
    scalar_from_le_bytes::<S>(&c[..S::SECURITY_LEN])
}

/// `first * prod_j rows[j][k_j]` for each slot `k` in turn.
fn slot_products<S: Suite>(rows: &[Row<S>], first: Scalar<S>) -> Vec<Scalar<S>> {
    rows.iter().fold(vec![first], |products, row| {
        let extended = row
            .iter()
            .flat_map(|response| products.iter().map(move |product| *product * response));
        extended.collect()
    })
}

/// Proof that `Yb = Y_l + b * B` for an index `l` of a [`Ring`] with `m`
/// digits.
///
/// With the digits `l_j` of `l`, `d[j][i]` is 1 for `i = l_j` and 0 for each
/// other `i`, and `a` is a matrix of nonces with rows that sum to zero. The
/// commitments are `Ca = Com(a; ra)`, `Cd = Com(d; rd)`, `Cp = Com(a * (1 -
/// 2d); rp)` and `Cq = Com(-a * a; rq)`, with `Com(v; r) = sum v[j][i] *
/// G[j][i] + r * B`. Slot `k` with the digits `k_j` has the polynomial `p_k(c)
/// = prod_j (d[j][k_j] * c + a[j][k_j])`, which has the degree `m` only for
/// `k = l`, and `X_j = t_j * B - sum_k p_{k,j} * Y_k` for `j < m`. For the
/// challenge `c`, the responses are `f[j][i] = d[j][i] * c + a[j][i]` for `i >=
/// 1`, `za = rd * c + ra`, `zp = rp * c + rq` and `z = b * c^m - sum_j t_j *
/// c^j`. The encoding is `Ca || Cd || Cp || Cq || X_0 .. X_{m-1} || f || za ||
/// zp || z`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof<S: Suite> {
    masks: Element<S>,
    selectors: Element<S>,
    cross_terms: Element<S>,
    squares: Element<S>,
    coefficients: Vec<Element<S>>,
    responses: Vec<Scalar<S>>,
    masks_opening: Scalar<S>,
    squares_opening: Scalar<S>,
    key_opening: Scalar<S>,
}

impl<S: Suite> MembershipProof<S> for Proof<S> {
    type Prover = Ring<S>;
    type Verifier = Ring<S>;

    /// Prove that `Yb = key + blinding * B` opens to a key of `ring`. Returns
    /// [`Error::InvalidData`] if `ring` has not `key`. If it has the key more
    /// than once, the proof is for the first index. The proof is
    /// deterministic.
    ///
    /// The time depends on the index and on `blinding`, and the nonces are
    /// not erased. Both can show the key, and not a secret key.
    fn prove(
        ring: &Ring<S>,
        key: &PublicKey<S>,
        blinding: &SecretScalar<S>,
    ) -> Result<Self, Error> {
        let key = key.into_element().into_item();
        let index = ring.keys.iter().position(|ring_key| *ring_key == key);
        let index = index.ok_or(Error::InvalidData)?;
        let key_commitment = Element::new(key + blinding.mul_element(ring.blinding_base));
        Ok(Self::prove_for(ring, index, blinding, key_commitment))
    }

    /// Verify the proof for `ring` and `Yb = key_commitment`: the linear
    /// combination of [`Self::verify_batch`] for this proof alone, which checks
    /// the three equations together. Returns [`Error::VerificationFailure`] if
    /// it is not valid, except with a probability of about `2^-(8 *
    /// SECURITY_LEN)`.
    fn verify(&self, ring: &Ring<S>, key_commitment: Element<S>) -> Result<(), Error> {
        verify_ring_batch(ring, &[(self, key_commitment)])
    }

    /// Groups the items by ring, the items with the same `&Ring`: two equal
    /// rings at two places are two groups. For each group, one linear
    /// combination of `n + 4m + 1` terms (one more for the padding if `n <
    /// 4^m`) and `m + 5` terms for each proof, for a ring of `n` keys with `m`
    /// digits. With the weights `(u, v, w)` of each
    /// proof, the sum over the proofs of the group of
    ///
    /// ```text
    /// u * (Com(f; za) - c * Cd - Ca)
    ///   + v * (Com(f * (c - f); zp) - c * Cp - Cq)
    ///   + w * (c^m * Yb - sum_k (prod_j f[j][k_j]) * Y_k - sum_j c^j * X_j - z * B)
    /// ```
    ///
    /// must be the identity. Returns [`Error::VerificationFailure`] if a proof is
    /// not valid, except with a probability of about `2^-(8 * SECURITY_LEN)`.
    fn verify_batch(items: &[BatchItem<'_, S, Self>]) -> Result<(), Error> {
        let mut rest: Vec<_> = items.iter().collect();
        while let Some(first) = rest.first() {
            let ring = first.verifier();
            let (group, others): (Vec<_>, Vec<_>) = rest
                .into_iter()
                .partition(|item| ptr::eq(item.verifier(), ring));
            let proofs: Vec<_> = group
                .iter()
                .map(|item| (item.membership(), item.key_commitment()))
                .collect();
            verify_ring_batch(ring, &proofs)?;
            rest = others;
        }
        Ok(())
    }

    /// Length of the encoding: `4 + m` elements and `3m + 3` scalars.
    fn encoded_len(&self) -> usize {
        (4 + self.coefficients.len()) * element_len::<S>()
            + (self.responses.len() + 3) * scalar_len::<S>()
    }

    /// Write the encoding into `out`. Returns [`Error::InvalidData`] if the
    /// length of `out` is not [`Self::encoded_len`].
    fn encode(&self, out: &mut [u8]) -> Result<(), Error> {
        if out.len() != self.encoded_len() {
            return Err(Error::InvalidData);
        }
        let (element_parts, scalar_parts) =
            out.split_at_mut((4 + self.coefficients.len()) * element_len::<S>());
        let commitments = [self.masks, self.selectors, self.cross_terms, self.squares];
        let elements = commitments.iter().chain(&self.coefficients);
        for (out, element) in element_parts
            .chunks_exact_mut(element_len::<S>())
            .zip(elements)
        {
            out.copy_from_slice(element.to_bytes().as_ref());
        }
        let openings = [self.masks_opening, self.squares_opening, self.key_opening];
        let scalars = self.responses.iter().chain(&openings);
        for (out, scalar) in scalar_parts
            .chunks_exact_mut(scalar_len::<S>())
            .zip(scalars)
        {
            out.copy_from_slice(scalar.to_repr().as_ref());
        }
        Ok(())
    }

    /// Decode a proof. The length of `bytes` gives the number of digits.
    /// Returns [`Error::InvalidData`] if no number of digits from 1 gives
    /// this length, or if a decoder of the suite rejects a part.
    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (element_len, scalar_len) = (element_len::<S>(), scalar_len::<S>());
        let digit_len = element_len + (BASE - 1) * scalar_len;
        let digits_len = bytes
            .len()
            .checked_sub(4 * element_len + 3 * scalar_len)
            .filter(|len| *len != 0 && len % digit_len == 0)
            .ok_or(Error::InvalidData)?;
        let digits = digits_len / digit_len;

        let (element_parts, scalar_parts) = bytes.split_at((4 + digits) * element_len);
        let elements = element_parts
            .chunks_exact(element_len)
            .map(decode_element::<S>);
        let elements = elements.collect::<Result<Vec<_>, _>>()?;
        let scalars = scalar_parts
            .chunks_exact(scalar_len)
            .map(decode_scalar::<S>);
        let scalars = scalars.collect::<Result<Vec<_>, _>>()?;
        let (responses, openings) = scalars.split_at((BASE - 1) * digits);
        Ok(Self {
            masks: elements[0],
            selectors: elements[1],
            cross_terms: elements[2],
            squares: elements[3],
            coefficients: elements[4..].to_vec(),
            responses: responses.to_vec(),
            masks_opening: openings[0],
            squares_opening: openings[1],
            key_opening: openings[2],
        })
    }
}

impl<S: Suite> Proof<S> {
    /// The proof for `key_commitment`, which `index` and `blinding` open.
    fn prove_for(
        ring: &Ring<S>,
        index: usize,
        blinding: &SecretScalar<S>,
        key_commitment: Element<S>,
    ) -> Self {
        let digits = ring.digits();
        let statement = ring.statement(&key_commitment);
        let nonces = Nonces::new(&statement, digits, index, blinding);
        let [masks_nonce, selectors_nonce, cross_nonce, squares_nonce] = nonces.commitments;

        let commit = |entry: fn(bool, Scalar<S>) -> Scalar<S>, nonce| {
            let rows = nonces.masks.iter().enumerate();
            let values = rows.flat_map(|(position, row)| {
                let masks = row.iter().enumerate();
                masks.map(move |(value, mask)| entry(digit(index, position) == value, *mask))
            });
            linear_combination::<S>(ring.commitment_terms(values, nonce))
        };
        let commitments = [
            commit(|_, mask| mask, masks_nonce),
            commit(
                |selected, _| Scalar::<S>::from(u64::from(selected)),
                selectors_nonce,
            ),
            commit(
                |selected, mask| if selected { -mask } else { mask },
                cross_nonce,
            ),
            commit(|_, mask| -mask.square(), squares_nonce),
        ]
        .map(Element::new);

        let polynomials = slot_polynomials::<S>(index, &nonces.masks);
        let coefficient = |(degree, nonce): (usize, &Scalar<S>)| {
            let slot_values = polynomials.chunks_exact(digits + 1);
            let slot_values = slot_values.map(|polynomial| -polynomial[degree]);
            ring.key_combination(slot_values, *nonce, [])
        };
        let coefficients: Vec<_> = nonces
            .coefficients
            .iter()
            .enumerate()
            .map(coefficient)
            .map(Element::new)
            .collect();

        let c = challenge_scalar::<S>(statement, commitments, &coefficients);
        let responses = nonces.masks.iter().enumerate().flat_map(|(position, row)| {
            (1..BASE).map(move |value| match digit(index, position) == value {
                true => c + row[value],
                false => row[value],
            })
        });
        let powers = powers::<S>(c, digits + 1);
        let nonce_terms = nonces.coefficients.iter().zip(&powers);
        let [masks, selectors, cross_terms, squares] = commitments;
        Self {
            masks,
            selectors,
            cross_terms,
            squares,
            coefficients,
            responses: responses.collect(),
            masks_opening: selectors_nonce * c + masks_nonce,
            squares_opening: cross_nonce * c + squares_nonce,
            key_opening: *blinding.expose_secret() * powers[digits]
                - nonce_terms
                    .map(|(nonce, power)| *nonce * power)
                    .sum::<Scalar<S>>(),
        }
    }

    /// The challenge and the rows of `f`. Returns
    /// [`Error::VerificationFailure`] if the proof has another number of
    /// digits than the ring: the bases bind no other row.
    fn challenge_and_rows(
        &self,
        ring: &Ring<S>,
        key_commitment: &Element<S>,
    ) -> Result<(Scalar<S>, Vec<Row<S>>), Error> {
        if self.coefficients.len() != ring.digits() {
            return Err(Error::VerificationFailure);
        }
        let c = self.challenge(ring, key_commitment);
        Ok((c, self.rows(c)))
    }

    fn challenge(&self, ring: &Ring<S>, key_commitment: &Element<S>) -> Scalar<S> {
        let commitments = [self.masks, self.selectors, self.cross_terms, self.squares];
        challenge_scalar::<S>(
            ring.statement(key_commitment),
            commitments,
            &self.coefficients,
        )
    }

    /// Rows of `f`: `f[j][0] = c - f[j][1] - f[j][2] - f[j][3]`, then the
    /// responses of the row.
    fn rows(&self, c: Scalar<S>) -> Vec<Row<S>> {
        let (rows, _) = self.responses.as_chunks::<{ BASE - 1 }>();
        let row = |responses: &[Scalar<S>; BASE - 1]| {
            let first = c - responses.iter().sum::<Scalar<S>>();
            array::from_fn(|value| match value {
                0 => first,
                _ => responses[value - 1],
            })
        };
        rows.iter().map(row).collect()
    }
}

/// The linear combination of `verify_batch` for `proofs` of `ring`, each with
/// its `Yb`.
fn verify_ring_batch<S: Suite>(
    ring: &Ring<S>,
    proofs: &[(&Proof<S>, Element<S>)],
) -> Result<(), Error> {
    let digits = ring.digits();
    let mut base_scalars = vec![Scalar::<S>::ZERO; ring.bases.len()];
    let mut blinding_base_scalar = Scalar::<S>::ZERO;
    let mut slot_scalars = vec![Scalar::<S>::ZERO; BASE.pow(digits as u32)];
    let mut item_terms = Vec::with_capacity(proofs.len() * (digits + 5));
    let weights = batch_weights(ring, proofs);
    for (&(proof, key_commitment), [masks_weight, squares_weight, key_weight]) in
        proofs.iter().zip(weights)
    {
        let (c, rows) = proof.challenge_and_rows(ring, &key_commitment)?;
        for (scalar, response) in base_scalars.iter_mut().zip(rows.iter().flatten()) {
            *scalar += *response * (masks_weight + squares_weight * (c - response));
        }
        blinding_base_scalar += masks_weight * proof.masks_opening
            + squares_weight * proof.squares_opening
            - key_weight * proof.key_opening;
        let slot_products = slot_products::<S>(&rows, -key_weight);
        for (scalar, product) in slot_scalars.iter_mut().zip(slot_products) {
            *scalar += product;
        }

        let powers = powers::<S>(c, digits + 1);
        item_terms.extend([
            (proof.masks.into_item(), -masks_weight),
            (proof.selectors.into_item(), -(masks_weight * c)),
            (proof.cross_terms.into_item(), -(squares_weight * c)),
            (proof.squares.into_item(), -squares_weight),
            (key_commitment.into_item(), key_weight * powers[digits]),
        ]);
        let coefficient_terms = proof.coefficients.iter().zip(&powers);
        item_terms.extend(
            coefficient_terms
                .map(|(coefficient, power)| (coefficient.into_item(), -(key_weight * power))),
        );
    }

    let terms = ring
        .bases
        .iter()
        .copied()
        .zip(base_scalars)
        .chain(item_terms);
    let sum = ring.key_combination(slot_scalars, blinding_base_scalar, terms);
    if !bool::from(sum.is_identity()) {
        return Err(Error::VerificationFailure);
    }
    Ok(())
}

/// The weights `(u, v, w)` of the three equations of each proof: short
/// scalars of `XOF(ring transcript || Tag::BatchVerify || proofs)`, with `Yb ||
/// Ca || Cd || Cp || Cq || X_0 .. X_{m-1} || f || za || zp || z` for each
/// proof.
fn batch_weights<S: Suite>(
    ring: &Ring<S>,
    proofs: &[(&Proof<S>, Element<S>)],
) -> impl Iterator<Item = [Scalar<S>; 3]> + use<S> {
    let mut transcript = ring.transcript.clone();
    transcript.tag(Tag::BatchVerify);
    for (proof, key_commitment) in proofs {
        let commitments = [
            *key_commitment,
            proof.masks,
            proof.selectors,
            proof.cross_terms,
            proof.squares,
        ];
        for element in commitments.iter().chain(&proof.coefficients) {
            transcript.absorb_element(element);
        }
        let openings = [
            proof.masks_opening,
            proof.squares_opening,
            proof.key_opening,
        ];
        for scalar in proof.responses.iter().chain(&openings) {
            transcript.absorb(scalar.to_repr().as_ref());
        }
    }
    let mut scalars = short_scalars(transcript);
    iter::from_fn(move || Some([scalars.next()?, scalars.next()?, scalars.next()?]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring::verify_batch;
    use crate::testing::{TestSuite, ToyGroup};
    use crate::{Input, IoPair, SecretKey, pedersen};
    use alloc::format;
    use core::slice;
    use digest::{ExtendableOutput, Update, XofReader};
    use group::GroupEncoding;
    use shake::Shake256;

    type Membership = Proof<TestSuite>;
    type RingProof = crate::ring::Proof<TestSuite, Membership>;
    type RingBatchItem<'a> = BatchItem<'a, TestSuite, Membership>;

    const AD: &[u8] = b"additional data";

    /// A part of a proof, and a change of it.
    type Change = (&'static str, fn(&mut Membership));

    /// The three equations of a proof, each on its own, so that a test can
    /// show which one rejects a forged proof.
    impl<S: Suite> Proof<S> {
        /// `Ca + c * Cd = Com(f; za)`: each `f[j][i]` is `d[j][i] * c + a[j][i]`
        /// for the committed `d` and `a`.
        fn masks_equation(&self, ring: &Ring<S>, c: Scalar<S>, rows: &[Row<S>]) -> bool {
            let values = rows.iter().flatten().copied();
            let terms = ring.commitment_terms(values, self.masks_opening);
            let terms = terms.chain([(self.selectors.into_item(), -c)]);
            linear_combination::<S>(terms) == self.masks.into_item()
        }

        /// `c * Cp + Cq = Com(f * (c - f); zp)`: each `d[j][i]` is 0 or 1.
        fn squares_equation(&self, ring: &Ring<S>, c: Scalar<S>, rows: &[Row<S>]) -> bool {
            let values = rows
                .iter()
                .flatten()
                .map(|response| *response * (c - response));
            let terms = ring.commitment_terms(values, self.squares_opening);
            let terms = terms.chain([(self.cross_terms.into_item(), -c)]);
            linear_combination::<S>(terms) == self.squares.into_item()
        }

        /// `c^m * Yb - sum_k (prod_j f[j][k_j]) * Y_k - sum_j c^j * X_j = z * B`.
        fn key_equation(
            &self,
            ring: &Ring<S>,
            key_commitment: Element<S>,
            c: Scalar<S>,
            rows: &[Row<S>],
        ) -> bool {
            let slot_values = slot_products::<S>(rows, -Scalar::<S>::ONE);
            let powers = powers::<S>(c, rows.len() + 1);
            let coefficient_terms = self.coefficients.iter().zip(&powers);
            let terms = coefficient_terms
                .map(|(coefficient, power)| (coefficient.into_item(), -*power))
                .chain([(key_commitment.into_item(), powers[rows.len()])]);
            let sum = ring.key_combination(slot_values, -self.key_opening, terms);
            sum.is_identity().into()
        }
    }

    /// The secret key of the ring key `index`.
    fn secret(index: usize) -> SecretKey<TestSuite> {
        SecretKey::from_seed([index as u8 + 1; 32])
    }

    fn keys(len: usize) -> Vec<PublicKey<TestSuite>> {
        (0..len).map(|index| secret(index).public_key()).collect()
    }

    fn io_pairs(secret: &SecretKey<TestSuite>) -> [IoPair<TestSuite>; 3] {
        array::from_fn(|index| secret.io_pair(Input::new(&[index as u8]).unwrap()))
    }

    /// The encoding of a Ring VRF proof.
    fn encoded(proof: &RingProof) -> Vec<u8> {
        let mut bytes = vec![0; proof.encoded_len()];
        proof.encode(&mut bytes).unwrap();
        bytes
    }

    fn ring(len: usize) -> Ring<TestSuite> {
        Ring::new(&keys(len)).unwrap()
    }

    fn blinding(value: u64) -> SecretScalar<TestSuite> {
        SecretScalar::new(ToyGroup::from(value))
    }

    fn commitment_of(
        ring: &Ring<TestSuite>,
        index: usize,
        blinding: &SecretScalar<TestSuite>,
    ) -> Element<TestSuite> {
        Element::new(ring.keys[index] + blinding.mul_element(ring.blinding_base))
    }

    /// The membership proof of the ring key `index`, which is the key of
    /// `secret(index)`.
    fn prove_index(
        ring: &Ring<TestSuite>,
        index: usize,
        blinding: &SecretScalar<TestSuite>,
    ) -> Membership {
        Membership::prove(ring, &secret(index).public_key(), blinding).unwrap()
    }

    /// XOF state after the statement: `SUITE_ID || 0x03 || n || Y_0 ..
    /// Y_{n-1}`, then `Yb` if there is one.
    fn statement_xof(
        keys: &[PublicKey<TestSuite>],
        key_commitment: Option<Element<TestSuite>>,
    ) -> Shake256 {
        let mut xof = Shake256::default()
            .chain(TestSuite::SUITE_ID)
            .chain([0x03])
            .chain((keys.len() as u64).to_le_bytes());
        for key in keys {
            xof.update(key.to_bytes().as_ref());
        }
        if let Some(key_commitment) = key_commitment {
            xof.update(key_commitment.to_bytes().as_ref());
        }
        xof
    }

    /// The nonces in the order of their counters.
    fn nonce_values(nonces: &Nonces<TestSuite>) -> Vec<ToyGroup> {
        let mut values: Vec<ToyGroup> = nonces
            .masks
            .iter()
            .flat_map(|row| row[1..].to_vec())
            .collect();
        values.extend(nonces.commitments);
        values.extend(&nonces.coefficients);
        values
    }

    /// `Com(values; nonce)` with one product for each base.
    fn commit(
        ring: &Ring<TestSuite>,
        values: impl IntoIterator<Item = ToyGroup>,
        nonce: ToyGroup,
    ) -> Element<TestSuite> {
        let products = ring.bases.iter().zip(values);
        let sum = products
            .map(|(base, value)| *base * value)
            .sum::<ToyGroup>();
        Element::new(sum + ring.blinding_base * nonce)
    }

    /// The rows of `d` for an index: 1 at the digit, 0 at each other place.
    fn selector_rows(index: usize, digits: usize) -> Vec<Row<TestSuite>> {
        (0..digits)
            .map(|position| {
                array::from_fn(|value| ToyGroup::from(u64::from(digit(index, position) == value)))
            })
            .collect()
    }

    /// The prover of the paper for any matrix `d`: the polynomial of a slot
    /// is a product of `m` factors `d * c + a`, and `X_j = t_j * B + sum_k
    /// p_{k,j} * (Yb - Y_k)`, with one product for each slot and the padding
    /// as `Y_k` for each slot `k >= n`.
    fn reference_proof(
        ring: &Ring<TestSuite>,
        selectors: &[Row<TestSuite>],
        nonces: &Nonces<TestSuite>,
        blinding: ToyGroup,
        key_commitment: Element<TestSuite>,
    ) -> Membership {
        let digits = ring.digits();
        let entries = |entry: fn(ToyGroup, ToyGroup) -> ToyGroup| {
            let pairs = selectors
                .iter()
                .flatten()
                .zip(nonces.masks.iter().flatten());
            pairs.map(move |(selector, mask)| entry(*selector, *mask))
        };
        let [masks_nonce, selectors_nonce, cross_nonce, squares_nonce] = nonces.commitments;

        let mut coefficients: Vec<ToyGroup> = nonces
            .coefficients
            .iter()
            .map(|nonce| ring.blinding_base * nonce)
            .collect();
        for slot in 0..BASE.pow(digits as u32) {
            let mut polynomial = vec![ToyGroup::ONE];
            for (position, (selectors, masks)) in selectors.iter().zip(&nonces.masks).enumerate() {
                let value = digit(slot, position);
                let (selector, mask) = (selectors[value], masks[value]);
                let mut product = vec![ToyGroup::ZERO; polynomial.len() + 1];
                for (degree, coefficient) in polynomial.iter().enumerate() {
                    product[degree] += *coefficient * mask;
                    product[degree + 1] += *coefficient * selector;
                }
                polynomial = product;
            }
            let slot_key = ring.keys.get(slot).copied();
            let slot_key = slot_key.unwrap_or_else(TestSuite::padding);
            for (coefficient, term) in coefficients.iter_mut().zip(&polynomial) {
                *coefficient += (key_commitment.into_item() - slot_key) * term;
            }
        }

        let mut proof = Membership {
            masks: commit(ring, entries(|_, mask| mask), masks_nonce),
            selectors: commit(ring, entries(|selector, _| selector), selectors_nonce),
            cross_terms: commit(
                ring,
                entries(|selector, mask| mask * (ToyGroup::ONE - selector - selector)),
                cross_nonce,
            ),
            squares: commit(ring, entries(|_, mask| -mask.square()), squares_nonce),
            coefficients: coefficients.into_iter().map(Element::new).collect(),
            responses: Vec::new(),
            masks_opening: ToyGroup::ZERO,
            squares_opening: ToyGroup::ZERO,
            key_opening: ToyGroup::ZERO,
        };
        let c = proof.challenge(ring, &key_commitment);
        proof.responses = selectors
            .iter()
            .zip(&nonces.masks)
            .flat_map(|(selectors, masks)| {
                (1..BASE).map(move |value| selectors[value] * c + masks[value])
            })
            .collect();
        proof.masks_opening = selectors_nonce * c + masks_nonce;
        proof.squares_opening = cross_nonce * c + squares_nonce;
        let powers = powers::<TestSuite>(c, digits + 1);
        let nonce_terms = nonces.coefficients.iter().zip(&powers);
        proof.key_opening = blinding * powers[digits]
            - nonce_terms
                .map(|(nonce, power)| *nonce * power)
                .sum::<ToyGroup>();
        proof
    }

    /// A proof with the row `(1/2, 1/2, 0, 0)` of `d` for the first digit,
    /// for `Yb = (Y_0 + Y_1) / 2 + b * B`.
    fn affine_forgery(
        ring: &Ring<TestSuite>,
        blinding: &SecretScalar<TestSuite>,
        key_commitment: Element<TestSuite>,
    ) -> Membership {
        let half = ToyGroup::from(2).invert().unwrap();
        let mut selectors = selector_rows(0, ring.digits());
        selectors[0] = [half, half, ToyGroup::ZERO, ToyGroup::ZERO];
        let statement = ring.statement(&key_commitment);
        let nonces = Nonces::new(&statement, ring.digits(), 0, blinding);
        reference_proof(
            ring,
            &selectors,
            &nonces,
            *blinding.expose_secret(),
            key_commitment,
        )
    }

    /// The commitments of a proof for the index 0 of a ring of 4 keys, which
    /// has one digit, from nonces for two digits. The other parts are zero.
    fn one_row_commitments(ring: &Ring<TestSuite>, nonces: &Nonces<TestSuite>) -> Membership {
        let [masks_nonce, selectors_nonce, cross_nonce, squares_nonce] = nonces.commitments;
        let masks = nonces.masks[0];
        let selector = |value: usize| ToyGroup::from(u64::from(value == 0));
        Membership {
            masks: commit(ring, masks, masks_nonce),
            selectors: commit(ring, (0..BASE).map(selector), selectors_nonce),
            cross_terms: commit(
                ring,
                (0..BASE).map(|value| {
                    masks[value] * (ToyGroup::ONE - selector(value) - selector(value))
                }),
                cross_nonce,
            ),
            squares: commit(ring, masks.map(|mask| -mask.square()), squares_nonce),
            coefficients: Vec::new(),
            responses: Vec::new(),
            masks_opening: ToyGroup::ZERO,
            squares_opening: ToyGroup::ZERO,
            key_opening: ToyGroup::ZERO,
        }
    }

    /// A proof with two rows for a ring of 4 keys: the row of the index 0,
    /// and a free row with the responses `second_row`. `masked_keys_factor`
    /// is the factor of `sum_k a[0][k] * Y_k` in `X_0` and in `X_1`, and `z =
    /// b * yb_power - t_0 - t_1 * c`.
    fn two_row_proof(
        ring: &Ring<TestSuite>,
        blinding: &SecretScalar<TestSuite>,
        key_commitment: Element<TestSuite>,
        masked_keys_factor: [ToyGroup; 2],
        second_row: impl Fn(ToyGroup) -> [ToyGroup; BASE - 1],
        yb_power: fn(ToyGroup) -> ToyGroup,
    ) -> Membership {
        let nonces = Nonces::new(&ring.statement(&key_commitment), 2, 0, blinding);
        let [masks_nonce, selectors_nonce, cross_nonce, squares_nonce] = nonces.commitments;
        let masks = nonces.masks[0];
        let masked_keys: ToyGroup = ring
            .keys
            .iter()
            .zip(masks)
            .map(|(key, mask)| *key * mask)
            .sum();

        let mut proof = one_row_commitments(ring, &nonces);
        proof.coefficients = vec![
            ring.blinding_base * nonces.coefficients[0] - masked_keys * masked_keys_factor[0],
            ring.blinding_base * nonces.coefficients[1] - masked_keys * masked_keys_factor[1],
        ]
        .into_iter()
        .map(Element::new)
        .collect();
        let c = proof.challenge(ring, &key_commitment);
        proof.responses = masks[1..].to_vec();
        proof.responses.extend(second_row(c));
        proof.masks_opening = selectors_nonce * c + masks_nonce;
        proof.squares_opening = cross_nonce * c + squares_nonce;
        proof.key_opening = *blinding.expose_secret() * yb_power(c)
            - nonces.coefficients[0]
            - nonces.coefficients[1] * c;
        proof
    }

    /// A proof with two rows for a ring of 4 keys, which has one digit: the
    /// row of the index 0, and the free row `(c/2, c/2, 0, 0)`, for `Yb =
    /// (Y_0 + P) / 2 + b * B` with the padding `P`. Each equation of `verify`
    /// holds for it.
    fn extra_row_forgery(
        ring: &Ring<TestSuite>,
        blinding: &SecretScalar<TestSuite>,
        key_commitment: Element<TestSuite>,
    ) -> Membership {
        let half = ToyGroup::from(2).invert().unwrap();
        two_row_proof(
            ring,
            blinding,
            key_commitment,
            [ToyGroup::ZERO, half],
            |c| [c * half, ToyGroup::ZERO, ToyGroup::ZERO],
            |c| c.square(),
        )
    }

    /// A proof with two rows for a ring of 4 keys: the row of the index 0,
    /// and the free row `(2, c - 2, 0, 0)`, for `Yb = 2 * Y_0 + b * B`. The
    /// batch equation holds for it, if the batch reads the 4 slot products
    /// and the 4 responses of a ring with one digit: the factor `f[1][0] = 2`
    /// is then on each slot product.
    fn scaled_key_forgery(
        ring: &Ring<TestSuite>,
        blinding: &SecretScalar<TestSuite>,
        key_commitment: Element<TestSuite>,
    ) -> Membership {
        two_row_proof(
            ring,
            blinding,
            key_commitment,
            [ToyGroup::from(2), ToyGroup::ZERO],
            |c| [c - ToyGroup::from(2), ToyGroup::ZERO, ToyGroup::ZERO],
            |c| c,
        )
    }

    /// A member must prove its key at each index of each ring: a ring of one
    /// key, rings that fill each slot (4 and 16 keys), and rings with free
    /// slots, which hold the padding.
    #[test]
    fn honest_proofs_verify() {
        for len in 1..=17 {
            let ring = ring(len);
            for index in 0..len {
                let blinding = blinding(1000 * len as u64 + index as u64);
                let proof = prove_index(&ring, index, &blinding);
                let key_commitment = commitment_of(&ring, index, &blinding);
                assert_eq!(
                    proof.verify(&ring, key_commitment),
                    Ok(()),
                    "{len} keys, index {index}"
                );
            }
        }
    }

    /// The tables give the same sums, so a ring with tables must give the
    /// same proof as the ring without, for each index of rings with and
    /// without free slots, and it must verify the proof.
    #[test]
    fn tables_give_the_same_proofs() {
        for len in 1..=17 {
            let ring = ring(len);
            let with_tables = ring.clone().with_tables();
            for index in 0..len {
                let blinding = blinding(1000 * len as u64 + index as u64);
                let proof = prove_index(&with_tables, index, &blinding);
                assert_eq!(
                    proof,
                    prove_index(&ring, index, &blinding),
                    "{len} keys, index {index}"
                );
                let key_commitment = commitment_of(&ring, index, &blinding);
                assert_eq!(
                    proof.verify(&with_tables, key_commitment),
                    Ok(()),
                    "{len} keys, index {index}"
                );
            }
        }
    }

    /// With tables, `verify` reads the keys, the padding and `B` from them.
    /// It must still reject each forgery: another opening of `Yb` (another
    /// blinding factor, another key, the padding of a free slot), and the
    /// blend of two keys.
    #[test]
    fn forgeries_fail_with_tables() {
        let ring = ring(6).with_tables();
        let key_commitment = commitment_of(&ring, 5, &blinding(77));
        for (index, blinding) in [(5, blinding(78)), (2, blinding(77)), (6, blinding(77))] {
            let proof = Membership::prove_for(&ring, index, &blinding, key_commitment);
            assert_eq!(
                proof.verify(&ring, key_commitment),
                Err(Error::VerificationFailure),
                "index {index}"
            );
        }

        let blinding = blinding(77);
        let half = ToyGroup::from(2).invert().unwrap();
        let key_commitment = Element::new(
            (ring.keys[0] + ring.keys[1]) * half + blinding.mul_element(ring.blinding_base),
        );
        assert_eq!(
            affine_forgery(&ring, &blinding, key_commitment).verify(&ring, key_commitment),
            Err(Error::VerificationFailure)
        );
    }

    /// `prove` shares the work between the slots, and it leaves `Yb` out of
    /// `X_j`, because the coefficients `p_{k,j}` of all slots sum to zero. For
    /// each index the result must be the proof of the paper, also for a ring
    /// with free slots.
    #[test]
    fn prove_follows_the_reference() {
        for (len, index) in [(1, 0), (4, 3), (6, 2), (6, 5), (17, 9), (17, 16)] {
            let ring = ring(len);
            let blinding = blinding(55);
            let key_commitment = commitment_of(&ring, index, &blinding);
            let statement = ring.statement(&key_commitment);
            let nonces = Nonces::new(&statement, ring.digits(), index, &blinding);
            let expected = reference_proof(
                &ring,
                &selector_rows(index, ring.digits()),
                &nonces,
                *blinding.expose_secret(),
                key_commitment,
            );
            assert_eq!(
                prove_index(&ring, index, &blinding),
                expected,
                "{len} keys, index {index}"
            );
        }
    }

    /// The proof must show an opening of `Yb` to one key. With another
    /// blinding factor or another index the challenge and the commitments
    /// are correct, so only the key equation can reject the proof.
    #[test]
    fn wrong_opening_fails() {
        let ring = ring(6);
        let key_commitment = commitment_of(&ring, 2, &blinding(77));
        for (index, blinding) in [(2, blinding(78)), (3, blinding(77)), (5, blinding(77))] {
            let proof = Membership::prove_for(&ring, index, &blinding, key_commitment);
            let c = proof.challenge(&ring, &key_commitment);
            let rows = proof.rows(c);
            assert!(proof.masks_equation(&ring, c, &rows));
            assert!(proof.squares_equation(&ring, c, &rows));
            assert!(!proof.key_equation(&ring, key_commitment, c, &rows));
            assert_eq!(
                proof.verify(&ring, key_commitment),
                Err(Error::VerificationFailure),
                "index {index}"
            );
        }
    }

    /// A proof must bind its ring, `Yb` and each of its parts. Else a proof
    /// for one statement is also valid for another.
    #[test]
    fn changed_statement_or_proof_fails() {
        let keys = keys(6);
        let ring = Ring::new(&keys).unwrap();
        let blinding = blinding(77);
        let key_commitment = commitment_of(&ring, 2, &blinding);
        let proof = prove_index(&ring, 2, &blinding);
        let fails = |ring: &Ring<TestSuite>,
                     key_commitment: Element<TestSuite>,
                     proof: &Membership,
                     name: &str| {
            assert_eq!(
                proof.verify(ring, key_commitment),
                Err(Error::VerificationFailure),
                "{name}"
            );
        };

        fails(&ring, key_commitment + ToyGroup::ONE, &proof, "Yb");

        let mut other_key = keys.clone();
        other_key[4] = self::keys(7)[6];
        fails(
            &Ring::new(&other_key).unwrap(),
            key_commitment,
            &proof,
            "key",
        );

        let mut other_order = keys.clone();
        other_order.swap(0, 1);
        fails(
            &Ring::new(&other_order).unwrap(),
            key_commitment,
            &proof,
            "order",
        );

        let changes: [Change; 7] = [
            ("Ca", |proof| proof.masks += ToyGroup::ONE),
            ("Cd", |proof| proof.selectors += ToyGroup::ONE),
            ("Cp", |proof| proof.cross_terms += ToyGroup::ONE),
            ("Cq", |proof| proof.squares += ToyGroup::ONE),
            ("za", |proof| proof.masks_opening += ToyGroup::ONE),
            ("zp", |proof| proof.squares_opening += ToyGroup::ONE),
            ("z", |proof| proof.key_opening += ToyGroup::ONE),
        ];
        for (name, change) in changes {
            let mut changed = proof.clone();
            change(&mut changed);
            fails(&ring, key_commitment, &changed, name);
        }
        for position in 0..proof.coefficients.len() {
            let mut changed = proof.clone();
            changed.coefficients[position] += ToyGroup::ONE;
            fails(&ring, key_commitment, &changed, "X");
        }
        for position in 0..proof.responses.len() {
            let mut changed = proof.clone();
            changed.responses[position] += ToyGroup::ONE;
            fails(&ring, key_commitment, &changed, "f");
        }
    }

    /// The challenge must come after each value that the prover can choose:
    /// each key of the ring, `Yb` and each commitment. A value that the
    /// challenge does not bind can be fit to it: a `Yb` chosen after the
    /// challenge solves the key equation for any commitments.
    #[test]
    fn challenge_depends_on_each_value() {
        let keys = keys(6);
        let ring = Ring::new(&keys).unwrap();
        let blinding = blinding(77);
        let key_commitment = commitment_of(&ring, 2, &blinding);
        let proof = prove_index(&ring, 2, &blinding);
        let c = proof.challenge(&ring, &key_commitment);

        assert_ne!(proof.challenge(&ring, &(key_commitment + ToyGroup::ONE)), c);
        let spare = self::keys(7)[6];
        for position in 0..keys.len() {
            let mut changed = keys.clone();
            changed[position] = spare;
            let changed = Ring::new(&changed).unwrap();
            assert_ne!(
                proof.challenge(&changed, &key_commitment),
                c,
                "key {position}"
            );
        }

        let changes: [Change; 6] = [
            ("Ca", |proof| proof.masks += ToyGroup::ONE),
            ("Cd", |proof| proof.selectors += ToyGroup::ONE),
            ("Cp", |proof| proof.cross_terms += ToyGroup::ONE),
            ("Cq", |proof| proof.squares += ToyGroup::ONE),
            ("X_0", |proof| proof.coefficients[0] += ToyGroup::ONE),
            ("X_1", |proof| proof.coefficients[1] += ToyGroup::ONE),
        ];
        for (name, change) in changes {
            let mut changed = proof.clone();
            change(&mut changed);
            assert_ne!(changed.challenge(&ring, &key_commitment), c, "{name}");
        }
    }

    /// The transcript of a ring is part of the protocol: another
    /// implementation must get the same challenge. The number of keys comes
    /// first, so that the keys cannot run into the values after them.
    #[test]
    fn ring_transcript_layout() {
        let keys = keys(3);
        let mut expected_bytes = [0; 32];
        statement_xof(&keys, None).finalize_xof_into(&mut expected_bytes);

        let mut bytes = [0; 32];
        Ring::new(&keys).unwrap().transcript.squeeze(&mut bytes);
        assert_eq!(bytes, expected_bytes);
    }

    /// The challenge is part of the protocol: another implementation must get
    /// the same scalar from the statement, the tag and the commitments in the
    /// order of the encoding. It has `SECURITY_LEN` bytes, and each byte less
    /// makes a forged proof 256 times more probable.
    #[test]
    fn challenge_layout() {
        let keys = keys(6);
        let ring = Ring::new(&keys).unwrap();
        let blinding = blinding(77);
        let key_commitment = commitment_of(&ring, 2, &blinding);
        let proof = prove_index(&ring, 2, &blinding);

        let mut xof = statement_xof(&keys, Some(key_commitment)).chain([0x40]);
        let commitments = [
            proof.masks,
            proof.selectors,
            proof.cross_terms,
            proof.squares,
        ];
        for element in commitments.iter().chain(&proof.coefficients) {
            xof.update(element.to_bytes().as_ref());
        }
        let mut bytes = [0; 8];
        xof.finalize_xof_into(&mut bytes[..TestSuite::SECURITY_LEN]);
        assert_eq!(
            proof.challenge(&ring, &key_commitment),
            ToyGroup::from(u64::from_le_bytes(bytes))
        );
    }

    /// A free slot holds the padding `P`, so the rings `[..]` and `[.., P]`
    /// give the same key equation. Only the transcript separates them, and a
    /// proof is for one ring.
    #[test]
    fn ring_with_padding_key_is_another_ring() {
        let mut keys = keys(5);
        let ring = Ring::new(&keys).unwrap();
        keys.push(PublicKey::padding());
        let longer = Ring::new(&keys).unwrap();

        let blinding = blinding(77);
        let key_commitment = commitment_of(&ring, 1, &blinding);
        let proof = prove_index(&ring, 1, &blinding);
        let c = proof.challenge(&ring, &key_commitment);
        assert!(proof.key_equation(&longer, key_commitment, c, &proof.rows(c)));
        assert_eq!(
            proof.verify(&longer, key_commitment),
            Err(Error::VerificationFailure)
        );
    }

    /// Each free slot `k >= n` holds the padding and not the last key: a
    /// proof for a free slot opens `Yb` to the padding. The membership proof
    /// shows no secret key, so only the Pedersen VRF proof rejects such a
    /// `Yb`: it needs the discrete log of the padding.
    #[test]
    fn free_slots_hold_the_padding() {
        let ring = ring(6);
        let blinding = blinding(77);
        let last_key = commitment_of(&ring, 5, &blinding);
        let padding = TestSuite::padding() + blinding.mul_element(ring.blinding_base);
        let padding = Element::new(padding);
        for slot in [6, 15] {
            let proof = Membership::prove_for(&ring, slot, &blinding, last_key);
            assert_eq!(
                proof.verify(&ring, last_key),
                Err(Error::VerificationFailure),
                "slot {slot}"
            );
            let proof = Membership::prove_for(&ring, slot, &blinding, padding);
            assert_eq!(proof.verify(&ring, padding), Ok(()), "slot {slot}");
        }
    }

    /// Two members must not prove `Yb = (Y_0 + Y_1) / 2 + b * B`, which opens
    /// to the new key `(x_0 + x_1) / 2`. The row `(1/2, 1/2, 0, 0)` of `d`
    /// gives the masks equation and the key equation. Only the squares
    /// equation rejects it, because it holds for the values 0 and 1 alone.
    #[test]
    fn affine_combination_of_two_keys_fails() {
        let ring = ring(6);
        let blinding = blinding(77);
        let half = ToyGroup::from(2).invert().unwrap();
        let key_commitment = Element::new(
            (ring.keys[0] + ring.keys[1]) * half + blinding.mul_element(ring.blinding_base),
        );
        let proof = affine_forgery(&ring, &blinding, key_commitment);

        let c = proof.challenge(&ring, &key_commitment);
        let rows = proof.rows(c);
        assert!(proof.masks_equation(&ring, c, &rows));
        assert!(proof.key_equation(&ring, key_commitment, c, &rows));
        assert!(!proof.squares_equation(&ring, c, &rows));
        assert_eq!(
            proof.verify(&ring, key_commitment),
            Err(Error::VerificationFailure)
        );
    }

    /// The bases bind only the rows of the ring. A proof with one more row
    /// has a free row, and the row `(c/2, c/2, 0, 0)` blends the first key
    /// with the padding, which the slots of the new digit hold. Each equation
    /// holds for it, so the verifier must compare the number of digits of the
    /// proof with the ring.
    #[test]
    fn extra_row_fails() {
        let ring = ring(4);
        let blinding = blinding(77);
        let half = ToyGroup::from(2).invert().unwrap();
        let key_commitment = Element::new(
            (ring.keys[0] + TestSuite::padding()) * half + blinding.mul_element(ring.blinding_base),
        );
        let proof = extra_row_forgery(&ring, &blinding, key_commitment);
        let c = proof.challenge(&ring, &key_commitment);

        let rows = proof.rows(c);
        assert!(proof.masks_equation(&ring, c, &rows));
        assert!(proof.squares_equation(&ring, c, &rows));
        assert!(proof.key_equation(&ring, key_commitment, c, &rows));
        assert_eq!(
            proof.verify(&ring, key_commitment),
            Err(Error::VerificationFailure)
        );
    }

    /// A proof for a ring with another number of digits has other rows than
    /// the verifier expects. The verifier must reject it, with no panic.
    #[test]
    fn proof_for_other_ring_size_fails() {
        let blinding = blinding(77);
        let (small, large) = (ring(4), ring(5));
        for (prover_ring, verifier_ring) in [(&small, &large), (&large, &small)] {
            let proof = prove_index(prover_ring, 1, &blinding);
            let key_commitment = commitment_of(prover_ring, 1, &blinding);
            assert_eq!(
                proof.verify(verifier_ring, key_commitment),
                Err(Error::VerificationFailure)
            );
        }
    }

    /// Two proofs with the same masks and two challenges show the selectors:
    /// `f - f' = d * (c - c')` for one index, and `d * c - d' * c'` for two
    /// indexes of one key. Thus the nonces depend on the ring, on `Yb` and on
    /// the index. The same statement gives the same proof.
    #[test]
    fn nonces_depend_on_statement_and_index() {
        let mut keys = keys(6);
        keys[3] = keys[2];
        let ring = Ring::new(&keys).unwrap();
        let blinding = blinding(77);
        let key_commitment = commitment_of(&ring, 2, &blinding);
        let proof = prove_index(&ring, 2, &blinding);
        assert_eq!(prove_index(&ring, 2, &blinding), proof);

        let other_index = Membership::prove_for(&ring, 3, &blinding, key_commitment);
        assert_ne!(other_index.masks, proof.masks);

        keys[5] = self::keys(7)[6];
        let other_ring = prove_index(&Ring::new(&keys).unwrap(), 2, &blinding);
        assert_ne!(other_ring.masks, proof.masks);

        let other_commitment =
            Membership::prove_for(&ring, 2, &blinding, key_commitment + ToyGroup::ONE);
        assert_ne!(other_commitment.masks, proof.masks);
    }

    /// A test vector fixes a proof only if each implementation derives the
    /// same nonces: nonce `counter` is the nonce of the blinding factor for
    /// `statement || 0x14 || index || counter`. The tag keeps this input apart
    /// from the input of the challenge, which also follows the statement. A
    /// nonce that does not depend on the blinding factor is public, and it
    /// shows the index and the blinding factor.
    #[test]
    fn nonce_layout() {
        let keys = keys(6);
        let ring = Ring::new(&keys).unwrap();
        let blinding = blinding(77);
        let key_commitment = commitment_of(&ring, 5, &blinding);
        let nonces = Nonces::new(
            &ring.statement(&key_commitment),
            ring.digits(),
            5,
            &blinding,
        );

        let expected = |counter: usize| {
            let mut input = Transcript::<TestSuite>::new();
            input.absorb(&[0x03]);
            input.absorb(&6u64.to_le_bytes());
            for key in &keys {
                input.absorb(key.to_bytes().as_ref());
            }
            input.absorb(key_commitment.to_bytes().as_ref());
            input.absorb(&[0x14]);
            input.absorb(&5u64.to_le_bytes());
            input.absorb(&(counter as u64).to_le_bytes());
            *nonce::<TestSuite>(&blinding, input).expose_secret()
        };
        let values = nonce_values(&nonces);
        assert_eq!(values.len(), 12);
        for (counter, value) in values.iter().enumerate() {
            assert_eq!(*value, expected(counter), "nonce {counter}");
        }
    }

    /// Two equal nonces show the selectors: with `a[j][1] = a[j][2]`, the
    /// difference of two responses is `(d[j][1] - d[j][2]) * c`. Each row of
    /// the masks must sum to zero, as the verifier derives `f[j][0]` from it.
    #[test]
    fn nonces_differ_and_mask_rows_sum_to_zero() {
        let ring = ring(17);
        let blinding = blinding(77);
        let statement = ring.statement(&commitment_of(&ring, 2, &blinding));
        let nonces = Nonces::new(&statement, ring.digits(), 2, &blinding);
        assert_eq!(nonces.masks.len(), 3);
        assert_eq!(nonces.coefficients.len(), 3);
        for row in &nonces.masks {
            assert_eq!(row.iter().sum::<ToyGroup>(), ToyGroup::ZERO);
        }

        let values = nonce_values(&nonces);
        assert_eq!(values.len(), 16);
        for (position, value) in values.iter().enumerate() {
            assert!(!values[..position].contains(value), "nonce {position}");
        }
    }

    /// Nobody knows a relation between two bases or between a base and `B`,
    /// so that a commitment binds its values. Another implementation derives
    /// the same bases: the hash of the label and of the position.
    #[test]
    fn bases_are_hashes_of_their_positions() {
        let ring = ring(17);
        assert_eq!(ring.bases.len(), 12);
        assert_eq!(ring.blinding_base, TestSuite::blinding_base());
        for (position, base) in ring.bases.iter().enumerate() {
            let mut data = b"ring-generator".to_vec();
            data.extend((position as u64).to_le_bytes());
            assert_eq!(*base, TestSuite::hash_to_group(&data), "base {position}");
            assert!(!ring.bases[..position].contains(base), "base {position}");
            assert_ne!(*base, ring.blinding_base);
        }
    }

    /// The bytes of a proof must decode to the same proof, for each number
    /// of digits. The encoder rejects a buffer of another length, so that no
    /// byte is left unset. A ring of 4 or of 16 keys fills each slot.
    #[test]
    fn encoding_round_trip() {
        for (len, digits) in [(1, 1), (4, 1), (5, 2), (16, 2), (17, 3)] {
            let proof = prove_index(&ring(len), len - 1, &blinding(9));
            let encoded_len = proof.encoded_len();
            assert_eq!(
                encoded_len,
                8 * (4 + digits) + 8 * (3 * digits + 3),
                "{len} keys"
            );

            let mut bytes = vec![0; encoded_len + 1];
            assert_eq!(proof.encode(&mut bytes), Err(Error::InvalidData));
            assert_eq!(
                proof.encode(&mut bytes[..encoded_len - 1]),
                Err(Error::InvalidData)
            );
            proof.encode(&mut bytes[..encoded_len]).unwrap();
            assert_eq!(
                Membership::decode(&bytes[..encoded_len]),
                Ok(proof),
                "{len} keys"
            );
        }
    }

    /// The encoding is part of the protocol: another implementation must
    /// read each part at the same place.
    #[test]
    fn encoding_layout() {
        let proof = prove_index(&ring(5), 3, &blinding(9));
        let mut bytes = vec![0; proof.encoded_len()];
        proof.encode(&mut bytes).unwrap();

        let commitments = [
            proof.masks,
            proof.selectors,
            proof.cross_terms,
            proof.squares,
        ];
        let elements = commitments.iter().chain(&proof.coefficients);
        let mut parts: Vec<_> = elements.map(|element| element.into_item()).collect();
        parts.extend(&proof.responses);
        parts.extend([
            proof.masks_opening,
            proof.squares_opening,
            proof.key_opening,
        ]);
        let expected: Vec<u8> = parts
            .iter()
            .flat_map(|part| part.to_bytes().as_ref().to_vec())
            .collect();
        assert_eq!(bytes, expected);
    }

    /// Each proof must have one encoding, so that its bytes identify it. Thus
    /// the decoder rejects a length that no number of digits gives, a proof
    /// with no digit, and each part that is not reduced.
    #[test]
    fn decoder_accepts_one_encoding() {
        let proof = prove_index(&ring(5), 0, &blinding(9));
        let mut bytes = vec![0; 120];
        proof.encode(&mut bytes).unwrap();
        assert!(Membership::decode(&bytes).is_ok());

        for len in [0, 8, 56, 64, 112, 119] {
            assert_eq!(
                Membership::decode(&bytes[..len]),
                Err(Error::InvalidData),
                "{len} bytes"
            );
        }
        for extra in [1, 8, 31] {
            let mut longer = bytes.clone();
            longer.resize(120 + extra, 0);
            assert_eq!(
                Membership::decode(&longer),
                Err(Error::InvalidData),
                "{extra} more bytes"
            );
        }
        for part in 0..15 {
            let mut unreduced = bytes.clone();
            unreduced[8 * part..8 * part + 8].fill(0xff);
            assert_eq!(
                Membership::decode(&unreduced),
                Err(Error::InvalidData),
                "part {part}"
            );
        }
    }

    /// A proof needs a ring with a key, and a key of the ring.
    #[test]
    fn empty_ring_and_key_not_in_ring_are_rejected() {
        assert_eq!(Ring::<TestSuite>::new(&[]).err(), Some(Error::InvalidData));
        assert_eq!(
            Membership::prove(&ring(5), &secret(5).public_key(), &blinding(1)),
            Err(Error::InvalidData)
        );
    }

    /// A member must prove its outputs with each key of a ring, and for each
    /// number of pairs: no pair, one pair, and pairs that the weights merge.
    #[test]
    fn ring_proofs_verify() {
        for len in [1, 5, 17] {
            let ring = ring(len);
            for index in 0..len {
                let secret = secret(index);
                let ios = io_pairs(&secret);
                for count in [0, 1, 3] {
                    let proof = RingProof::prove(&ios[..count], AD, &secret, &ring).unwrap();
                    assert_eq!(
                        proof.verify(&ios[..count], AD, &ring),
                        Ok(()),
                        "{len} keys, index {index}, {count} pairs"
                    );
                }
            }
        }
    }

    /// The parts are the proofs of the two schemes: the Pedersen VRF proof,
    /// and the membership proof for its blinding factor. So a verifier can
    /// check each part with the code of its scheme, and another
    /// implementation gets the same bytes. A ring with a repeated key gives
    /// the proof for its first index.
    #[test]
    fn ring_proof_is_pedersen_and_membership() {
        let mut keys = keys(6);
        keys[4] = keys[2];
        let ring = Ring::new(&keys).unwrap();
        for index in [2, 5] {
            let secret = secret(index);
            let ios = io_pairs(&secret);
            let proof = RingProof::prove(ios, AD, &secret, &ring).unwrap();
            let (pedersen, blinding) = pedersen::Proof::prove(ios, AD, &secret);
            assert_eq!(proof.pedersen, pedersen);
            assert_eq!(
                proof.membership,
                Membership::prove_for(&ring, index, &blinding, pedersen.key_commitment()),
                "index {index}"
            );
        }
    }

    /// A proof must bind the pairs, the additional data, the ring and each
    /// of its parts. Else a proof for one statement is also valid for
    /// another. The membership proof does not bind the pairs and `ad`, and
    /// the Pedersen VRF proof does not bind the ring, so the verifier needs
    /// both.
    #[test]
    fn changed_ring_statement_or_proof_fails() {
        let keys = keys(6);
        let ring = Ring::new(&keys).unwrap();
        let secret = secret(2);
        let ios = io_pairs(&secret);
        let proof = RingProof::prove(ios, AD, &secret, &ring).unwrap();
        let fails = |ios: &[IoPair<TestSuite>], ad: &[u8], ring: &Ring<TestSuite>, name: &str| {
            assert_eq!(
                proof.verify(ios, ad, ring),
                Err(Error::VerificationFailure),
                "{name}"
            );
        };

        fails(&ios, b"other data", &ring, "ad");
        fails(&ios[..2], AD, &ring, "fewer pairs");
        let mut other_output = ios;
        other_output[1].output = self::secret(3).output(ios[1].input);
        fails(&other_output, AD, &ring, "output");
        let mut other_input = ios;
        other_input[1].input = Input::new(b"other input").unwrap();
        fails(&other_input, AD, &ring, "input");

        let mut other_key = keys.clone();
        other_key[4] = self::keys(7)[6];
        fails(&ios, AD, &Ring::new(&other_key).unwrap(), "ring key");
        let mut other_order = keys.clone();
        other_order.swap(0, 1);
        fails(&ios, AD, &Ring::new(&other_order).unwrap(), "ring order");

        let bytes = encoded(&proof);
        assert_eq!(bytes.len(), 8 * (5 + 15));
        for part in 0..bytes.len() / 8 {
            let mut changed = bytes.clone();
            changed[8 * part] ^= 1;
            let changed = RingProof::decode(&changed).unwrap();
            assert_eq!(
                changed.verify(ios, AD, &ring),
                Err(Error::VerificationFailure),
                "part {part}"
            );
        }
    }

    /// Only `Yb` joins the two parts. Anybody has a valid Pedersen VRF proof
    /// for its own key, and a member has a valid membership proof for its
    /// own `Yb`. So the verifier must check the membership proof for the
    /// `Yb` of the Pedersen VRF proof. Else a key that is not in the ring
    /// proves an output.
    #[test]
    fn proof_of_non_member_fails() {
        let ring = ring(6);
        let outsider = secret(9);
        let ios = io_pairs(&outsider);
        let (pedersen, blinding) = pedersen::Proof::prove(ios, AD, &outsider);
        assert_eq!(pedersen.verify(ios, AD), Ok(()));

        let member = secret(2);
        let member_proof = RingProof::prove(io_pairs(&member), AD, &member, &ring).unwrap();
        let membership = member_proof.membership;
        assert_eq!(
            membership.verify(&ring, member_proof.pedersen.key_commitment()),
            Ok(())
        );
        let forged = RingProof {
            pedersen,
            membership,
        };
        assert_eq!(
            forged.verify(ios, AD, &ring),
            Err(Error::VerificationFailure)
        );

        let forged = RingProof {
            pedersen,
            membership: Membership::prove_for(&ring, 2, &blinding, pedersen.key_commitment()),
        };
        assert_eq!(
            forged.verify(ios, AD, &ring),
            Err(Error::VerificationFailure)
        );
    }

    /// A key that is not in the ring has no index. The prover must give an
    /// error, and not a proof for another key or a panic.
    #[test]
    fn key_not_in_ring_is_rejected() {
        let outsider = secret(9);
        assert_eq!(
            RingProof::prove(io_pairs(&outsider), AD, &outsider, &ring(6)),
            Err(Error::InvalidData)
        );
    }

    /// The bytes of a proof must decode to the same proof, for each number
    /// of digits. The Pedersen VRF proof has 5 parts of 8 bytes. The encoder
    /// rejects a buffer of another length before it writes, also a buffer
    /// that is shorter than the Pedersen VRF proof.
    #[test]
    fn ring_proof_encoding_round_trip() {
        for (len, digits) in [(1, 1), (5, 2), (17, 3)] {
            let secret = secret(len - 1);
            let proof = RingProof::prove(io_pairs(&secret), AD, &secret, &ring(len)).unwrap();
            let encoded_len = proof.encoded_len();
            assert_eq!(
                encoded_len,
                8 * 5 + 8 * (4 + digits) + 8 * (3 * digits + 3),
                "{len} keys"
            );

            let mut bytes = vec![0xaa; encoded_len + 1];
            assert_eq!(proof.encode(&mut bytes), Err(Error::InvalidData));
            for len in [encoded_len - 1, 39] {
                assert_eq!(proof.encode(&mut bytes[..len]), Err(Error::InvalidData));
            }
            assert_eq!(bytes, vec![0xaa; encoded_len + 1]);
            proof.encode(&mut bytes[..encoded_len]).unwrap();
            assert_eq!(
                RingProof::decode(&bytes[..encoded_len]),
                Ok(proof),
                "{len} keys"
            );
        }
    }

    /// The encoding is part of the protocol: the Pedersen VRF proof, then
    /// the membership proof, each with the encoding of its scheme.
    #[test]
    fn ring_proof_encoding_layout() {
        let secret = secret(3);
        let proof = RingProof::prove(io_pairs(&secret), AD, &secret, &ring(5)).unwrap();
        let mut expected = vec![0; 40 + proof.membership.encoded_len()];
        proof.pedersen.encode(&mut expected[..40]).unwrap();
        proof.membership.encode(&mut expected[40..]).unwrap();
        assert_eq!(encoded(&proof), expected);
    }

    /// Each proof must have one encoding, so that its bytes identify it. Thus
    /// the decoder rejects a length that no ring gives, and each part that
    /// its scheme rejects: a part that is not reduced, and `Yb` = identity,
    /// which opens to the key zero for anybody.
    #[test]
    fn ring_proof_decoder_accepts_one_encoding() {
        let secret = secret(0);
        let proof = RingProof::prove(io_pairs(&secret), AD, &secret, &ring(5)).unwrap();
        let bytes = encoded(&proof);
        assert_eq!(bytes.len(), 160);
        assert!(RingProof::decode(&bytes).is_ok());

        for len in [0, 39, 40, 96, 127, 159] {
            assert_eq!(
                RingProof::decode(&bytes[..len]),
                Err(Error::InvalidData),
                "{len} bytes"
            );
        }
        for extra in [1, 8, 31] {
            let mut longer = bytes.clone();
            longer.resize(160 + extra, 0);
            assert_eq!(
                RingProof::decode(&longer),
                Err(Error::InvalidData),
                "{extra} more bytes"
            );
        }
        for part in 0..20 {
            let mut unreduced = bytes.clone();
            unreduced[8 * part..8 * part + 8].fill(0xff);
            assert_eq!(
                RingProof::decode(&unreduced),
                Err(Error::InvalidData),
                "part {part}"
            );
        }
        let mut identity = bytes.clone();
        identity[..8].fill(0);
        assert_eq!(RingProof::decode(&identity), Err(Error::InvalidData));
    }

    /// Proofs of the keys of the ring in turn, with zero to three pairs and
    /// with other `ad`.
    fn honest_items(ring: &Ring<TestSuite>, count: usize) -> Vec<RingBatchItem<'_>> {
        (0..count)
            .map(|position| {
                let secret = secret(position % ring.keys.len());
                let ios = io_pairs(&secret);
                let ios = &ios[..position % 4];
                let ad = [position as u8];
                let proof = RingProof::prove(ios, ad, &secret, ring).unwrap();
                BatchItem::new(ios, ad, &proof, ring)
            })
            .collect()
    }

    /// A batch item for `ring` and the first pair of `secret`, with
    /// `membership` as the membership proof for the blinding factor of the
    /// Pedersen VRF proof.
    fn item_with<'a>(
        ring: &'a Ring<TestSuite>,
        secret: &SecretKey<TestSuite>,
        membership: impl FnOnce(&SecretScalar<TestSuite>, Element<TestSuite>) -> Membership,
    ) -> RingBatchItem<'a> {
        let ios = &io_pairs(secret)[..1];
        let (pedersen, blinding) = pedersen::Proof::prove(ios, AD, secret);
        let membership = membership(&blinding, pedersen.key_commitment());
        let proof = RingProof {
            pedersen,
            membership,
        };
        BatchItem::new(ios, AD, &proof, ring)
    }

    /// The membership proof of each item, with its `Yb`.
    fn membership_proofs<'a>(
        items: &'a [RingBatchItem<'_>],
    ) -> Vec<(&'a Membership, Element<TestSuite>)> {
        items
            .iter()
            .map(|item| (&item.membership, item.key_commitment))
            .collect()
    }

    /// The key with the secret scalar `(x_first + x_second) / 2`: a new key,
    /// which two members can make together.
    fn blend(first: usize, second: usize) -> SecretKey<TestSuite> {
        let scalars = [first, second].map(|index| *secret(index).scalar().expose_secret());
        let half = ToyGroup::from(2).invert().unwrap();
        SecretKey::from_scalar((scalars[0] + scalars[1]) * half).unwrap()
    }

    /// The batch must accept what `verify` accepts: for each count of
    /// proofs, also none, and for rings with one, two and three digits.
    #[test]
    fn honest_ring_batches_verify() {
        for len in [3, 6, 17] {
            let ring = ring(len);
            let items = honest_items(&ring, 9);
            for count in [0, 1, 2, 9] {
                assert_eq!(
                    verify_batch(&items[..count]),
                    Ok(()),
                    "{len} keys, {count} proofs"
                );
            }
        }
    }

    /// Four proofs for each of `rings`, in turn: one proof of each ring,
    /// then the next proof of each ring.
    fn mixed_items(rings: &[Ring<TestSuite>]) -> Vec<RingBatchItem<'_>> {
        let mut items: Vec<_> = rings
            .iter()
            .map(|ring| honest_items(ring, 4).into_iter())
            .collect();
        let mut mixed = Vec::new();
        for _ in 0..4 {
            mixed.extend(items.iter_mut().map(|items| items.next().unwrap()));
        }
        mixed
    }

    /// A batch can hold proofs of many rings. It must check each proof with
    /// the ring of its item, for rings with one, two and three digits in any
    /// order. Two equal rings at two places are two rings for the batch.
    #[test]
    fn batches_of_many_rings_verify() {
        let rings = [ring(3), ring(6), ring(17), ring(6)];
        let items = mixed_items(&rings);
        for count in [1, 5, 16] {
            assert_eq!(verify_batch(&items[..count]), Ok(()), "{count} proofs");
        }
    }

    /// One invalid proof must fail a batch of many rings, in each ring and at
    /// each position. Thus the batch checks the items of each ring, and not
    /// only the items of the first ring.
    #[test]
    fn one_bad_proof_fails_the_batch_of_many_rings() {
        let rings = [ring(3), ring(6), ring(17)];
        let honest = mixed_items(&rings);
        for position in 0..honest.len() {
            let mut items = honest.clone();
            items[position].membership.key_opening += ToyGroup::ONE;
            assert_eq!(
                verify_batch(&items),
                Err(Error::VerificationFailure),
                "position {position}"
            );
        }
    }

    /// A batch can hold rings with and without tables, also two rings of the
    /// same keys. One bad proof must fail it at each position, in each kind
    /// of ring: another opening of `Yb`, and a key that is not in the ring.
    #[test]
    fn batches_with_tables_verify() {
        let rings = [
            ring(3).with_tables(),
            ring(6),
            ring(17).with_tables(),
            ring(6).with_tables(),
        ];
        let honest = mixed_items(&rings);
        assert_eq!(verify_batch(&honest), Ok(()));
        for position in 0..honest.len() {
            let ring = &rings[position % rings.len()];
            let mut other_opening = honest[position].clone();
            other_opening.membership.key_opening += ToyGroup::ONE;
            let other_key = item_with(ring, &secret(20), |blinding, key_commitment| {
                Membership::prove_for(ring, 0, blinding, key_commitment)
            });
            for (name, bad_item) in [("opening", other_opening), ("key", other_key)] {
                let mut items = honest.clone();
                items[position] = bad_item;
                assert_eq!(
                    verify_batch(&items),
                    Err(Error::VerificationFailure),
                    "{name}, position {position}"
                );
            }
        }
    }

    /// The verifier of an item gives the ring of its proof. A proof for one
    /// ring with the verifier of another ring must fail the batch: a ring
    /// with the same keys in another order, and a ring with more digits.
    #[test]
    fn proof_with_verifier_of_other_ring_fails() {
        let mut keys = keys(6);
        let ring = Ring::new(&keys).unwrap();
        keys.swap(0, 1);
        let other_rings = [Ring::new(&keys).unwrap(), self::ring(17)];
        let member = secret(2);
        let ios = &io_pairs(&member)[..1];
        let proof = RingProof::prove(ios, AD, &member, &ring).unwrap();
        for (index, other_ring) in other_rings.iter().enumerate() {
            let mut items = honest_items(other_ring, 3);
            items.push(BatchItem::new(ios, AD, &proof, other_ring));
            assert_eq!(
                verify_batch(&items),
                Err(Error::VerificationFailure),
                "other ring {index}"
            );
        }
    }

    /// One invalid proof must fail the batch at each position. Each of these
    /// proofs fails one check alone: the Pedersen VRF batch (other `ad`),
    /// the masks equation (`za + 1`), the squares equation (the row `(1/2,
    /// 1/2, 0, 0)` for a key that two members blend), the key equation (`z +
    /// 1`, and a key that is not in the ring), and the challenge (a proof
    /// for another ring). Thus the batch must do each check for each proof.
    #[test]
    fn one_bad_ring_proof_fails_the_batch() {
        let keys = keys(6);
        let ring = Ring::new(&keys).unwrap();
        let member = secret(2);
        let ios = &io_pairs(&member)[..1];
        let proof = RingProof::prove(ios, AD, &member, &ring).unwrap();
        let honest = BatchItem::new(ios, AD, &proof, &ring);
        assert_eq!(verify_batch(slice::from_ref(&honest)), Ok(()));

        let mut other_masks_opening = honest.clone();
        other_masks_opening.membership.masks_opening += ToyGroup::ONE;
        let mut other_key_opening = honest.clone();
        other_key_opening.membership.key_opening += ToyGroup::ONE;

        let mut other_order = keys.clone();
        other_order.swap(0, 1);
        let other_ring = Ring::new(&other_order).unwrap();
        let other_ring_proof = RingProof::prove(ios, AD, &member, &other_ring).unwrap();

        let bad_items = [
            ("ad", BatchItem::new(ios, b"other data", &proof, &ring)),
            ("masks equation", other_masks_opening),
            (
                "squares equation",
                item_with(&ring, &blend(0, 1), |blinding, key_commitment| {
                    affine_forgery(&ring, blinding, key_commitment)
                }),
            ),
            ("key equation", other_key_opening),
            (
                "key not in the ring",
                item_with(&ring, &secret(9), |blinding, key_commitment| {
                    Membership::prove_for(&ring, 2, blinding, key_commitment)
                }),
            ),
            (
                "other ring",
                BatchItem::new(ios, AD, &other_ring_proof, &ring),
            ),
        ];
        for (name, bad_item) in bad_items {
            for position in 0..9 {
                let mut items = honest_items(&ring, 9);
                items[position] = bad_item.clone();
                assert_eq!(
                    verify_batch(&items),
                    Err(Error::VerificationFailure),
                    "{name}, position {position}"
                );
            }
        }
    }

    /// The bases bind only the rows of the ring, so the batch must compare
    /// the number of digits of each proof with the ring, as `verify` does.
    /// Else a free extra row blends two keys (see `extra_row_fails`), or it
    /// puts a free factor on the key: `Yb = 2 * Y_0 + b * B` opens to the new
    /// key `2 * x_0`.
    #[test]
    fn extra_row_fails_the_batch() {
        let ring = ring(4);
        let double = *secret(0).scalar().expose_secret() * ToyGroup::from(2);
        let forged_items = [
            item_with(&ring, &blend(0, 3), |blinding, key_commitment| {
                extra_row_forgery(&ring, blinding, key_commitment)
            }),
            item_with(
                &ring,
                &SecretKey::from_scalar(double).unwrap(),
                |blinding, key_commitment| scaled_key_forgery(&ring, blinding, key_commitment),
            ),
        ];
        for (forgery, forged) in forged_items.iter().enumerate() {
            for position in [0, 1, 2] {
                let mut items = honest_items(&ring, 3);
                items[position] = forged.clone();
                assert_eq!(
                    verify_batch(&items),
                    Err(Error::VerificationFailure),
                    "forgery {forgery}, position {position}"
                );
            }
        }
    }

    /// The batch must fill the free slots with the padding, as `verify` does:
    /// the owner of the last key must not prove for a free slot.
    #[test]
    fn last_key_in_a_free_slot_fails_the_batch() {
        let ring = ring(6);
        let forged = item_with(&ring, &secret(5), |blinding, key_commitment| {
            Membership::prove_for(&ring, 6, blinding, key_commitment)
        });
        for position in [0, 1, 2] {
            let mut items = honest_items(&ring, 3);
            items[position] = forged.clone();
            assert_eq!(
                verify_batch(&items),
                Err(Error::VerificationFailure),
                "position {position}"
            );
        }
    }

    /// A decoded proof has the bytes of each of its elements, and the
    /// verifier of a batch hashes each of them two times. A hash or an
    /// encoder that encodes an element again gives the same value, and it
    /// costs one encoding. A proof with the bytes of the elements of another
    /// proof shows that the challenge, the encoder and the hash of the batch
    /// weights read the stored bytes.
    #[test]
    fn membership_hashes_and_encoder_read_the_stored_bytes() {
        let ring = ring(6);
        let blinding = blinding(77);
        let key_commitment = commitment_of(&ring, 2, &blinding);
        let proof = prove_index(&ring, 2, &blinding);

        let mut shown = proof.clone();
        shown.masks += ToyGroup::from(1);
        shown.selectors += ToyGroup::from(2);
        shown.cross_terms += ToyGroup::from(3);
        shown.squares += ToyGroup::from(4);
        shown.coefficients[0] += ToyGroup::from(5);
        shown.coefficients[1] += ToyGroup::from(6);
        let shown_key_commitment = key_commitment + ToyGroup::from(7);

        let with_bytes_of = |element: &Element<TestSuite>, shown: &Element<TestSuite>| {
            Element::with_bytes(element.into_item(), shown.to_bytes())
        };
        let coefficients = proof.coefficients.iter().zip(&shown.coefficients);
        let other_bytes = Membership {
            masks: with_bytes_of(&proof.masks, &shown.masks),
            selectors: with_bytes_of(&proof.selectors, &shown.selectors),
            cross_terms: with_bytes_of(&proof.cross_terms, &shown.cross_terms),
            squares: with_bytes_of(&proof.squares, &shown.squares),
            coefficients: coefficients
                .map(|(element, shown)| with_bytes_of(element, shown))
                .collect(),
            ..proof.clone()
        };
        let other_bytes_key_commitment = with_bytes_of(&key_commitment, &shown_key_commitment);

        assert_eq!(
            other_bytes.challenge(&ring, &other_bytes_key_commitment),
            shown.challenge(&ring, &shown_key_commitment)
        );

        let encoded = |proof: &Membership| {
            let mut bytes = vec![0; proof.encoded_len()];
            proof.encode(&mut bytes).unwrap();
            bytes
        };
        assert_eq!(encoded(&other_bytes), encoded(&shown));

        let weights = |key_commitment, membership: &Membership| {
            batch_weights(&ring, &[(membership, key_commitment)])
                .next()
                .unwrap()
        };
        assert_eq!(
            weights(other_bytes_key_commitment, &other_bytes),
            weights(shown_key_commitment, &shown)
        );
    }

    /// The tag keeps the hash of the weights apart from the challenge and
    /// from the nonces, which also extend the transcript of the ring. Each
    /// item gives `Yb` and then its values in the order of the encoding.
    #[test]
    fn ring_batch_weights_layout() {
        let keys = keys(6);
        let ring = Ring::new(&keys).unwrap();
        let items = honest_items(&ring, 2);

        let mut xof = statement_xof(&keys, None).chain([0x50]);
        for item in &items {
            xof.update(item.key_commitment.to_bytes().as_ref());
            let mut bytes = vec![0; item.membership.encoded_len()];
            item.membership.encode(&mut bytes).unwrap();
            xof.update(&bytes);
        }
        let mut reader = xof.finalize_xof();
        let expected: Vec<ToyGroup> = (0..6)
            .map(|_| {
                let mut bytes = [0; 8];
                reader.read(&mut bytes[..TestSuite::SECURITY_LEN]);
                ToyGroup::from(u64::from_le_bytes(bytes))
            })
            .collect();
        let proofs = membership_proofs(&items);
        let weights: Vec<_> = batch_weights(&ring, &proofs).take(2).flatten().collect();
        assert_eq!(weights, expected);
    }

    /// The weights must differ between the proofs and between the three
    /// equations of a proof. Else the errors of invalid proofs cancel in the
    /// scalar of `B`, which is the sum of `u * za + v * zp - w * z`: the
    /// same error with the signs `+` and `-` in two proofs, or in two
    /// openings of one proof.
    #[test]
    fn cancelling_errors_fail_the_ring_batch() {
        let ring = ring(6);
        let difference = ToyGroup::from(5);
        let openings: [fn(&mut Membership) -> &mut ToyGroup; 3] = [
            |proof| &mut proof.masks_opening,
            |proof| &mut proof.squares_opening,
            |proof| &mut proof.key_opening,
        ];
        let fails = |items: &[RingBatchItem<'_>], name: &str| {
            assert_eq!(
                verify_batch(items),
                Err(Error::VerificationFailure),
                "{name}"
            );
        };

        for (index, opening) in openings.iter().enumerate() {
            let mut items = honest_items(&ring, 4);
            *opening(&mut items[1].membership) += difference;
            *opening(&mut items[2].membership) -= difference;
            fails(&items, &format!("opening {index} of two proofs"));
        }

        let mut items = honest_items(&ring, 4);
        items[3].membership.masks_opening += difference;
        items[3].membership.squares_opening -= difference;
        fails(&items, "za and zp");

        let mut items = honest_items(&ring, 4);
        items[3].membership.masks_opening += difference;
        items[3].membership.key_opening += difference;
        fails(&items, "za and z");

        let mut items = honest_items(&ring, 4);
        items[3].membership.squares_opening += difference;
        items[3].membership.key_opening += difference;
        fails(&items, "zp and z");
    }

    /// `verify` checks one weighted sum of the three equations, and the
    /// scalar of `B` in it is `u * za + v * zp - w * z`. With equal weights,
    /// the same error in two openings of one proof cancels there.
    #[test]
    fn cancelling_errors_fail_verify() {
        let ring = ring(6);
        let blinding = blinding(77);
        let key_commitment = commitment_of(&ring, 2, &blinding);
        let honest = prove_index(&ring, 2, &blinding);
        assert_eq!(honest.verify(&ring, key_commitment), Ok(()));
        let changes: [Change; 3] = [
            ("za and zp", |proof| {
                proof.masks_opening += ToyGroup::from(5);
                proof.squares_opening -= ToyGroup::from(5);
            }),
            ("za and z", |proof| {
                proof.masks_opening += ToyGroup::from(5);
                proof.key_opening += ToyGroup::from(5);
            }),
            ("zp and z", |proof| {
                proof.squares_opening += ToyGroup::from(5);
                proof.key_opening += ToyGroup::from(5);
            }),
        ];
        for (name, change) in changes {
            let mut proof = honest.clone();
            change(&mut proof);
            assert_eq!(
                proof.verify(&ring, key_commitment),
                Err(Error::VerificationFailure),
                "{name}"
            );
        }
    }

    /// If a prover can change a value of the batch and keep a weight, it can
    /// fit invalid proofs to the weights, so that their errors cancel. Thus
    /// each weight depends on the ring and on each value of each proof. The
    /// challenge is not sufficient: it binds the values only at the
    /// collision level of its length.
    #[test]
    fn ring_batch_weights_depend_on_each_value() {
        let keys = keys(6);
        let ring = Ring::new(&keys).unwrap();
        let items = honest_items(&ring, 2);
        let weights = |ring: &Ring<TestSuite>, items: &[RingBatchItem<'_>]| -> Vec<ToyGroup> {
            let proofs = membership_proofs(items);
            let weights: Vec<_> = batch_weights(ring, &proofs).take(2).flatten().collect();
            assert_eq!(weights.len(), 6);
            weights
        };
        let differ = |name: &str, new: Vec<ToyGroup>| {
            for (index, (old, new)) in weights(&ring, &items).into_iter().zip(new).enumerate() {
                assert_ne!(old, new, "{name}, weight {index}");
            }
        };

        let mut other_key = keys.clone();
        other_key[5] = self::keys(7)[6];
        differ("ring", weights(&Ring::new(&other_key).unwrap(), &items));

        let check = |name: &str, change: &dyn Fn(&mut RingBatchItem<'_>)| {
            for position in 0..items.len() {
                let mut changed = items.clone();
                change(&mut changed[position]);
                differ(
                    &format!("{name} of proof {position}"),
                    weights(&ring, &changed),
                );
            }
        };
        check("Yb", &|item| item.key_commitment += ToyGroup::ONE);
        check("Ca", &|item| item.membership.masks += ToyGroup::ONE);
        check("Cd", &|item| item.membership.selectors += ToyGroup::ONE);
        check("Cp", &|item| item.membership.cross_terms += ToyGroup::ONE);
        check("Cq", &|item| item.membership.squares += ToyGroup::ONE);
        for digit in 0..2 {
            check("X", &|item| {
                item.membership.coefficients[digit] += ToyGroup::ONE
            });
        }
        for response in 0..6 {
            check("f", &|item| {
                item.membership.responses[response] += ToyGroup::ONE
            });
        }
        check("za", &|item| item.membership.masks_opening += ToyGroup::ONE);
        check("zp", &|item| {
            item.membership.squares_opening += ToyGroup::ONE
        });
        check("z", &|item| item.membership.key_opening += ToyGroup::ONE);
    }
}
