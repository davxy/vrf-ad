//! Membership proof of [CSSV22](https://eprint.iacr.org/2022/1205), with the
//! crate `w3f-ring-proof`: a PLONK proof with KZG commitments on the pairing
//! group [`SnarkSuite::Pairing`]. The verifier needs only a commitment to the
//! ring and three points of the setup.
//!
//! The setup must come from a ceremony ([`Setup::from_pcs_params`]). The
//! Zcash ceremony SRS in `data/srs/` holds 1791 Bandersnatch keys. Anybody
//! who knows the trapdoor of the setup can forge proofs.
//!
//! The prover of [`Context::new`] takes the blinding of its columns from the
//! system random source, which the `getrandom` feature enables. With no
//! random source, it panics. The prover of [`Context::new_insecure`] does not
//! blind, and its proofs show the prover.

use alloc::vec::Vec;
use ark_ec::CurveConfig;
use ark_ec::pairing::Pairing;
use ark_ec::twisted_edwards::Affine as TeAffine;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use backend::TwistedEdwards;
use core::fmt;
use digest::{ExtendableOutput, Update, XofReader};
use group::ff::PrimeField;
use rand_core::CryptoRng;
use vrf_ad::ring::{BatchItem, MembershipProof};
use vrf_ad::{Element, Error, PublicKey, Scalar, SecretScalar, Suite};
use w3f_ring_proof::multi_ring_batch_verifier::BatchVerifier;
use w3f_ring_proof::pcs::{PCS, PcsParams as _, kzg::KZG};
use w3f_ring_proof::piop::params::ZK_ROWS;
use w3f_ring_proof::ring_prover::RingProver;
use w3f_ring_proof::ring_verifier::RingVerifier;
use w3f_ring_proof::{ArkTranscript, Domain, FixedColumnsCommitted, RingProof as BareProof};

pub(crate) mod backend {
    use ark_ec::CurveConfig;
    use ark_ec::twisted_edwards::{Affine, TECurveConfig};
    use ark_ff::PrimeField;
    use group::prime::PrimeGroup;
    use w3f_ring_proof::CondSelect;

    /// Group on a twisted Edwards curve of arkworks, the form of the backend.
    pub trait TwistedEdwards: PrimeGroup {
        /// The curve.
        type Curve: TECurveConfig<BaseField: PrimeField + CondSelect> + Clone;

        /// The element as an affine point of the curve.
        fn to_affine(&self) -> Affine<Self::Curve>;

        /// The scalar as an arkworks scalar.
        fn to_ark_scalar(scalar: &Self::Scalar) -> <Self::Curve as CurveConfig>::ScalarField;
    }
}

type Curve<S> = <<S as Suite>::Group as TwistedEdwards>::Curve;
type Affine<S> = TeAffine<Curve<S>>;
type BaseField<S> = <Curve<S> as CurveConfig>::BaseField;
type Kzg<S> = KZG<<S as SnarkSuite>::Pairing>;

/// Suite with the SNARK membership proof: its group is a twisted Edwards
/// curve, with a base field that is the scalar field of [`Self::Pairing`].
pub trait SnarkSuite: Suite<Group: TwistedEdwards> {
    /// Pairing group of the KZG commitments.
    type Pairing: Pairing<ScalarField = BaseField<Self>>;

    /// Start of the accumulator of the circuit: the hash of
    /// `b"ring-accumulator"`. Nobody may know its discrete logarithm to the
    /// generator. A suite can return a literal.
    fn accumulator_base() -> Self::Group {
        Self::hash_to_group(b"ring-accumulator")
    }

    /// Element that fills the ring after its keys: the hash of
    /// `b"ring-padding"`. Nobody may know its discrete logarithm to the
    /// generator, so it can replace a key. A suite can return a literal.
    fn padding() -> Self::Group {
        Self::hash_to_group(b"ring-padding")
    }
}

/// KZG parameters: the powers of tau of a setup.
pub type PcsParams<S> = w3f_ring_proof::pcs::kzg::urs::URS<<S as SnarkSuite>::Pairing>;

/// KZG parameters of the verifier: three points of the setup, for each ring
/// size.
pub type PcsVerifierParams<S> = <PcsParams<S> as w3f_ring_proof::pcs::PcsParams>::RVK;

/// Parameters of the polynomial IOP.
pub type PiopParams<S> = w3f_ring_proof::PiopParams<Affine<S>>;

/// Commitment to the keys of a ring.
pub type RingCommitment<S> = FixedColumnsCommitted<BaseField<S>, <Kzg<S> as PCS<BaseField<S>>>::C>;

/// Prover key of a ring.
pub type ProverKey<S> = w3f_ring_proof::ProverKey<BaseField<S>, Kzg<S>, Affine<S>>;

/// Verifier key of a ring: its commitment and the [`PcsVerifierParams`].
///
/// The uncompressed arkworks decoder of a BLS12-381 point does not check
/// that the point is on the curve. Decode untrusted bytes in the compressed
/// form, or call `Valid::check`. The same holds for [`RingCommitment`] and
/// [`PcsVerifierParams`].
pub type VerifierKey<S> = w3f_ring_proof::VerifierKey<BaseField<S>, Kzg<S>>;

/// Ring VRF proof with the SNARK membership proof.
pub type RingProof<S> = vrf_ad::ring::Proof<S, Proof<S>>;

/// Number of rows of the domain that do not hold keys: the 3 blinding rows,
/// 1 row of the circuit and one row for each bit of a scalar.
pub const fn piop_overhead<S: SnarkSuite>() -> usize {
    4 + Scalar::<S>::NUM_BITS as usize
}

/// Size of the domain of the polynomial IOP for at least `min_ring_size`
/// keys: the next power of two of `max(min_ring_size, 1) +`
/// [`piop_overhead`].
///
/// # Panics
///
/// Panics if the size does not fit in a `usize`.
pub const fn piop_domain_size<S: SnarkSuite>(min_ring_size: usize) -> usize {
    let min_ring_size = if min_ring_size == 0 { 1 } else { min_ring_size };
    let size = match min_ring_size.checked_add(piop_overhead::<S>()) {
        Some(size) => size.checked_next_power_of_two(),
        None => None,
    };
    size.expect("the PIOP domain size fits in a usize")
}

/// Ring capacity of the domain for `min_ring_size` keys. It is at least
/// `min_ring_size`.
pub const fn max_ring_size<S: SnarkSuite>(min_ring_size: usize) -> usize {
    piop_domain_size::<S>(min_ring_size) - piop_overhead::<S>()
}

/// Ring capacity of a PIOP domain, or `None` if the domain holds no key.
pub const fn max_ring_size_from_piop_domain_size<S: SnarkSuite>(
    piop_domain_size: usize,
) -> Option<usize> {
    if piop_domain_size > piop_overhead::<S>() {
        Some(piop_domain_size - piop_overhead::<S>())
    } else {
        None
    }
}

/// Number of G1 powers of the SRS of the prover for `min_ring_size` keys.
pub const fn pcs_domain_size<S: SnarkSuite>(min_ring_size: usize) -> usize {
    pcs_domain_size_from_piop_domain_size(piop_domain_size::<S>(min_ring_size))
}

/// Number of G1 powers of the SRS of the prover for a PIOP domain:
/// `3 * piop_domain_size + 1`.
///
/// # Panics
///
/// Panics if the size does not fit in a `usize`.
pub const fn pcs_domain_size_from_piop_domain_size(piop_domain_size: usize) -> usize {
    let size = match piop_domain_size.checked_mul(3) {
        Some(size) => size.checked_add(1),
        None => None,
    };
    size.expect("the PCS domain size fits in a usize")
}

/// Largest PIOP domain that an SRS of `pcs_domain_size` G1 powers holds, or
/// `None` if the SRS has less than 4 powers.
pub const fn piop_domain_size_from_pcs_domain_size(pcs_domain_size: usize) -> Option<usize> {
    match (pcs_domain_size.saturating_sub(1) / 3).checked_ilog2() {
        Some(log2) => Some(1 << log2),
        None => None,
    }
}

/// Ring capacity of an SRS of `pcs_domain_size` G1 powers, or `None` if the
/// SRS holds no key.
pub const fn max_ring_size_from_pcs_domain_size<S: SnarkSuite>(
    pcs_domain_size: usize,
) -> Option<usize> {
    match piop_domain_size_from_pcs_domain_size(pcs_domain_size) {
        Some(piop_domain_size) => max_ring_size_from_piop_domain_size::<S>(piop_domain_size),
        None => None,
    }
}

/// Setup of a ring capacity: the KZG parameters of the domain, and its
/// [`Context`].
#[derive(Clone)]
pub struct Setup<S: SnarkSuite> {
    pcs_params: PcsParams<S>,
    context: Context<S>,
}

impl<S: SnarkSuite> Setup<S> {
    /// Setup for at least `min_ring_size` keys, from the SRS of a ceremony.
    /// It keeps the G1 powers of the domain and two G2 powers. Returns
    /// [`Error::RingCapacityExceeded`] if the SRS is too short.
    pub fn from_pcs_params(
        min_ring_size: usize,
        mut pcs_params: PcsParams<S>,
    ) -> Result<Self, Error> {
        // The capacity comes from the SRS, so that a large `min_ring_size`
        // does not reach the domain arithmetic, which panics.
        let capacity = max_ring_size_from_pcs_domain_size::<S>(pcs_params.powers_in_g1.len());
        if !capacity.is_some_and(|capacity| capacity >= min_ring_size)
            || pcs_params.powers_in_g2.len() < 2
        {
            return Err(Error::RingCapacityExceeded);
        }
        pcs_params
            .powers_in_g1
            .truncate(pcs_domain_size::<S>(min_ring_size));
        pcs_params.powers_in_g2.truncate(2);
        Ok(Self {
            pcs_params,
            context: Context::new(min_ring_size),
        })
    }

    /// Setup for at least `min_ring_size` keys, from the XOF of the suite on
    /// `SUITE_ID || seed`. Each user of `seed` knows the trapdoor: use it only
    /// in tests.
    pub fn from_seed_insecure(min_ring_size: usize, seed: [u8; 32]) -> Self {
        Self::from_ark_rng(min_ring_size, &mut XofRng(seed_xof::<S>(&seed)))
    }

    /// Setup for at least `min_ring_size` keys, from `rng`. The caller knows
    /// the trapdoor: use it only in tests.
    pub fn from_rand_insecure<R: CryptoRng + ?Sized>(min_ring_size: usize, rng: &mut R) -> Self {
        Self::from_ark_rng(min_ring_size, &mut ArkRng(rng))
    }

    fn from_ark_rng(min_ring_size: usize, rng: &mut impl ark_std::rand::RngCore) -> Self {
        let max_degree = pcs_domain_size::<S>(min_ring_size) - 1;
        let pcs_params = Kzg::<S>::setup(max_degree, rng);
        Self::from_pcs_params(min_ring_size, pcs_params)
            .expect("the SRS has the size of the domain")
    }

    /// Prover key and verifier key of the ring `keys`, in one pass. Returns
    /// [`Error::RingCapacityExceeded`] if the ring has more keys than
    /// [`Context::max_ring_size`].
    ///
    /// Each key must come with a proof of possession of its secret key,
    /// which this function does not check: the soundness argument of the
    /// circuit does not cover keys with no known secret.
    pub fn keys(&self, keys: &[PublicKey<S>]) -> Result<(ProverKey<S>, VerifierKey<S>), Error> {
        let keys = self.context.affine_keys(keys)?;
        Ok(w3f_ring_proof::index(
            &self.pcs_params,
            &self.context.piop_params,
            &keys,
        ))
    }

    /// Prover key of the ring `keys` (see [`Self::keys`]).
    pub fn prover_key(&self, keys: &[PublicKey<S>]) -> Result<ProverKey<S>, Error> {
        Ok(self.keys(keys)?.0)
    }

    /// Verifier key of the ring `keys` (see [`Self::keys`]).
    pub fn verifier_key(&self, keys: &[PublicKey<S>]) -> Result<VerifierKey<S>, Error> {
        Ok(self.keys(keys)?.1)
    }

    /// Verifier key of the ring of `commitment`.
    pub fn verifier_key_from_commitment(&self, commitment: RingCommitment<S>) -> VerifierKey<S> {
        verifier_key_from_commitment::<S>(commitment, self.pcs_verifier_params())
    }

    /// KZG parameters of the verifier.
    pub fn pcs_verifier_params(&self) -> PcsVerifierParams<S> {
        self.pcs_params.raw_vk()
    }

    /// KZG parameters of the domain.
    pub fn pcs_params(&self) -> &PcsParams<S> {
        &self.pcs_params
    }

    /// Context of the domain.
    pub fn context(&self) -> &Context<S> {
        &self.context
    }
}

/// Verifier key of the ring of `commitment`, with no SRS. `pcs_params` must
/// come from the setup of the commitment: the verifier cannot detect other
/// parameters.
pub fn verifier_key_from_commitment<S: SnarkSuite>(
    commitment: RingCommitment<S>,
    pcs_params: PcsVerifierParams<S>,
) -> VerifierKey<S> {
    VerifierKey::<S>::from_commitment_and_kzg_vk(commitment, pcs_params)
}

/// Parameters of the polynomial IOP for a ring capacity, with no SRS.
#[derive(Clone)]
pub struct Context<S: SnarkSuite> {
    piop_params: PiopParams<S>,
}

impl<S: SnarkSuite> Context<S> {
    /// Context for at least `min_ring_size` keys. [`Self::max_ring_size`]
    /// gives the capacity.
    ///
    /// # Panics
    ///
    /// Panics if no domain of the base field holds `min_ring_size` keys.
    pub fn new(min_ring_size: usize) -> Self {
        Self::with_blinding(min_ring_size, true)
    }

    /// Context with provers that do not blind the columns: their proofs
    /// repeat and show the prover. Use it only for test vectors. The
    /// verifiers of [`Self::new`] accept these proofs.
    pub fn new_insecure(min_ring_size: usize) -> Self {
        Self::with_blinding(min_ring_size, false)
    }

    fn with_blinding(min_ring_size: usize, blinding: bool) -> Self {
        let mut domain = Domain::with_zk_rows(piop_domain_size::<S>(min_ring_size), ZK_ROWS);
        if !blinding {
            domain = domain.without_blinding();
        }
        let piop_params = PiopParams::<S>::setup(
            domain,
            S::blinding_base().to_affine(),
            S::accumulator_base().to_affine(),
            S::padding().to_affine(),
        );
        Self { piop_params }
    }

    /// Ring capacity.
    pub fn max_ring_size(&self) -> usize {
        self.piop_params.keyset_part_size
    }

    /// Parameters of the polynomial IOP.
    pub fn piop_params(&self) -> &PiopParams<S> {
        &self.piop_params
    }

    /// Prover of the ring `keys`, with their key from [`Setup::prover_key`].
    /// Returns [`Error::RingCapacityExceeded`] if the ring has more keys
    /// than [`Self::max_ring_size`].
    ///
    /// `keys` must be the ring of `prover_key`: with another ring, a proof
    /// can show the prover. `prover_key` must come from a setup of the domain
    /// of this context, or the backend panics.
    pub fn prover(
        &self,
        prover_key: ProverKey<S>,
        keys: &[PublicKey<S>],
    ) -> Result<Prover<S>, Error> {
        self.clone().into_prover(prover_key, keys)
    }

    /// Verifier of the ring of `verifier_key`.
    pub fn verifier(&self, verifier_key: VerifierKey<S>) -> Verifier<S> {
        self.clone().into_verifier(verifier_key)
    }

    /// Same as [`Self::prover`], with no copy of the context.
    pub fn into_prover(
        self,
        prover_key: ProverKey<S>,
        keys: &[PublicKey<S>],
    ) -> Result<Prover<S>, Error> {
        let keys = self.affine_keys(keys)?;
        // `MembershipProof::prove` gives the index for each proof.
        let prover = RingProver::init(
            prover_key,
            self.piop_params,
            0,
            ArkTranscript::new(S::SUITE_ID),
        );
        Ok(Prover { keys, prover })
    }

    /// Same as [`Self::verifier`], with no copy of the context.
    pub fn into_verifier(self, verifier_key: VerifierKey<S>) -> Verifier<S> {
        let pcs_params = verifier_key.pcs_raw_vk.clone();
        let verifier = RingVerifier::init(
            verifier_key,
            self.piop_params,
            ArkTranscript::new(S::SUITE_ID),
        );
        Verifier {
            verifier,
            pcs_params,
        }
    }

    fn affine_keys(&self, keys: &[PublicKey<S>]) -> Result<Vec<Affine<S>>, Error> {
        if keys.len() > self.max_ring_size() {
            return Err(Error::RingCapacityExceeded);
        }
        Ok(keys
            .iter()
            .map(|key| key.into_element().into_item().to_affine())
            .collect())
    }
}

/// Prover data of a ring: its keys and its prover key.
pub struct Prover<S: SnarkSuite> {
    keys: Vec<Affine<S>>,
    prover: RingProver<BaseField<S>, Kzg<S>, Curve<S>>,
}

/// Verifier data of a ring: its commitment and the KZG parameters.
pub struct Verifier<S: SnarkSuite> {
    verifier: RingVerifier<BaseField<S>, Kzg<S>, Curve<S>>,
    pcs_params: PcsVerifierParams<S>,
}

/// SNARK membership proof. The encoding is the compressed encoding of
/// arkworks.
#[derive(Clone)]
pub struct Proof<S: SnarkSuite>(BareProof<BaseField<S>, Kzg<S>>);

impl<S: SnarkSuite> Proof<S> {
    fn to_vec(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.0
            .serialize_compressed(&mut bytes)
            .expect("a vector takes each length");
        bytes
    }
}

impl<S: SnarkSuite> PartialEq for Proof<S> {
    fn eq(&self, other: &Self) -> bool {
        self.to_vec() == other.to_vec()
    }
}

impl<S: SnarkSuite> Eq for Proof<S> {}

impl<S: SnarkSuite> fmt::Debug for Proof<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Proof").field(&self.to_vec()).finish()
    }
}

impl<S: SnarkSuite> MembershipProof<S> for Proof<S> {
    type Prover = Prover<S>;
    type Verifier = Verifier<S>;

    fn prove(
        prover: &Prover<S>,
        key: &PublicKey<S>,
        blinding: &SecretScalar<S>,
    ) -> Result<Self, Error> {
        let key = key.into_element().into_item().to_affine();
        let index = prover.keys.iter().position(|ring_key| *ring_key == key);
        let index = index.ok_or(Error::InvalidData)?;
        let blinding = S::Group::to_ark_scalar(blinding.expose_secret());
        let (_, proof) = prover.prover.rerandomize_pk(index, blinding);
        Ok(Self(proof))
    }

    fn verify(&self, verifier: &Verifier<S>, key_commitment: Element<S>) -> Result<(), Error> {
        let key_commitment = key_commitment.into_item().to_affine();
        verifier
            .verifier
            .verify(self.0.clone(), key_commitment)
            .then_some(())
            .ok_or(Error::VerificationFailure)
    }

    /// One pairing check for all items. Returns [`Error::InvalidData`] if
    /// the verifiers have different KZG parameters.
    fn verify_batch(items: &[BatchItem<'_, S, Self>]) -> Result<(), Error> {
        let Some(first) = items.first() else {
            return Ok(());
        };
        let pcs_params = &first.verifier().pcs_params;
        if items
            .iter()
            .any(|item| item.verifier().pcs_params != *pcs_params)
        {
            return Err(Error::InvalidData);
        }
        let mut batch = BatchVerifier::new(
            first.verifier().verifier.pcs_vk().clone(),
            ArkTranscript::new(S::SUITE_ID),
        );
        for item in items {
            batch.push(
                &item.verifier().verifier,
                item.membership().0.clone(),
                item.key_commitment().into_item().to_affine(),
            );
        }
        batch
            .verify()
            .then_some(())
            .ok_or(Error::VerificationFailure)
    }

    fn encoded_len(&self) -> usize {
        self.0.compressed_size()
    }

    fn encode(&self, out: &mut [u8]) -> Result<(), Error> {
        if out.len() != self.encoded_len() {
            return Err(Error::InvalidData);
        }
        self.0
            .serialize_compressed(out)
            .map_err(|_| Error::InvalidData)
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let proof = BareProof::deserialize_compressed(bytes).map(Self);
        // arkworks ignores trailing bytes, and some of its decoders accept
        // more than one string for a value.
        proof
            .ok()
            .filter(|proof| proof.to_vec() == bytes)
            .ok_or(Error::InvalidData)
    }
}

/// [`SnarkSuite::padding`] as a key, for example in place of a removed key.
pub fn padding_key<S: SnarkSuite>() -> PublicKey<S> {
    PublicKey::from_element(Element::new(S::padding())).expect("the padding is not the identity")
}

/// XOF of the suite on `SUITE_ID || seed`.
fn seed_xof<S: Suite>(seed: &[u8]) -> <S::Xof as ExtendableOutput>::Reader {
    S::Xof::default()
        .chain(S::SUITE_ID)
        .chain(seed)
        .finalize_xof()
}

/// RNG of arkworks on the output of an XOF.
struct XofRng<R>(R);

impl<R: XofReader> ark_std::rand::RngCore for XofRng<R> {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.0.read(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.0.read(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.read(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), ark_std::rand::Error> {
        self.0.read(dest);
        Ok(())
    }
}

/// RNG of arkworks on a [`CryptoRng`].
struct ArkRng<'a, R: ?Sized>(&'a mut R);

impl<R: CryptoRng + ?Sized> ark_std::rand::RngCore for ArkRng<'_, R> {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), ark_std::rand::Error> {
        self.0.fill_bytes(dest);
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::vec;
    use ark_ff::{AdditiveGroup, Field};
    use core::convert::Infallible;
    use rand_core::{TryCryptoRng, TryRng};
    use vrf_ad::{Input, IoPair, SecretKey, pedersen};

    /// Run the generic tests of the SNARK for a suite.
    macro_rules! snark_tests {
        ($suite:ty) => {
            $crate::snark::tests::snark_tests!(
                $suite:
                proofs_verify_and_bind_the_statement,
                context_blinds_and_insecure_context_repeats,
                batch_verifies_proofs_of_many_rings,
                batch_rejects_other_kzg_parameters,
                verifier_key_from_commitment_verifies,
                rand_setup_reads_the_rng,
                ring_capacity_exceeded,
                decode_rejects_aliases,
                accumulator_base_and_padding_are_the_hashes,
                no_element_gives_an_exceptional_sum,
                domain_sizes_agree,
            );
        };
        ($suite:ty: $($name:ident),* $(,)?) => {$(
            #[test]
            fn $name() {
                $crate::snark::tests::$name::<$suite>();
            }
        )*};
    }
    pub(crate) use snark_tests;

    const RING_SIZE: usize = 8;
    const AD: &[u8] = b"additional data";

    struct Ring<S: SnarkSuite> {
        secrets: Vec<SecretKey<S>>,
        keys: Vec<PublicKey<S>>,
        prover: Prover<S>,
        verifier: Verifier<S>,
    }

    impl<S: SnarkSuite> Ring<S> {
        /// Ring of `RING_SIZE` keys from the seeds `first..`.
        fn new(setup: &Setup<S>, first: u8) -> Self {
            let secrets: Vec<_> = (first..first + RING_SIZE as u8)
                .map(|seed| SecretKey::from_seed([seed; 32]))
                .collect();
            let keys: Vec<_> = secrets.iter().map(SecretKey::public_key).collect();
            let (prover_key, verifier_key) = setup.keys(&keys).unwrap();
            Self {
                prover: setup.context().prover(prover_key, &keys).unwrap(),
                verifier: setup.context().verifier(verifier_key),
                secrets,
                keys,
            }
        }

        fn prove(&self, index: usize, data: &[u8]) -> (IoPair<S>, RingProof<S>) {
            let secret = &self.secrets[index];
            let ios = secret.io_pair(Input::new(data).unwrap());
            (
                ios,
                RingProof::prove(ios, AD, secret, &self.prover).unwrap(),
            )
        }
    }

    const SETUP_SEED: [u8; 32] = [7; 32];

    fn setup<S: SnarkSuite>() -> Setup<S> {
        Setup::from_seed_insecure(RING_SIZE, SETUP_SEED)
    }

    /// RNG of `rand_core` on the output of an XOF.
    struct TestRng<R>(R);

    impl<R: XofReader> TryRng for TestRng<R> {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            let mut bytes = [0; 4];
            self.0.read(&mut bytes);
            Ok(u32::from_le_bytes(bytes))
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            let mut bytes = [0; 8];
            self.0.read(&mut bytes);
            Ok(u64::from_le_bytes(bytes))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            self.0.read(dst);
            Ok(())
        }
    }

    impl<R: XofReader> TryCryptoRng for TestRng<R> {}

    fn ark_bytes(value: &impl CanonicalSerialize) -> Vec<u8> {
        let mut bytes = Vec::new();
        value.serialize_compressed(&mut bytes).unwrap();
        bytes
    }

    /// The Pedersen VRF proof binds the pairs and the additional data, and
    /// the membership proof binds the ring. A key out of the ring has no
    /// proof. A suite element and a scalar have 32 bytes: the Pedersen VRF
    /// proof has 5 of them, and the BLS12-381 SNARK has 592 bytes.
    pub(crate) fn proofs_verify_and_bind_the_statement<S: SnarkSuite>() {
        let setup = setup::<S>();
        let ring = Ring::new(&setup, 1);
        let other_ring = Ring::new(&setup, 2);
        let (ios, proof) = ring.prove(3, b"input");
        assert_eq!(proof.verify(ios, AD, &ring.verifier), Ok(()));
        assert_eq!(
            proof.verify(ios, b"other data", &ring.verifier),
            Err(Error::VerificationFailure)
        );
        assert_eq!(
            proof.verify(ios, AD, &other_ring.verifier),
            Err(Error::VerificationFailure)
        );

        let mut bytes = vec![0; 5 * 32 + 592];
        proof.encode(&mut bytes).unwrap();
        assert_eq!(RingProof::decode(&bytes).as_ref(), Ok(&proof));

        let outsider = SecretKey::<S>::from_seed([0; 32]);
        assert_eq!(
            RingProof::prove(ios, AD, &outsider, &ring.prover).err(),
            Some(Error::InvalidData)
        );
    }

    /// A proof that repeats for the same statement shows its prover: each
    /// position gives one proof. So the provers of `Context::new` must
    /// blind. The verifiers of each context accept the proofs of the other.
    pub(crate) fn context_blinds_and_insecure_context_repeats<S: SnarkSuite>() {
        let setup = setup::<S>();
        let ring = Ring::new(&setup, 1);
        let insecure = Context::<S>::new_insecure(RING_SIZE);
        let (prover_key, verifier_key) = setup.keys(&ring.keys).unwrap();
        let insecure_prover = insecure.prover(prover_key, &ring.keys).unwrap();
        let insecure_verifier = insecure.verifier(verifier_key);

        let secret = &ring.secrets[5];
        let ios = secret.io_pair(Input::new(b"input").unwrap());
        let prove = |prover| RingProof::prove(ios, AD, secret, prover).unwrap();
        let blinded = [prove(&ring.prover), prove(&ring.prover)];
        let repeated = [prove(&insecure_prover), prove(&insecure_prover)];
        assert_ne!(blinded[0], blinded[1]);
        assert_eq!(repeated[0], repeated[1]);
        assert_eq!(blinded[0].verify(ios, AD, &insecure_verifier), Ok(()));
        assert_eq!(repeated[0].verify(ios, AD, &ring.verifier), Ok(()));
    }

    /// Users verify the proofs of many rings with one setup in one batch.
    /// Each item must use the verifier of its own ring.
    pub(crate) fn batch_verifies_proofs_of_many_rings<S: SnarkSuite>() {
        let setup = setup::<S>();
        let rings = [Ring::new(&setup, 1), Ring::new(&setup, 20)];
        let proofs: Vec<_> = [(0, 0), (1, 7), (0, 3), (1, 2)]
            .into_iter()
            .map(|(ring, index)| rings[ring].prove(index, &[index as u8]))
            .collect();
        let items = |verifiers: [usize; 4]| {
            proofs
                .iter()
                .zip(verifiers)
                .map(|((ios, proof), ring)| BatchItem::new(*ios, AD, proof, &rings[ring].verifier))
                .collect::<Vec<_>>()
        };
        assert_eq!(vrf_ad::ring::verify_batch::<S, Proof<S>>(&[]), Ok(()));
        assert_eq!(vrf_ad::ring::verify_batch(&items([0, 1, 0, 1])), Ok(()));
        assert_eq!(
            vrf_ad::ring::verify_batch(&items([0, 1, 0, 0])),
            Err(Error::VerificationFailure)
        );

        // The membership proof of another key commitment, with a valid
        // Pedersen VRF proof.
        let encode = |proof: &RingProof<S>| {
            let mut bytes = vec![0; proof.encoded_len()];
            proof.encode(&mut bytes).unwrap();
            bytes
        };
        let pedersen_len = pedersen::Proof::<S>::encoded_len();
        let mut bytes = encode(&proofs[0].1);
        bytes.truncate(pedersen_len);
        bytes.extend_from_slice(&encode(&proofs[2].1)[pedersen_len..]);
        let mut swapped = items([0, 1, 0, 1]);
        swapped[0] = BatchItem::new(
            proofs[0].0,
            AD,
            &RingProof::decode(&bytes).unwrap(),
            &rings[0].verifier,
        );
        assert_eq!(
            Proof::verify_batch(&swapped),
            Err(Error::VerificationFailure)
        );
        assert_eq!(
            vrf_ad::ring::verify_batch(&swapped),
            Err(Error::VerificationFailure)
        );
    }

    /// The backend checks all items with the KZG parameters of the first.
    /// A verifier of another setup must give an error, not a false result.
    pub(crate) fn batch_rejects_other_kzg_parameters<S: SnarkSuite>() {
        let setup = setup::<S>();
        let other_setup = Setup::<S>::from_seed_insecure(RING_SIZE, [8; 32]);
        let ring = Ring::new(&setup, 1);
        let other_verifier = other_setup
            .context()
            .verifier(other_setup.verifier_key(&ring.keys).unwrap());
        let (ios, proof) = ring.prove(0, b"input");
        let items = [
            BatchItem::new(ios, AD, &proof, &ring.verifier),
            BatchItem::new(ios, AD, &proof, &other_verifier),
        ];
        assert_eq!(Proof::verify_batch(&items), Err(Error::InvalidData));
        assert_eq!(Proof::verify_batch(&items[..1]), Ok(()));
    }

    /// A verifier can keep only the commitment of a ring and the three KZG
    /// points of the verifier, for example from their encodings.
    pub(crate) fn verifier_key_from_commitment_verifies<S: SnarkSuite>() {
        let setup = setup::<S>();
        let ring = Ring::new(&setup, 1);
        let (ios, proof) = ring.prove(6, b"input");
        let verifier_key = setup.verifier_key(&ring.keys).unwrap();

        let bytes = ark_bytes(&setup.pcs_verifier_params());
        let pcs_params = PcsVerifierParams::<S>::deserialize_compressed(&bytes[..]).unwrap();
        let from_commitment =
            verifier_key_from_commitment::<S>(verifier_key.commitment(), pcs_params);
        assert_eq!(ark_bytes(&from_commitment), ark_bytes(&verifier_key));
        assert_eq!(
            ark_bytes(&setup.verifier_key_from_commitment(verifier_key.commitment())),
            ark_bytes(&verifier_key)
        );
        let verifier = Context::<S>::new(RING_SIZE).verifier(from_commitment);
        assert_eq!(proof.verify(ios, AD, &verifier), Ok(()));
    }

    /// The setup of a seed reads the XOF stream of the seed. An RNG that
    /// gives the same stream must give the same setup, so the adaptor must
    /// give each word of the RNG to arkworks with no change.
    pub(crate) fn rand_setup_reads_the_rng<S: SnarkSuite>() {
        let mut rng = TestRng(seed_xof::<S>(&SETUP_SEED));
        let setup_of_rng = Setup::<S>::from_rand_insecure(RING_SIZE, &mut rng);
        assert_eq!(
            ark_bytes(setup_of_rng.pcs_params()),
            ark_bytes(setup::<S>().pcs_params())
        );
    }

    /// A ring that is too large is not invalid data: the caller needs a
    /// larger setup. The domain arithmetic must not wrap to a small domain
    /// with a false capacity.
    pub(crate) fn ring_capacity_exceeded<S: SnarkSuite>() {
        let setup = setup::<S>();
        let capacity = setup.context().max_ring_size();
        let keys = vec![padding_key::<S>(); capacity + 1];
        assert_eq!(setup.keys(&keys).err(), Some(Error::RingCapacityExceeded));
        assert_eq!(
            setup.prover_key(&keys).err(),
            Some(Error::RingCapacityExceeded)
        );
        assert_eq!(
            setup.verifier_key(&keys).err(),
            Some(Error::RingCapacityExceeded)
        );
        let prover_key = setup.prover_key(&keys[1..]).unwrap();
        assert_eq!(
            setup.context().prover(prover_key, &keys).err(),
            Some(Error::RingCapacityExceeded)
        );

        for min_ring_size in [capacity + 1, usize::MAX / 3 + 1, usize::MAX] {
            assert_eq!(
                Setup::<S>::from_pcs_params(min_ring_size, setup.pcs_params().clone()).err(),
                Some(Error::RingCapacityExceeded)
            );
        }
        let mut short = setup.pcs_params().clone();
        short.powers_in_g2.truncate(1);
        assert_eq!(
            Setup::<S>::from_pcs_params(RING_SIZE, short).err(),
            Some(Error::RingCapacityExceeded)
        );
    }

    /// arkworks ignores trailing bytes, so it reads one proof from more than
    /// one string. The decoder must accept one string for each proof.
    pub(crate) fn decode_rejects_aliases<S: SnarkSuite>() {
        let setup = setup::<S>();
        let ring = Ring::new(&setup, 1);
        let blinding = SecretScalar::new(Scalar::<S>::from(5));
        let proof = Proof::prove(&ring.prover, &ring.keys[0], &blinding).unwrap();
        let bytes = proof.to_vec();
        assert_eq!(Proof::<S>::decode(&bytes).as_ref(), Ok(&proof));

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(BareProof::<BaseField<S>, Kzg<S>>::deserialize_compressed(&trailing[..]).is_ok());
        assert_eq!(Proof::<S>::decode(&trailing), Err(Error::InvalidData));
        assert_eq!(
            Proof::<S>::decode(&bytes[..bytes.len() - 1]),
            Err(Error::InvalidData)
        );
    }

    /// A suite can return literals, and the literals must be the hashes.
    /// The padding stands for a key in a ring.
    pub(crate) fn accumulator_base_and_padding_are_the_hashes<S: SnarkSuite>() {
        assert_eq!(S::accumulator_base(), S::hash_to_group(b"ring-accumulator"));
        assert_eq!(S::padding(), S::hash_to_group(b"ring-padding"));
        assert_eq!(padding_key::<S>().into_element().into_item(), S::padding());
    }

    /// The backend adds the key commitment to the accumulator base, and
    /// panics if the sum has no affine form: if `d * x1 * x2 * y1 * y2 = ±1`.
    /// Each point that meets this with the accumulator base must be out of
    /// the group, so that no key commitment gives a panic. For `x2 * y2 = c`,
    /// the curve equation is `a * X^2 - (1 + d * c^2) * X + c^2 = 0` with
    /// `X = x2^2`.
    pub(crate) fn no_element_gives_an_exceptional_sum<S: SnarkSuite>() {
        use ark_ec::twisted_edwards::TECurveConfig;
        let a = <Curve<S> as TECurveConfig>::COEFF_A;
        let d = <Curve<S> as TECurveConfig>::COEFF_D;
        let base = S::accumulator_base().to_affine();
        let base_product = d * base.x * base.y;
        let mut exceptions = 0;
        for c in [
            base_product.inverse().unwrap(),
            -base_product.inverse().unwrap(),
        ] {
            let linear = BaseField::<S>::ONE + d * c.square();
            let discriminant = linear.square() - (a * c.square()).double().double();
            let Some(root) = discriminant.sqrt() else {
                continue;
            };
            for x_square in [linear + root, linear - root] {
                let x_square = x_square * a.double().inverse().unwrap();
                let Some(x) = x_square.sqrt() else { continue };
                for x in [x, -x] {
                    let point = Affine::<S>::new_unchecked(x, c * x.inverse().unwrap());
                    assert!(point.is_on_curve());
                    assert!(!point.is_in_correct_subgroup_assuming_on_curve());
                    exceptions += 1;
                }
            }
        }
        assert!(exceptions > 0, "the test finds no exceptional point");
    }

    /// The setup, the context and the encoded setup of 2c derive the
    /// domain from different sizes. All must give the same domain.
    pub(crate) fn domain_sizes_agree<S: SnarkSuite>() {
        let overhead = piop_overhead::<S>();
        for ring_size in [1, 10, 200, 300, 500, 1000, 2000, 10000] {
            let piop = piop_domain_size::<S>(ring_size);
            let pcs = pcs_domain_size::<S>(ring_size);
            let capacity = max_ring_size_from_piop_domain_size::<S>(piop).unwrap();
            assert!(piop.is_power_of_two());
            assert!(piop >= ring_size + overhead && piop / 2 < ring_size + overhead);
            assert_eq!(pcs, 3 * piop + 1);
            assert!(capacity >= ring_size);
            assert_eq!(piop_domain_size::<S>(capacity), piop);
            assert!(piop_domain_size::<S>(capacity + 1) > piop);
            assert_eq!(max_ring_size::<S>(ring_size), capacity);
            assert_eq!(piop_domain_size_from_pcs_domain_size(pcs), Some(piop));
            assert_eq!(pcs_domain_size_from_piop_domain_size(piop), pcs);
            assert_eq!(max_ring_size_from_pcs_domain_size::<S>(pcs), Some(capacity));
        }
        for pcs in [1 << 11, 1 << 12, 1 << 14, 1 << 16] {
            let piop = piop_domain_size_from_pcs_domain_size(pcs).unwrap();
            let capacity = max_ring_size_from_pcs_domain_size::<S>(pcs).unwrap();
            assert!(3 * piop < pcs && 3 * (2 * piop) + 1 > pcs);
            assert_eq!(piop_domain_size::<S>(capacity), piop);
        }

        assert_eq!(max_ring_size_from_piop_domain_size::<S>(overhead), None);
        assert_eq!(
            max_ring_size_from_piop_domain_size::<S>(overhead + 1),
            Some(1)
        );
        for pcs in 0..4 {
            assert_eq!(piop_domain_size_from_pcs_domain_size(pcs), None);
        }
        assert_eq!(piop_domain_size_from_pcs_domain_size(4), Some(1));
        let smallest = pcs_domain_size::<S>(0);
        assert_eq!(max_ring_size_from_pcs_domain_size::<S>(smallest - 1), None);
        assert_eq!(
            max_ring_size_from_pcs_domain_size::<S>(smallest),
            Some(max_ring_size::<S>(0))
        );
        assert_eq!(piop_domain_size::<S>(0), piop_domain_size::<S>(1));
        assert_eq!(
            setup::<S>().context().max_ring_size(),
            max_ring_size::<S>(RING_SIZE)
        );
    }

    /// The domain arithmetic must not wrap to a small domain with a false
    /// capacity.
    pub(crate) fn huge_ring_size_panics<S: SnarkSuite>() {
        Context::<S>::new(usize::MAX);
    }
}
