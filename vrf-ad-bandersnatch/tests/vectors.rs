//! Fixed vectors of the suites, from the second implementation in
//! `scripts/vectors/bandersnatch.py`.

use vrf_ad::test_utils::vectors_agree;
use vrf_ad_bandersnatch::{v1, v2};

const V1: &str = include_str!("../data/vectors/bandersnatch_sha-512_ell2.json");
const V2: &str = include_str!("../data/vectors/bandersnatch_v2_sha-512_ell2.json");

/// Other bytes for the same suite identifier break the stored keys, outputs
/// and proofs of its users.
#[test]
fn bandersnatch_v1() {
    vectors_agree::<v1::BandersnatchSha512Ell2>(V1);
}

/// The same as [`bandersnatch_v1`], for the other hash-to-group.
#[test]
fn bandersnatch_v2() {
    vectors_agree::<v2::BandersnatchSha512Ell2>(V2);
}

#[cfg(feature = "snark")]
mod snark {
    use super::*;
    use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
    use group::ff::PrimeField;
    use std::collections::BTreeMap;
    use std::thread;
    use vrf_ad::ring::MembershipProof;
    use vrf_ad::test_utils::{decode_hex, parse_vectors};
    use vrf_ad::{Element, PublicKey, Scalar, SecretScalar};
    use vrf_ad_bandersnatch::BandersnatchPoint;
    use vrf_ad_bandersnatch::snark::{Context, PcsParams, Proof, Setup, SnarkSuite};

    const ZCASH_SRS: &[u8] =
        include_bytes!("../data/srs/bls12-381-srs-2-11-uncompressed-zcash.bin");

    /// The circuit, the transcript and the encodings come from the backend
    /// crate. An update that changes them breaks the stored ring commitments
    /// and proofs, and a round trip does not show it.
    fn snark_vectors_agree<S: SnarkSuite<Group = BandersnatchPoint>>(json: &str) {
        let pcs_params = PcsParams::<S>::deserialize_uncompressed_unchecked(ZCASH_SRS).unwrap();
        let vectors = parse_vectors(json);
        assert_eq!(vectors.len(), 4);
        thread::scope(|scope| {
            for vector in &vectors {
                let pcs_params = pcs_params.clone();
                scope.spawn(|| snark_vector_agrees::<S>(vector, pcs_params));
            }
        });
    }

    fn snark_vector_agrees<S: SnarkSuite<Group = BandersnatchPoint>>(
        vector: &BTreeMap<&str, &str>,
        pcs_params: PcsParams<S>,
    ) {
        let comment = vector["comment"];
        let bytes = |key: &str| decode_hex(vector[key]);
        let encoding = |bytes: &[u8]| <[u8; 32]>::try_from(bytes).unwrap();
        let public_key = |bytes: &[u8]| PublicKey::<S>::from_bytes(&encoding(bytes)).unwrap();

        let keys: Vec<_> = bytes("ring_pks").chunks(32).map(public_key).collect();
        let setup = Setup::<S>::from_pcs_params(keys.len(), pcs_params).unwrap();
        let (prover_key, verifier_key) = setup.keys(&keys).unwrap();
        let commitment = verifier_key.commitment();
        let mut commitment_bytes = Vec::new();
        commitment
            .serialize_compressed(&mut commitment_bytes)
            .unwrap();
        assert_eq!(commitment_bytes, bytes("ring_pks_com"), "{comment}");

        let context = Context::<S>::new_insecure(keys.len());
        let prover = context.prover(prover_key, &keys).unwrap();
        let blinding = Scalar::<S>::from_repr(encoding(&bytes("blinding"))).unwrap();
        let blinding = SecretScalar::new(blinding);
        let proof = Proof::<S>::prove(&prover, &public_key(&bytes("pk")), &blinding).unwrap();
        let mut proof_bytes = vec![0; proof.encoded_len()];
        proof.encode(&mut proof_bytes).unwrap();
        assert_eq!(proof_bytes, bytes("snark_proof"), "{comment}");

        let key_commitment = encoding(&bytes("pedersen_proof")[..32]);
        let key_commitment = Element::<S>::from_bytes(&key_commitment).unwrap();
        let verifier = setup.context().verifier(verifier_key);
        let proof = Proof::<S>::decode(&proof_bytes).unwrap();
        assert_eq!(proof.verify(&verifier, key_commitment), Ok(()), "{comment}");
    }

    #[test]
    fn bandersnatch_v1() {
        snark_vectors_agree::<v1::BandersnatchSha512Ell2>(V1);
    }

    #[test]
    fn bandersnatch_v2() {
        snark_vectors_agree::<v2::BandersnatchSha512Ell2>(V2);
    }
}
