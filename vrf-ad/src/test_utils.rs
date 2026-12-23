//! Generic tests for the suite crates. Not a public API: it can change in
//! any release.

use crate::common::{MAX_INTEGER_LEN, scalar_to_le_bytes};
use crate::{PublicKey, Scalar, Suite};
use core::fmt::Debug;
use core::marker::PhantomData;
use digest::{ExtendableOutput, Update};
use group::ff::{Field, PrimeField};
use group::{Group, GroupEncoding};
use zeroize::Zeroize;

#[cfg(feature = "oom")]
pub use ring::{decode_hex, parse_vectors, proof_round_trip, vectors_agree};

/// Run the generic tests of the `Suite` trait for a suite.
#[doc(hidden)]
#[macro_export]
macro_rules! suite_tests {
    ($suite:ty) => {
        $crate::suite_tests!(
            $suite:
            suite_value_has_value_traits,
            scalar_is_erasable,
            xof_is_a_function_and_forks,
            scalar_bytes_follow_is_odd,
            generator_bytes_encode_the_generator,
            blinding_base_is_the_hash,
            padding_is_the_hash,
        );
    };
    ($suite:ty: $($name:ident),* $(,)?) => {$(
        #[test]
        fn $name() {
            $crate::test_utils::$name::<$suite>();
        }
    )*};
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SuiteValue<S: Suite>(S::Group, PhantomData<S>);

fn assert_value_traits<T: Copy + Eq + Debug + Send + Sync + 'static>() {}

/// A derive on a type that is generic over `S` puts its bound on `S`, and
/// `PhantomData<S>` has the auto traits of `S`. The supertraits of `Suite`
/// supply these bounds.
pub fn suite_value_has_value_traits<S: Suite>() {
    assert_value_traits::<SuiteValue<S>>();
}

/// The schemes erase the secret scalar and each nonce, so generic code
/// needs `Zeroize` on the scalar.
pub fn scalar_is_erasable<S: Suite>() {
    let mut scalar = Scalar::<S>::ONE;
    scalar.zeroize();
    assert_eq!(scalar, Scalar::<S>::ZERO);
}

/// The verifier derives the challenge again from a new state, so the
/// output must depend only on the input. The nonce and the challenge come
/// from copies of one state, and a copy that loses the input does not
/// bind the statement.
pub fn xof_is_a_function_and_forks<S: Suite>() {
    let output = |xof: S::Xof| {
        let mut output = [0; 32];
        xof.finalize_xof_into(&mut output);
        output
    };
    let absorb = |inputs: &[&[u8]]| {
        let mut xof = S::Xof::default();
        inputs.iter().for_each(|input| xof.update(input));
        xof
    };
    let statement = absorb(&[b"statement"]);
    assert_eq!(output(statement.clone()), output(absorb(&[b"statement"])));

    let mut fork = statement.clone();
    fork.update(b"tag");
    assert_eq!(output(fork), output(absorb(&[b"statement", b"tag"])));
    assert_ne!(output(absorb(&[b"statement", b"tag"])), output(statement));
}

/// Straus reads the bits of the scalars from `scalar_to_le_bytes`, which
/// trusts the byte order that `to_repr` gives for `ONE`. `is_odd` and
/// `TWO_INV` give the bits of the integer with no assumption on `to_repr`.
pub fn scalar_bytes_follow_is_odd<S: Suite>() {
    let large = -Scalar::<S>::from(0x5eed).invert().unwrap();
    for scalar in [
        Scalar::<S>::ZERO,
        Scalar::<S>::ONE,
        -Scalar::<S>::ONE,
        large,
    ] {
        let mut rest = scalar;
        let mut expected = [0; MAX_INTEGER_LEN];
        for bit in 0..Scalar::<S>::NUM_BITS as usize {
            let odd = rest.is_odd().unwrap_u8();
            expected[bit / 8] |= odd << (bit % 8);
            rest = (rest - Scalar::<S>::from(u64::from(odd))) * Scalar::<S>::TWO_INV;
        }
        assert_eq!(scalar_to_le_bytes(&scalar), expected);
    }
}

/// The transcript of a proof absorbs `generator_bytes`, and another
/// implementation of the suite encodes the generator. A suite that
/// returns a literal must return this encoding.
pub fn generator_bytes_encode_the_generator<S: Suite>() {
    assert_eq!(
        S::generator_bytes().as_ref(),
        S::Group::generator().to_bytes().as_ref()
    );
}

/// Nobody knows the discrete log of a hash to the generator, and another
/// implementation of the suite computes the same base. A suite that
/// returns a literal must return this element.
pub fn blinding_base_is_the_hash<S: Suite>() {
    assert_eq!(S::blinding_base(), S::hash_to_group(b"pedersen-blinding"));
}

/// The padding stands for a key in a ring, so nobody may know its discrete
/// log, and another implementation must fill the ring with the same element.
/// A suite that returns a literal must return this element.
pub fn padding_is_the_hash<S: Suite>() {
    assert_eq!(S::padding(), S::hash_to_group(b"ring-padding"));
    assert_eq!(
        PublicKey::<S>::padding().into_element().into_item(),
        S::padding()
    );
}

#[cfg(feature = "oom")]
mod ring {
    use crate::oom;
    use crate::pedersen::element_len;
    use crate::ring::{BatchItem, Proof, verify_batch};
    use crate::{Error, Input, PublicKey, SecretKey, Suite, pedersen, thin, tiny};
    use alloc::collections::BTreeMap;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::mem;
    use group::GroupEncoding;
    use group::ff::PrimeField;

    type RingProof<S> = Proof<S, oom::Proof<S>>;

    const AD: &[u8] = b"additional data";

    /// The toy group is its own scalar field, and its hash to the group is
    /// not the hash of a suite. A suite calls this test, so that the Ring VRF
    /// proof and its batch run on its group, and the proof has the length
    /// that its users expect. A ring of 5 keys has 2 digits: the Pedersen VRF
    /// proof has 3 elements and 2 scalars, and the membership proof has 6
    /// elements and 9 scalars.
    pub fn proof_round_trip<S: Suite>(encoded_len: usize) {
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

    /// Each value and each proof of the suite must have the bytes of `json`, a
    /// file that `scripts/vectors/` writes. The scripts are another
    /// implementation, so an agreement shows more than bytes that do not
    /// change.
    pub fn vectors_agree<S: Suite>(json: &str) {
        let vectors = parse_vectors(json);
        assert_eq!(vectors.len(), 4);
        vectors.iter().for_each(vector_agrees::<S>);
    }

    fn vector_agrees<S: Suite>(vector: &BTreeMap<&str, &str>) {
        let bytes = |key: &str| decode_hex(vector[key]);
        let check = |key: &str, actual: &[u8]| {
            assert_eq!(actual, bytes(key), "{}: {key}", vector["comment"]);
        };

        let secret = SecretKey::<S>::from_seed(bytes("seed").try_into().unwrap());
        let public = secret.public_key();
        check("sk", secret.scalar().expose_secret().to_repr().as_ref());
        check("pk", public.to_bytes().as_ref());

        // `alpha` is empty for no input and for one empty input.
        let input_count = bytes("h").len() / element_len::<S>();
        let inputs = vector["alpha"].split(',').take(input_count);
        let ios: Vec<_> = inputs
            .map(|data| secret.io_pair(Input::new(&decode_hex(data)).unwrap()))
            .collect();
        let hashed_inputs = ios.iter().map(|io| io.input.into_element().to_bytes());
        check("h", &concat(hashed_inputs));
        check("gamma", &concat(ios.iter().map(|io| io.output.to_bytes())));
        check("beta", &concat(ios.iter().map(|io| io.output.hash::<32>())));

        let ad = bytes("ad");
        let mut encoding = vec![0; tiny::Proof::<S>::encoded_len()];
        let proof = tiny::Proof::prove(&ios, &ad, &secret);
        proof.encode(&mut encoding).unwrap();
        check("tiny_proof", &encoding);
        let proof = tiny::Proof::<S>::decode(&encoding).unwrap();
        assert_eq!(proof.verify(&ios, &ad, &public), Ok(()));

        let mut encoding = vec![0; thin::Proof::<S>::encoded_len()];
        let proof = thin::Proof::prove(&ios, &ad, &secret);
        proof.encode(&mut encoding).unwrap();
        check("thin_proof", &encoding);
        let proof = thin::Proof::<S>::decode(&encoding).unwrap();
        assert_eq!(proof.verify(&ios, &ad, &public), Ok(()));

        let (_, blinding) = pedersen::Proof::prove(&ios, &ad, &secret);
        check("blinding", blinding.expose_secret().to_repr().as_ref());

        let ring_bytes = bytes("ring_pks");
        let keys: Vec<_> = ring_bytes
            .chunks(element_len::<S>())
            .map(|key| {
                let mut repr = <S::Group as GroupEncoding>::Repr::default();
                repr.as_mut().copy_from_slice(key);
                PublicKey::from_bytes(&repr).unwrap()
            })
            .collect();
        let ring = oom::Ring::new(&keys).unwrap();
        let proof = RingProof::prove(&ios, &ad, &secret, &ring).unwrap();
        let mut encoding = vec![0; proof.encoded_len()];
        proof.encode(&mut encoding).unwrap();
        let (pedersen, membership) = encoding.split_at(pedersen::Proof::<S>::encoded_len());
        check("pedersen_proof", pedersen);
        check("oom_proof", membership);
        let proof = RingProof::<S>::decode(&encoding).unwrap();
        assert_eq!(proof.verify(&ios, &ad, &ring), Ok(()));
    }

    /// The objects of a vector file: one key and one string value on each
    /// line.
    pub fn parse_vectors(json: &str) -> Vec<BTreeMap<&str, &str>> {
        let mut vectors = Vec::new();
        let mut vector = BTreeMap::new();
        for line in json.lines().map(str::trim) {
            if let Some((key, value)) = line.split_once("\": \"") {
                let value = value.trim_end_matches(',').trim_end_matches('"');
                vector.insert(key.trim_start_matches('"'), value);
            } else if line.starts_with('}') {
                vectors.push(mem::take(&mut vector));
            }
        }
        vectors
    }

    /// The bytes of a hex string of a vector file.
    pub fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|start| u8::from_str_radix(&text[start..start + 2], 16).unwrap())
            .collect()
    }

    fn concat(parts: impl Iterator<Item: AsRef<[u8]>>) -> Vec<u8> {
        parts.flat_map(|part| part.as_ref().to_vec()).collect()
    }
}
