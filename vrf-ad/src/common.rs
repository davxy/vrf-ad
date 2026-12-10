//! Hash functions of the schemes.

use crate::{Element, IoPair, PublicKey, Scalar, SecretScalar, Suite};
use core::iter;
use digest::{ExtendableOutput, Update, XofReader};
use group::Group;
use group::ff::{Field, PrimeField};
use zeroize::Zeroize;

/// Domain separation tags. Each hash absorbs its tag as one byte, after
/// `SUITE_ID` or after the input that it extends. The values are in blocks
/// of sixteen by purpose.
#[repr(u8)]
pub(crate) enum Tag {
    /// Statement of a Tiny VRF proof, after `SUITE_ID` ([`statement`]).
    TinyVrf = 0x00,
    /// Statement of a Thin VRF proof, after `SUITE_ID` ([`statement`]).
    ThinVrf = 0x01,
    /// Statement of a Pedersen VRF proof, after `SUITE_ID` ([`statement`]).
    PedersenVrf = 0x02,
    /// Statement of a ring membership proof, after `SUITE_ID`
    /// ([`Ring`](crate::oom::Ring)).
    #[cfg(feature = "alloc")]
    RingProof = 0x03,
    /// Expansion of the secret scalar into 64 bytes, after the input of [`nonce`].
    NonceExpand = 0x10,
    /// Nonce from the expanded secret, after the input of [`nonce`]: a statement,
    /// or the seed of a key.
    Nonce = 0x11,
    /// Blinding factor of a Pedersen VRF proof, after the statement. The
    /// result is the input of [`nonce`].
    PedersenBlinding = 0x12,
    /// Nonces of a ring membership proof, after the statement and before
    /// the index and a counter. The result is the input of [`nonce`].
    #[cfg(feature = "alloc")]
    RingNonce = 0x14,
    /// Hash of a VRF output, after `SUITE_ID` ([`Output::hash`](crate::Output::hash)).
    OutputHash = 0x20,
    /// Weights of the pairs, after the statement ([`weights`]).
    Delinearize = 0x30,
    /// Challenge, after the statement and before the commitment ([`challenge`]).
    Challenge = 0x40,
    /// Weights of a batch verification, after the scheme tag
    /// ([`pedersen::verify_batch`](crate::pedersen::verify_batch),
    /// [`thin::verify_batch`](crate::thin::verify_batch)).
    BatchVerify = 0x50,
    /// Hash to the group: the DST is `SUITE_ID || 0x60`
    /// ([`HASH_TO_GROUP_TAG`](crate::HASH_TO_GROUP_TAG)).
    HashToCurve = 0x60,
}

/// XOF state of the schemes. It starts with `SUITE_ID`.
#[derive(Clone)]
pub(crate) struct Transcript<S: Suite>(S::Xof);

impl<S: Suite> Transcript<S> {
    pub(crate) fn new() -> Self {
        Self(S::Xof::default().chain(S::SUITE_ID))
    }

    pub(crate) fn tag(&mut self, tag: Tag) {
        self.0.update(&[tag as u8]);
    }

    pub(crate) fn absorb(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    pub(crate) fn absorb_element(&mut self, element: &Element<S>) {
        self.0.update(element.to_bytes().as_ref());
    }

    /// Absorb a length or a count as a 64-bit little-endian integer.
    pub(crate) fn absorb_len(&mut self, len: usize) {
        self.0.update(&(len as u64).to_le_bytes());
    }

    pub(crate) fn squeeze(self, out: &mut [u8]) {
        self.0.finalize_xof_into(out);
    }

    pub(crate) fn reader(self) -> <S::Xof as ExtendableOutput>::Reader {
        self.0.finalize_xof()
    }
}

/// Maximum number of bytes that give one scalar.
const MAX_SCALAR_LEN: usize = 128;

/// Number of bytes that give one scalar with a bias of at most
/// `2^-(8 * SECURITY_LEN)`.
const fn scalar_len<S: Suite>() -> usize {
    (Scalar::<S>::NUM_BITS as usize + 8 * S::SECURITY_LEN).div_ceil(8)
}

/// Maximum `Suite::SECURITY_LEN`.
pub(crate) const MAX_SECURITY_LEN: usize = 64;

/// `Suite::SECURITY_LEN`, if each string of this length is an integer below
/// the order. Then each challenge has one encoding.
const fn security_len<S: Suite>() -> usize {
    assert!(
        S::SECURITY_LEN <= MAX_SECURITY_LEN,
        "SECURITY_LEN must be at most MAX_SECURITY_LEN"
    );
    assert!(
        8 * S::SECURITY_LEN <= Scalar::<S>::CAPACITY as usize,
        "each SECURITY_LEN string must be an integer below the order"
    );
    S::SECURITY_LEN
}

/// The little-endian integer of `bytes`, modulo the order of the group.
pub(crate) fn scalar_from_le_bytes<S: Suite>(bytes: &[u8]) -> Scalar<S> {
    let radix = Scalar::<S>::from(1 << 32).square();
    bytes
        .chunks(8)
        .rev()
        .fold(Scalar::<S>::ZERO, |scalar, chunk| {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            scalar * radix + Scalar::<S>::from(u64::from_le_bytes(word))
        })
}

/// Maximum length of the integer of a scalar, in bytes.
pub(crate) const MAX_INTEGER_LEN: usize = 64;

/// The integer of `scalar` as little-endian bytes. `ff` leaves the byte
/// order of `to_repr` to the implementation, so `ONE` gives it.
pub(crate) fn scalar_to_le_bytes<F: PrimeField>(scalar: &F) -> [u8; MAX_INTEGER_LEN] {
    let len = const {
        assert!(
            F::NUM_BITS as usize <= 8 * MAX_INTEGER_LEN,
            "the integer of a scalar must go into MAX_INTEGER_LEN bytes"
        );
        (F::NUM_BITS as usize).div_ceil(8)
    };
    repr_to_le_bytes(scalar.to_repr().as_ref(), F::ONE.to_repr().as_ref(), len)
        .expect("to_repr of the scalar must be a little- or big-endian integer")
}

/// The `len` low bytes of the integer `repr`, in the byte order of `one`.
/// `None` if `one` is not 1 in one of the two byte orders.
fn repr_to_le_bytes(repr: &[u8], one: &[u8], len: usize) -> Option<[u8; MAX_INTEGER_LEN]> {
    let is_zero = |bytes: &[u8]| bytes.iter().all(|&byte| byte == 0);
    let mut bytes = [0; MAX_INTEGER_LEN];
    match one {
        [1, high @ ..] if is_zero(high) => bytes[..len].copy_from_slice(&repr[..len]),
        [high @ .., 1] if is_zero(high) => {
            bytes[..len].copy_from_slice(&repr[repr.len() - len..]);
            bytes[..len].reverse();
        }
        _ => return None,
    }
    Some(bytes)
}

/// Deterministic nonce for `secret` and the input in `transcript`. With `e` =
/// 64 bytes of `XOF(input || Tag::NonceExpand || secret)`, the nonce is
/// `XOF(input || Tag::Nonce || e)`, reduced.
pub(crate) fn nonce<S: Suite>(
    secret: &SecretScalar<S>,
    mut transcript: Transcript<S>,
) -> SecretScalar<S> {
    let scalar_len = const {
        assert!(
            scalar_len::<S>() <= MAX_SCALAR_LEN,
            "the bytes of one scalar must go into the buffer"
        );
        scalar_len::<S>()
    };
    let mut secret_bytes = secret.expose_secret().to_repr();
    let mut expanded_secret = [0; 64];
    let mut expansion = transcript.clone();
    expansion.tag(Tag::NonceExpand);
    expansion.absorb(secret_bytes.as_ref());
    expansion.squeeze(&mut expanded_secret);
    secret_bytes.as_mut().zeroize();

    transcript.tag(Tag::Nonce);
    transcript.absorb(&expanded_secret);
    expanded_secret.zeroize();
    let mut uniform_bytes = [0; MAX_SCALAR_LEN];
    let uniform_bytes = &mut uniform_bytes[..scalar_len];
    transcript.squeeze(uniform_bytes);
    let nonce = SecretScalar::new(scalar_from_le_bytes::<S>(uniform_bytes));
    uniform_bytes.zeroize();
    nonce
}

/// The pairs of a statement: `(G, Y)` for a public key `Y`, then the I/O
/// pairs.
pub(crate) fn pairs<S: Suite>(
    public: Option<PublicKey<S>>,
    ios: &[IoPair<S>],
) -> impl Iterator<Item = (S::Group, S::Group)> + '_ {
    let key_pair = public.map(|public| (S::Group::generator(), public.into_element().into_item()));
    let io_pairs = ios.iter().map(|pair| {
        let (input, output) = (pair.input.into_element(), pair.output.into_element());
        (input.into_item(), output.into_item())
    });
    key_pair.into_iter().chain(io_pairs)
}

/// Transcript of a statement: `SUITE_ID || scheme || n || I_1 || O_1 .. I_n
/// || O_n || len(ad) || ad`, with the `n` pairs of [`pairs`].
pub(crate) fn statement<S: Suite>(
    scheme: Tag,
    public: Option<PublicKey<S>>,
    ios: &[IoPair<S>],
    ad: &[u8],
) -> Transcript<S> {
    let mut transcript = Transcript::new();
    transcript.tag(scheme);
    transcript.absorb_len(usize::from(public.is_some()) + ios.len());
    if let Some(public) = public {
        transcript.absorb(S::generator_bytes().as_ref());
        transcript.absorb(public.to_bytes().as_ref());
    }
    for pair in ios {
        transcript.absorb_element(&pair.input.into_element());
        transcript.absorb_element(&pair.output.into_element());
    }
    transcript.absorb_len(ad.len());
    transcript.absorb(ad);
    transcript
}

/// Weights of the pairs of a statement: 1, then the [`short_scalars`] of
/// `statement || Tag::Delinearize`.
pub(crate) fn weights<S: Suite>(transcript: &Transcript<S>) -> impl Iterator<Item = Scalar<S>> {
    let mut transcript = transcript.clone();
    transcript.tag(Tag::Delinearize);
    iter::once(Scalar::<S>::ONE).chain(short_scalars(transcript))
}

/// Each next `SECURITY_LEN` bytes of `XOF(transcript)`, reduced.
pub(crate) fn short_scalars<S: Suite>(
    transcript: Transcript<S>,
) -> impl Iterator<Item = Scalar<S>> {
    let len = const { security_len::<S>() };
    let mut reader = transcript.reader();
    iter::repeat_with(move || {
        let mut bytes = [0; MAX_SECURITY_LEN];
        reader.read(&mut bytes[..len]);
        scalar_from_le_bytes::<S>(&bytes[..len])
    })
}

/// Challenge for the commitments `R_1 .. R_m` of a proof: `SECURITY_LEN`
/// bytes of `XOF(statement || Tag::Challenge || R_1 .. R_m)`, then zeros.
/// The bytes are a little-endian integer below the order.
pub(crate) fn challenge<S: Suite>(
    mut transcript: Transcript<S>,
    commitments: &[Element<S>],
) -> [u8; MAX_SECURITY_LEN] {
    let len = const { security_len::<S>() };
    let mut challenge = [0; MAX_SECURITY_LEN];
    transcript.tag(Tag::Challenge);
    for commitment in commitments {
        transcript.absorb_element(commitment);
    }
    transcript.squeeze(&mut challenge[..len]);
    challenge
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TestSuite, ToyGroup};
    use shake::Shake256;

    /// The XOF bytes of a key or of a nonce are a little-endian integer
    /// modulo the order, on each backend. Another reading gives another key
    /// from the same seed. The second input is longer than a scalar of the
    /// toy group, and `2^96 = 2^35` modulo `2^61 - 1`.
    #[test]
    fn bytes_are_little_endian_modulo_order() {
        assert_eq!(
            scalar_from_le_bytes::<TestSuite>(&[1, 2]),
            Scalar::<TestSuite>::from(0x0201)
        );
        assert_eq!(
            scalar_from_le_bytes::<TestSuite>(&[0xff; 12]),
            Scalar::<TestSuite>::from((1 << 35) - 1)
        );
    }

    /// A step can read more than one byte, and the top step can be shorter.
    /// Bytes that all differ show a wrong order of the bytes or of the steps,
    /// and each length gives another top step.
    #[test]
    fn bytes_follow_the_byte_wise_sum() {
        let bytes: [u8; 20] = core::array::from_fn(|index| index as u8 * 13 + 1);
        for len in 0..=bytes.len() {
            let expected = bytes[..len]
                .iter()
                .rev()
                .fold(ToyGroup::ZERO, |scalar, byte| {
                    scalar * ToyGroup::from(256) + ToyGroup::from(u64::from(*byte))
                });
            assert_eq!(
                scalar_from_le_bytes::<TestSuite>(&bytes[..len]),
                expected,
                "{len} bytes"
            );
        }
    }

    #[derive(PrimeField)]
    #[PrimeFieldModulus = "2305843009213693951"]
    #[PrimeFieldGenerator = "37"]
    #[PrimeFieldReprEndianness = "big"]
    struct BigEndianToy([u64; 1]);

    /// Straus reads the bits of each scalar from these bytes, and `ff`
    /// leaves the byte order of `to_repr` to the implementation. A wrong
    /// bit gives a wrong commitment. `p - 1` has each bit but the lowest.
    #[test]
    fn scalar_bytes_do_not_depend_on_repr_order() {
        let expected = |value: u64| {
            let mut bytes = [0; MAX_INTEGER_LEN];
            bytes[..8].copy_from_slice(&value.to_le_bytes());
            bytes
        };
        for value in (0..61)
            .map(|bit| 1 << bit)
            .chain([0, 0x0201, (1 << 61) - 2])
        {
            let little = Scalar::<TestSuite>::from(value);
            assert_eq!(scalar_to_le_bytes(&little), expected(value), "{value:#x}");
            let big = BigEndianToy::from(value);
            assert_eq!(scalar_to_le_bytes(&big), expected(value), "{value:#x}");
        }
    }

    /// `to_repr` can be longer than the integer: the Ed448 scalar has 57
    /// bytes for 446 bits. The extra bytes are high bytes, so they are at
    /// the end of a little-endian and at the start of a big-endian `repr`.
    #[test]
    fn long_repr_gives_the_low_bytes() {
        let mut expected = [0; MAX_INTEGER_LEN];
        expected[..3].copy_from_slice(&[1, 2, 3]);
        assert_eq!(
            repr_to_le_bytes(&[1, 2, 3, 0], &[1, 0, 0, 0], 3),
            Some(expected)
        );
        assert_eq!(
            repr_to_le_bytes(&[0, 3, 2, 1], &[0, 0, 0, 1], 3),
            Some(expected)
        );
    }

    /// Bytes that are not an integer in one byte order give wrong bits, so
    /// the conversion must stop. `ONE` must have the byte 1 at one end and
    /// zeros in each other byte.
    #[test]
    fn other_repr_order_is_rejected() {
        for one in [[1, 0, 0, 1], [2, 0, 0, 0], [0, 0, 0, 2], [0, 1, 0, 0]] {
            assert_eq!(repr_to_le_bytes(&[0; 4], &one, 4), None, "{one:?}");
        }
    }

    /// The suite identifier separates the hashes of two suites with the same
    /// XOF. Thus each transcript must start with it, with no other frame.
    #[test]
    fn transcript_starts_with_suite_id() {
        let mut ours = [0; 32];
        Transcript::<TestSuite>::new().squeeze(&mut ours);
        let mut expected = [0; 32];
        Shake256::default()
            .chain(TestSuite::SUITE_ID)
            .finalize_xof_into(&mut expected);
        assert_eq!(ours, expected);
    }
}
