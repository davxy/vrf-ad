//! Hash functions of the schemes.

use crate::{Element, IoPair, PublicKey, Scalar, SecretScalar, Suite};
use core::iter;
use digest::{ExtendableOutput, Update, XofReader};
use group::ff::{Field, PrimeField};
use group::{Group, GroupEncoding};
use zeroize::Zeroize;

/// Domain separation tags. Each hash absorbs its tag as one byte, after
/// `SUITE_ID` or after the input that it extends. The values are in blocks
/// of sixteen by purpose.
#[repr(u8)]
pub(crate) enum Tag {
    /// Statement of a Tiny VRF proof, after `SUITE_ID` ([`statement`]).
    TinyVrf = 0x00,
    /// Expansion of the secret scalar into 64 bytes, after the input of [`nonce`].
    NonceExpand = 0x10,
    /// Nonce from the expanded secret, after the input of [`nonce`]: a statement,
    /// or the seed of a key.
    Nonce = 0x11,
    /// Hash of a VRF output, after `SUITE_ID` ([`Output::hash`](crate::Output::hash)).
    OutputHash = 0x20,
    /// Weights of the pairs, after the statement ([`weights`]).
    Delinearize = 0x30,
    /// Challenge, after the statement and before the commitment ([`challenge`]).
    Challenge = 0x40,
    /// Hash to the group: the DST is `SUITE_ID || 0x60`.
    #[allow(dead_code, reason = "only the suites use it, and each has a feature")]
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
    let radix = Scalar::<S>::from(256);
    bytes.iter().rev().fold(Scalar::<S>::ZERO, |scalar, byte| {
        scalar * radix + Scalar::<S>::from(u64::from(*byte))
    })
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

/// The pairs of a statement: `(G, Y)` for the public key `Y`, then the I/O
/// pairs.
pub(crate) fn pairs<S: Suite>(
    public: PublicKey<S>,
    ios: &[IoPair<S>],
) -> impl Iterator<Item = (Element<S>, Element<S>)> + '_ {
    let key_pair = (Element::<S>::generator(), public.into_element());
    iter::once(key_pair).chain(
        ios.iter()
            .map(|pair| (pair.input.into_element(), pair.output.into_element())),
    )
}

/// Transcript of a statement: `SUITE_ID || scheme || n || I_1 || O_1 .. I_n
/// || O_n || len(ad) || ad`, with the `n` pairs of [`pairs`].
pub(crate) fn statement<S: Suite>(
    scheme: Tag,
    public: PublicKey<S>,
    ios: &[IoPair<S>],
    ad: &[u8],
) -> Transcript<S> {
    let mut transcript = Transcript::new();
    transcript.tag(scheme);
    transcript.absorb_len(1 + ios.len());
    for (input, output) in pairs(public, ios) {
        transcript.absorb_element(&input);
        transcript.absorb_element(&output);
    }
    transcript.absorb_len(ad.len());
    transcript.absorb(ad);
    transcript
}

/// Weights of the pairs of a statement: 1, then each next `SECURITY_LEN`
/// bytes of `XOF(statement || Tag::Delinearize)`, reduced.
pub(crate) fn weights<S: Suite>(transcript: &Transcript<S>) -> impl Iterator<Item = Scalar<S>> {
    let len = const { security_len::<S>() };
    let mut transcript = transcript.clone();
    transcript.tag(Tag::Delinearize);
    let mut reader = transcript.reader();
    iter::once(Scalar::<S>::ONE).chain(iter::repeat_with(move || {
        let mut bytes = [0; MAX_SECURITY_LEN];
        reader.read(&mut bytes[..len]);
        scalar_from_le_bytes::<S>(&bytes[..len])
    }))
}

/// Challenge for the commitment `R` of a proof: `SECURITY_LEN` bytes of
/// `XOF(statement || Tag::Challenge || R)`, then zeros. The bytes are a
/// little-endian integer below the order.
pub(crate) fn challenge<S: Suite>(
    mut transcript: Transcript<S>,
    commitment: Element<S>,
) -> [u8; MAX_SECURITY_LEN] {
    let len = const { security_len::<S>() };
    let mut challenge = [0; MAX_SECURITY_LEN];
    transcript.tag(Tag::Challenge);
    transcript.absorb_element(&commitment);
    transcript.squeeze(&mut challenge[..len]);
    challenge
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestSuite;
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
