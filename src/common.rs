//! Hash functions of the schemes.

use crate::{Element, IoPair, PublicKey, Scalar, SecretScalar, Suite};
use core::iter;
use digest::{ExtendableOutput, Update, XofReader};
use group::ff::{Field, PrimeField};
use group::{Group, GroupEncoding};
use zeroize::Zeroize;

/// Domain separation tags. Each hash absorbs its tag as one byte.
#[repr(u8)]
pub(crate) enum Tag {
    TinyVrf = 0x00,
    NonceExpand = 0x10,
    Nonce = 0x11,
    OutputHash = 0x20,
    Delinearize = 0x30,
    Challenge = 0x40,
    #[cfg(feature = "bandersnatch")]
    HashToCurve = 0x60,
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

/// Deterministic nonce for `secret` and the input in `xof`. With `e` = 64
/// bytes of `XOF(input || Tag::NonceExpand || secret)`, the nonce is
/// `XOF(input || Tag::Nonce || e)`, reduced.
pub(crate) fn nonce<S: Suite>(secret: &SecretScalar<S>, mut xof: S::Xof) -> SecretScalar<S> {
    let scalar_len = const {
        assert!(
            scalar_len::<S>() <= MAX_SCALAR_LEN,
            "the bytes of one scalar must go into the buffer"
        );
        scalar_len::<S>()
    };
    let mut secret_bytes = secret.expose_secret().to_repr();
    let mut expanded_secret = [0; 64];
    xof.clone()
        .chain([Tag::NonceExpand as u8])
        .chain(secret_bytes.as_ref())
        .finalize_xof_into(&mut expanded_secret);
    secret_bytes.as_mut().zeroize();

    xof.update(&[Tag::Nonce as u8]);
    xof.update(&expanded_secret);
    expanded_secret.zeroize();
    let mut uniform_bytes = [0; MAX_SCALAR_LEN];
    let uniform_bytes = &mut uniform_bytes[..scalar_len];
    xof.finalize_xof_into(uniform_bytes);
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

/// XOF of a statement: `SUITE_ID || scheme || n || I_1 || O_1 .. I_n || O_n
/// || len(ad) || ad`, with the `n` pairs of [`pairs`]. `n` and `len(ad)` are
/// 64-bit little-endian integers.
pub(crate) fn transcript<S: Suite>(
    scheme: Tag,
    public: PublicKey<S>,
    ios: &[IoPair<S>],
    ad: &[u8],
) -> S::Xof {
    let count = 1 + ios.len() as u64;
    let mut xof = S::Xof::default()
        .chain(S::SUITE_ID)
        .chain([scheme as u8])
        .chain(count.to_le_bytes());
    for (input, output) in pairs(public, ios) {
        xof.update(input.to_bytes().as_ref());
        xof.update(output.to_bytes().as_ref());
    }
    xof.chain((ad.len() as u64).to_le_bytes()).chain(ad)
}

/// Weights of the pairs of a statement: 1, then each next `SECURITY_LEN`
/// bytes of `XOF(statement || Tag::Delinearize)`, reduced.
pub(crate) fn weights<S: Suite>(xof: &S::Xof) -> impl Iterator<Item = Scalar<S>> {
    let len = const { security_len::<S>() };
    let mut reader = xof.clone().chain([Tag::Delinearize as u8]).finalize_xof();
    iter::once(Scalar::<S>::ONE).chain(iter::repeat_with(move || {
        let mut bytes = [0; MAX_SECURITY_LEN];
        reader.read(&mut bytes[..len]);
        scalar_from_le_bytes::<S>(&bytes[..len])
    }))
}

/// Challenge for the commitment `R` of a proof: `SECURITY_LEN` bytes of
/// `XOF(statement || Tag::Challenge || R)`, then zeros. The bytes are a
/// little-endian integer below the order.
pub(crate) fn challenge<S: Suite>(xof: S::Xof, commitment: Element<S>) -> [u8; MAX_SECURITY_LEN] {
    let len = const { security_len::<S>() };
    let mut challenge = [0; MAX_SECURITY_LEN];
    xof.chain([Tag::Challenge as u8])
        .chain(commitment.to_bytes())
        .finalize_xof_into(&mut challenge[..len]);
    challenge
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestSuite;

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
}
