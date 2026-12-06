//! Hash-to-curve functions of ark-vrf, for the suites on each backend.

use crate::Suite;
use digest::common::BlockSizeUser;
use digest::typenum::Unsigned;
use digest::{Digest, Output};
use group::prime::PrimeGroup;

/// Tag of the hash-to-curve in ark-vrf. With the suite identifier it makes
/// the DST.
const HASH_TO_CURVE: u8 = 0x60;

/// Maximum number of bytes that give one field element.
const MAX_ELEMENT_LEN: usize = 128;

/// Group of a curve with an Elligator2 map: the part of the hash-to-curve
/// that needs the base field of the curve.
pub trait Elligator2: PrimeGroup {
    /// Bit length of the order of the base field.
    const FIELD_BITS: usize;

    /// Elligator2 on a base field element, then the multiplication by the
    /// cofactor. The field element is `bytes` as a big-endian integer,
    /// reduced.
    fn map(bytes: &[u8]) -> Self;
}

/// Elligator2 hash-to-curve of ark-vrf (`hash_to_curve_ell2_xmd`) with
/// `expand_message_xmd` of RFC 9380 and the hash `H`: the sum of
/// [`Elligator2::map`] on two field elements.
///
/// The DST is `SUITE_ID || 0x60`.
pub fn ell2_xmd<S, H>(data: &[u8]) -> S::Group
where
    S: Suite<Group: Elligator2>,
    H: Digest + BlockSizeUser,
{
    ell2_xmd_with_pad::<S, H>(H::block_size(), data)
}

/// [`ell2_xmd`] with the `Z_pad` of arkworks 0.6
/// (`hash_to_curve_ell2_xmd_arkworks_compat` in ark-vrf): it has the length
/// of one field element and not of a block of `H`, so this is not
/// `expand_message_xmd` of RFC 9380.
pub fn ell2_xmd_element_pad<S, H>(data: &[u8]) -> S::Group
where
    S: Suite<Group: Elligator2>,
    H: Digest,
{
    ell2_xmd_with_pad::<S, H>(field_element_len::<S>(), data)
}

/// Number of bytes that give one field element of the suite `S`.
const fn field_element_len<S: Suite<Group: Elligator2>>() -> usize {
    (S::Group::FIELD_BITS + 8 * S::SECURITY_LEN).div_ceil(8)
}

/// [`ell2_xmd`] with a `Z_pad` of `z_pad_len` bytes.
fn ell2_xmd_with_pad<S, H>(z_pad_len: usize, data: &[u8]) -> S::Group
where
    S: Suite<Group: Elligator2>,
    H: Digest,
{
    let element_len = const {
        let element_len = field_element_len::<S>();
        assert!(
            S::SUITE_ID.len() < 255,
            "the DST length must go into one byte"
        );
        assert!(
            2 * element_len <= 255 * H::OutputSize::USIZE,
            "the block index must go into one byte"
        );
        assert!(
            element_len <= MAX_ELEMENT_LEN,
            "the bytes of one field element must go into the buffer"
        );
        element_len
    };
    let finalize_with_dst = |hasher: H| {
        hasher
            .chain_update(S::SUITE_ID)
            .chain_update([HASH_TO_CURVE, S::SUITE_ID.len() as u8 + 1])
            .finalize()
    };

    let z_pad = (0..z_pad_len).fold(H::new(), |hasher, _| hasher.chain_update([0]));
    let block_0 = finalize_with_dst(
        z_pad
            .chain_update(data)
            .chain_update((2 * element_len as u16).to_be_bytes())
            .chain_update([0]),
    );

    let mut uniform_bytes = [0; 2 * MAX_ELEMENT_LEN];
    let uniform_bytes = &mut uniform_bytes[..2 * element_len];
    let mut block = Output::<H>::default();
    for (index, chunk) in uniform_bytes.chunks_mut(block.len()).enumerate() {
        // `block` is zero before block 1, which thus takes `block_0` with no change.
        let mut mixed = block_0.clone();
        mixed
            .iter_mut()
            .zip(&block)
            .for_each(|(byte, other)| *byte ^= other);
        block = finalize_with_dst(H::new().chain_update(mixed).chain_update([index as u8 + 1]));
        chunk.copy_from_slice(&block[..chunk.len()]);
    }

    let (first, second) = uniform_bytes.split_at(element_len);
    S::Group::map(first) + S::Group::map(second)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TestSuite, ToyGroup};
    use ff::Field;
    use sha2::Sha512;

    /// The identity on the field of the toy group, in place of Elligator2: the
    /// sum then shows the field elements that a backend gets.
    impl Elligator2 for ToyGroup {
        const FIELD_BITS: usize = 61;

        fn map(bytes: &[u8]) -> Self {
            bytes.iter().fold(Self::ZERO, |element, byte| {
                element * Self::from(256) + Self::from(u64::from(*byte))
            })
        }
    }

    /// A backend that is not arkworks must get the field elements of arkworks,
    /// for each field and security level, or its suite does not give the
    /// bytes of ark-vrf. The expected values are the sums of the two elements
    /// of `DefaultFieldHasher<Sha512, 32>` in ark-ff 0.6.0.
    #[test]
    fn field_elements_follow_arkworks() {
        let sums = [
            (&b""[..], 1606994734971759730),
            (b"sample", 340015999151130156),
            (&[0xab; 200], 892988284765164342),
        ];
        for (data, sum) in sums {
            assert_eq!(
                ell2_xmd_element_pad::<TestSuite, Sha512>(data),
                ToyGroup::from(sum)
            );
        }
    }
}
