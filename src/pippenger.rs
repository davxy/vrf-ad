//! Pippenger multi-scalar multiplication with buckets, for many terms.

use crate::common::scalar_to_le_bytes;
use crate::{Element, Scalar, Suite};
use alloc::vec;
use alloc::vec::Vec;
use group::Group;

/// Number of terms from which [`pippenger`] is faster than Straus.
pub(crate) const MIN_TERMS: usize = 32;

/// `sum_i scalar_i * element_i`. Variable time: use it only for public
/// values.
pub(crate) fn pippenger<S: Suite>(terms: &[(Element<S>, Scalar<S>)]) -> Element<S> {
    with_window::<S>(terms, window(terms.len()))
}

/// Number of bits in a window: about `log2(count) - 2`, at least 1.
fn window(count: usize) -> usize {
    count.checked_ilog2().unwrap_or(0).saturating_sub(2).max(1) as usize
}

/// For each window of bits, from the most significant: add each element to
/// the bucket of its digit, then add `digit * bucket` for each bucket.
fn with_window<S: Suite>(terms: &[(Element<S>, Scalar<S>)], window: usize) -> Element<S> {
    let scalars: Vec<_> = terms
        .iter()
        .map(|(_, scalar)| scalar_to_le_bytes(scalar))
        .collect();
    let bit_len = scalars
        .iter()
        .map(|bytes| bit_len(bytes))
        .max()
        .unwrap_or(0);
    let digit = |bytes: &[u8], start: usize| {
        (start..bit_len.min(start + window)).fold(0, |digit, bit| {
            digit | usize::from((bytes[bit / 8] >> (bit % 8)) & 1) << (bit - start)
        })
    };

    let mut buckets = vec![Element::<S>::identity(); (1 << window) - 1];
    let mut sum = Element::<S>::identity();
    for start in (0..bit_len).step_by(window).rev() {
        for _ in 0..window {
            sum = sum.double();
        }
        buckets.fill(Element::<S>::identity());
        for ((element, _), bytes) in terms.iter().zip(&scalars) {
            let digit = digit(bytes, start);
            if digit != 0 {
                buckets[digit - 1] += element;
            }
        }
        let mut running = Element::<S>::identity();
        for bucket in buckets.iter().rev() {
            running += bucket;
            sum += running;
        }
    }
    sum
}

/// Number of bits of the little-endian integer `bytes`, without the leading
/// zeros.
fn bit_len(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |top| 8 * top + 8 - bytes[top].leading_zeros() as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TestSuite, ToyGroup};
    use alloc::vec::Vec;
    use group::Group;
    use group::ff::Field;

    fn terms(count: usize) -> Vec<(ToyGroup, ToyGroup)> {
        let large = -ToyGroup::from(0x5eed).invert().unwrap();
        (0..count as u64)
            .map(|index| {
                let element = ToyGroup::from(index * 0x1234_5678_9abc + 1);
                (element, large.pow_vartime([index + 1]))
            })
            .collect()
    }

    fn sum_of_products(terms: &[(ToyGroup, ToyGroup)]) -> ToyGroup {
        terms
            .iter()
            .map(|(element, scalar)| *element * scalar)
            .sum()
    }

    fn check(terms: &[(ToyGroup, ToyGroup)], window: usize) {
        let count = terms.len();
        assert_eq!(
            with_window::<TestSuite>(terms, window),
            sum_of_products(terms),
            "{count} terms, window {window}"
        );
    }

    /// Each window of bits is one round of buckets, and the last window can
    /// pass the top bit: 61 bits is not a multiple of 2 to 8. The terms have
    /// the identity, zero, `p - 1` and large scalars.
    #[test]
    fn equals_the_sum_of_products() {
        for count in 0..=40 {
            let mut terms = terms(count);
            if count > 3 {
                terms[1].0 = ToyGroup::identity();
                terms[2].1 = ToyGroup::ZERO;
                terms[3].1 = -ToyGroup::ONE;
            }
            for window in 1..=8 {
                check(&terms, window);
            }
        }
    }

    /// The leading windows that are zero in each scalar are skipped. The
    /// weights of a proof are short, and the scalars of one sum can have
    /// different lengths.
    #[test]
    fn short_scalars() {
        let mut terms = terms(40);
        for (index, (_, scalar)) in terms.iter_mut().enumerate() {
            *scalar = ToyGroup::from(index as u64 * 37 + 1);
        }
        for window in 1..=8 {
            check(&terms, window);
        }
        terms[7].1 = ToyGroup::from(1 << 40);
        for window in 1..=8 {
            check(&terms, window);
        }
    }

    /// The window comes from the number of terms, so each number must give
    /// a valid window, also 0 and 1.
    #[test]
    fn window_from_the_count() {
        for count in [0, 1, 2, MIN_TERMS, 100, 1000] {
            let terms = terms(count);
            let expected = sum_of_products(&terms);
            assert_eq!(pippenger::<TestSuite>(&terms), expected, "{count} terms");
        }
    }
}
