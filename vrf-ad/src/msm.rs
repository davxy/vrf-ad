//! Multi-scalar multiplication: Straus for few terms and, with `alloc`,
//! Pippenger for many terms.

#[cfg(feature = "alloc")]
use self::pippenger::{MIN_TERMS, pippenger};
use self::straus::straus;
use crate::{Scalar, Suite};

/// `sum_i scalar_i * element_i`: Pippenger from `MIN_TERMS` terms with
/// `alloc`, else Straus. Variable time: use it only for public values.
pub(crate) fn linear_combination<S: Suite>(
    terms: impl IntoIterator<Item = (S::Group, Scalar<S>)>,
) -> S::Group {
    #[cfg(feature = "alloc")]
    let terms = {
        let terms: alloc::vec::Vec<_> = terms.into_iter().collect();
        if terms.len() >= MIN_TERMS {
            return pippenger::<S>(&terms);
        }
        terms
    };
    straus::<S>(terms)
}

/// Straus multi-scalar multiplication with a window of one bit: one chain of
/// doublings for a group of terms. See the Handbook of Elliptic and
/// Hyperelliptic Curve Cryptography, Algorithm 9.23.
mod straus {
    use crate::common::{MAX_INTEGER_LEN, scalar_to_le_bytes};
    use crate::{Scalar, Suite};
    use group::Group;
    use group::ff::{Field, PrimeField};

    /// Number of terms in one pass. The table of a pass has `2^GROUP_LEN`
    /// elements.
    const GROUP_LEN: usize = 4;

    /// `sum_i scalar_i * element_i`, with one pass for each group of
    /// `GROUP_LEN` terms.
    pub(super) fn straus<S: Suite>(
        terms: impl IntoIterator<Item = (S::Group, Scalar<S>)>,
    ) -> S::Group {
        let mut terms = terms.into_iter();
        let mut group = [(S::Group::identity(), Scalar::<S>::ZERO); GROUP_LEN];
        let mut sum = S::Group::identity();
        loop {
            let mut len = 0;
            for (slot, term) in group.iter_mut().zip(&mut terms) {
                *slot = term;
                len += 1;
            }
            if len == 0 {
                return sum;
            }
            sum += pass::<S>(&group[..len]);
        }
    }

    /// One Straus pass. Entry `index` of the table is the sum of the elements
    /// of the terms `j` with the bit `j` of `index` set. Each column of scalar
    /// bits gives one index.
    fn pass<S: Suite>(terms: &[(S::Group, Scalar<S>)]) -> S::Group {
        let mut table = [S::Group::identity(); 1 << GROUP_LEN];
        for index in 1_usize..1 << terms.len() {
            let lowest = index.trailing_zeros() as usize;
            table[index] = table[index & (index - 1)] + terms[lowest].0;
        }
        let mut scalars = [[0; MAX_INTEGER_LEN]; GROUP_LEN];
        for (bytes, (_, scalar)) in scalars.iter_mut().zip(terms) {
            *bytes = scalar_to_le_bytes(scalar);
        }
        let column = |bit: usize| {
            scalars.iter().enumerate().fold(0, |index, (term, bytes)| {
                index | usize::from((bytes[bit / 8] >> (bit % 8)) & 1) << term
            })
        };

        let mut sum = S::Group::identity();
        let columns = (0..Scalar::<S>::NUM_BITS as usize).rev().map(column);
        for index in columns.skip_while(|&index| index == 0) {
            sum = sum.double();
            if index != 0 {
                sum += table[index];
            }
        }
        sum
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::testing::{TestSuite, ToyGroup};

        fn check(terms: &[(ToyGroup, ToyGroup)]) {
            let expected: ToyGroup = terms
                .iter()
                .map(|(element, scalar)| *element * scalar)
                .sum();
            assert_eq!(
                straus::<TestSuite>(terms.iter().copied()),
                expected,
                "{terms:?}"
            );
        }

        /// Each group of terms is one pass, so the sum must be right for each
        /// count: no term, a short group, a full group, and more groups. The
        /// terms have the identity, zero, `p - 1` and large scalars.
        #[test]
        fn equals_the_sum_of_products() {
            let large = -ToyGroup::from(0x5eed).invert().unwrap();
            let terms: [(ToyGroup, ToyGroup); 9] = core::array::from_fn(|index| {
                let element = ToyGroup::from(index as u64 * 0x1234_5678_9abc);
                let scalar = large.pow_vartime([index as u64 + 1]);
                (element, scalar)
            });
            let mut special = terms;
            special[1].0 = ToyGroup::identity();
            special[2].1 = ToyGroup::ZERO;
            special[3].1 = -ToyGroup::ONE;
            for count in 0..=terms.len() {
                check(&terms[..count]);
                check(&special[..count]);
            }
        }

        /// A pass skips the columns of bits that are zero in each scalar of its
        /// group. The weights of a proof are short, so a pass often starts late,
        /// and in one group the scalars have different lengths.
        #[test]
        fn short_scalars() {
            let element = |value: u64| ToyGroup::from(value * 0x9e37_79b9_7f4a);
            check(&[(element(1), ToyGroup::ONE)]);
            check(&[
                (element(1), ToyGroup::ONE),
                (element(2), ToyGroup::from(0xff)),
            ]);
            check(&[
                (element(1), ToyGroup::from(3)),
                (element(2), ToyGroup::from(1 << 40)),
                (element(3), ToyGroup::from(5)),
                (element(4), ToyGroup::ONE),
                (element(5), ToyGroup::from(2)),
            ]);
        }
    }
}

/// Pippenger multi-scalar multiplication with buckets, for many terms.
#[cfg(feature = "alloc")]
mod pippenger {
    use crate::common::scalar_to_le_bytes;
    use crate::{Scalar, Suite};
    use alloc::vec;
    use alloc::vec::Vec;
    use group::Group;

    /// Number of terms from which [`pippenger`] is faster than Straus.
    pub(super) const MIN_TERMS: usize = 32;

    /// `sum_i scalar_i * element_i`. Variable time: use it only for public
    /// values.
    pub(super) fn pippenger<S: Suite>(terms: &[(S::Group, Scalar<S>)]) -> S::Group {
        with_window::<S>(terms, window(terms.len()))
    }

    /// Number of bits in a window: about `log2(count) - 2`, at least 1.
    fn window(count: usize) -> usize {
        count.checked_ilog2().unwrap_or(0).saturating_sub(2).max(1) as usize
    }

    /// For each window of bits, from the most significant: add each element to
    /// the bucket of its digit, or subtract it for a negative digit, then add
    /// `|digit| * bucket` for each bucket.
    ///
    /// The digit of a window is `v + b - 2^w * t`, with `v` the bits of the
    /// window, `t` its top bit and `b` the bit below it, so it is in
    /// `[-2^(w-1), 2^(w-1)]`. The `b` of each window adds back the `2^w * t` of
    /// the window below, and the window above the top bit adds back the last
    /// one.
    fn with_window<S: Suite>(terms: &[(S::Group, Scalar<S>)], window: usize) -> S::Group {
        let scalars: Vec<_> = terms
            .iter()
            .map(|(_, scalar)| scalar_to_le_bytes(scalar))
            .collect();
        let bit_len = scalars
            .iter()
            .map(|bytes| bit_len(bytes))
            .max()
            .unwrap_or(0);
        let bit = |bytes: &[u8], index: usize| match index < bit_len {
            true => isize::from((bytes[index / 8] >> (index % 8)) & 1),
            false => 0,
        };
        let digit = |bytes: &[u8], start: usize| {
            let value = (0..window).fold(0, |value, offset| {
                value | bit(bytes, start + offset) << offset
            });
            let below = start.checked_sub(1).map_or(0, |index| bit(bytes, index));
            value + below - ((value >> (window - 1)) << window)
        };

        let mut buckets = vec![S::Group::identity(); 1 << (window - 1)];
        let mut sum = S::Group::identity();
        for start in (0..bit_len + 1).step_by(window).rev() {
            for _ in 0..window {
                sum = sum.double();
            }
            buckets.fill(S::Group::identity());
            for ((element, _), bytes) in terms.iter().zip(&scalars) {
                match digit(bytes, start) {
                    0 => {}
                    digit @ 1.. => buckets[digit.unsigned_abs() - 1] += element,
                    digit => buckets[digit.unsigned_abs() - 1] -= element,
                }
            }
            let mut running = S::Group::identity();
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

        /// Signed digits can be negative, and the top window of a scalar can
        /// give one more digit. Only some scalars show an error there: each bit
        /// set up to the end of a window, only the top bit of a window, and `p -
        /// 1`. The window count comes from the longest scalar of a sum, so each
        /// scalar also gets a sum of its own.
        #[test]
        fn window_edges() {
            for window in 1..=8 {
                let edges = (1..=60 / window).flat_map(|count| {
                    let bits = count * window;
                    [(1 << bits) - 1, 1 << (bits - 1)]
                });
                let scalars: Vec<_> = edges.map(ToyGroup::from).chain([-ToyGroup::ONE]).collect();
                let elements = terms(scalars.len()).into_iter().map(|(element, _)| element);
                let terms: Vec<_> = elements.zip(scalars).collect();
                for term in &terms {
                    check(core::slice::from_ref(term), window);
                }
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
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::testing::{TestSuite, ToyGroup};
    use group::ff::Field;

    /// The sum changes from Straus to Pippenger at `MIN_TERMS`, and both
    /// sides of that limit must give the same sum.
    #[test]
    fn pippenger_limit() {
        let large = -ToyGroup::from(0x5eed).invert().unwrap();
        let terms: alloc::vec::Vec<_> = (0..MIN_TERMS as u64 + 2)
            .map(|index| (ToyGroup::from(index + 1), large.pow_vartime([index + 1])))
            .collect();
        for count in MIN_TERMS - 1..=terms.len() {
            let terms = &terms[..count];
            let expected: ToyGroup = terms
                .iter()
                .map(|(element, scalar)| *element * scalar)
                .sum();
            assert_eq!(
                linear_combination::<TestSuite>(terms.iter().copied()),
                expected,
                "{count} terms"
            );
        }
    }
}
