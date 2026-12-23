//! Multi-scalar multiplication: Straus for few terms and, with `alloc`,
//! Pippenger for many terms, also with tables of fixed elements.

#[cfg(feature = "oom")]
pub(crate) use self::pippenger::Tables;
#[cfg(feature = "alloc")]
use self::pippenger::{MIN_TERMS, pippenger};
use self::straus::{Term, straus};
use crate::{Scalar, Suite};

/// Number of terms of one Straus chain without `alloc`: their tables are on
/// the stack.
#[cfg(not(feature = "alloc"))]
const CHAIN_LEN: usize = 4;

/// `sum_i scalar_i * element_i`: Pippenger from `MIN_TERMS` terms with
/// `alloc`, else Straus, with one chain for all terms with `alloc`, and one
/// for each `CHAIN_LEN` terms without. Variable time: use it only for public
/// values.
pub(crate) fn linear_combination<S: Suite>(
    terms: impl IntoIterator<Item = (S::Group, Scalar<S>)>,
) -> S::Group {
    #[cfg(feature = "alloc")]
    {
        let terms: alloc::vec::Vec<_> = terms.into_iter().collect();
        if terms.len() >= MIN_TERMS {
            return pippenger::<S>(&terms);
        }
        let mut chain: alloc::vec::Vec<_> = terms.iter().map(|_| Term::empty()).collect();
        straus::<S>(terms, &mut chain)
    }
    #[cfg(not(feature = "alloc"))]
    {
        let mut chain: [Term<S>; CHAIN_LEN] = core::array::from_fn(|_| Term::empty());
        straus::<S>(terms, &mut chain)
    }
}

/// The digit of the window of `window` bits at bit `start` of the
/// little-endian integer `bytes` of `bit_len` bits: `v + b - 2^w * t`, with
/// `v` the bits of the window, `t` its top bit and `b` the bit below it, so it
/// is in `[-2^(w-1), 2^(w-1)]`. The `b` of each window adds back the `2^w * t`
/// of the window below, and the window above the top bit adds back the last
/// one.
fn digit(bytes: &[u8], bit_len: usize, start: usize, window: usize) -> isize {
    let bit = |index: usize| match index < bit_len {
        true => isize::from((bytes[index / 8] >> (index % 8)) & 1),
        false => 0,
    };
    let value = (0..window).fold(0, |value, offset| value | bit(start + offset) << offset);
    let below = start.checked_sub(1).map_or(0, bit);
    value + below - ((value >> (window - 1)) << window)
}

/// Number of bits of the little-endian integer `bytes`, without the leading
/// zeros.
fn bit_len(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |top| 8 * top + 8 - bytes[top].leading_zeros() as usize)
}

/// Straus multi-scalar multiplication: one chain of doubles for the terms of
/// a chain, and for each window, the multiple of each element for its signed
/// digit. See the Handbook of Elliptic and Hyperelliptic Curve Cryptography,
/// Algorithm 9.23.
mod straus {
    use super::{bit_len, digit};
    use crate::common::{MAX_INTEGER_LEN, scalar_to_le_bytes};
    use crate::{Scalar, Suite};
    use group::Group;

    /// Number of bits of a digit: the fastest of 3 to 6 bits on Bandersnatch
    /// and Decaf448.
    const WINDOW: usize = 5;

    /// A term of a chain: the multiples `1..=2^(WINDOW-1)` of its element,
    /// and its scalar as a little-endian integer.
    pub(super) struct Term<S: Suite> {
        multiples: [S::Group; 1 << (WINDOW - 1)],
        scalar: [u8; MAX_INTEGER_LEN],
    }

    impl<S: Suite> Term<S> {
        /// A place for a term, with no group operation.
        pub(super) fn empty() -> Self {
            Self {
                multiples: [S::Group::identity(); 1 << (WINDOW - 1)],
                scalar: [0; MAX_INTEGER_LEN],
            }
        }

        fn new((element, scalar): (S::Group, Scalar<S>)) -> Self {
            let mut multiples = [element; 1 << (WINDOW - 1)];
            for index in 1..multiples.len() {
                multiples[index] = multiples[index - 1] + element;
            }
            Self {
                multiples,
                scalar: scalar_to_le_bytes(&scalar),
            }
        }
    }

    /// `sum_i scalar_i * element_i`, with one chain for each `chain.len()`
    /// terms.
    pub(super) fn straus<S: Suite>(
        terms: impl IntoIterator<Item = (S::Group, Scalar<S>)>,
        chain: &mut [Term<S>],
    ) -> S::Group {
        let mut terms = terms.into_iter();
        let mut sum = S::Group::identity();
        loop {
            let mut len = 0;
            for (slot, term) in chain.iter_mut().zip(&mut terms) {
                *slot = Term::new(term);
                len += 1;
            }
            if len == 0 {
                return sum;
            }
            sum += chain_sum(&chain[..len]);
        }
    }

    /// For each window of `WINDOW` bits, from the most significant: `WINDOW`
    /// doubles, then add the multiple of each element for its [`digit`], or
    /// subtract it for a negative digit.
    fn chain_sum<S: Suite>(terms: &[Term<S>]) -> S::Group {
        let bit_len = terms
            .iter()
            .map(|term| bit_len(&term.scalar))
            .max()
            .unwrap_or(0);
        let mut sum = S::Group::identity();
        for start in (0..bit_len + 1).step_by(WINDOW).rev() {
            for _ in 0..WINDOW {
                sum = sum.double();
            }
            for term in terms {
                match digit(&term.scalar, bit_len, start, WINDOW) {
                    0 => {}
                    digit @ 1.. => sum += term.multiples[digit.unsigned_abs() - 1],
                    digit => sum -= term.multiples[digit.unsigned_abs() - 1],
                }
            }
        }
        sum
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::testing::{TestSuite, ToyGroup};
        use group::ff::Field;

        /// Check the sum of `terms` with chains of `CHAIN` terms.
        fn check<const CHAIN: usize>(terms: &[(ToyGroup, ToyGroup)]) {
            let expected: ToyGroup = terms
                .iter()
                .map(|(element, scalar)| *element * scalar)
                .sum();
            let mut chain: [Term<TestSuite>; CHAIN] = core::array::from_fn(|_| Term::empty());
            assert_eq!(
                straus::<TestSuite>(terms.iter().copied(), &mut chain),
                expected,
                "chains of {CHAIN}, {terms:?}"
            );
        }

        fn terms<const COUNT: usize>() -> [(ToyGroup, ToyGroup); COUNT] {
            let large = -ToyGroup::from(0x5eed).invert().unwrap();
            core::array::from_fn(|index| {
                let element = ToyGroup::from(index as u64 * 0x1234_5678_9abc + 1);
                (element, large.pow_vartime([index as u64 + 1]))
            })
        }

        /// Each chain of terms has its own doubles, so the sum must be right
        /// for each count: no term, a short chain, a full chain, and more
        /// chains. The terms have the identity, zero, `p - 1` and large
        /// scalars.
        #[test]
        fn equals_the_sum_of_products() {
            let terms = terms::<9>();
            let mut special = terms;
            special[1].0 = ToyGroup::identity();
            special[2].1 = ToyGroup::ZERO;
            special[3].1 = -ToyGroup::ONE;
            for count in 0..=terms.len() {
                check::<1>(&terms[..count]);
                check::<4>(&terms[..count]);
                check::<4>(&special[..count]);
            }
        }

        /// With `alloc`, all the terms of a sum are one chain.
        #[test]
        fn one_chain_of_many_terms() {
            let mut terms = terms::<40>();
            terms[1].0 = ToyGroup::identity();
            terms[2].1 = ToyGroup::ZERO;
            terms[3].1 = -ToyGroup::ONE;
            for count in 0..=terms.len() {
                check::<40>(&terms[..count]);
            }
        }

        /// A chain starts at the top window of its longest scalar. The weights
        /// of a proof are short, so a chain often starts late, and in one chain
        /// the scalars have different lengths.
        #[test]
        fn short_scalars() {
            let element = |value: u64| ToyGroup::from(value * 0x9e37_79b9_7f4a);
            let terms = [
                (element(1), ToyGroup::from(3)),
                (element(2), ToyGroup::from(1 << 40)),
                (element(3), ToyGroup::from(5)),
                (element(4), ToyGroup::ONE),
                (element(5), ToyGroup::from(2)),
            ];
            check::<4>(&[(element(1), ToyGroup::ONE)]);
            check::<4>(&[
                (element(1), ToyGroup::ONE),
                (element(2), ToyGroup::from(0xff)),
            ]);
            check::<4>(&terms);
            check::<5>(&terms);
        }

        /// Signed digits can be negative, and the window above the top bit of
        /// a scalar can have a digit. Only some scalars show an error there:
        /// each bit set up to the end of a window, only the top bit of a
        /// window, and `p - 1`. Each gets a chain of its own, and all are one
        /// chain.
        #[test]
        fn window_edges() {
            let mut terms = terms::<25>();
            let (pairs, _) = terms.as_chunks_mut::<2>();
            for (count, [all_bits, top_bit]) in (1..=12).zip(pairs) {
                let bits = count * WINDOW;
                all_bits.1 = ToyGroup::from((1 << bits) - 1);
                top_bit.1 = ToyGroup::from(1 << (bits - 1));
            }
            terms[24].1 = -ToyGroup::ONE;
            for term in &terms {
                check::<1>(core::slice::from_ref(term));
            }
            check::<25>(&terms);
        }
    }
}

/// Pippenger multi-scalar multiplication with buckets, for many terms.
#[cfg(feature = "alloc")]
mod pippenger {
    use super::{bit_len, digit};
    use crate::common::scalar_to_le_bytes;
    use crate::{Scalar, Suite};
    use alloc::vec;
    use alloc::vec::Vec;
    use group::Group;
    use group::ff::{Field, PrimeField};

    /// Number of terms from which [`pippenger`] is faster than Straus with one
    /// chain: about 120 on Bandersnatch and 180 on Decaf448.
    pub(super) const MIN_TERMS: usize = 128;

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
    /// the bucket of its [`digit`], then the [`weighted_sum`] of the buckets.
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
        let mut buckets = vec![S::Group::identity(); 1 << (window - 1)];
        let mut sum = S::Group::identity();
        for start in (0..bit_len + 1).step_by(window).rev() {
            for _ in 0..window {
                sum = sum.double();
            }
            buckets.fill(S::Group::identity());
            for ((element, _), bytes) in terms.iter().zip(&scalars) {
                add_to_bucket(&mut buckets, digit(bytes, bit_len, start, window), element);
            }
            sum += weighted_sum(&buckets);
        }
        sum
    }

    /// Multiples `2^(w i) * P` of fixed elements `P`, one for each window `i`
    /// of `w` bits of a scalar, so that a sum of these elements needs no
    /// doubles.
    #[derive(Clone)]
    pub(crate) struct Tables<S: Suite> {
        window: usize,
        /// The multiples of each element, one element after the other.
        multiples: Vec<S::Group>,
    }

    #[cfg_attr(not(feature = "oom"), allow(dead_code))]
    impl<S: Suite> Tables<S> {
        /// Tables with windows of `log2(n) + 2` bits for `n` elements: the
        /// `2^w` additions of the buckets are then a small part of the sum.
        pub(crate) fn new(elements: &[S::Group]) -> Self {
            let window = elements.len().checked_ilog2().unwrap_or(0) as usize + 2;
            Self::with_window(elements, window)
        }

        fn with_window(elements: &[S::Group], window: usize) -> Self {
            let count = window_count::<S>(window);
            let mut multiples = Vec::with_capacity(elements.len() * count);
            for element in elements {
                let mut multiple = *element;
                multiples.push(multiple);
                for _ in 1..count {
                    for _ in 0..window {
                        multiple = multiple.double();
                    }
                    multiples.push(multiple);
                }
            }
            Self { window, multiples }
        }

        /// `sum_k scalars[k] * P_k`. Variable time: use it only for public
        /// values.
        ///
        /// With few non-zero scalars, the `2^w` additions of the buckets cost
        /// more than the doubles of [`super::linear_combination`], which then
        /// makes the sum. The limit comes from timings of Bandersnatch and
        /// Decaf448.
        pub(crate) fn linear_combination(
            &self,
            scalars: impl IntoIterator<Item = Scalar<S>>,
        ) -> S::Group {
            let count = window_count::<S>(self.window);
            let terms: Vec<_> = self
                .multiples
                .chunks_exact(count)
                .zip(scalars)
                .filter(|(_, scalar)| !scalar.is_zero_vartime())
                .collect();
            if 2 * terms.len() * count < 1 << self.window {
                let terms = terms.into_iter();
                return super::linear_combination::<S>(
                    terms.map(|(multiples, scalar)| (multiples[0], scalar)),
                );
            }
            self.with_buckets(terms)
        }

        /// Each term has the multiples of its element. Add the multiple of
        /// each window to the bucket of its [`digit`], then the
        /// [`weighted_sum`] of the buckets.
        fn with_buckets<'a>(
            &self,
            terms: impl IntoIterator<Item = (&'a [S::Group], Scalar<S>)>,
        ) -> S::Group {
            let mut buckets = vec![S::Group::identity(); 1 << (self.window - 1)];
            for (multiples, scalar) in terms {
                let bytes = scalar_to_le_bytes(&scalar);
                let bit_len = bit_len(&bytes);
                let starts = (0..=bit_len).step_by(self.window);
                for (start, multiple) in starts.zip(multiples) {
                    let digit = digit(&bytes, bit_len, start, self.window);
                    add_to_bucket(&mut buckets, digit, multiple);
                }
            }
            weighted_sum(&buckets)
        }
    }

    /// Number of signed digits of `window` bits of a scalar: the window above
    /// the top bit can have a digit.
    fn window_count<S: Suite>(window: usize) -> usize {
        (Scalar::<S>::NUM_BITS as usize + 1).div_ceil(window)
    }

    /// Add `element` to the bucket of `digit`, or subtract it for a negative
    /// digit.
    fn add_to_bucket<G: Group>(buckets: &mut [G], digit: isize, element: &G) {
        match digit {
            0 => {}
            1.. => buckets[digit.unsigned_abs() - 1] += element,
            _ => buckets[digit.unsigned_abs() - 1] -= element,
        }
    }

    /// `sum_d d * buckets[d - 1]`, with a running sum from the last bucket.
    fn weighted_sum<G: Group>(buckets: &[G]) -> G {
        let mut running = G::identity();
        let mut sum = G::identity();
        for bucket in buckets.iter().rev() {
            running += bucket;
            sum += running;
        }
        sum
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

        /// Check the sum of `terms` with the tables of their elements: with the
        /// buckets alone, and with the choice of `linear_combination`.
        fn check_tables(terms: &[(ToyGroup, ToyGroup)], window: usize) {
            let count = terms.len();
            let elements: Vec<_> = terms.iter().map(|(element, _)| *element).collect();
            let scalars = terms.iter().map(|(_, scalar)| *scalar);
            let tables = Tables::<TestSuite>::with_window(&elements, window);
            let multiples = tables
                .multiples
                .chunks_exact(window_count::<TestSuite>(window));
            let expected = sum_of_products(terms);
            assert_eq!(
                tables.with_buckets(multiples.zip(scalars.clone())),
                expected,
                "buckets, {count} terms, window {window}"
            );
            assert_eq!(
                tables.linear_combination(scalars),
                expected,
                "{count} terms, window {window}"
            );
        }

        /// The tables hold one multiple of each element for each window, and
        /// the last window can pass the top bit. With few non-zero scalars,
        /// `linear_combination` does not use the buckets, and the counts are
        /// on both sides of that limit.
        #[test]
        fn tables_equal_the_sum_of_products() {
            for count in 0..=40 {
                let mut terms = terms(count);
                if count > 3 {
                    terms[1].0 = ToyGroup::identity();
                    terms[2].1 = ToyGroup::ZERO;
                    terms[3].1 = -ToyGroup::ONE;
                }
                for window in 1..=8 {
                    check_tables(&terms, window);
                }
            }
        }

        /// The tables use the signed digits of `with_window`, and each scalar
        /// has its own number of windows. The scalars that show an error in
        /// the digits must also give the sum with the tables, alone and
        /// together.
        #[test]
        fn tables_window_edges() {
            for window in 1..=8 {
                let edges = (1..=60 / window).flat_map(|count| {
                    let bits = count * window;
                    [(1 << bits) - 1, 1 << (bits - 1)]
                });
                let scalars: Vec<_> = edges.map(ToyGroup::from).chain([-ToyGroup::ONE]).collect();
                let elements = terms(scalars.len()).into_iter().map(|(element, _)| element);
                let terms: Vec<_> = elements.zip(scalars).collect();
                for term in &terms {
                    check_tables(core::slice::from_ref(term), window);
                }
                check_tables(&terms, window);
            }
        }

        /// The window of the tables comes from the number of elements, so
        /// each number must give a valid window, also 0 and 1.
        #[test]
        fn tables_window_from_the_count() {
            for count in [0, 1, 2, 100, 1000] {
                let terms = terms(count);
                let elements: Vec<_> = terms.iter().map(|(element, _)| *element).collect();
                let scalars = terms.iter().map(|(_, scalar)| *scalar);
                assert_eq!(
                    Tables::<TestSuite>::new(&elements).linear_combination(scalars),
                    sum_of_products(&terms),
                    "{count} terms"
                );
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
