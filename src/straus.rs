//! Straus multi-scalar multiplication with a window of one bit: one chain of
//! doublings for a group of terms. See the Handbook of Elliptic and
//! Hyperelliptic Curve Cryptography, Algorithm 9.23. With `alloc`, many terms
//! go to Pippenger.

use crate::common::{MAX_INTEGER_LEN, scalar_to_le_bytes};
#[cfg(feature = "alloc")]
use crate::pippenger::{MIN_TERMS, pippenger};
use crate::{Element, Scalar, Suite};
use group::Group;
use group::ff::{Field, PrimeField};

/// Number of terms in one pass. The table of a pass has `2^GROUP_LEN`
/// elements.
const GROUP_LEN: usize = 4;

/// `sum_i scalar_i * element_i`: Pippenger from `MIN_TERMS` terms with
/// `alloc`, else Straus. Variable time: use it only for public values.
pub(crate) fn linear_combination<S: Suite>(
    terms: impl IntoIterator<Item = (Element<S>, Scalar<S>)>,
) -> Element<S> {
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

/// `sum_i scalar_i * element_i`, with one pass for each group of
/// `GROUP_LEN` terms.
fn straus<S: Suite>(terms: impl IntoIterator<Item = (Element<S>, Scalar<S>)>) -> Element<S> {
    let mut terms = terms.into_iter();
    let mut group = [(Element::<S>::identity(), Scalar::<S>::ZERO); GROUP_LEN];
    let mut sum = Element::<S>::identity();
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
fn pass<S: Suite>(terms: &[(Element<S>, Scalar<S>)]) -> Element<S> {
    let mut table = [Element::<S>::identity(); 1 << GROUP_LEN];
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

    let mut sum = Element::<S>::identity();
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
            linear_combination::<TestSuite>(terms.iter().copied()),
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

    /// With `alloc`, the sum changes from Straus to Pippenger at
    /// `MIN_TERMS`, and both sides of that limit must give the same sum.
    #[cfg(feature = "alloc")]
    #[test]
    fn pippenger_limit() {
        let large = -ToyGroup::from(0x5eed).invert().unwrap();
        let terms: alloc::vec::Vec<_> = (0..MIN_TERMS as u64 + 2)
            .map(|index| (ToyGroup::from(index + 1), large.pow_vartime([index + 1])))
            .collect();
        for count in MIN_TERMS - 1..=terms.len() {
            check(&terms[..count]);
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
