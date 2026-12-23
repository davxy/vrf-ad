//! Fixed vectors of the suite, from the second implementation in
//! `scripts/vectors/decaf448.py`.

use vrf_ad::test_utils::vectors_agree;
use vrf_ad_decaf448::Decaf448Shake256;

/// Other bytes for the same suite identifier break the stored keys, outputs
/// and proofs of its users.
#[test]
fn decaf448_shake256() {
    vectors_agree::<Decaf448Shake256>(include_str!("../data/vectors/decaf448_shake256.json"));
}
