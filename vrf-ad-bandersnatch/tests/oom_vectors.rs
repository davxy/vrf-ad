//! Fixed vectors of the suites with the one-out-of-many membership proof, from
//! the second implementation in `scripts/vectors/bandersnatch.py`.

use vrf_ad::test_utils::vectors_agree;
use vrf_ad_bandersnatch::{v1, v2};

/// Other bytes for the same suite identifier break the stored keys, outputs
/// and proofs of its users.
#[test]
fn bandersnatch_v1() {
    vectors_agree::<v1::BandersnatchSha512Ell2>(include_str!(
        "../data/vectors/bandersnatch_sha-512_ell2_oom.json"
    ));
}

/// The same as [`bandersnatch_v1`], for the other hash-to-group.
#[test]
fn bandersnatch_v2() {
    vectors_agree::<v2::BandersnatchSha512Ell2>(include_str!(
        "../data/vectors/bandersnatch_v2_sha-512_ell2_oom.json"
    ));
}
