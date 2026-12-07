use vrf_ad::Suite;

/// Benchmark ID: `SUITE_ID/operation`.
pub fn bench_id<S: Suite>(operation: &str) -> String {
    let suite = str::from_utf8(S::SUITE_ID).expect("SUITE_ID is UTF-8");
    format!("{suite}/{operation}")
}

/// Run a benchmark function for each suite.
macro_rules! for_each_suite {
    ($c:expr, $fn:ident) => {
        $fn::<vrf_ad::suites::bandersnatch::BandersnatchSha512Ell2>($c);
        $fn::<vrf_ad::suites::decaf448::Decaf448Shake256>($c);
    };
}
