//! Visibility / compile-fail evidence for the HK4 I5 cutover capability.
//!
//! With the `cutover` feature off (the default for library consumers) the
//! cutover seal cannot be called from outside `symvault-hk`: the token has no
//! public constructor and `for_cutover` requires one. The workspace
//! `--all-features` gate enables the feature, so this probe is intentionally
//! absent there; the production caller is covered by the HK3 tests.

#![cfg(not(feature = "cutover"))]

#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild spawns the compiler; Miri cannot run processes"
)]
fn for_cutover_requires_a_capability_token() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/cutover_without_capability.rs");
}
