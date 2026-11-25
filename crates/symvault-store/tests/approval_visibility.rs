//! Compile as a downstream crate, the same visibility boundary crossed by
//! CLI, MCP and FFI. Pin the diagnostic, not just an arbitrary build failure.
#[test]
fn approval_capabilities_cannot_be_forged_or_omitted() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/ui/approval_api.rs");
    ui.compile_fail("tests/ui/approved_call_constructor.rs");
    ui.compile_fail("tests/ui/approved_call_fields.rs");
    ui.compile_fail("tests/ui/release_needs_approval.rs");
}
