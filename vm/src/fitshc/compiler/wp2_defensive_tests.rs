//! WP2 F2.11 defensive-package checks.

/// F2.11-3: warnings raised by regions both flavor passes carry appear
/// once — the pass-1 and pass-2 warning lists are merged with an
/// order-preserving dedup (pre-fix the pragma patch warning printed
/// twice for any marked file).
#[test]
fn dual_pass_warnings_are_deduplicated() {
    // The patch-version warning fires on every pass (the pragma is in
    // both artifacts); the debug/release markers force pass 2 to run.
    let src = "pragma fitsh 1.0.7\ncontract C {\n    function f(x: u64) -> u64 {\n        debug log('d', x)\n        release x = x + 1\n        return x\n    }\n}\n";
    let (_, warnings) = crate::fitshc::compile_with_warnings(src).unwrap();
    let patch_warnings = warnings
        .iter()
        .filter(|w| w.contains("patch version"))
        .count();
    assert_eq!(
        patch_warnings, 1,
        "the dual-pass warning must be deduplicated: {warnings:?}"
    );
    assert!(!warnings.is_empty(), "the warning itself must survive");
}
