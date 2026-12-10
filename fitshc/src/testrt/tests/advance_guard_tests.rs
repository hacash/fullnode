// IA-TESTRT-02 regression: the advance block-count guard. The prelude
// `advance u64::MAX` used to reach the driver's `k + 1` height-base
// arithmetic (debug: "attempt to add with overflow" panic at the fold
// site; release: a wrapped base followed by a huge `with_capacity`
// allocation downstream), and the `test.advance` hook had NO block-count
// guard at all (a massive empty-block loop → abort/hang). Both surfaces must now be
// directed errors naming "advance" and "blocks", never a panic/abort.

use super::*;

fn opts(state: Option<PathBuf>, debug: bool) -> TestRtOptions {
    TestRtOptions {
        state,
        bless: false,
        locked: false,
        ignore_lock_height: false,
        debug_mode: debug,
        guards: GuardConfig::default(),
        selectors: Vec::new(),
        json: false,
        prune: false,
        assert_lines: false,
        require_as_assert: false,
        guard_level: vm::lang::syntax::GuardLevel::L2,
        verbose: false,
        cli: Default::default(),
    }
}

fn scratch_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("testrt-adv-guard-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The A2 probe A (`k_overflow.test.fitsh`), GP-B1 T2 migrated: the
/// declaration-area `advance` retired, so its every spelling —
/// `u64::MAX` included — is now a directed file-level PARSE error; the
/// run never reaches the k arithmetic (the no-panic property the probe
/// pinned). The block cap itself lives on the hook surface
/// (`hook_advance_above_the_cap_is_a_directed_root_failure`).
#[test]
fn retired_prelude_advance_is_a_file_level_parse_error_not_a_panic() {
    let dir = scratch_dir("prelude");
    let entry = dir.join("kof.test.fitsh");
    std::fs::write(
        &entry,
        r#"pragma fitsh 1.0.0
debug kof {
    lib main = 255
    lib test = 254
    advance 18446744073709551615

    function probe() {
        assert test.height() >= 0
    }
}
"#,
    )
    .unwrap();
    let report = run_test_file(&entry, opts(None, false));
    let err = report
        .error
        .unwrap_or_else(|| panic!("must be a file-level error: {:?}", report.roots));
    assert!(err.contains("advance"), "{err}");
    assert!(err.contains("unexpected"), "{err}");
}

/// `test.advance(u64::MAX)` in a root must fail THAT root with a
/// directed guard error (in-process `run_test_file`: a failing root is
/// a red `FileReport` and never exits — the WP3 test convention).
/// Before the guard this allocation-aborted the whole process.
#[test]
fn hook_advance_above_the_cap_is_a_directed_root_failure() {
    let dir = scratch_dir("hook");
    let entry = dir.join("hookcap.test.fitsh");
    std::fs::write(
        &entry,
        r#"pragma fitsh 1.0.0
debug cap {
    lib main = 255
    lib test = 254
    account alice = "cap-alice"

    function big() {
        test.advance(18446744073709551615)
    }
}
"#,
    )
    .unwrap();
    let report = run_test_file(&entry, opts(None, true));
    assert!(report.error.is_none(), "root failure, not a file error");
    assert_eq!(report.roots.len(), 1);
    assert!(!report.roots[0].ok, "the root must fail");
    let failure = report.roots[0]
        .failure
        .as_ref()
        .map(String::as_str)
        .unwrap_or("no failure text");
    assert!(failure.contains("advance"), "{failure}");
    assert!(failure.contains("blocks"), "{failure}");
}
