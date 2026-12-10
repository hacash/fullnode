// ---------------------------------------------------------------------------
// IMP-3 (retrospective item 3): the debug-segment const's folded override
// chain, pinned through a REAL run. toml [const] (2) < state.json `const`
// (3) < CLI `--const` (4) — the winning value injects into the root unit,
// so `assert N == k` passes only for the winning layer's value.
// ---------------------------------------------------------------------------

use super::*;

fn scratch_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("testrt-imp3-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

const SRC: &str = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254

    const N: u64

    function root_n() {
        assert N == 3
    }
}
"#;

fn opts_with_cli(state_path: PathBuf, cli_n: Option<u128>) -> TestRtOptions {
    let consts = match cli_n {
        Some(n) => vec![("N".to_string(), vm::fitshc::ConstOverride::Int(n))],
        None => Vec::new(),
    };
    TestRtOptions {
        state: Some(state_path),
        bless: false,
        locked: false,
        ignore_lock_height: false,
        debug_mode: false,
        guards: GuardConfig::default(),
        selectors: Vec::new(),
        json: false,
        prune: false,
        assert_lines: false,
        require_as_assert: false,
        guard_level: vm::lang::syntax::GuardLevel::L2,
        verbose: false,
        cli: crate::testrt_front::RunOverrides {
            addrs: Default::default(),
            consts,
        },
    }
}

/// The full ordering pin: state.json (2) beats fitsh.toml [const] (1);
/// CLI (3) beats state.json; and a disagreeing CLI really overrides
/// (the assert expects 3, CLI supplies 4 → the root must FAIL — the
/// winner is 4, not the state's 2 or the toml's 1).
#[test]
fn imp3_segment_const_chain_priority_end_to_end() {
    let dir = scratch_dir("priority");
    std::fs::write(dir.join("fitsh.toml"), "[const]\nN = \"1\"\n").unwrap();
    std::fs::write(dir.join("p.test.fitsh"), SRC).unwrap();
    std::fs::write(
        dir.join("state.json"),
        "{\"height\": 100000, \"const\": {\"N\": \"2\"}}",
    )
    .unwrap();
    let entry = dir.join("p.test.fitsh");
    let state_path = dir.join("state.json");

    // state.json (2) > toml (1): the assert expects 3, so this run must
    // FAIL — had toml's 1 won, the value would differ; had the const
    // not resolved through the chain at all, the prepare itself would
    // error. A failing root here proves the segment const carried the
    // state layer's value (2 ≠ 3) — i.e. state beat toml.
    let report = run_test_file(&entry, opts_with_cli(state_path.clone(), None));
    assert_eq!(
        (report.passed, report.failed),
        (0, 1),
        "state's 2 must win over toml's 1 (assert == 3 fails): {report:?}"
    );

    // CLI (3) > state.json (2) > toml (1): the root passes.
    let report = run_test_file(&entry, opts_with_cli(state_path.clone(), Some(3)));
    assert_eq!(
        (report.passed, report.failed),
        (1, 0),
        "CLI's 3 must win the whole chain: {report:?}"
    );

    // …and a disagreeing CLI really overrides: 4 makes the same assert
    // fail (the winner is 4, not the state's 2).
    let report = run_test_file(&entry, opts_with_cli(state_path, Some(4)));
    assert_eq!(
        (report.passed, report.failed),
        (0, 1),
        "CLI's 4 must override the state's 2 (assert == 3 fails): {report:?}"
    );
}

/// All sources empty → the prepare (inside run_test_file) fails with the
/// directed error naming the const.
#[test]
fn imp3_segment_const_all_sources_empty_run_path() {
    let dir = scratch_dir("empty");
    std::fs::write(dir.join("p.test.fitsh"), SRC).unwrap();
    let report = run_test_file(&dir.join("p.test.fitsh"), {
        TestRtOptions {
            state: None,
            bless: false,
            locked: false,
            ignore_lock_height: false,
            debug_mode: false,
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
    });
    let err = format!("{report:?}");
    assert!(
        err.contains("no initial value") && err.contains("no override provides one"),
        "{err}"
    );
}
