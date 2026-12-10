// ---------------------------------------------------------------------------
// WP3 tests (F3.1 selectors, F3.2 debug-flavor lock contract, F3.3 merge bless)
// ---------------------------------------------------------------------------

use super::*;

const STATE: &str = r#"{
    "height": 100000,
    "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
    "balances": {
        "alice": { "hac": "100:248" }
    },
    "storage": {}
}"#;

/// Two green roots. Every `run_test_file` call in this module must
/// return: the run driver is a plain function — a failing root is a red
/// `FileReport`, never a process exit (the exit(1) lives in the CLI
/// layer) — so the failing-root surface (`BAD` below) is safe to run
/// in-process (T9 D3: the wording used to claim a `--debug` mode that
/// "never exits").
const PICK: &str = r#"pragma fitsh 1.0.0
debug pick {
    lib main = 255
    lib test = 254
    account alice = "wp3-alice"

    function root_ok() {
        test.advance(1)
    }

    function root_two() {
        test.advance(2)
    }
}
"#;

/// One failing root — the red-report surface: a root failure is a red
/// `FileReport` (F3.2: no process exit, no lock write).
const BAD: &str = r#"pragma fitsh 1.0.0
debug pick {
    lib main = 255
    lib test = 254
    account alice = "wp3-alice"

    function root_bad() {
        require 1, false
    }
}
"#;

fn scratch_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("testrt-wp3-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn opts(state: Option<PathBuf>, bless: bool, locked: bool, debug: bool) -> TestRtOptions {
    TestRtOptions {
        state,
        bless,
        locked,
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

/// The `[pick::root_two]` block of a lock text (up to the next entry
/// header), used as the byte-for-byte merge anchor.
fn two_block(text: &str) -> String {
    let start = text.find("[pick::root_two]").expect("root_two block");
    let end = text[start..]
        .find("\n[")
        .map(|i| start + i + 1)
        .unwrap_or(text.len());
    text[start..end].to_string()
}

// ---- F3.1: selector surface ----

#[test]
fn selector_parser_accepts_pairs_and_lists() {
    let raw: Vec<String> = ["sec::root".to_string(), "[a::b, c::d]".to_string()]
        .into_iter()
        .collect();
    let sel = parse_selectors(&raw).expect("parse");
    assert_eq!(
        sel,
        vec![
            ("sec".to_string(), "root".to_string()),
            ("a".to_string(), "b".to_string()),
            ("c".to_string(), "d".to_string()),
        ]
    );
    // Duplicates collapse.
    let dup: Vec<String> = ["x::y".to_string(), "[x::y, x::y]".to_string()]
        .into_iter()
        .collect();
    assert_eq!(parse_selectors(&dup).unwrap().len(), 1);
    // Whitespace-tolerant list.
    let spaced: Vec<String> = ["[ p::q , r::s ]".to_string()].into_iter().collect();
    assert_eq!(
        parse_selectors(&spaced).unwrap(),
        vec![
            ("p".to_string(), "q".to_string()),
            ("r".to_string(), "s".to_string())
        ]
    );
}

#[test]
fn selector_parser_rejects_unsupported_forms_explicitly() {
    for bad in ["root", "", "::r", "s::", "s::a::b", "[s::a", "s::a]", "[]"] {
        let raw: Vec<String> = [bad.to_string()].into_iter().collect();
        let err = parse_selectors(&raw)
            .err()
            .unwrap_or_else(|| panic!("'{bad}' must be rejected"));
        assert!(err.contains("not supported"), "{bad}: {err}");
    }
}

#[test]
fn entry_base_id_strips_step_suffix() {
    assert_eq!(entry_base_id("sec::root"), "sec::root");
    assert_eq!(entry_base_id("sec::root#3"), "sec::root");
}

#[test]
fn selector_scoped_bless_writes_only_selected_roots() {
    let dir = scratch_dir("sel-bless");
    let entry = dir.join("pick.test.fitsh");
    std::fs::write(&entry, PICK).unwrap();
    let state_path = dir.join("state.json");
    std::fs::write(&state_path, STATE).unwrap();
    let mut o = opts(Some(state_path), true, false, false);
    o.selectors = vec!["pick::root_ok".to_string()];
    assert!(run_test_file(&entry, o).ok(), "selected root runs");
    let lock_text = std::fs::read_to_string(dir.join("pick.test.fitsh.release.lock")).unwrap();
    assert!(lock_text.contains("[pick::root_ok]"));
    assert!(
        !lock_text.contains("[pick::root_two]"),
        "unselected root must not enter the lock: {lock_text}"
    );
}

#[test]
fn selector_scoped_locked_ignores_unselected_entries() {
    let dir = scratch_dir("sel-locked");
    let entry = dir.join("pick.test.fitsh");
    std::fs::write(&entry, PICK).unwrap();
    let state_path = dir.join("state.json");
    std::fs::write(&state_path, STATE).unwrap();
    // Full bless first (both roots green — no exit).
    assert!(
        run_test_file(&entry, opts(Some(state_path.clone()), true, false, false)).ok(),
        "full bless"
    );
    let lock_path = dir.join("pick.test.fitsh.release.lock");
    // Drift inside the UNSELECTED root_two block (an extra line), then a
    // locked run over root_ok only must not see it.
    let text = std::fs::read_to_string(&lock_path).unwrap();
    let drifted = text.replace(
        &two_block(&text),
        &two_block(&text).replace("result = ok", "result = ok\ndrift-marker = yes"),
    );
    assert_ne!(text, drifted, "fixture drift must change something");
    std::fs::write(&lock_path, drifted).unwrap();
    let mut o = opts(Some(state_path), false, true, false);
    o.selectors = vec!["pick::root_ok".to_string()];
    assert!(
        run_test_file(&entry, o).ok(),
        "selected compare green (drift ignored)"
    );
}

#[test]
fn flavor_selects_lock_file_name() {
    let dir = scratch_dir("flavor-lock");
    let entry = dir.join("pick.test.fitsh");
    std::fs::write(&entry, PICK).unwrap();
    let state_path = dir.join("state.json");
    std::fs::write(&state_path, STATE).unwrap();
    assert!(
        run_test_file(&entry, opts(Some(state_path.clone()), true, false, true)).ok(),
        "debug bless"
    );
    assert!(dir.join("pick.test.fitsh.lock").is_file());
    assert!(!dir.join("pick.test.fitsh.release.lock").is_file());
    assert!(
        run_test_file(&entry, opts(Some(state_path), true, false, false)).ok(),
        "release bless"
    );
    assert!(dir.join("pick.test.fitsh.release.lock").is_file());
}

#[test]
fn failing_root_lands_in_the_file_report() {
    let dir = scratch_dir("debug-fail");
    let entry = dir.join("pick.test.fitsh");
    std::fs::write(&entry, BAD).unwrap();
    let state_path = dir.join("state.json");
    std::fs::write(&state_path, STATE).unwrap();
    let mut o = opts(Some(state_path), true, false, true);
    o.selectors = vec!["pick::root_bad".to_string()];
    // BUILD-TEST-PLAN T1: a failing root is a red `FileReport` (failed
    // count + the root's failure text) — never a `Result` error and
    // never a silent skip.
    let report = run_test_file(&entry, o);
    assert!(!report.ok(), "failing root must fail the file report");
    assert_eq!(report.failed, 1);
    assert!(report.error.is_none(), "root failure, not a file error");
    let failure = report
        .roots
        .iter()
        .find_map(|r| r.failure.clone())
        .expect("the failing root carries its failure text");
    assert!(failure.contains("failed"), "{failure}");
}

// ---- F3.3: merge bless ----

#[test]
fn merge_bless_keeps_unselected_entries_byte_for_byte() {
    let dir = scratch_dir("merge-bless");
    let entry = dir.join("pick.test.fitsh");
    std::fs::write(&entry, PICK).unwrap();
    let state_path = dir.join("state.json");
    std::fs::write(&state_path, STATE).unwrap();
    // Full bless: both entries in the lock.
    assert!(
        run_test_file(&entry, opts(Some(state_path.clone()), true, false, false)).ok(),
        "full bless"
    );
    let lock_path = dir.join("pick.test.fitsh.release.lock");
    let full = std::fs::read_to_string(&lock_path).unwrap();
    // Simulated drift in root_two's block (the merge base differs).
    let drifted = full.replace(
        &two_block(&full),
        &two_block(&full).replace("result = ok", "result = ok\ndrift-marker = yes"),
    );
    std::fs::write(&lock_path, &drifted).unwrap();
    // Merge-bless root_ok only: root_ok refreshes, root_two's drift
    // survives byte for byte (NOT re-run).
    let mut o = opts(Some(state_path.clone()), true, false, false);
    o.selectors = vec!["pick::root_ok".to_string()];
    assert!(run_test_file(&entry, o).ok(), "merge bless");
    let merged = std::fs::read_to_string(&lock_path).unwrap();
    assert!(
        merged.contains("drift-marker = yes"),
        "drift must survive: {merged}"
    );
    assert_eq!(
        two_block(&merged),
        two_block(&drifted),
        "unselected block byte-identical"
    );
    // --prune: the old whole-write law — only the selected root remains.
    let mut o = opts(Some(state_path), true, false, false);
    o.prune = true;
    o.selectors = vec!["pick::root_ok".to_string()];
    assert!(run_test_file(&entry, o).ok(), "prune bless");
    let pruned = std::fs::read_to_string(&lock_path).unwrap();
    assert!(pruned.contains("[pick::root_ok]"));
    assert!(
        !pruned.contains("[pick::root_two]"),
        "prune drops the rest: {pruned}"
    );
}
