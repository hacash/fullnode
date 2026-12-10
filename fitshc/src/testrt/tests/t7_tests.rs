// ---------------------------------------------------------------------------
// BUILD-TEST-PLAN T7 (§10.9): a failed root never blesses (the old lock's
// entry survives; --prune drops it); the view layer never writes the disk.
// ---------------------------------------------------------------------------

use super::*;

fn scratch_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("testrt-t7-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn opts(state: Option<PathBuf>, bless: bool, debug: bool) -> TestRtOptions {
    TestRtOptions {
        state,
        bless,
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

const STATE: &str = r#"{
    "height": 100000,
    "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
    "balances": {
        "alice": { "hac": "100:248" }
    },
    "storage": {}
}"#;

/// Two roots. `red` is rewritten between the bless runs: it passes
/// (advance(1)) for the base bless and fails (require 1, false) for the
/// failing bless — the same file otherwise, so the lock shapes line up.
const RED_OK: &str = r#"pragma fitsh 1.0.0
debug pick {
    lib main = 255
    lib test = 254
    account alice = "t7-alice"

    function green() {
        test.advance(1)
    }

    function red() {
        test.advance(1)
    }
}
"#;
const RED_FAIL: &str = r#"pragma fitsh 1.0.0
debug pick {
    lib main = 255
    lib test = 254
    account alice = "t7-alice"

    function green() {
        test.advance(1)
    }

    function red() {
        require 1, false
    }
}
"#;

/// The `[pick::<id>]` block of a lock text (up to the next entry
/// header) — the byte-for-byte comparison anchor.
fn block_of(text: &str, id: &str) -> String {
    let start = text.find(&format!("[pick::{id}]")).expect("entry block");
    let end = text[start..]
        .find("\n[")
        .map(|i| start + i + 1)
        .unwrap_or(text.len());
    text[start..end].to_string()
}

/// §10.9 acceptance: a FAILED root does not write a new lock entry —
/// the old lock's entry for its base survives byte for byte — the
/// report stays red and `not_blessed` counts it; `--prune` drops the
/// old entry instead.
#[test]
fn bless_keeps_the_failed_roots_old_entry() {
    let dir = scratch_dir("bless-failed");
    let entry = dir.join("pick.test.fitsh");
    let state_path = dir.join("state.json");
    std::fs::write(&state_path, STATE).unwrap();
    let lock_path = dir.join("pick.test.fitsh.release.lock");

    // Base bless: both roots green.
    std::fs::write(&entry, RED_OK).unwrap();
    let report = run_test_file(&entry, opts(Some(state_path.clone()), true, false));
    assert!(
        report.ok(),
        "base bless green: {:?}",
        report
            .roots
            .iter()
            .map(|r| (&r.id, &r.failure))
            .collect::<Vec<_>>()
    );
    assert_eq!(report.not_blessed, 0);
    let base_lock = std::fs::read_to_string(&lock_path).unwrap();
    assert!(base_lock.contains("[pick::green]") && base_lock.contains("[pick::red]"));

    // `red` now fails. A full bless must NOT write its new (failing)
    // entries — the old block survives byte for byte.
    std::fs::write(&entry, RED_FAIL).unwrap();
    let report = run_test_file(&entry, opts(Some(state_path.clone()), true, false));
    assert!(!report.ok(), "the failing root must fail the report");
    assert_eq!(report.failed, 1);
    assert_eq!(report.passed, 1);
    assert_eq!(
        report.not_blessed, 1,
        "the failed root is the not-blessed count"
    );
    assert!(report.error.is_none(), "root failure, not a file error");
    let after_lock = std::fs::read_to_string(&lock_path).unwrap();
    assert_eq!(
        block_of(&after_lock, "red"),
        block_of(&base_lock, "red"),
        "the failed root's OLD entry must survive byte for byte:\n--- base:\n{}\n--- now:\n{}",
        block_of(&base_lock, "red"),
        block_of(&after_lock, "red")
    );
    assert!(
        !after_lock.contains("require failed"),
        "the failing run's entry must not enter the lock: {after_lock}"
    );
    assert!(
        !after_lock.contains("revert ="),
        "no revert line may be written either: {after_lock}"
    );
    // The green root DID refresh.
    assert_eq!(
        block_of(&after_lock, "green"),
        block_of(&base_lock, "green")
    );

    // A normal (non-bless) run still sees the drift for `red` (the old
    // entry no longer matches what the root produces now).
    let report = run_test_file(&entry, opts(Some(state_path.clone()), false, false));
    assert!(!report.ok());
    assert_eq!(
        report.lock_mismatches.len(),
        1,
        "the stale red entry is a mismatch"
    );

    // --prune: the failed root vanishes (no new entry, no old entry).
    let mut o = opts(Some(state_path), true, false);
    o.prune = true;
    let report = run_test_file(&entry, o);
    assert!(!report.ok());
    assert_eq!(report.not_blessed, 1);
    let pruned = std::fs::read_to_string(&lock_path).unwrap();
    assert!(pruned.contains("[pick::green]"), "{pruned}");
    assert!(
        !pruned.contains("[pick::red]"),
        "prune drops the failed root's old entry: {pruned}"
    );
}

/// BTP-T9 (T7 §10.9): "not blessed" is a BLESS-only notion. A plain or
/// `--locked` run writes no lock at all, so a failed root there must not
/// produce the count — the old code took `failed_bases.len()`
/// unconditionally, and every red `--locked` summary/JSON document said
/// `, N not blessed` (the renderers only print it when non-zero).
#[test]
fn not_blessed_count_is_bless_only() {
    let dir = scratch_dir("not-blessed");
    let entry = dir.join("pick.test.fitsh");
    let state_path = dir.join("state.json");
    std::fs::write(&state_path, STATE).unwrap();
    std::fs::write(&entry, RED_FAIL).unwrap();

    // Plain run (the lock is absent — nothing to bless).
    let report = run_test_file(&entry, opts(Some(state_path.clone()), false, false));
    assert!(!report.ok(), "the red root fails the report");
    assert_eq!(report.failed, 1);
    assert_eq!(
        report.not_blessed, 0,
        "a plain run never withholds a bless (no lock is written)"
    );
    assert!(!report.lock_written);

    // --locked run: same law (T7: `--locked` rejects new tests, it does
    // not bless).
    let mut o = opts(Some(state_path.clone()), false, false);
    o.locked = true;
    let report = run_test_file(&entry, o);
    assert!(!report.ok(), "the red root fails the report");
    assert_eq!(report.failed, 1);
    assert!(
        !report.lock_mismatches.is_empty(),
        "a locked run without a lock file is a mismatch"
    );
    assert_eq!(
        report.not_blessed, 0,
        "`--locked` must never report `not blessed`"
    );
    assert!(!report.lock_written);

    // A bless keeps the T7 law: the failed root is withheld (counted).
    let report = run_test_file(&entry, opts(Some(state_path), true, false));
    assert!(!report.ok());
    assert_eq!(
        report.not_blessed, 1,
        "a bless still counts the withheld root"
    );
    assert!(report.lock_written);
}

/// §10.9 acceptance, selector-scoped: a bless that selected ONLY the
/// failing root writes nothing new for it and keeps its old entry; the
/// unselected root's entries are untouched (WP3 F3.3 law, unchanged).
#[test]
fn scoped_bless_of_a_failing_root_keeps_its_old_entry() {
    let dir = scratch_dir("scoped-bless-failed");
    let entry = dir.join("pick.test.fitsh");
    let state_path = dir.join("state.json");
    std::fs::write(&state_path, STATE).unwrap();
    let lock_path = dir.join("pick.test.fitsh.release.lock");

    std::fs::write(&entry, RED_OK).unwrap();
    assert!(
        run_test_file(&entry, opts(Some(state_path.clone()), true, false)).ok(),
        "base bless"
    );
    let base_lock = std::fs::read_to_string(&lock_path).unwrap();

    std::fs::write(&entry, RED_FAIL).unwrap();
    let mut o = opts(Some(state_path), true, false);
    o.selectors = vec!["pick::red".to_string()];
    let report = run_test_file(&entry, o);
    assert!(!report.ok());
    assert_eq!(report.not_blessed, 1);
    let merged = std::fs::read_to_string(&lock_path).unwrap();
    assert_eq!(
        block_of(&merged, "red"),
        block_of(&base_lock, "red"),
        "the failed selected root keeps its old entry"
    );
    assert_eq!(
        block_of(&merged, "green"),
        block_of(&base_lock, "green"),
        "the unselected root's entry is untouched"
    );
}

/// §10.9 acceptance: the view layer's writes never reach the disk —
/// reads resolve overlay-first, fall through to the frozen disk root,
/// and the settled disk stays byte-identical.
#[test]
fn view_layer_writes_never_reach_the_disk() {
    let mut ex = SimExec::from_state_json(None, &std::collections::HashMap::new()).unwrap();
    let who = holder_addr(0x77);
    ex.set_hac(&who, &Amount::mei(3)).unwrap();
    let mut key = vec![0x0b];
    key.extend_from_slice(who.as_bytes());
    let base_value = ex
        .chain
        .state_get(&key)
        .unwrap()
        .expect("balance key settled");
    let entries_before = ex.chain.disk_entries();

    let mut layer = ViewLayer::new(ex.chain.read_view());
    // Base read falls through.
    assert_eq!(
        StateRead::get(&layer, &key).unwrap().as_deref(),
        Some(base_value.as_slice())
    );
    // A write lands in the overlay only.
    layer.set(&key, b"view-local".to_vec());
    assert_eq!(
        StateRead::get(&layer, &key).unwrap().as_deref(),
        Some(&b"view-local"[..])
    );
    // A del shadows the base (no fall-through to the settled value).
    layer.del(&key);
    assert_eq!(StateRead::get(&layer, &key).unwrap(), None);
    // Absent keys behave the same (overlay-local).
    layer.set(b"t7-absent", b"v".to_vec());
    assert_eq!(
        StateRead::get(&layer, b"t7-absent").unwrap().as_deref(),
        Some(&b"v"[..])
    );

    // The settled disk is untouched — same entries, same key bytes.
    assert_eq!(
        ex.chain.disk_entries(),
        entries_before,
        "no view write may reach the disk"
    );
    assert_eq!(
        ex.chain.state_get(&key).unwrap().as_deref(),
        Some(base_value.as_slice())
    );
}

fn holder_addr(seed: u8) -> Address {
    let mut bytes = [0u8; Address::SIZE];
    bytes[0] = Address::VERSION_PRIVAKEY;
    bytes[1] = seed;
    Address::from(bytes)
}
