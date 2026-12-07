//! O4 tests (plan §6 O4, spec §2.6/§2.8/§2.9): the `test.fail_kind /
//! fail_code / fail_value` hooks, the structural `code` feed, and the
//! failure report's appended call path. Every hook fact goes through the
//! REAL DSL path: a root submits a failing transaction, then asserts the
//! hooks against the receipt tuple — a wrong projection fails the root with
//! the assertion error, so the assertions are pinned end to end (the same
//! negative-test form the corpus uses).

#![cfg(test)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use field::Address;
use vm::{Value, calc_func_sign};

use crate::plan::DEFAULT_BASE_TIMESTAMP;
use crate::runner::ExecChain;
use crate::simexec::SimExec;
use crate::testrt_front;
use crate::testrt_front::PreparedSection;

use super::backend::run_root;
use super::dispatch::pack_tuple;
use super::fault::GuardConfig;

use super::*;

const INNER: &str = r#"pragma fitsh 1.0.0

contract Inner {
    function external need(n: u64) -> u64 {
        require 404, n < 10
        return n
    }

    function external boom() {
        throw "no way"
    }

    function external fine() -> u64 {
        return 7
    }
}
"#;

const HOOKED: &str = r#"pragma fitsh 1.0.0

// The receive hook fails inside the transfer's own Abst entry — the TRUE
// nested-entry carrier shape (ActCallError(95) on the way back).
contract Hooked {
    abstract PayableHAC(from_addr: address, hacash: bytes) {
        require 404, false
    }
}
"#;

const STATE: &str = r#"{
    "height": 100000,
    "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
    "balances": {
        "alice": { "hac": "100:248" },
        "bob": { "hac": "10:248" }
    },
    "storage": {}
}"#;

const SRC: &str = r#"pragma fitsh 1.0.0
debug hooks {
    lib main = 255
    lib test = 254
    account alice = "hooks-alice"
    account bob = "hooks-bob"
    deploy Inner = { by: alice, gas_max: 99 }
    deploy Hooked = { by: alice, gas_max: 99 }

    function direct_require(n: u64) {
        require 404, n > 100
    }

    function cross_throw(n: u64) {
        Inner.boom()
    }

    function cross_ok(n: u64) {
        var v = Inner.fine()
        assert v == 7
    }

    function cross_hook_permit(n: u64) {
        transfer_hac_to(Hooked, zhu_to_hac(n))
    }

    function tx_precheck(n: u64) {
        var v = Inner.fine()
        assert v == 7
    }

    // Top-level require: the hooks read the STRUCTURED facts (no text
    // parsing), `code` keeps its numeric face (the O4 differential: the
    // structural feed compares equal to the old text parse under the
    // DSL's value-based `==`).
    function hooks_top_require() {
        test.by(alice); test.gas(99)
        var r = main.direct_require(0)
        assert r["ok"] == false
        assert r["code"] == 404
        assert test.fail_kind(r) == "require"
        assert test.fail_code(r) == 150
        assert test.fail_value(r) == 404
    }

    // The status-values-expanded shape rides the same lookup law (the map's
    // six values in RECEIPT_KEYS order — a leading Bool is unambiguous).
    function hooks_expanded_shape() {
        test.by(alice); test.gas(99)
        var r = main.direct_require(0)
        assert r["ok"] == false
        assert test.fail_kind(r["ok"], r["error"], r["code"], r["gas_compute"], r["gas_resource"], r["gas_storage"]) == "require"
        assert test.fail_value(r["ok"], r["error"], r["code"], r["gas_compute"], r["gas_resource"], r["gas_storage"]) == 404
    }

    // Nested require (transfer-hook Abst entry): the hooks PENETRATE —
    // kind/code/value are the inner truth (150 / 404), not the ActCallError
    // carrier (95) the text shows. `code` stays nil: the structural feed
    // applies only at trap depth 0 (spec §2.6).
    function hooks_nested_require() {
        test.by(alice); test.gas(99)
        var r = main.cross_hook_permit(2)
        assert r["ok"] == false
        assert r["code"] is nil
        assert test.fail_kind(r) == "require"
        assert test.fail_code(r) == 150
        assert test.fail_value(r) == 404
    }

    // Throw: kind/code/value (151 / the thrown bytes).
    function hooks_throw() {
        test.by(alice); test.gas(99)
        var r = main.cross_throw(0)
        assert r["ok"] == false
        assert test.fail_kind(r) == "throw"
        assert test.fail_code(r) == 151
        assert test.fail_value(r) == "no way"
    }

    // A successful transaction yields NIL on all three (and so does a
    // receipt whose tx never reached a VM entry — the precheck failure's
    // dust balance below).
    function hooks_success_is_nil() {
        test.by(alice); test.gas(99)
        var r = main.cross_ok(0)
        assert r["ok"]
        assert test.fail_kind(r) is nil
        assert test.fail_code(r) is nil
        assert test.fail_value(r) is nil
    }

    // Precheck failure (the fee alone exceeds the dust balance): the tx
    // never entered a VM, so the hooks read nil.
    function hooks_precheck_is_nil() {
        test.set_hac(bob, zhu_to_hac(1))
        test.by(bob); test.gas(99)
        var r = main.tx_precheck(0)
        assert r["ok"] == false
        assert test.fail_kind(r) is nil
        assert test.fail_code(r) is nil
        assert test.fail_value(r) is nil
    }

    // A receipt that was never submitted in this root: the directed
    // expect_log-style error (same lookup law, hook-named message). The
    // forged receipt = the real one with one status value changed (the
    // gas_compute slot), so no history entry can match.
    function hooks_unknown_receipt_directed() {
        test.by(alice); test.gas(99)
        var r = main.cross_ok(0)
        assert r["ok"]
        var forged = test.fail_kind(r["ok"], r["error"], r["code"], 123456789, r["gas_resource"], r["gas_storage"])
        assert forged is nil
    }

    // The root's own assert failure feeds the report's call path (this
    // root FAILS — run through run_one below with expect_err).
    function root_assert_fail() {
        test.by(alice); test.gas(99)
        var r = main.cross_ok(0)
        assert r["ok"]
        assert 1 == 2
    }
}
"#;

// A root that submits a FAILING tx whose receipt the hooks then misread on
// purpose fails with the hook's own directed error (see the
// hooks_unknown_receipt_directed root) — the assertion error IS the
// projection pin (spec §2.9's "the root itself is expected to fail" form).

// ---------------------------------------------------------------------------
// Harness (same shape as exit_obs_tests.rs).
// ---------------------------------------------------------------------------

fn scratch_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("testrt-failhooks-{name}"));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn prepare_in(dir_name: &str) -> (PathBuf, testrt_front::PreparedFile, SimExec) {
    let dir = scratch_dir(dir_name);
    let entry = dir.join("hooks.test.fitsh");
    std::fs::write(&entry, SRC).unwrap();
    std::fs::write(dir.join("Inner.fitsh"), INNER).unwrap();
    std::fs::write(dir.join("Hooked.fitsh"), HOOKED).unwrap();
    let prepared = testrt_front::prepare_file(&entry, STATE).expect("prepare_file");
    let sec = &prepared.sections[0];
    let k = sec
        .prelude_steps
        .iter()
        .fold(0u64, |acc, d| acc + (d.code.is_none() as u64));
    let mut exec = SimExec::from_state_json_at(
        Some(STATE),
        &sec.state_names,
        prepared.state.height.saturating_sub(k + 1),
    )
    .expect("base chain");
    let mut ts = prepared.base_timestamp;
    testrt_front::execute_prelude(
        &mut exec,
        &sec.prelude_steps,
        &sec.names,
        &prepared.fee,
        &mut ts,
        false,
    )
    .expect("prelude steps");
    (entry, prepared, exec)
}

fn host_lib_table(sec: &PreparedSection, root: &str) -> Vec<Address> {
    let root_p = sec
        .roots
        .iter()
        .find(|r| r.name == root)
        .unwrap_or_else(|| panic!("root '{root}' not found"));
    debug_assert!(
        root_p.libs.iter().all(|(n, sl)| matches!(
            (n.as_str(), *sl),
            ("__main__", 0)
                | ("test", crate::testrt_front::TEST_LIB_SLOT)
                | ("main", crate::testrt_front::MAIN_LIB_SLOT)
        )),
        "root lib projection carries only the dummy + the injected pair: {:?}",
        root_p.libs
    );
    // plan §domain-table: slot 0 is the addrlist dummy; the injected `test` (254) /
    // `main` (255) slots answer through the host redirect BEFORE any
    // lib_table lookup, so they carry no table entry (injected slots never
    // enter an addr table; any other slot is the deterministic
    // CallLibIdxOverflow, never an OOB read).
    vec![Address::default()]
}

/// Run ONE root through the full backend path and return its outcome.
fn run_one(
    dir: &Path,
    prepared: &testrt_front::PreparedFile,
    exec: SimExec,
    root: &str,
) -> Result<(), String> {
    let sec = &prepared.sections[0];
    let entry = dir.join("hooks.test.fitsh");
    let lib_table = host_lib_table(sec, root);
    let mut host = TestRtHost::new(
        exec.fork(),
        &sec.names,
        sec,
        lib_table,
        sec.deploy_nonces.clone(),
        sec.default_by.clone(),
        prepared.fee.clone(),
        DEFAULT_BASE_TIMESTAMP,
        GuardConfig::default(),
        false,
        false,
        format!("sec::{root}"),
        entry.display().to_string(),
    )
    .expect("host");
    let root_p = sec
        .roots
        .iter()
        .find(|r| r.name == root)
        .unwrap_or_else(|| panic!("root '{root}' not found"));
    run_root(&mut host, Arc::from(root_p.codes.clone()))
}

// ---------------------------------------------------------------------------
// The three hooks over the real DSL path (roots above assert every fact).
// ---------------------------------------------------------------------------

#[test]
fn top_level_require_hooks_hold_through_the_dsl() {
    let (dir, prepared, exec) = prepare_in("fh_top");
    run_one(&dir, &prepared, exec, "hooks_top_require")
        .unwrap_or_else(|e| panic!("the hook assertions must hold: {e}"));
}

#[test]
fn expanded_six_item_shape_uses_the_same_lookup() {
    let (dir, prepared, exec) = prepare_in("fh_expanded");
    run_one(&dir, &prepared, exec, "hooks_expanded_shape")
        .unwrap_or_else(|e| panic!("the expanded shape must match: {e}"));
}

#[test]
fn nested_require_hooks_penetrate_the_carrier() {
    let (dir, prepared, exec) = prepare_in("fh_nested");
    run_one(&dir, &prepared, exec, "hooks_nested_require")
        .unwrap_or_else(|e| panic!("the hooks must penetrate the carrier: {e}"));
}

#[test]
fn throw_hooks_carry_kind_code_value() {
    let (dir, prepared, exec) = prepare_in("fh_throw");
    run_one(&dir, &prepared, exec, "hooks_throw")
        .unwrap_or_else(|e| panic!("the throw hooks must hold: {e}"));
}

#[test]
fn success_and_precheck_yield_nil() {
    let (dir, prepared, exec) = prepare_in("fh_nil");
    run_one(&dir, &prepared, exec, "hooks_success_is_nil")
        .unwrap_or_else(|e| panic!("success must read nil: {e}"));
    let (dir, prepared, exec) = prepare_in("fh_precheck");
    run_one(&dir, &prepared, exec, "hooks_precheck_is_nil")
        .unwrap_or_else(|e| panic!("precheck must read nil: {e}"));
}

#[test]
fn unknown_receipt_is_a_directed_hook_error() {
    let (dir, prepared, exec) = prepare_in("fh_unknown");
    let err = run_one(&dir, &prepared, exec, "hooks_unknown_receipt_directed")
        .expect_err("the deliberate misread must fail the root");
    assert!(
        err.contains("test.fail_kind"),
        "the directed error names the hook: {err}"
    );
    assert!(
        err.contains("never submitted in this root"),
        "the expect_log lookup law's message: {err}"
    );
}

// ---------------------------------------------------------------------------
// `fail_kind == "return"`: the rejected non-zero return. No DSL surface can
// produce one (maincall templates must end returning nil — the main-call
// entry check), so the projection is pinned Rust-side through the SAME
// dispatch arm the DSL drives: a synthetic receipt record lands in the
// history exactly like `record_receipt` puts one, then the hook dispatches.
// The end-to-end deploy-Construct face is the golden suite's job.
// ---------------------------------------------------------------------------

#[test]
fn nonzero_return_projects_kind_return_and_the_value() {
    let (dir, prepared, exec) = prepare_in("fh_return");
    let sec = &prepared.sections[0];
    let entry = dir.join("hooks.test.fitsh");
    let mut host = TestRtHost::new(
        exec.fork(),
        &sec.names,
        sec,
        host_lib_table(sec, "hooks_top_require"),
        sec.deploy_nonces.clone(),
        sec.default_by.clone(),
        prepared.fee.clone(),
        DEFAULT_BASE_TIMESTAMP,
        GuardConfig::default(),
        false,
        false,
        "sec::return_probe".to_string(),
        entry.display().to_string(),
    )
    .expect("host");

    // A rejected-return observation, packaged the way record_receipt does.
    let receipt = crate::runner::Receipt {
        tx_hash: Default::default(),
        ok: false,
        error: Some("main call return error code 7".to_string()),
        reverted: false,
        gas_compute: 12,
        gas_resource: 0,
        gas_storage: 0,
        logs: vec![],
        changes: vec![],
        exit_obs: Some(vm::diag::ExitObservation {
            kind: vm::diag::ExitKind::Revert,
            code: vm::diag::DIAG_CODE_NONE,
            trap: None,
            returned: Some(Value::U8(7)),
            gas: None,
            chain: Vec::new(),
        }),
    };
    host.receipt_history.push(super::ReceiptRecord {
        items: super::dispatch::receipt_items(&receipt),
        logs: vec![],
        error: receipt.error.clone(),
        obs: receipt.exit_obs.clone(),
    });

    let param = pack_tuple(super::dispatch::receipt_items(&receipt));
    let kind = host
        .dispatch(&calc_func_sign("fail_kind"), param.clone())
        .expect("fail_kind dispatches");
    assert_eq!(kind, Value::Bytes(b"return".to_vec()), "kind = return");
    let code = host
        .dispatch(&calc_func_sign("fail_code"), param.clone())
        .expect("fail_code dispatches");
    assert_eq!(
        code,
        Value::U16(vm::diag::DIAG_CODE_NONE),
        "a textual rejection carries the DIAG_CODE_NONE sentinel (documented: \
         fail_code reads 0, not nil — the receipt WAS observed)"
    );
    let value = host
        .dispatch(&calc_func_sign("fail_value"), param)
        .expect("fail_value dispatches");
    assert_eq!(value, Value::U8(7), "the rejected original value");
}

// ---------------------------------------------------------------------------
// The failure report: assert positioning stays verbatim, the call path is
// appended after it, and the lock's result line stays raw (spec §2.7).
// ---------------------------------------------------------------------------

#[test]
fn root_failure_report_appends_the_call_path() {
    let (dir, prepared, exec) = prepare_in("fh_report");
    let sec = &prepared.sections[0];
    let entry = dir.join("hooks.test.fitsh");
    let root_p = sec
        .roots
        .iter()
        .find(|r| r.name == "root_assert_fail")
        .expect("root");
    let mut host = TestRtHost::new(
        exec.fork(),
        &sec.names,
        sec,
        host_lib_table(sec, "root_assert_fail"),
        sec.deploy_nonces.clone(),
        sec.default_by.clone(),
        prepared.fee.clone(),
        DEFAULT_BASE_TIMESTAMP,
        GuardConfig::default(),
        false,
        false,
        "sec::root_assert_fail".to_string(),
        entry.display().to_string(),
    )
    .expect("host");
    let raw = run_root(&mut host, Arc::from(root_p.codes.clone())).expect_err("root must fail");
    // The structured read right after the failed root (B6/O4) — consume
    // ONCE, then render the report exactly like run_test_file's Err arm.
    let obs = host
        .take_root_exit_obs()
        .expect("the failed root records an observation");
    let report = crate::runner::render_receipt_error_obs(
        &raw,
        &root_p.assert_lines,
        &root_p.file,
        Some(&obs),
    );
    let names = super::backend::FnNameIndex::default();
    let path = super::backend::render_call_path(&obs, &sec.render_names, &names);
    let err = format!("{report}\n{path}");
    // The assert positioning (file, line, assert text) keeps its form — the
    // root's own body HAS the assert in its table, so the require value
    // (the rewritten line number) resolves to the site. The file label is
    // the entry path as given (here the scratch dir's absolute path).
    assert!(
        err.contains("hooks.test.fitsh:") && err.contains(": assert failed: assert 1 == 2"),
        "the assert positioning keeps its form: {err}"
    );
    let path = err
        .lines()
        .nth(1)
        .unwrap_or_else(|| panic!("the call path must be appended after the positioning: {err}"));
    assert!(
        path.starts_with("  at ") && path.contains("pc "),
        "the appended path leads with the trap site + pc: {path:?}"
    );
    assert!(
        path.contains("main call body"),
        "the root's own body is the trap site (non-contract code): {path:?}"
    );
    assert_eq!(
        err.lines().count(),
        2,
        "positioning + one site line for a flat root: {err:?}"
    );
    // Consume-once (§4.6): the report's read above was the only one.
    assert!(
        host.take_root_exit_obs().is_none(),
        "the read is consuming (once)"
    );
}

/// O4 (spec §2.5): the STRUCTURE-first assert positioning — a top-level
/// require whose value hits the assert table renders the site from the
/// STRUCT value (native width), and the text fallback stays byte-identical
/// for observation-less calls.
#[test]
fn render_receipt_error_reads_structure_first_with_text_fallback() {
    use std::collections::BTreeMap;
    let lines = BTreeMap::from([(
        37u32,
        crate::runner::AssertSite {
            text: "assert x == 1".to_string(),
            file: None,
            line: 37,
        },
    )]);
    let obs = |value: Option<Value>| vm::diag::ExitObservation {
        kind: vm::diag::ExitKind::Fault,
        code: 150,
        trap: value.map(|v| vm::diag::TrapObservation {
            kind: vm::diag::TrapKind::Require,
            code: 150,
            value: Some(v),
            depth: 0,
            contract: None,
            code_id: [1u8; 32],
            pc: 4,
        }),
        returned: None,
        gas: None,
        chain: Vec::new(),
    };
    // Structure first: U8(37) — the native width `require 37` emits — hits
    // the table WITHOUT any text.
    assert_eq!(
        crate::runner::render_receipt_error_obs(
            "require failed: 37u8",
            &lines,
            "t.fitsh",
            Some(&obs(Some(Value::U8(37))))
        ),
        "t.fitsh:37: assert failed: assert x == 1"
    );
    // Structure value missing the table → the TEXT path answers (the same
    // fallthrough the pre-O4 face had): text 37 hits, so the site renders.
    assert_eq!(
        crate::runner::render_receipt_error_obs(
            "require failed: 37u8",
            &lines,
            "t.fitsh",
            Some(&obs(Some(Value::U8(99))))
        ),
        "t.fitsh:37: assert failed: assert x == 1"
    );
    // Both miss (structure 99, text 99) → the raw text stands.
    assert_eq!(
        crate::runner::render_receipt_error_obs(
            "require failed: 99u8",
            &lines,
            "t.fitsh",
            Some(&obs(Some(Value::U8(99))))
        ),
        "require failed: 99u8"
    );
    // No observation → the pure text fallback (the pre-O4 face).
    assert_eq!(
        crate::runner::render_receipt_error_obs("require failed: 37u8", &lines, "t.fitsh", None),
        "t.fitsh:37: assert failed: assert x == 1"
    );
    // Nested trap (depth 1): the structure does NOT apply — only a
    // top-level require feeds the assert positioning (spec §2.5). The
    // carrier text keeps the text path from firing either, so the raw
    // text stands (a bare `require failed: 37u16` text would still map
    // through the fallback — the pre-O4 behavior for observation-less
    // receipts).
    let mut nested = obs(Some(Value::U16(37)));
    if let Some(t) = nested.trap.as_mut() {
        t.depth = 1;
    }
    assert_eq!(
        crate::runner::render_receipt_error_obs(
            "ActCallError(95): UserAbort(150): require failed: 37u16",
            &lines,
            "t.fitsh",
            Some(&nested)
        ),
        "ActCallError(95): UserAbort(150): require failed: 37u16"
    );
}
