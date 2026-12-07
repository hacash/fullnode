//! O0 characterization (plan §6 O0, §3.3, §8): the fitshc RECEIPT face of VM
//! entry failures, pinned exactly as it behaves TODAY. Two mechanically
//! different failure paths, two different receipt faces:
//!
//! 1. **Same-frame cross-contract calls** (fitsh `X.f(..)` compiles to
//!    `CALLEXT`, resolved inside the SAME VM frame tree): the inner failure
//!    propagates as-is, so the receipt text is the bare top-level form
//!    (`require failed: 404u16`) and `code` DOES carry the code —
//!    indistinguishable from a failure in the submitting body itself.
//! 2. **True nested entries** (a transfer into a contract whose PermitHAC
//!    hook runs in its OWN Abst entry): the hook's failure re-encodes as the
//!    `ActCallError(95): UserAbort(150): …` carrier chain (§8) on its way
//!    back. The four text-side stations only recognize the top-level form,
//!    so this carrier text today yields `reverted = false` and `code = nil`
//!    — the plan-pinned status quo (§3.3, untouched until O4).
//!
//! Also pinned: the lock `revert =` line text and the test-root failure text
//! face (`run_root`'s normalized raw text).

#![cfg(test)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use field::Address;
use vm::{Value, calc_func_sign};

use crate::plan::DEFAULT_BASE_TIMESTAMP;
use crate::runner::ExecChain;
use crate::simexec::{SimExec, normalize_error_text};
use crate::testrt_front;
use crate::txbuild;

use super::backend::{burn_prologue, run_root};
use super::dispatch::receipt_map_items;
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

// The receive hook fails inside the transfer's own Abst entry: its require
// re-encodes as the ActCallError(95) carrier on the way back.
contract Hooked {
    abstract PayableHAC(from_addr: address, hacash: bytes) {
        require 404, false
    }
}
"#;

const DEFERRED_FAIL: &str = r#"pragma fitsh 1.0.0

// The Payable hook registers the contract's own Deferred cleanup; the drain
// runs it as an AbstCall::Deferred entry after the main call. Its assert
// fails the WHOLE transaction at drain time.
contract DeferredFail {
    abstract PayableHAC(from_addr: address, hacash: bytes) {
        defer(nil)
    }

    abstract Deferred() {
        assert 1 == 2
    }
}
"#;

const DEFERRED_OK: &str = r#"pragma fitsh 1.0.0

// Same registration shape, but the Deferred cleanup returns cleanly: the
// whole transfer stays green (the drain ran, nothing failed).
contract DeferredOk {
    abstract PayableHAC(from_addr: address, hacash: bytes) {
        defer(nil)
    }

    abstract Deferred() {
        var ok = 0
    }
}
"#;

const HOOKED_THROW: &str = r#"pragma fitsh 1.0.0

contract HookedThrow {
    abstract PayableHAC(from_addr: address, hacash: bytes) {
        throw "no way"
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
debug pin {
    lib main = 255
    lib test = 254
    account alice = "pin-alice"
    account bob = "pin-bob"
    deploy Inner = { by: alice, gas_max: 99 }
    deploy Hooked = { by: alice, gas_max: 99 }
    deploy HookedThrow = { by: alice, gas_max: 99 }
    deploy DeferredFail = { by: alice, gas_max: 99 }
    deploy DeferredOk = { by: alice, gas_max: 99 }

    function direct_require(n: u64) {
        require 404, n > 100
    }

    // Same-frame cross-contract calls (`CALLEXT`, one VM frame tree).
    function cross_require(n: u64) {
        var v = Inner.need(n)
        assert v == 99
    }

    function cross_throw(n: u64) {
        Inner.boom()
    }

    function cross_ok(n: u64) {
        var v = Inner.fine()
        assert v == 7
    }

    // True nested entries: the transfer runs the target's PayableHAC hook in
    // its own Abst entry.
    function cross_hook_permit(n: u64) {
        transfer_hac_to(Hooked, zhu_to_hac(n))
    }

    function cross_hook_throw(n: u64) {
        transfer_hac_to(HookedThrow, zhu_to_hac(n))
    }

    function cross_defer_fail(n: u64) {
        transfer_hac_to(DeferredFail, zhu_to_hac(n))
    }

    function cross_defer_ok(n: u64) {
        transfer_hac_to(DeferredOk, zhu_to_hac(n))
    }

    function root_fail_require() {
        require 777, false
    }

    // The driver root: `main.<name>(..)` references are what mark a function
    // as a maincall template (§1.A.5); every unreferenced zero-arg function
    // is a test root. This root submits nothing — it only exists so the
    // section compiles.
    function driver() {
        test.by(alice); test.gas(99)
        var r = main.direct_require(0)
        assert r["ok"] == false
        var r2 = main.cross_require(99)
        assert r2["ok"] == false
        var r3 = main.cross_throw(0)
        assert r3["ok"] == false
        var r4 = main.cross_ok(0)
        assert r4["ok"]
        var r5 = main.cross_hook_permit(2)
        assert r5["ok"] == false
        var r6 = main.cross_hook_throw(2)
        assert r6["ok"] == false
        var r7 = main.cross_defer_fail(2)
        assert r7["ok"] == false
        var r8 = main.cross_defer_ok(2)
        assert r8["ok"]
    }
}
"#;

// Receipt text faces (observed, then pinned):
const SAME_FRAME_REQUIRE_TEXT: &str = "require failed: 404u16";
const SAME_FRAME_THROW_TEXT: &str = "VM return failed: \"no way\"";
const HOOK_REQUIRE_TEXT: &str = "ActCallError(95): UserAbort(150): require failed: 404u16";
const HOOK_THROW_TEXT: &str = "ActCallError(95): ThrowAbort(151): VM return failed: \"no way\"";
const DEFERRED_FAIL_TEXT: &str = "VM return failed: nil";

// ---------------------------------------------------------------------------
// Harness (same shape as testrt/tests.rs, copied: this file adds no
// production code).
// ---------------------------------------------------------------------------

fn scratch_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("testrt-char-{name}"));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn test_base_exec(
    state_height: u64,
    sec: &testrt_front::PreparedSection,
    state_text: &str,
) -> SimExec {
    let k = sec
        .prelude_steps
        .iter()
        .fold(0u64, |acc, d| acc + (d.code.is_none() as u64));
    SimExec::from_state_json_at(
        Some(state_text),
        &sec.state_names,
        state_height.saturating_sub(k + 1),
    )
    .expect("base chain")
}

fn prepare() -> (PathBuf, testrt_front::PreparedFile, SimExec, u64) {
    prepare_in("receipts")
}

/// Each caller uses its OWN scratch dir: the suite runs in parallel and
/// `prepare_file` reads the entry back from disk.
fn prepare_in(dir_name: &str) -> (PathBuf, testrt_front::PreparedFile, SimExec, u64) {
    let dir = scratch_dir(dir_name);
    let entry = dir.join("pin.test.fitsh");
    std::fs::write(&entry, SRC).unwrap();
    std::fs::write(dir.join("Inner.fitsh"), INNER).unwrap();
    std::fs::write(dir.join("Hooked.fitsh"), HOOKED).unwrap();
    std::fs::write(dir.join("HookedThrow.fitsh"), HOOKED_THROW).unwrap();
    std::fs::write(dir.join("DeferredFail.fitsh"), DEFERRED_FAIL).unwrap();
    std::fs::write(dir.join("DeferredOk.fitsh"), DEFERRED_OK).unwrap();
    let prepared = testrt_front::prepare_file(&entry, STATE).expect("prepare_file");
    let sec = &prepared.sections[0];
    let mut exec = test_base_exec(prepared.state.height, sec, STATE);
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
    (entry, prepared, exec, ts)
}

fn host_lib_table(sec: &testrt_front::PreparedSection, root: &str) -> Vec<Address> {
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

fn new_host<'a>(
    entry: &'a Path,
    prepared: &'a testrt_front::PreparedFile,
    exec: SimExec,
    root: &str,
) -> TestRtHost<'a> {
    let sec = &prepared.sections[0];
    let lib_table = host_lib_table(sec, root);
    TestRtHost::new(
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
    .expect("host")
}

/// Dispatch one single-u64-arg maincall and return its receipt six-tuple.
fn dispatch_maincall(host: &mut TestRtHost<'_>, name: &str, arg: u64) -> Vec<Value> {
    let rv = host
        .dispatch_main(&calc_func_sign(name), Value::U64(arg))
        .unwrap_or_else(|e| panic!("{name}: dispatch failed: {e}"));
    receipt_map_items(&rv).expect("receipt map")
}

fn segments_lines(host: &TestRtHost<'_>) -> Vec<String> {
    host.segments
        .iter()
        .flat_map(|e| e.lines.iter().cloned())
        .collect()
}

/// Execute a maincall's codes directly through `SimExec::execute_tx` (the
/// `Receipt` struct face, including the `reverted` flag).
fn direct_receipt(
    prepared: &testrt_front::PreparedFile,
    exec: &mut SimExec,
    ts: u64,
    name: &str,
    arg: u64,
) -> crate::runner::Receipt {
    let sec = &prepared.sections[0];
    let tmpl = &sec.maincalls[name];
    let alice = sec.names.addr_of("alice").expect("alice addr");
    let mut addrlist = vec![alice];
    for addr in &tmpl.contracts {
        if !addrlist.contains(addr) {
            addrlist.push(*addr);
        }
    }
    // Same materialization as submit_run_with: the argv burn rides IN FRONT
    // of the template body (burn_prologue emits only the prologue).
    let codes = if tmpl.params.is_empty() {
        tmpl.codes.clone()
    } else {
        let mut prologue = burn_prologue(&[Value::U64(arg)], &tmpl.params).expect("argv burn");
        prologue.extend_from_slice(&tmpl.codes);
        prologue
    };
    let tx = txbuild::build_call_tx(
        &sec.names,
        "alice",
        &[],
        17,
        &prepared.fee,
        &[],
        &[],
        &[],
        &[],
        &[],
        codes,
        addrlist,
        ts,
    )
    .expect("call tx builds");
    exec.execute_tx(tx)
}

// ---------------------------------------------------------------------------
// Path 1: same-frame CALLEXT failures — the receipt face equals the
// top-level face (no carrier, `code` carries the code).
// ---------------------------------------------------------------------------

/// `Inner.need(99)` fails in the SAME VM frame tree (CALLEXT is not a nested
/// entry): the receipt text is the bare `require failed: 404u16`, and `code`
/// DOES carry 404 — indistinguishable from a direct require.
#[test]
fn same_frame_cross_call_require_receipt_equals_the_top_level_face() {
    let (entry, prepared, exec, _) = prepare_in("sframe_req");
    let mut host = new_host(&entry, &prepared, exec, "driver");

    let items = dispatch_maincall(&mut host, "cross_require", 99);
    assert_eq!(items[0], Value::Bool(false), "ok: the submit failed");
    assert_eq!(
        items[1],
        Value::Bytes(SAME_FRAME_REQUIRE_TEXT.as_bytes().to_vec()),
        "error: no carrier — the same-frame failure surfaces bare"
    );
    // O4 update (plan §6 O4, spec §2.6): `code` is STRUCTURAL since O4 — the
    // trap's value at its native width (U16 here), not the old text parse's
    // U64. The value compares EQUAL under the DSL's numeric `==` (uints by
    // value across widths), so every corpus-form assertion
    // (`assert r["code"] == 404`) is unchanged; only this Rust-level width pin
    // moves. Same-frame CALLEXT traps are born at entry depth 0, so the
    // structural feed applies.
    assert_eq!(
        items[2],
        Value::U16(404),
        "code: the bare form DOES expose the require code (native width since O4)"
    );
}

/// Same frame, throw flavor: the merged text survives as
/// `VM return failed: "no way"` (the ThrowAbort carrier is stripped by
/// normalize), `code` stays nil.
#[test]
fn same_frame_cross_call_throw_receipt_keeps_the_merged_text() {
    let (entry, prepared, exec, _) = prepare_in("sframe_throw");
    let mut host = new_host(&entry, &prepared, exec, "driver");

    let items = dispatch_maincall(&mut host, "cross_throw", 0);
    assert_eq!(items[0], Value::Bool(false));
    assert_eq!(
        items[1],
        Value::Bytes(SAME_FRAME_THROW_TEXT.as_bytes().to_vec()),
        "error: normalize strips the ThrowAbort carrier"
    );
    assert_eq!(items[2], Value::Nil, "code: not a require, no code");
}

/// A healthy cross-contract call keeps working (control): the nested fine
/// call succeeds and `code` stays nil (no require failure).
#[test]
fn cross_contract_success_keeps_r2_nil() {
    let (entry, prepared, exec, _) = prepare_in("cross_ok");
    let mut host = new_host(&entry, &prepared, exec, "driver");

    let items = dispatch_maincall(&mut host, "cross_ok", 0);
    assert_eq!(items[0], Value::Bool(true), "ok: the submit succeeded");
    assert_eq!(items[1], Value::Bytes(vec![]), "error: no error text");
    assert_eq!(items[2], Value::Nil, "code: no require code on success");
    let lines = segments_lines(&host);
    assert!(
        !lines.iter().any(|l: &String| l.starts_with("revert = ")),
        "{lines:?}"
    );
}

/// The top-level require contrast: identical bare form (`code` = 404), and the
/// `Receipt.reverted` flag is TRUE (the recognized form) while the same
/// flag is FALSE for the hook-carrier form in the next test.
#[test]
fn top_level_require_receipt_strips_carrier_and_exposes_r2() {
    let (entry, prepared, exec, _) = prepare_in("top_req");
    let mut host = new_host(&entry, &prepared, exec, "driver");

    let items = dispatch_maincall(&mut host, "direct_require", 0);
    assert_eq!(items[0], Value::Bool(false));
    assert_eq!(
        items[1],
        Value::Bytes(SAME_FRAME_REQUIRE_TEXT.as_bytes().to_vec()),
        "error: the carrier is stripped on the top-level form"
    );
    // O4 update: same width move as the same-frame pin above — the
    // structural feed keeps the trap's native value (U16); DSL-numeric
    // equality with the old U64 face is pinned by the fail_hooks
    // differential test.
    assert_eq!(
        items[2],
        Value::U16(404),
        "code: the top-level require exposes its code (native width since O4)"
    );

    // The `Receipt` struct face over the same codes.
    let (_, _, mut exec, ts) = prepare_in("top_req_2");
    let receipt = direct_receipt(&prepared, &mut exec, ts, "direct_require", 0);
    assert!(!receipt.ok, "the direct require must fail the receipt");
    assert!(
        receipt.reverted,
        "the top-level require form is recognized as an execution revert: {:?}",
        (receipt.reverted, receipt.error)
    );
    assert_eq!(receipt.error.as_deref(), Some(SAME_FRAME_REQUIRE_TEXT));
}

// ---------------------------------------------------------------------------
// Path 2: true nested entries (transfer hook Abst entries) — the §8 carrier
// chains, and the plan-pinned status quo: reverted = false, `code` = nil.
// ---------------------------------------------------------------------------

/// A transfer into Hooked runs its PayableHAC hook in the hook's OWN Abst
/// entry; the hook's `require 404` re-encodes as
/// `ActCallError(95): UserAbort(150): require failed: 404u16` (§8). The
/// stations only recognize the top-level form, so today: `code` = nil and
/// `Receipt.reverted` = false. The lock `revert =` line carries the same
/// carrier text.
#[test]
fn hook_require_receipt_pins_carrier_text_nil_r2_and_lock_line() {
    let (entry, prepared, exec, _) = prepare_in("hook_req");
    let mut host = new_host(&entry, &prepared, exec, "driver");

    let items = dispatch_maincall(&mut host, "cross_hook_permit", 2);
    assert_eq!(items[0], Value::Bool(false), "ok: the submit failed");
    assert_eq!(
        items[1],
        Value::Bytes(HOOK_REQUIRE_TEXT.as_bytes().to_vec()),
        "error: the nested carrier chain, byte-for-byte"
    );
    assert_eq!(
        items[2],
        Value::Nil,
        "code: the carrier form carries NO require code today (§3.3 pin)"
    );

    // The lock's `revert =` line carries the same (normalized) text.
    let lines = segments_lines(&host);
    assert!(
        lines
            .iter()
            .any(|l: &String| l.as_str() == format!("revert = {HOOK_REQUIRE_TEXT}").as_str()),
        "lock revert line must carry the carrier text: {lines:?}"
    );

    // The station mechanism: normalize does NOT strip the ActCallError carrier, so
    // the text does not start with `require failed: ` — exactly why
    // `reverted` stays false below.
    assert_eq!(normalize_error_text(HOOK_REQUIRE_TEXT), HOOK_REQUIRE_TEXT);
    assert!(!HOOK_REQUIRE_TEXT.starts_with("require failed: "));

    // The `Receipt` struct face: `reverted` is FALSE for the carrier form.
    let (_, _, mut exec, ts) = prepare_in("hook_req_2");
    let receipt = direct_receipt(&prepared, &mut exec, ts, "cross_hook_permit", 2);
    assert!(!receipt.ok);
    assert!(
        !receipt.reverted,
        "the NESTED (carrier) form is NOT recognized as a revert today (§3.3 pin)"
    );
    assert_eq!(receipt.error.as_deref(), Some(HOOK_REQUIRE_TEXT));
}

/// The DEFERRED entry face (plan §6 O0 "deferred entry"): the Payable hook
/// registers the contract's own cleanup (`defer(nil)`); the drain runs it as
/// an `AbstCall::Deferred` entry after the main call. A failing Deferred
/// body (assert) fails the WHOLE transaction at drain time, and the receipt
/// shows the hook's own trap face — `VM return failed: nil` (the
/// ThrowAbort(151) carrier stripped by normalize), `code` = nil. No
/// DeferredError(152) carrier appears on the drain path (152 is the
/// REGISTRATION gate's code, pinned at the vm registry unit level).
#[test]
fn deferred_fail_receipt_pins_the_drain_trap_face() {
    let (entry, prepared, exec, _) = prepare_in("defer_fail");
    let mut host = new_host(&entry, &prepared, exec, "driver");

    let items = dispatch_maincall(&mut host, "cross_defer_fail", 2);
    assert_eq!(
        items[0],
        Value::Bool(false),
        "ok=false: a failing deferred hook fails the whole transaction"
    );
    assert_eq!(
        items[1],
        Value::Bytes(DEFERRED_FAIL_TEXT.as_bytes().to_vec()),
        "error: the drain-time trap face, carrier stripped"
    );
    assert_eq!(items[2], Value::Nil, "code: not a require, no code");
}

/// Control: the same registration with a clean Deferred body stays green.
#[test]
fn deferred_ok_control_keeps_the_transaction_green() {
    let (entry, prepared, exec, _) = prepare_in("defer_ok");
    let mut host = new_host(&entry, &prepared, exec, "driver");

    let items = dispatch_maincall(&mut host, "cross_defer_ok", 2);
    assert_eq!(
        items[0],
        Value::Bool(true),
        "ok=true: register + drain all green"
    );
    assert_eq!(items[1], Value::Bytes(vec![]));
    assert_eq!(items[2], Value::Nil);
}

/// The throw flavor of the same hook path: `ActCallError(95): ThrowAbort(151):
/// VM return failed: "no way"`, `code` = nil.
#[test]
fn hook_throw_receipt_pins_carrier_text() {
    let (entry, prepared, exec, _) = prepare_in("hook_throw");
    let mut host = new_host(&entry, &prepared, exec, "driver");

    let items = dispatch_maincall(&mut host, "cross_hook_throw", 2);
    assert_eq!(items[0], Value::Bool(false));
    assert_eq!(
        items[1],
        Value::Bytes(HOOK_THROW_TEXT.as_bytes().to_vec()),
        "error: the nested throw carrier chain"
    );
    assert_eq!(items[2], Value::Nil, "code: not a require, no code");
}

// ---------------------------------------------------------------------------
// The test-root failure face.
// ---------------------------------------------------------------------------

/// A require in the ROOT body (sandbox main entry — no zero-return check,
/// traps still fail) surfaces as the normalized raw text on `run_root`'s
/// error (§8 "raw text of a test-root failure").
#[test]
fn test_root_failure_text_is_the_normalized_raw_carrier() {
    let (entry, prepared, exec, _) = prepare();
    let sec = &prepared.sections[0];
    let mut host = new_host(&entry, &prepared, exec, "root_fail_require");
    let root_p = sec
        .roots
        .iter()
        .find(|r| r.name == "root_fail_require")
        .expect("root");
    let err = run_root(&mut host, Arc::from(root_p.codes.clone())).expect_err("root must fail");
    assert_eq!(
        err, "require failed: 777u16",
        "the root-facing text strips the UserAbort carrier"
    );
}
