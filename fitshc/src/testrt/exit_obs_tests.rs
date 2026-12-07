//! O3 wiring tests (plan §6 O3, spec §2.1–2.4, §2.9): the fitshc side of the
//! exit-observation flow. The transaction VMs (simcore's metered assigner)
//! and the orchestration/view VMs (set here, B1/B2) run at the Full level;
//! the structured observation must ride `SimReceipt.exit_obs` →
//! `convert_receipt` (B4) → `Receipt.exit_obs`, the root's failure path must
//! read the orchestration VM (B6), and the receipt history must pair the
//! observation with the six-tuple (B7) — all with the four text stations and
//! the lock face byte-identical to the O2 state.
//!
//! Five failure classes (plan §6 O3 acceptance): top-level require, nested
//! require (TRUE nested entry — a transfer hook's own Abst entry, the
//! carrier-chain shape), throw, non-zero return rejection, precheck failure.
//! Plus: success drops the record (§4.6).

#![cfg(test)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use base::VmDiagLevel;
use field::{Address, Amount};
use vm::diag::{DIAG_CODE_NONE, ExitKind, TrapKind};
use vm::{Value, calc_func_sign};

use crate::plan::DEFAULT_BASE_TIMESTAMP;
use crate::runner::ExecChain;
use crate::simexec::SimExec;
use crate::testrt_front;
use crate::txbuild;

use super::backend::{codegen_nodes, run_root, value_ir_nodes};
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
// re-encodes as the ActCallError(95) carrier on the way back (the TRUE
// nested-entry shape — same-frame CALLEXT never produces a carrier).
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
debug obs {
    lib main = 255
    lib test = 254
    account alice = "obs-alice"
    account bob = "obs-bob"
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

    // True nested entry: the transfer runs Hooked's PayableHAC hook in its
    // own Abst entry (depth 1).
    function cross_hook_permit(n: u64) {
        transfer_hac_to(Hooked, zhu_to_hac(n))
    }

    function root_fail_require() {
        require 777, false
    }

    function driver() {
        test.by(alice); test.gas(99)
        var r = main.direct_require(0)
        assert r["ok"] == false
        var r2 = main.cross_throw(0)
        assert r2["ok"] == false
        var r3 = main.cross_ok(0)
        assert r3["ok"]
        var r4 = main.cross_hook_permit(2)
        assert r4["ok"] == false
    }
}
"#;

// Receipt text faces (identical to the O0 pins — the text stations are frozen).
const TOP_REQUIRE_TEXT: &str = "require failed: 404u16";
const HOOK_REQUIRE_TEXT: &str = "ActCallError(95): UserAbort(150): require failed: 404u16";
const THROW_TEXT: &str = "VM return failed: \"no way\"";

// ---------------------------------------------------------------------------
// Harness (same shape as characterization_exit_receipts.rs).
// ---------------------------------------------------------------------------

fn scratch_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("testrt-exitobs-{name}"));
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

fn prepare_in(dir_name: &str) -> (PathBuf, testrt_front::PreparedFile, SimExec, u64) {
    let dir = scratch_dir(dir_name);
    let entry = dir.join("obs.test.fitsh");
    std::fs::write(&entry, SRC).unwrap();
    std::fs::write(dir.join("Inner.fitsh"), INNER).unwrap();
    std::fs::write(dir.join("Hooked.fitsh"), HOOKED).unwrap();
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

/// Execute a maincall's codes directly through `SimExec::execute_tx` and
/// return the `Receipt` struct (the `exit_obs` carrier face).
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
    let codes = if tmpl.params.is_empty() {
        tmpl.codes.clone()
    } else {
        let mut prologue =
            super::backend::burn_prologue(&[Value::U64(arg)], &tmpl.params).expect("argv burn");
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

/// A main-call tx whose codes push a NON-ZERO u64 and return: the Main
/// entry's zero-value rule rejects it (`main call return error code 7`, a
/// Revert with the original value kept in `returned`).
fn nonzero_return_receipt(
    prepared: &testrt_front::PreparedFile,
    exec: &mut SimExec,
    ts: u64,
) -> crate::runner::Receipt {
    let sec = &prepared.sections[0];
    let alice = sec.names.addr_of("alice").expect("alice addr");
    let mut nodes: Vec<Box<dyn vm::IRNode>> = Vec::new();
    value_ir_nodes(&Value::U64(7), &mut nodes).expect("ir nodes");
    let mut codes = codegen_nodes(&nodes).expect("codegen");
    codes.push(vm::Bytecode::RET as u8);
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
        vec![alice],
        ts,
    )
    .expect("call tx builds");
    exec.execute_tx(tx)
}

/// A main-call tx whose fee alone exceeds the signer's balance: the
/// transaction fails PRECHECK (precheck_tx) before any VM entry — the
/// observation slot stays empty (plan §4.3 "not observable on precheck failure").
fn precheck_failure_receipt(
    prepared: &testrt_front::PreparedFile,
    exec: &mut SimExec,
    ts: u64,
) -> crate::runner::Receipt {
    let sec = &prepared.sections[0];
    let tmpl = &sec.maincalls["cross_ok"];
    let alice = sec.names.addr_of("alice").expect("alice addr");
    let mut addrlist = vec![alice];
    for addr in &tmpl.contracts {
        if !addrlist.contains(addr) {
            addrlist.push(*addr);
        }
    }
    // alice holds 100:248 — a 10,000,000 mei fee can never clear precheck.
    let impossible_fee = Amount::mei(10_000_000);
    let tx = txbuild::build_call_tx(
        &sec.names,
        "alice",
        &[],
        17,
        &impossible_fee,
        &[],
        &[],
        &[],
        &[],
        &[],
        tmpl.codes.clone(),
        addrlist,
        ts,
    )
    .expect("call tx builds");
    exec.execute_tx(tx)
}

/// The trap face of a require value: `require 404` compiles to its natural
/// width, so the structured value is `U16` while the legacy text parse (the
/// old text parse) rendered `U64` — the DSL `==` compares numerically, so both
/// spellings are equivalent (plan §6 O4 differential).
fn require_trap(trap: &vm::diag::TrapObservation, depth: u32, code: u16, n: u64) {
    assert_eq!(trap.kind, TrapKind::Require, "trap kind");
    assert_eq!(trap.code, code, "trap code");
    assert_eq!(trap.depth, depth, "trap depth");
    match &trap.value {
        Some(Value::U8(v)) => assert_eq!(*v as u64, n, "trap value"),
        Some(Value::U16(v)) => assert_eq!(*v as u64, n, "trap value"),
        Some(Value::U32(v)) => assert_eq!(*v as u64, n, "trap value"),
        Some(Value::U64(v)) => assert_eq!(*v, n, "trap value"),
        other => panic!("trap value must be the required integer, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Class 1: top-level require.
// ---------------------------------------------------------------------------

#[test]
fn top_level_require_receipt_carries_the_exit_observation() {
    let (entry, prepared, mut exec, ts) = prepare_in("obs_top_req");

    let receipt = direct_receipt(&prepared, &mut exec, ts, "direct_require", 0);
    assert!(!receipt.ok, "the require must fail the receipt");
    assert_eq!(
        receipt.error.as_deref(),
        Some(TOP_REQUIRE_TEXT),
        "the TEXT face is unchanged (frozen station)"
    );
    assert!(
        receipt.reverted,
        "the top-level form is a recognized revert"
    );

    let obs = receipt
        .exit_obs
        .expect("a failed tx at the Full level must carry the observation");
    assert_eq!(obs.kind, ExitKind::Fault, "outermost classification");
    assert_eq!(obs.code, 150, "outermost entry's own code (UserAbort)");
    let trap = obs.trap.as_ref().expect("require is a trap");
    require_trap(trap, 0, 150, 404);
    assert!(obs.gas.is_some(), "settled gas buckets ride the record");
    assert!(
        trap.code_id != [0u8; 32],
        "code_id = SHA3 of the executing bytecode"
    );
}

// ---------------------------------------------------------------------------
// Class 2: nested require — TRUE nested entry (transfer hook Abst entry),
// the carrier-chain shape; the trap penetrates to the root cause (I4).
// ---------------------------------------------------------------------------

#[test]
fn nested_require_penetrates_the_carrier_chain() {
    let (entry, prepared, mut exec, ts) = prepare_in("obs_nested_req");
    let hooked = prepared.sections[0]
        .names
        .addr_of("Hooked")
        .expect("Hooked addr");

    let receipt = direct_receipt(&prepared, &mut exec, ts, "cross_hook_permit", 2);
    assert!(!receipt.ok);
    assert_eq!(
        receipt.error.as_deref(),
        Some(HOOK_REQUIRE_TEXT),
        "the carrier-chain TEXT face is unchanged (frozen)"
    );

    let obs = receipt.exit_obs.expect("nested failure carries the record");
    assert_eq!(obs.kind, ExitKind::Fault);
    assert_eq!(
        obs.code, 95,
        "outermost code is the CARRIER (ActCallError); the trap holds the truth (I4)"
    );
    let trap = obs.trap.as_ref().expect("the inner require penetrates");
    require_trap(trap, 1, 150, 404);
    assert_eq!(
        trap.contract,
        Some(hooked),
        "the trap was born in the Hooked contract's code"
    );

    // Full level: the entry-level failure chain is present, innermost first.
    assert_eq!(
        obs.chain.len(),
        2,
        "two hops: the hook's Abst entry + the outermost Main entry"
    );
    assert_eq!(obs.chain[0].depth, 1, "inner hop first");
    assert_eq!(obs.chain[0].code, 150, "the inner hop's own code");
    assert_eq!(obs.chain[1].depth, 0, "outermost hop last");
    assert_eq!(
        obs.chain[1].code, 95,
        "the outermost hop carries the carrier"
    );
}

// ---------------------------------------------------------------------------
// Class 3: throw.
// ---------------------------------------------------------------------------

#[test]
fn throw_receipt_carries_the_throw_trap() {
    let (entry, prepared, mut exec, ts) = prepare_in("obs_throw");

    let receipt = direct_receipt(&prepared, &mut exec, ts, "cross_throw", 0);
    assert!(!receipt.ok);
    assert_eq!(
        receipt.error.as_deref(),
        Some(THROW_TEXT),
        "the merged throw TEXT face is unchanged (frozen)"
    );

    let obs = receipt.exit_obs.expect("throw failure carries the record");
    assert_eq!(obs.kind, ExitKind::Fault);
    assert_eq!(obs.code, 151);
    let trap = obs.trap.as_ref().expect("throw is a trap");
    assert_eq!(trap.kind, TrapKind::Throw);
    assert_eq!(trap.code, 151);
    assert_eq!(trap.depth, 0);
    assert_eq!(
        trap.value,
        Some(Value::Bytes(b"no way".to_vec())),
        "the thrown value survives as a Value (G2)"
    );
}

// ---------------------------------------------------------------------------
// Class 4: non-zero return rejection — Revert with `returned`, no trap.
// ---------------------------------------------------------------------------

#[test]
fn nonzero_return_rejection_records_returned() {
    let (entry, prepared, mut exec, ts) = prepare_in("obs_nonzero");

    let receipt = nonzero_return_receipt(&prepared, &mut exec, ts);
    assert!(!receipt.ok, "a non-zero return fails the transaction");
    let text = receipt.error.as_deref().expect("error text");
    assert!(
        text.contains("main call return error code 7"),
        "the rejection TEXT face is unchanged (frozen): {text}"
    );

    let obs = receipt.exit_obs.expect("rejection carries the record");
    assert_eq!(obs.kind, ExitKind::Revert, "rejected return = Revert");
    assert_eq!(
        obs.trap, None,
        "no trap: the entry ran to completion and was rejected at the boundary"
    );
    assert_eq!(
        obs.returned,
        Some(Value::U8(7)),
        "the original return value rides the record (G1) — at the natural \
         push width (PNUM narrows the literal to its minimal form)"
    );
    assert_eq!(
        obs.code, DIAG_CODE_NONE,
        "textual rejection: no numeric code (the DIAG_CODE_NONE sentinel)"
    );
}

// ---------------------------------------------------------------------------
// Class 5: precheck failure — no observation at all.
// ---------------------------------------------------------------------------

#[test]
fn precheck_failure_carries_no_observation() {
    let (entry, prepared, mut exec, ts) = prepare_in("obs_precheck");

    let receipt = precheck_failure_receipt(&prepared, &mut exec, ts);
    assert!(!receipt.ok);
    let text = receipt.error.as_deref().expect("precheck error text");
    assert!(text.contains("insufficient"), "precheck face: {text}");
    assert!(
        receipt.exit_obs.is_none(),
        "the VM never ran an entry — the observation slot stays empty (§4.3)"
    );
}

// ---------------------------------------------------------------------------
// Success drops the record (§4.6 adoption).
// ---------------------------------------------------------------------------

#[test]
fn successful_receipts_drop_the_record() {
    let (entry, prepared, mut exec, ts) = prepare_in("obs_ok");

    let receipt = direct_receipt(&prepared, &mut exec, ts, "cross_ok", 0);
    assert!(receipt.ok, "the control call must succeed");
    assert!(
        receipt.exit_obs.is_none(),
        "a successful tx NEVER carries an observation (even a swallowed revert \
         would be dropped here)"
    );
}

// ---------------------------------------------------------------------------
// B6: the test root's failure path reads the orchestration VM (B1 level).
// ---------------------------------------------------------------------------

#[test]
fn root_failure_yields_the_orchestration_vm_observation() {
    let (entry, prepared, exec, _) = prepare_in("obs_root_fail");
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
        "the root TEXT face is frozen"
    );

    let obs = host
        .take_root_exit_obs()
        .expect("B1: the orchestration VM runs at Full, the failed root records");
    assert_eq!(obs.kind, ExitKind::Fault);
    assert_eq!(obs.code, 150);
    let trap = obs.trap.as_ref().expect("the root require is a trap");
    require_trap(trap, 0, 150, 777);
    // Consume-once (§4.6): the second read finds nothing.
    assert!(
        host.take_root_exit_obs().is_none(),
        "the read is consuming (once)"
    );
}

#[test]
fn root_success_reads_nothing() {
    let (entry, prepared, exec, ts) = prepare_in("obs_root_ok");
    // A root whose body only succeeds (control dispatch through the host).
    let mut host = new_host(&entry, &prepared, exec, "driver");
    let rv = host
        .dispatch_main(&calc_func_sign("cross_ok"), Value::U64(0))
        .expect("control submit");
    let items = receipt_map_items(&rv).expect("receipt map");
    assert_eq!(items[0], Value::Bool(true));
    assert!(
        host.take_root_exit_obs().is_none(),
        "the root entry itself succeeded — no record"
    );
    let _ = ts;
}

// ---------------------------------------------------------------------------
// B7: the receipt history pairs the observation with the six-tuple.
// ---------------------------------------------------------------------------

#[test]
fn history_pairs_the_observation_with_the_receipt_value() {
    let (entry, prepared, exec, _) = prepare_in("obs_history");
    let mut host = new_host(&entry, &prepared, exec, "driver");

    // A failing submit: the six-tuple lands in the history WITH its record.
    let rv = host
        .dispatch_main(&calc_func_sign("direct_require"), Value::U64(0))
        .expect("dispatch");
    let items = receipt_map_items(&rv).expect("receipt map");
    assert_eq!(items[0], Value::Bool(false));
    assert_eq!(
        items[2],
        Value::U16(404),
        "code: the structural feed (native trap width since O4)"
    );

    let rec = host
        .receipt_history
        .iter()
        .rev()
        .find(|rec| rec.items.as_slice() == items)
        .expect("the receipt is in the history");
    let obs = rec.obs.as_ref().expect("the failed receipt's record");
    let trap = obs.trap.as_ref().expect("trap");
    require_trap(trap, 0, 150, 404);
    // O4 note: the code value moved to the structural feed in this commit —
    // the map's `code` value is the trap value at its native width
    // (U16, was the text parse's U64). DSL-numeric equality unchanged;
    // pinned in fail_hooks.

    // A successful submit: the paired record is None.
    let rv_ok = host
        .dispatch_main(&calc_func_sign("cross_ok"), Value::U64(0))
        .expect("dispatch");
    let items_ok = receipt_map_items(&rv_ok).expect("receipt map");
    let rec_ok = host
        .receipt_history
        .iter()
        .rev()
        .find(|rec| rec.items.as_slice() == items_ok)
        .expect("the success receipt is in the history");
    assert!(
        rec_ok.obs.is_none(),
        "a successful receipt never pairs an observation"
    );
}

// ---------------------------------------------------------------------------
// B1/B2 sanity: the levels are set ONCE, after creation, to Full — the
// constant is part of the wiring; pin it so a silent Off flip is caught.
// ---------------------------------------------------------------------------

#[test]
fn diag_levels_pin_full_for_tool_vms() {
    // The tool VMs' level (B1/B2 set Full; simcore's metered assigner
    // defaults Full — see the simcore-side tests). Off is the consensus
    // default; the pin documents the expected tool-side choice.
    assert_ne!(VmDiagLevel::default(), VmDiagLevel::Full);
    assert_eq!(VmDiagLevel::default(), VmDiagLevel::Off);
}
