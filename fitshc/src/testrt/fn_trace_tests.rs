//! FnTrace-fs tests (D13/D14): the two-tier function-name index
//! (`sign → name` > `code_id → name` > bare `code 0x…`), the selector
//! collision degradation, and the full call chain with REAL function names in
//! both failure-report faces (the root report and the receipt-failure
//! report/note) at the Full diagnostic level — the only level that exists
//! after D14 (`Off | Full`).
//!
//! Rendered shape follows plan §1.1: the three keywords `at / called from / via` (keyword column width 13,
//! site-name column width 17) + a `pc N` column; the output shape is byte-for-byte isomorphic to W2-B; this test group pins
//! the "real name" face (sourcemap hits). Observations always come from the real VM (vm no longer exports `EntryKind`,
//! so fitshc cannot construct EntryHop out of thin air — W1-C pins this boundary); the synthetic face only rewrites fields
//! on a clone of a real observation.

#![cfg(test)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use field::Address;
use vm::{Value, calc_func_sign};

use crate::plan::DEFAULT_BASE_TIMESTAMP;
use crate::runner::ExecChain;
use crate::simexec::SimExec;
use crate::testrt::backend::{
    FnNameIndex, SignCollision, build_fn_name_index, path_hop_label, path_site_label,
    render_call_path,
};
use crate::testrt_front;
use crate::testrt_front::PreparedSection;

use super::backend::run_root;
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

// Receipt-level end-to-end: a tx in a positive test unexpectedly reverts (Inner.boom's throw propagates back to the submitting body),
// then the root's own `assert r["ok"]` fails — the root-failure report must append "the full call chain of the failed receipt
// (with real names)", while the assert location stays verbatim.
const SRC: &str = r#"pragma fitsh 1.0.0
debug fntrace {
    lib main = 255
    lib test = 254
    account alice = "fnt-alice"
    account bob = "fnt-bob"
    deploy Inner = { by: alice, gas_max: 99 }
    deploy Hooked = { by: alice, gas_max: 99 }

    function cross_throw(n: u64) {
        Inner.boom()
    }

    function cross_hook_permit(n: u64) {
        transfer_hac_to(Hooked, zhu_to_hac(n))
    }

    function root_receipt_chain() {
        test.by(alice); test.gas(99)
        var r = main.cross_throw(0)
        assert r["ok"]
        // Compile-time reference keeps cross_hook_permit a MAINCALL (unreferenced
        // functions classify as roots — §3.2.7); never reached at runtime: the
        // assert above kills the root first, so exactly ONE receipt fails.
        var r4 = main.cross_hook_permit(2)
        assert r4["ok"] == false
    }
}
"#;

// ---------------------------------------------------------------------------
// Harness (same shape as exit_obs_tests.rs).
// ---------------------------------------------------------------------------

fn scratch_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("testrt-fntrace-{name}"));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn prepare_in(dir_name: &str) -> (PathBuf, testrt_front::PreparedFile, SimExec) {
    let dir = scratch_dir(dir_name);
    let entry = dir.join("fnt.test.fitsh");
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

/// Execute one maincall's codes directly through `SimExec::execute_tx` and
/// return the `Receipt` struct (same shape as exit_obs_tests::direct_receipt).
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

/// The real two-tier index over the harness section (entry file + deploys'
/// resolved sources + the deployed stos), the same construction the failure
/// paths use. `extra` observations join the runtime-deploy sto pass.
fn real_index(
    sec: &PreparedSection,
    file: &str,
    extra: &[&vm::diag::ExitObservation],
    sto_of: &dyn Fn(&Address) -> Option<vm::contract::ContractSto>,
) -> FnNameIndex {
    build_fn_name_index(sec, file, &[], extra, sto_of)
}

/// One rendered site line, rebuilt with the same field widths
/// `push_path_line` pins (keyword field 13, site field 17) — the tests assert
/// the FORM without hand-counting spaces.
fn site_line(keyword: &str, site: &str, pc: u32) -> String {
    format!("  {keyword:<13}{site:<17}pc {pc}\n")
}

/// The `pc`-less prefix of one rendered site line (containment form).
fn site_prefix(keyword: &str, site: &str) -> String {
    format!("  {keyword:<13}{site:<17}")
}

// ---------------------------------------------------------------------------
// Task 1: the two-tier index — sign hit (tier 1), code_id hit (tier 2),
// neither hit falls back to bare `code 0x…` (tier 3), non-contract frames stay `main call body`.
// ---------------------------------------------------------------------------

#[test]
fn fn_name_index_resolves_sign_then_code_id_then_hex() {
    let (entry, prepared, _exec) = prepare_in("fnt_index");
    let sec = &prepared.sections[0];
    let mut index = real_index(sec, &entry.to_string_lossy(), &[], &|_| None);

    // Tier 1: every declared function name is registered by calc_func_sign. Function bodies are compiled by content into
    // Bytecode or IRNode artifacts; the frame-level selector (D13) exists for both — sign is the
    // tier-1 restoration channel, and Bytecode artifacts additionally have the code_id tier-2 face.
    let need_sign = calc_func_sign("need");
    assert_eq!(
        index.by_sign.get(&need_sign).map(String::as_str),
        Some("need")
    );
    assert_eq!(
        index
            .by_sign
            .get(&calc_func_sign("boom"))
            .map(String::as_str),
        Some("boom")
    );
    let fake_code_id = [0xABu8; 32];
    let inner = sec.names.addr_of("Inner").expect("Inner addr");
    assert_eq!(
        path_site_label(
            Some(inner),
            Some(need_sign),
            fake_code_id,
            &sec.render_names,
            &index
        ),
        "Inner.need",
        "tier 1: sign → name"
    );

    // Tier 2: `function bytecode` artifacts are registered by code_id (the stored bytes of a Bytecode function ARE
    // the executed bytes, SHA3(data) = code_id, a face pinned by W1-C); still restorable when sign is missing.
    // Tier-2 preconditions match the old index: the function name first enters by_sign via the selector (harvested from
    // `.fitsh` source text) — here "open" is not on the harvest face, so register first and then attach the sto.
    index.register_name("open".to_string());
    let func = vm::contract::Func::new("open")
        .expect("func name")
        .bytecode(vec![0x12, 0x00, 0xe8, 0x5f, 0xde, 0x5d])
        .expect("bytecode body");
    let sto = vm::contract::Contract::new().func(func).into_sto();
    index.index_sto(&sto);
    let open_code_id = sys::calculate_hash(&[0x12u8, 0x00, 0xe8, 0x5f, 0xde, 0x5d]);
    assert_eq!(
        index.by_code_id.get(&open_code_id).map(String::as_str),
        Some("open"),
        "tier 2 filled from a deployed sto"
    );
    assert_eq!(
        path_site_label(Some(inner), None, open_code_id, &sec.render_names, &index),
        "Inner.open",
        "tier 2: code_id → name when the frame carries no sign"
    );

    // Tier 3: neither sign nor code_id hits → bare `code 0x…` identity (first 16 hex).
    let label = path_site_label(
        Some(inner),
        Some([0x11u8; 4]),
        fake_code_id,
        &sec.render_names,
        &index,
    );
    let expect_hex = format!("Inner code 0x{}", &hex::encode(fake_code_id)[..16]);
    assert_eq!(label, expect_hex, "tier 3: the bare code identity");

    // Non-contract frames (submitting body / test-root body) keep `main call body`.
    assert_eq!(
        path_site_label(
            None,
            Some(need_sign),
            fake_code_id,
            &sec.render_names,
            &index
        ),
        "main call body"
    );
    assert_eq!(
        path_site_label(None, None, fake_code_id, &sec.render_names, &index),
        "main call body"
    );
}

/// selector collision: when different function names hash to the same selector, keep the first and record it (graceful degradation,
/// no panic). A real SHA3 collision cannot be constructed (same comment as compose.rs), so a forged selector pair
/// directly drives `register_sign`.
#[test]
fn selector_collision_keeps_first_and_records() {
    let mut index = FnNameIndex::default();
    let sign = [0x42u8; 4];
    index.register_sign(sign, "first".to_string());
    index.register_sign(sign, "second".to_string());
    assert_eq!(
        index.resolve(Some(sign), &[0u8; 32]),
        Some("first"),
        "the first name wins"
    );
    assert_eq!(
        index.collisions,
        vec![SignCollision {
            sign,
            kept: "first".to_string(),
            skipped: "second".to_string(),
        }],
        "the collision is recorded, not swallowed"
    );
    // Duplicate registration of the same name neither overwrites nor produces a collision record.
    index.register_sign(sign, "first".to_string());
    assert_eq!(index.collisions.len(), 1);
}

// ---------------------------------------------------------------------------
// Task 2: the rendered §1.1 form with REAL names — `at / called from / via`
// keyword columns, `pc N` column, `Contract.function` sites. Observations
// come from REAL failed transactions; synthetic shapes rewrite fields on
// clones (fitshc cannot construct EntryHop — EntryKind is vm-internal).
// ---------------------------------------------------------------------------

#[test]
fn render_call_path_pins_the_plan_form_with_real_names() {
    let (entry, prepared, mut exec, ts) = {
        let dir = scratch_dir("fnt_render");
        let ep = dir.join("fnt.test.fitsh");
        std::fs::write(&ep, SRC).unwrap();
        std::fs::write(dir.join("Inner.fitsh"), INNER).unwrap();
        std::fs::write(dir.join("Hooked.fitsh"), HOOKED).unwrap();
        let prepared = testrt_front::prepare_file(&ep, STATE).expect("prepare_file");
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
        (ep, prepared, exec, ts)
    };
    let _ = entry;
    let sec = &prepared.sections[0];

    // Receipt observation of a real failure (same-frame CALLEXT: Inner.boom's throw).
    let receipt = direct_receipt(&prepared, &mut exec, ts, "cross_throw", 0);
    assert!(!receipt.ok);
    let real_obs = receipt.exit_obs.expect("failed tx carries the record");
    assert_eq!(real_obs.chain.len(), 1, "one Main hop");
    let index = real_index(sec, &entry.to_string_lossy(), &[&real_obs], &|addr| {
        vm::ContractAddress::from_addr(*addr)
            .ok()
            .and_then(|c| exec.chain.contract_sto(&c).ok().flatten())
    });
    // Real-name precondition: the sourcemap harvested Inner's declared functions.
    assert_eq!(
        index
            .by_sign
            .get(&calc_func_sign("boom"))
            .map(String::as_str),
        Some("boom")
    );

    // Rewrite fields on a clone of a real observation (EntryKind values taken from a real hop).
    let inner = sec.names.addr_of("Inner").expect("Inner addr");
    let hop_template = real_obs.chain[0].clone();
    let frame = |contract: Option<Address>, sign: Option<[u8; 4]>, code_id: [u8; 32], pc: u32| {
        vm::diag::FrameSite {
            contract,
            sign,
            code_id,
            pc,
        }
    };
    let mut obs = vm::diag::ExitObservation {
        kind: real_obs.kind,
        code: real_obs.code,
        trap: real_obs.trap.clone(),
        returned: real_obs.returned.clone(),
        gas: real_obs.gas,
        chain: Vec::new(),
    };
    if let Some(trap) = obs.trap.as_mut() {
        // Align the trap identity with frames[0] (the real hop's contract address + the same forged code_id),
        // so the trap-twin skip logic and `at`'s sign borrowing both hit in the real shape.
        trap.contract = Some(inner);
        trap.code_id = [1u8; 32];
        trap.value = Some(Value::U16(404));
        trap.pc = 212;
    }
    obs.chain.push(vm::diag::EntryHop {
        depth: hop_template.depth,
        entry: hop_template.entry,
        contract: hop_template.contract,
        exit_kind: hop_template.exit_kind,
        code: hop_template.code,
        frames: vec![
            frame(Some(inner), Some(calc_func_sign("need")), [1u8; 32], 213),
            frame(Some(inner), Some(calc_func_sign("boom")), [2u8; 32], 96),
        ],
    });
    obs.chain.push(vm::diag::EntryHop {
        depth: 0,
        entry: hop_template.entry,
        contract: None,
        exit_kind: hop_template.exit_kind,
        code: hop_template.code,
        frames: vec![frame(None, None, [3u8; 32], 58)],
    });

    let path = render_call_path(&obs, &sec.render_names, &index);
    // Pin the plan §1.1 shape verbatim (real name + at/called from/via + pc column).
    let expected = format!(
        "{}{}{}",
        site_line("at", "Inner.need", 212),
        site_line("called from", "Inner.boom", 96),
        site_line("via", "main call body", 58),
    );
    assert_eq!(path, expected, "the plan §1.1 shape with real names");

    // Real nested shape (the transfer hook fails at its own Abst entry) rendered end-to-end:
    // the hook-body frame is unnameable (the Abst body is stored via contract.syst and is not in userfuncs) →
    // `at` falls to the tier-3 bare `code 0x…` identity; the outer submitting-body frame renders `via`.
    let hooked_receipt = direct_receipt(&prepared, &mut exec, ts, "cross_hook_permit", 2);
    assert!(!hooked_receipt.ok);
    let hooked_obs = hooked_receipt.exit_obs.expect("nested failure records");
    assert!(hooked_obs.chain.len() >= 2, "the hook hop + the Main hop");
    let hooked_path = render_call_path(&hooked_obs, &sec.render_names, &index);
    let hooked_lines: Vec<&str> = hooked_path.lines().collect();
    assert_eq!(
        hooked_lines.len(),
        2,
        "at (tier-3 hex) + via (the submitting body): {hooked_path:?}"
    );
    let hooked = sec.names.addr_of("Hooked").expect("Hooked addr");
    // The bare-identity site string ("Hooked code 0x…") exceeds 17 columns: push_path_line joins
    // the `pc` column with a single space (W2-B's no-space concatenation face is not pinned by any golden; a readable shape is chosen here).
    let expect_at_prefix = format!("  {:<13}Hooked code 0x", "at");
    assert!(
        hooked_lines[0].starts_with(&expect_at_prefix) && hooked_lines[0].contains(" pc "),
        "the hook body degrades to the bare code identity: {:?}",
        hooked_lines[0]
    );
    assert!(
        hooked_path.contains(&site_prefix("via", "main call body")),
        "the outer submitting body renders as `via`: {hooked_path:?}"
    );
    let _ = hooked;

    // The Abst branch of `via`: the first-frame sign takes precedence over code_id (D13 render fallback chain).
    // D13 semantics pinned end-to-end: the Abst hook root frame carries no sign (a 1-byte enum has no 4-byte equivalent).
    let abst_hop = &hooked_obs.chain[0];
    assert!(
        abst_hop.frames.first().is_some_and(|f| f.sign.is_none()),
        "the Abst hook's root frame carries no sign"
    );
    assert_eq!(
        path_hop_label(abst_hop, &sec.render_names, &index),
        "call Hooked",
        "the degraded Abst hop keeps the bare target form"
    );
    // Hit shape: when the first frame carries a selector, `call Hooked.need` (the first frame is rewritten on the clone).
    let mut hit_hop = abst_hop.clone();
    hit_hop.frames[0] = frame(Some(inner), Some(calc_func_sign("need")), [9u8; 32], 21);
    assert_eq!(
        path_hop_label(&hit_hop, &sec.render_names, &index),
        "call Hooked.need",
        "the Abst hop label resolves the first frame's sign"
    );
}

// ---------------------------------------------------------------------------
// Task 3 (receipt-level end-to-end): a root whose submitted tx unexpectedly reverts and
// whose own assert then fails — the ROOT failure report appends the failed
// receipt's FULL call chain with REAL names; the assert positioning stays
// verbatim; the buffered `[testrt] reverted:` note renders the same chain.
// ---------------------------------------------------------------------------

#[test]
fn receipt_failure_report_appends_the_full_chain_with_real_names() {
    let (entry, prepared, exec) = prepare_in("fnt_receipt");
    let sec = &prepared.sections[0];
    let mut host = new_host(&entry, &prepared, exec, "root_receipt_chain");
    let root_p = sec
        .roots
        .iter()
        .find(|r| r.name == "root_receipt_chain")
        .expect("root");
    let raw = run_root(&mut host, Arc::from(root_p.codes.clone())).expect_err("root must fail");
    let root_obs = host
        .take_root_exit_obs()
        .expect("the failed root records an observation");

    // Same assembly as run_test_file's Err arm: real sourcemap + most recent failed receipt.
    let failed_receipt = host
        .receipt_history
        .iter()
        .rev()
        .find(|rec| rec.obs.is_some())
        .expect("the reverted cross_throw receipt is in the history");
    let index = build_fn_name_index(
        sec,
        &entry.to_string_lossy(),
        &[],
        &[&root_obs, failed_receipt.obs.as_ref().unwrap()],
        &|addr| {
            vm::ContractAddress::from_addr(*addr)
                .ok()
                .and_then(|c| host.chain.chain.contract_sto(&c).ok().flatten())
        },
    );
    // Real-name pin precondition: Inner's function is registered under its selector.
    assert_eq!(
        index
            .by_sign
            .get(&calc_func_sign("boom"))
            .map(String::as_str),
        Some("boom"),
        "the sourcemap harvested Inner's declared functions"
    );

    let report = super::backend::render_root_failure_report(
        &raw,
        &root_p.assert_lines,
        &root_p.file,
        Some(&root_obs),
        Some(failed_receipt),
        &sec.render_names,
        &index,
    );

    // 1. The assert location stays verbatim (file/line/assert text).
    let positioning = report
        .lines()
        .next()
        .expect("the assert positioning leads the report");
    assert!(
        positioning.ends_with(": assert failed: assert r[\"ok\"]"),
        "the assert positioning keeps its form: {positioning:?}"
    );
    assert!(
        positioning.contains("fnt.test.fitsh:"),
        "the entry file label stays: {positioning:?}"
    );

    // 2. The root's own call path (root body frame, no contract name).
    assert!(
        report.contains(&site_prefix("at", "main call body")),
        "the root's own path follows the positioning: {report:?}"
    );

    // 3. The failed receipt's full call chain (real names): the throw's real cause is at Inner.boom's function frame.
    assert!(
        report.contains("receipt failed: VM return failed: \"no way\""),
        "the failed receipt's header rides the report: {report:?}"
    );
    assert!(
        report.contains(&site_prefix("at", "Inner.boom")),
        "the receipt chain names the trapping function via the sourcemap: {report:?}"
    );
    assert!(
        report.contains(&site_prefix("called from", "main call body")),
        "the submitting body follows as the caller: {report:?}"
    );

    // 4. Lock face: the lock entry's result/revert lines keep their original text (call chains never enter the lock).
    let joined = host
        .segments
        .last()
        .expect("the submit segment")
        .lines
        .join("\n");
    assert!(
        joined.contains("revert = VM return failed: \"no way\""),
        "the lock revert line stays raw: {joined:?}"
    );
    assert!(
        !joined.contains("Inner.boom") && !joined.contains("receipt failed"),
        "the call chain never enters the lock: {joined:?}"
    );

    // 5. The buffered `[testrt] reverted:` hint renders the same chain (first line verbatim).
    let notes = host.drain_reverted_notes();
    assert_eq!(notes.len(), 1, "one reverted receipt was buffered");
    let note = &notes[0];
    assert!(
        note.starts_with("  [testrt] reverted: VM return failed: \"no way\"\n"),
        "the note header stays verbatim: {note:?}"
    );
    assert!(
        note.contains(&site_prefix("at", "Inner.boom")),
        "the buffered note renders the full chain with real names: {note:?}"
    );
    assert!(
        note.contains(&site_prefix("called from", "main call body")),
        "the note carries the full chain, not just the trap line: {note:?}"
    );
}

/// Negative-test shape: an expected-failure receipt enters the buffer, but the root entry itself succeeds → no root observation.
/// (The flush decision "a green run does not flush stderr" is owned by run_test_file's failure branch,
///  and the stderr face is pinned by fullnodetest's CLI golden.)
#[test]
fn expected_failure_receipts_buffer_without_a_root_obs() {
    let (_entry, prepared, exec) = prepare_in("fnt_negative");
    let mut host = new_host(&_entry, &prepared, exec, "root_receipt_chain");
    let rv = host
        .dispatch_main(&calc_func_sign("cross_throw"), Value::U64(0))
        .expect("dispatch");
    let items = super::dispatch::receipt_map_items(&rv).expect("receipt map");
    assert_eq!(items[0], Value::Bool(false), "the throw fails the receipt");
    // Exactly one entry in the buffer; the rendered first line is verbatim + the call chain's real names (drain is the render face).
    let notes = host.drain_reverted_notes();
    assert_eq!(notes.len(), 1, "one reverted receipt was buffered");
    assert!(
        notes[0].starts_with("  [testrt] reverted: VM return failed: \"no way\"\n"),
        "the note header stays verbatim: {:?}",
        notes[0]
    );
    assert!(
        notes[0].contains(&site_prefix("at", "Inner.boom")),
        "the buffered note renders the real-name chain: {:?}",
        notes[0]
    );
    assert!(
        host.take_root_exit_obs().is_none(),
        "the root entry itself succeeded — no observation"
    );
}
