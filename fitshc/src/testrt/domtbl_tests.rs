//! plan §domain-table — e2e pins for the injected lib slot law: the host redirect
//! answers slots 254 (`test`) / 255 (`main`) BEFORE any lib_table lookup
//! (so the root's addr table stays slot-0-only and may be shorter than the
//! slot band), and every OTHER slot is the VM's deterministic
//! `CallLibIdxOverflow` — never a panic, never an out-of-bounds read.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use field::Address;
use vm::{Value, calc_func_sign};

use crate::plan::DEFAULT_BASE_TIMESTAMP;
use crate::runner::ExecChain;
use crate::simexec::SimExec;
use crate::testrt_front;

use super::backend::{run_root, run_test_file};
use super::fault::GuardConfig;
use super::{TestRtHost, TestRtOptions};

const COUNTER: &str = r#"pragma fitsh 1.0.0

contract Counter {
    function external doubler(n: u64) -> u64 {
        return n * 2 + 3
    }
}
"#;

const STATE: &str = r#"{
    "height": 100000,
    "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
    "balances": { "alice": { "hac": "100:248" } },
    "storage": {}
}"#;

fn scratch_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("testrt-domtbl-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Prepare the standard fixture (deploy + maincall `tx` + a declared root)
/// and hand the caller one fork plus its section.
fn prepared_fixture(dir: &Path) -> (testrt_front::PreparedFile, SimExec) {
    let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    deploy Counter = { by: alice, gas_max: 99 }

    function tx() {
        var v = Counter.doubler(5)
        assert v == 13
    }

    function driver() {
        test.by(alice); test.gas(99)
        var r = main.tx()
        assert r["ok"]
    }
}
"#;
    let entry = dir.join("domtbl.test.fitsh");
    std::fs::write(&entry, src).unwrap();
    std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
    let prepared = testrt_front::prepare_file(&entry, STATE).expect("prepare");
    let sec = &prepared.sections[0];
    // The base chain carries the executed prelude (the driver's law): the
    // deploy transaction lands before any root fork.
    let mut exec = SimExec::from_state_json(Some(STATE), &sec.state_names).unwrap();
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
    (prepared, exec)
}

/// Build a host over the fork with the COLLAPSED lib table (slot-0 dummy
/// only — the driver's own shape at plan §domain-table).
fn host_for<'a>(prepared: &'a testrt_front::PreparedFile, exec: SimExec) -> TestRtHost<'a> {
    let sec = &prepared.sections[0];
    TestRtHost::new(
        exec.fork(),
        &sec.names,
        sec,
        vec![Address::default(); 1],
        sec.deploy_nonces.clone(),
        sec.default_by.clone(),
        prepared.fee.clone(),
        DEFAULT_BASE_TIMESTAMP,
        GuardConfig::default(),
        false,
        false,
        "sec::domtbl".to_string(),
        prepared.file.clone(),
    )
    .expect("host")
}

/// Hand-assemble one CALLEXT to `lib` with the 4-byte selector (the
/// `run_view` payload shape: PNIL argv + opcode + lib + selector + RET).
fn callext_payload(lib: u8, selector: &[u8; 4]) -> Arc<[u8]> {
    use vm::Bytecode;
    let mut codes = vec![Bytecode::PNIL as u8];
    codes.push(Bytecode::CALLEXT as u8);
    codes.push(lib);
    codes.extend_from_slice(selector);
    codes.push(Bytecode::RET as u8);
    codes.into()
}

/// The `main` slot (255) answers through the redirect over a ONE-entry lib
/// table: the submit lands in the host (`last_submitted_codes`), one lock
/// segment records the receipt — no lib_table read ever happens at 255.
#[test]
fn main_slot_redirect_answers_over_a_one_entry_lib_table() {
    let dir = scratch_dir("main255");
    let (prepared, exec) = prepared_fixture(&dir);
    let mut host = host_for(&prepared, exec);
    let codes = callext_payload(255, &calc_func_sign("tx"));
    run_root(&mut host, codes)
        .unwrap_or_else(|e| panic!("the redirected main-slot call must succeed: {e}"));
    assert!(
        !host.last_submitted_codes().is_empty(),
        "the main slot dispatched into the run submitter"
    );
    assert_eq!(host.segments.len(), 1, "the submit occupies one segment");
    // The receipt ran for real (balance movements + fee) — the deployed
    // counter resolved through the compact addrlist; `result_ok` marks the
    // green entry (the run driver does the same after a passing root).
    assert!(
        host.segments[0]
            .lines
            .iter()
            .any(|l| l.starts_with("gas = compute ") && !l.ends_with(" 0 0 0")),
        "the submit executed a real transaction: {:?}",
        host.segments[0].lines
    );
    host.segments[0].result_ok();
}

/// The `test` slot (254) answers through the redirect over the same
/// ONE-entry table: the hook dispatch runs (height read) and returns a
/// value — no lib_table read ever happens at 254.
#[test]
fn test_slot_redirect_answers_over_a_one_entry_lib_table() {
    let dir = scratch_dir("test254");
    let (prepared, exec) = prepared_fixture(&dir);
    let mut host = host_for(&prepared, exec);
    let codes = callext_payload(254, &calc_func_sign("height"));
    let v = run_root_is_value(&mut host, codes);
    match v {
        // The exact value rides the T2 height law (one prelude deploy
        // consumed a block); the pin here is the REDIRECT — the hook
        // answered over a one-entry table, so no lib_table read happened.
        Value::U64(h) => assert!(h >= 100000, "the height hook answered: {h}"),
        other => panic!("height returns u64, got {other:?}"),
    }
    assert!(
        host.segments.is_empty(),
        "a pure hook read occupies no segment"
    );
}

/// A slot with NO binding and NO table entry (a referenced-but-unprojected
/// contract index, or anything in the injected band no host claims) fails
/// the root with the deterministic `CallLibIdxOverflow` — the VM
/// bounds-checks BEFORE reading, so a short table can never OOB or panic.
#[test]
fn unbound_slots_fail_deterministically_never_oob() {
    let dir = scratch_dir("oob");
    let (prepared, exec) = prepared_fixture(&dir);
    for lib in [3u8, 200, 253] {
        let mut host = host_for(&prepared, exec.fork());
        let codes = callext_payload(lib, &calc_func_sign("height"));
        let err = run_root(&mut host, codes)
            .expect_err(&format!("lib {lib} has no binding and no table entry"));
        assert!(
            err.contains("52"),
            "lib {lib}: the CallLibIdxOverflow(52) face is deterministic: {err}"
        );
    }
}

/// The whole-file driver path agrees with the hand-built pins: the
/// declared fixture runs green end to end (the compiled root's own
/// `main.tx()` call rides the same 255 redirect over the same 1-entry
/// table).
#[test]
fn driver_run_matches_the_hand_built_redirect_pins() {
    let dir = scratch_dir("driver");
    let (prepared, _exec) = prepared_fixture(&dir);
    let state_path = dir.join("state.json");
    std::fs::write(&state_path, STATE).unwrap();
    let opts = TestRtOptions {
        state: Some(state_path),
        cli: Default::default(),
        bless: true,
        locked: false,
        debug_mode: false,
        guards: GuardConfig::default(),
        selectors: Vec::new(),
        json: false,
        prune: false,
        assert_lines: false,
        require_as_assert: false,
        guard_level: vm::lang::syntax::GuardLevel::L2,
        verbose: false,
    };
    let report = run_test_file(&PathBuf::from(&prepared.file), opts);
    assert!(
        report.ok(),
        "full pass: error={:?} failed={} roots={:?}",
        report.error,
        report.failed,
        report
            .roots
            .iter()
            .map(|r| (&r.id, r.ok))
            .collect::<Vec<_>>()
    );
}

/// `run_root` discards the sandbox's return value; this helper surfaces it
/// (the same `vm::main_call` entry, value kept for the hook-read pins).
fn run_root_is_value(host: &mut TestRtHost<'_>, codes: Arc<[u8]>) -> Value {
    let res = vm::main_call(host, vm::CodeType::Bytecode, codes);
    res.map(|(_, v)| v)
        .unwrap_or_else(|e| panic!("redirected hook read failed: {e}"))
}
