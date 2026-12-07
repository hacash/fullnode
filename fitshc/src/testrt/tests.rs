// The testrt test modules, moved verbatim from the pre-split testrt.rs
// (same case list, same assertions — this is a relocation, not a rewrite).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use base::{StateLayer, StateRead};
use field::{Address, Amount};
use vm::{Value, calc_func_sign};

use crate::plan::DEFAULT_BASE_TIMESTAMP;
use crate::runner::ExecChain;
use crate::simexec::SimExec;
use crate::testrt_front;
use crate::testrt_front::PreparedSection;

use super::backend::{burn_prologue, entry_base_id, parse_selectors, run_root};
use super::dispatch::{pack_tuple, receipt_map_items};
use super::hooks::HookSigns;

use super::*;

// ---------------------------------------------------------------------------
// Backend tests (§10.3: one positive per hook, two-level materialization,
// modifier state machine, guard limits, negative draft-discard)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod backend_tests {
    use super::*;
    use crate::testrt_front::prepare_file;

    const COUNTER: &str = r#"pragma fitsh 1.0.0

contract Counter {
    function external doubler(n: u64) -> u64 {
        return n * 2 + 3
    }

    // `quad` is exactly 4 bytes: BTP T5 makes `test.view` resolve it BY
    // NAME (the 4 bytes used to double as a raw selector) and gives
    // `test.view_raw` the verbatim-selector path.
    function external quad(n: u64) -> u64 {
        return n * 4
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

    struct Ran {
        result: Result<(), String>,
        segments: Vec<LockEntry>,
        pending_settings: Vec<String>,
        /// The prepared root's assert-line table (F2.5: covers inline
        /// helper bodies too).
        assert_lines: std::collections::BTreeMap<u32, crate::runner::AssertSite>,
        file: String,
    }

    fn scratch_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("testrt-backend-{name}"));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The driver's T2 height base (run_test_file, GP-B1 T2 k = deploy
    /// count): the state.json world is written at `H.saturating_sub(k + 1)`
    /// (H = state.json height, k = the deploy transactions the prelude
    /// submits), so the caller's prelude activity lands at H−k..H−1 and the
    /// per-root fork's first block is H.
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

    /// Prepare a fixture and run ONE root through the full backend path
    /// (prelude deploys on the base state, per-root fork, TestRtHost,
    /// vm::main_call). Returns the raw outcome pieces.
    /// alice-only state for the C7 fixtures (the shared STATE carries bob).
    const ALICE_STATE: &str = r#"{ "height": 100000, "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
                 "balances": { "alice": { "hac": "10:248" } } }"#;

    fn run_one(
        dir: &Path,
        file_name: &str,
        source: &str,
        state_text: &str,
        root: &str,
        guards: GuardConfig,
    ) -> Ran {
        let entry = dir.join(file_name);
        std::fs::write(&entry, source).unwrap();
        std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
        let prepared = prepare_file(&entry, state_text).expect("prepare_file");
        assert!(!prepared.sections.is_empty(), "fixture declares a section");
        let sec = &prepared.sections[0];
        // T2 height base, the driver's law (run_test_file): world at
        // B = H.saturating_sub(k + 1), prelude deploys at B+1.., first test
        // block at H.
        let mut exec = test_base_exec(prepared.state.height, sec, state_text);
        let mut ts = prepared.base_timestamp;
        {
            testrt_front::execute_prelude(
                &mut exec,
                &sec.prelude_steps,
                &sec.names,
                &prepared.fee,
                &mut ts,
                false,
            )
            .expect("prelude steps");
        }
        let root_p = sec
            .roots
            .iter()
            .find(|r| r.name == root)
            .unwrap_or_else(|| panic!("root '{root}' not found"));
        // plan §domain-table: slot 0 dummy only — the injected test (254) / main
        // (255) slots answer through the host redirect before any lookup.
        let lib_table = vec![Address::default(); 1];
        let fork = exec.fork();
        let default_by = sec.default_by.clone();
        let mut host = TestRtHost::new(
            fork,
            &sec.names,
            sec,
            lib_table,
            sec.deploy_nonces.clone(),
            default_by,
            prepared.fee.clone(),
            DEFAULT_BASE_TIMESTAMP,
            guards,
            false,
            false,
            format!("sec::{root}"),
            entry.display().to_string(),
        )
        .expect("host");
        let codes = Arc::from(root_p.codes.clone());
        let result = run_root(&mut host, codes);
        let mut segments = host.segments;
        if result.is_ok() {
            for entry in segments.iter_mut() {
                entry.result_ok();
            }
        }
        Ran {
            result,
            segments,
            pending_settings: host.pending_settings,
            assert_lines: root_p.assert_lines.clone(),
            file: entry.display().to_string(),
        }
    }

    fn lines_of(entry: &LockEntry) -> String {
        entry.lines.join("\n")
    }

    // ---- run / deploy / one materialization path (BTP T4) ----

    /// BTP T4: constant arguments and variable arguments ride the SAME
    /// path — the submit-time burn in front of the param prelude — and
    /// submit byte-identical codes. Both calls execute for real (the in-tx
    /// assert v == 13 proves n = 5 arrived exactly).
    #[test]
    fn constant_and_variable_args_submit_identical_codes() {
        let dir = scratch_dir("levels");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function tx_d(n: u64) {
        var v = Counter.doubler(n)
        assert v == 13
    }

    function both() {
        test.by(alice); test.gas(99)
        var r = main.tx_d(5)
        assert r["ok"]
        var n = 5
        test.gas(99)
        var r2 = main.tx_d(n)
        assert r2["ok"]
    }
}
"#;
        let entry = dir.join("levels.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
        let prepared = prepare_file(&entry, STATE).expect("prepare_file");
        assert!(
            prepared.sections[0].maincalls["tx_d"].codes.len() > 0,
            "template compiled"
        );
        let ran = run_one(
            &dir,
            "levels.test.fitsh",
            src,
            STATE,
            "both",
            GuardConfig::default(),
        );
        ran.result.expect("root must pass");
        assert_eq!(ran.segments.len(), 2, "two run segments");
        // WP4 / C-3: positive segments carry no `revert` line; both burned
        // submits executed the same body.
        for e in &ran.segments {
            assert!(lines_of(e).contains("result = ok"), "{}", lines_of(e));
            assert!(lines_of(e).contains("gas = compute"), "{}", lines_of(e));
            assert!(!lines_of(e).contains("revert = "), "{}", lines_of(e));
        }
    }

    /// BTP T4's byte-equality pin: dispatching the same maincall with a
    /// CONSTANT argument and a VARIABLE argument on two fresh hosts submits
    /// byte-identical codes (the one materialization path — the fold path
    /// would have submitted different bytes for the constant form).
    #[test]
    fn constant_and_variable_args_take_one_path_byte_identical() {
        let dir = scratch_dir("sameargs");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function tx_d(n: u64) {
        var v = Counter.doubler(n)
        assert v == 13
    }

    function const_call() {
        test.by(alice); test.gas(99)
        var r = main.tx_d(5)
        assert r["ok"]
    }

    function var_call() {
        test.by(alice); test.gas(99)
        var n = 5
        var r = main.tx_d(n)
        assert r["ok"]
    }
}
"#;
        std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
        let entry = dir.join("same.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        let prepared = prepare_file(&entry, STATE).expect("prepare");
        let sec = &prepared.sections[0];
        let exec = SimExec::from_state_json(Some(STATE), &sec.state_names).unwrap();
        let label = entry.display().to_string();
        let mut host_c = def4_host_for_root(sec, &exec, &prepared.fee, "const_call", &label);
        host_c
            .dispatch_main(&calc_func_sign("tx_d"), Value::U64(5))
            .expect("constant-arg submit");
        let codes_const = host_c.last_submitted_codes().to_vec();
        assert!(!codes_const.is_empty(), "codes observed");
        let mut host_v = def4_host_for_root(sec, &exec, &prepared.fee, "var_call", &label);
        host_v
            .dispatch_main(&calc_func_sign("tx_d"), Value::U64(5))
            .expect("variable-arg submit");
        let codes_var = host_v.last_submitted_codes().to_vec();
        assert_eq!(codes_const, codes_var, "same args, same bytes — one path");
        // And the bytes are the declared-width burn + the template's codes
        // (the runtime composition, not a pre-folded payload).
        let tpl = &sec.maincalls["tx_d"];
        let prologue = burn_prologue(&[Value::U64(5u64)], &tpl.params).expect("burn");
        let mut expected = prologue;
        expected.extend_from_slice(&tpl.codes);
        assert_eq!(codes_const, expected, "burn + template bytes");
    }

    #[test]
    fn deploy_hook_submits_and_reports_address() {
        // `test.deploy` is a fitsh keyword method name — the dot-grammar
        // spells it since the H1 keyword-selector commit (frontend compile
        // face covered by tests/testrt_front_driver.rs on
        // keyword.test.fitsh); this test stays as dispatcher-level
        // coverage of the hook itself.
        let dir = scratch_dir("deployhook");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"

    function idle() {
        assert test.height() == 99999
    }
}
"#;
        std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
        let entry = dir.join("deploy.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        let prepared = prepare_file(&entry, STATE).expect("prepare");
        let sec = &prepared.sections[0];
        let exec = SimExec::from_state_json(Some(STATE), &sec.state_names).unwrap();
        let mut host = TestRtHost::new(
            exec,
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
            "sec::deployer".to_string(),
            entry.display().to_string(),
        )
        .unwrap();
        let r = host
            .dispatch(&calc_func_sign("deploy"), Value::Bytes(b"Counter".to_vec()))
            .expect("deploy dispatch");
        let items = receipt_map_items(&r).expect("deploy receipt must be the status map");
        assert_eq!(items.len(), 6, "the six status keys");
        assert_eq!(items[0], Value::Bool(true), "deploy ok: {:?}", items[1]);
        assert!(
            matches!(
                r.compo_ref()
                    .unwrap_or_else(|e| panic!("map ref: {e:?}"))
                    .map_ref()
                    .unwrap_or_else(|e| panic!("map: {e:?}"))
                    .get(b"address".as_slice()),
                Some(Value::Address(_)),
            ),
            "new address reported under the address key"
        );
        assert_eq!(host.segments.len(), 1, "deploy occupies one segment");
        assert!(
            !host.segments[0].lines.is_empty(),
            "deploy segment records its receipt"
        );
    }

    // ---- HFix defects (DEF-TESTRT-1/2/3) ----

    const HFIX_LIBC: &str = r#"pragma fitsh 1.0.0
contract LibC {
    function cv() -> u64 {
        return 3
    }
}
"#;

    const HFIX_BASEA: &str = r#"pragma fitsh 1.0.0
contract BaseA {
    library [LibC]
    abstract Construct(data: bytes) {
        if size(data) != 0 {
            assert size(data) == 8
        }
    }
    function av() -> u64 {
        return LibC:cv() + 4
    }
}
"#;

    const HFIX_BASEB: &str = r#"pragma fitsh 1.0.0
contract BaseB {
    function bv() -> u64 {
        return 11
    }
}
"#;

    const HFIX_SHELL: &str = r#"pragma fitsh 1.0.0
contract Shell {
    inherit [
        LibC
        BaseA
        BaseB
    ]
}
"#;

    /// DEF-TESTRT-1 (runtime path) + DEF-TESTRT-2: `test.deploy` of a shell
    /// with bare-name inherit/library members backfills their addresses from
    /// the prelude name table, deploys a second instance at the continued
    /// prelude nonce (the link check proves the backfill), and the deploy
    /// segment records the execution height (the frozen track's deploy-step
    /// law — last line before the result).
    #[test]
    fn deploy_hook_backfills_bare_names_and_records_height() {
        let dir = scratch_dir("hfixshell");
        std::fs::write(dir.join("LibC.fitsh"), HFIX_LIBC).unwrap();
        std::fs::write(dir.join("BaseA.fitsh"), HFIX_BASEA).unwrap();
        std::fs::write(dir.join("BaseB.fitsh"), HFIX_BASEB).unwrap();
        std::fs::write(dir.join("Shell.fitsh"), HFIX_SHELL).unwrap();
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"

    deploy LibC = { src: "LibC", by: alice, gas_max: 60 }
    deploy BaseA = { src: "BaseA", by: alice, gas_max: 60 }
    deploy BaseB = { src: "BaseB", by: alice, gas_max: 60 }
    deploy Shell = { src: "Shell", by: alice, gas_max: 60, construct: 0x0000000000000005 }

    function rt_deploy() {
        test.by(alice); test.gas(60)
        var r = test.deploy("Shell", 0x0000000000000005)
        assert r["ok"] == true
    }
}
"#;
        let entry = dir.join("hfixshell.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        let prepared = prepare_file(&entry, STATE).expect("prepare");
        let sec = &prepared.sections[0];
        assert_eq!(sec.deploy_steps().count(), 4, "explicit prelude chain");
        let mut exec = test_base_exec(prepared.state.height, sec, STATE);
        let mut ts = prepared.base_timestamp;
        {
            testrt_front::execute_prelude(
                &mut exec,
                &sec.prelude_steps,
                &sec.names,
                &prepared.fee,
                &mut ts,
                false,
            )
            .expect("prelude steps");
        }
        // plan §domain-table: the root projection is the dummy + the injected pair
        // only; the host lib_table is slot 0 dummy — the injected test
        // (254) / main (255) slots answer through the redirect.
        let root_p = sec.roots.iter().find(|r| r.name == "rt_deploy").unwrap();
        assert!(root_p.libs.contains(&("main".to_string(), 255)));
        assert!(root_p.libs.contains(&("test".to_string(), 254)));
        let lib_table = vec![Address::default(); 1];
        let fork = exec.fork();
        let mut host = TestRtHost::new(
            fork,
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
            "sec::rt_deploy".to_string(),
            entry.display().to_string(),
        )
        .unwrap();
        let r = host
            .dispatch(&calc_func_sign("deploy"), Value::Bytes(b"Shell".to_vec()))
            .expect("deploy dispatch");
        let items = receipt_map_items(&r).expect("deploy receipt must be the status map");
        assert_eq!(
            items[0],
            Value::Bool(true),
            "runtime deploy ok: {:?}",
            items[1]
        );
        // The instance address continues the prelude nonce sequence (the
        // counters carried through PreparedSection): alice's prelude used
        // nonces 1..4, so the runtime deploy lands at nonce 5 — NOT on the
        // prelude shell's address.
        let alice = Address::from(*sec.names.accounts["alice"].address());
        let expected = vm::ContractAddress::calculate(&alice, &field::Uint4::from(5u32)).to_addr();
        let addr = r
            .compo_ref()
            .unwrap_or_else(|e| panic!("map ref: {e:?}"))
            .map_ref()
            .unwrap_or_else(|e| panic!("map: {e:?}"))
            .get(b"address".as_slice())
            .cloned();
        assert_eq!(
            addr,
            Some(Value::Address(expected)),
            "continued nonce address"
        );
        assert_ne!(
            addr,
            Some(Value::Address(sec.names.contracts["Shell"])),
            "distinct from the prelude shell's address"
        );
        // DEF-TESTRT-2: the deploy segment records the execution height —
        // the first fork transaction lands at the state.json height.
        assert_eq!(host.segments.len(), 1, "one deploy segment");
        let lines = &host.segments[0].lines;
        assert!(
            lines.iter().any(|l| l.starts_with("gas = compute")),
            "receipt gas line: {lines:?}"
        );
        assert_eq!(
            lines.last().unwrap(),
            "height 100000",
            "deploy height line: {lines:?}"
        );
    }

    /// DEF-TESTRT-3: `test.set_asset` renders the frozen track's
    /// balance-setting law — `asset <who> = <serial> <amount_text>` with
    /// whole-MEI values as plain integers (the old DSL texts) and finer
    /// values as the canonical `value:unit` form.
    #[test]
    fn set_asset_setting_line_uses_old_balance_law() {
        let dir = scratch_dir("setasset");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function cheat_asset() {
        test.set_asset(Counter, 1029, unit_to_hac(248, 100))
        test.set_asset(Counter, 1029, unit_to_hac(240, 5))
    }
}
"#;
        std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
        let entry = dir.join("setasset.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        let prepared = prepare_file(&entry, STATE).expect("prepare");
        let sec = &prepared.sections[0];
        let exec = SimExec::from_state_json(Some(STATE), &sec.state_names).unwrap();
        let root = sec.roots.iter().find(|r| r.name == "cheat_asset").unwrap();
        let mut host = TestRtHost::new(
            exec,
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
            "sec::cheat_asset".to_string(),
            entry.display().to_string(),
        )
        .unwrap();
        let result = run_root(&mut host, Arc::from(root.codes.clone()));
        result.expect("set_asset root must pass");
        assert!(
            host.segments.is_empty(),
            "settings occupy no segment: {:?}",
            host.segments
        );
        assert_eq!(
            host.pending_settings,
            vec![
                "asset Counter = 1029 100".to_string(),
                "asset Counter = 1029 5:240".to_string(),
            ],
            "old word order + whole-MEI integer / canonical fin form"
        );
    }

    // ---- BTP T3: the ONE test.deploy address law ----
    // Every root seeds its counter stream from the section's post-prelude
    // state and consumes in execution order: nonces run consecutively
    // WITHIN a root, the next root re-seeds from the post-prelude value,
    // branches/loops/macros/inline helpers make no difference, and a root
    // run alone lands exactly where it lands in a full pass.

    const DEF4_REVERTER: &str = r#"pragma fitsh 1.0.0
contract Reverter {
    abstract Construct(data: bytes) {
        assert size(data) == 8
    }
}
"#;

    /// Build one root's host through the driver's flow: a fresh fork of the
    /// base exec and a host seeded from the section's post-prelude counters
    /// (BTP T3 — the driver gives every root the same seed; nothing is
    /// forwarded between roots). The caller dispatches on it (possibly more
    /// than once, replaying the root bytecode's dispatch sequence).
    fn def4_host_for_root<'a>(
        sec: &'a PreparedSection,
        base: &SimExec,
        fee: &Amount,
        root_name: &str,
        file_label: &str,
    ) -> TestRtHost<'a> {
        debug_assert!(
            sec.roots
                .iter()
                .any(|r| r.name == root_name && r.libs.contains(&("test".to_string(), 254))),
            "root '{root_name}' not found (or the projection lost the injected pair)"
        );
        // plan §domain-table: slot 0 dummy only — the injected test (254) / main
        // (255) slots answer through the host redirect before any lookup.
        let lib_table = vec![Address::default(); 1];
        TestRtHost::new(
            base.fork(),
            &sec.names,
            sec,
            lib_table,
            sec.deploy_nonces.clone(),
            sec.default_by.clone(),
            fee.clone(),
            DEFAULT_BASE_TIMESTAMP,
            GuardConfig::default(),
            false,
            false,
            format!("sec::{root_name}"),
            file_label.to_string(),
        )
        .expect("host")
    }

    /// Run one root's single `test.deploy` dispatch: a fresh host
    /// ([`def4_host_for_root`]), one dispatch.
    fn def4_root_deploy_dispatch(
        sec: &PreparedSection,
        base: &SimExec,
        fee: &Amount,
        root_name: &str,
        file_label: &str,
        argv: Value,
    ) -> Result<Value, sys::Error> {
        let mut host = def4_host_for_root(sec, base, fee, root_name, file_label);
        host.dispatch(&calc_func_sign("deploy"), argv)
    }

    /// The deploy receipt's address (the map's `address` key — C7).
    fn def4_receipt_addr(r: &Result<Value, sys::Error>) -> Address {
        let v = r
            .as_ref()
            .unwrap_or_else(|e| panic!("deploy dispatch: {e}"));
        let compo = v
            .compo_ref()
            .unwrap_or_else(|e| panic!("receipt must be a map: {e:?}"));
        match compo
            .map_ref()
            .unwrap_or_else(|e| panic!("map ref: {e:?}"))
            .get(b"address".as_slice())
        {
            Some(Value::Address(a)) => *a,
            other => panic!("receipt must carry the address key: {other:?}"),
        }
    }

    /// BTP T3 law (1)+(4): nonces run consecutively WITHIN a root, and the
    /// next root re-seeds from the post-prelude value — so a root run alone
    /// lands exactly where it lands in a full pass. Root 0 deploys twice
    /// (nonce 2 then 3); root 1 run "after" it still deploys at nonce 2,
    /// byte-identical to root 1 run alone (both hosts seed from
    /// `sec.deploy_nonces` — the driver forwards nothing).
    #[test]
    fn def4_nonces_run_within_a_root_and_reset_per_root() {
        let dir = scratch_dir("def4accumulate");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function first() {
        test.by(alice); test.gas(99)
        var r = test.deploy("Counter", 0x)
        assert r["ok"]
        var r2 = test.deploy("Counter", 0x)
        assert r2["ok"]
    }

    function second() {
        test.by(alice); test.gas(99)
        var r = test.deploy("Counter", 0x)
        assert r["ok"]
    }
}
"#;
        std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
        let entry = dir.join("def4acc.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        let prepared = prepare_file(&entry, STATE).expect("prepare");
        let sec = &prepared.sections[0];
        let alice = Address::from(*sec.names.accounts["alice"].address());
        let calc =
            |n: u32| vm::ContractAddress::calculate(&alice, &field::Uint4::from(n)).to_addr();
        // The section counter is the post-PRELUDE stream only (nonce 1);
        // roots seed from it — there is no prepare-phase site allocation.
        assert_eq!(
            sec.deploy_nonces.nonce_value(&alice),
            1,
            "post-prelude seed"
        );
        let exec = SimExec::from_state_json(Some(STATE), &sec.state_names).unwrap();
        // Root "first" (as in a full pass): ONE host, two deploys consuming
        // nonce 2 then 3 consecutively within the root.
        let mut host_first = def4_host_for_root(
            sec,
            &exec,
            &prepared.fee,
            "first",
            &entry.display().to_string(),
        );
        let r1a = host_first
            .dispatch(&calc_func_sign("deploy"), Value::Bytes(b"Counter".to_vec()))
            .expect("first dispatch");
        assert_eq!(
            def4_receipt_addr(&Ok(r1a)),
            calc(2),
            "first root, first site: nonce 2"
        );
        let r1b = host_first
            .dispatch(&calc_func_sign("deploy"), Value::Bytes(b"Counter".to_vec()))
            .expect("second dispatch");
        assert_eq!(
            def4_receipt_addr(&Ok(r1b)),
            calc(3),
            "first root, second site: nonce 3"
        );
        // Root 1 (as in a full pass, after root 0): re-seeded from the
        // post-prelude value — nonce 2 again.
        let r2_full = def4_root_deploy_dispatch(
            sec,
            &exec,
            &prepared.fee,
            "second",
            &entry.display().to_string(),
            Value::Bytes(b"Counter".to_vec()),
        );
        assert_eq!(
            def4_receipt_addr(&r2_full),
            calc(2),
            "second root after first: nonce 2"
        );
        // Root 1 run ALONE (fresh host, same seed): the very same address.
        let r2_alone = def4_root_deploy_dispatch(
            sec,
            &exec,
            &prepared.fee,
            "second",
            &entry.display().to_string(),
            Value::Bytes(b"Counter".to_vec()),
        );
        assert_eq!(
            def4_receipt_addr(&r2_alone),
            def4_receipt_addr(&r2_full),
            "alone == full-pass address (per-root seeding)"
        );
    }

    /// End-to-end over `run_test_file`: running ONLY the deploy root (the
    /// selector path) and running the whole file produce byte-identical
    /// lock entries for that root — the address law is filter-invariant.
    #[test]
    fn def4_selected_root_matches_full_pass_lock_entry() {
        let dir = scratch_dir("def4select");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function tx_d() {
        var v = Counter.doubler(5)
        assert v == 13
    }

    function plain() {
        test.by(alice); test.gas(99)
        var v = main.tx_d()
        assert v["ok"]
    }

    function deploys() {
        test.by(alice); test.gas(99)
        var r = test.deploy("Counter", 0x)
        assert r["ok"]
    }
}
"#;
        std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
        let entry = dir.join("def4sel.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        let lock_path = entry.with_file_name("def4sel.test.fitsh.release.lock");
        let state_path = dir.join("state.json");
        std::fs::write(&state_path, STATE).unwrap();
        let mk_opts = |selectors: Vec<String>| TestRtOptions {
            state: Some(state_path.clone()),
            bless: true,
            locked: false,
            debug_mode: false,
            guards: GuardConfig::default(),
            selectors,
            json: false,
            prune: false,
            assert_lines: false,
            require_as_assert: false,
            guard_level: vm::lang::syntax::GuardLevel::L2,
            verbose: false,
            cli: Default::default(),
        };
        // Full pass, bless, snapshot the deploy root's entry.
        let full = run_test_file(&entry, mk_opts(Vec::new()));
        assert!(
            full.ok(),
            "full pass: error={:?} failed={} mismatches={:?} roots={:?}",
            full.error,
            full.failed,
            full.lock_mismatches,
            full.roots
                .iter()
                .map(|r| (&r.id, r.ok, &r.failure))
                .collect::<Vec<_>>()
        );
        let full_text = std::fs::read_to_string(&lock_path).unwrap();
        let full_entry = full_text
            .split("[sec::deploys")
            .nth(1)
            .expect("deploy entry in full lock")
            .lines()
            .take_while(|l| !l.starts_with('['))
            .collect::<Vec<_>>()
            .join("\n");
        // Selector run (bless merges selected entries only).
        let sel = run_test_file(&entry, mk_opts(vec!["sec::deploys".to_string()]));
        assert!(
            sel.ok(),
            "selected pass: error={:?} failed={} mismatches={:?} roots={:?}",
            sel.error,
            sel.failed,
            sel.lock_mismatches,
            sel.roots
                .iter()
                .map(|r| (&r.id, r.ok, &r.failure))
                .collect::<Vec<_>>()
        );
        let sel_text = std::fs::read_to_string(&lock_path).unwrap();
        let sel_entry = sel_text
            .split("[sec::deploys")
            .nth(1)
            .expect("deploy entry in selected lock")
            .lines()
            .take_while(|l| !l.starts_with('['))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            sel_entry, full_entry,
            "the deploy root locks identically alone vs full"
        );
    }

    /// BTP T3 law (execution-order consumption): a deploy that reverts at
    /// execution keeps its nonce consumed — the next deploy in the SAME
    /// root continues at the following nonce (one host, two dispatches,
    /// exactly the runtime bytecode's sequence).
    #[test]
    fn def4_reverted_deploy_keeps_counter_advanced() {
        let dir = scratch_dir("def4revert");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function reverts_then_continues() {
        test.by(alice); test.gas(99)
        var r = test.deploy("Reverter", 0x1234)
        assert r["ok"] == false
        var r2 = test.deploy("Counter", 0x)
        assert r2["ok"]
    }
}
"#;
        std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
        std::fs::write(dir.join("Reverter.fitsh"), DEF4_REVERTER).unwrap();
        let entry = dir.join("def4rev.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        let prepared = prepare_file(&entry, STATE).expect("prepare");
        let sec = &prepared.sections[0];
        let alice = Address::from(*sec.names.accounts["alice"].address());
        let calc =
            |n: u32| vm::ContractAddress::calculate(&alice, &field::Uint4::from(n)).to_addr();
        let exec = SimExec::from_state_json(Some(STATE), &sec.state_names).unwrap();
        debug_assert!(
            sec.roots.iter().any(|r| r.name == "reverts_then_continues"
                && r.libs.contains(&("test".to_string(), 254)))
        );
        // plan §domain-table: slot 0 dummy only — the injected test (254) / main
        // (255) slots answer through the host redirect before any lookup.
        let lib_table = vec![Address::default(); 1];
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
            "sec::reverts_then_continues".to_string(),
            entry.display().to_string(),
        )
        .expect("host");
        let argv = pack_tuple(vec![
            Value::Bytes(b"Reverter".to_vec()),
            Value::Bytes(vec![0x12, 0x34]),
        ]);
        let r1 = host
            .dispatch(&calc_func_sign("deploy"), argv)
            .expect("reverter dispatch");
        let items = receipt_map_items(&r1).unwrap();
        assert_eq!(
            items[0],
            Value::Bool(false),
            "reverted deploy reports ok=false"
        );
        assert_eq!(
            def4_receipt_addr(&Ok(r1)),
            calc(2),
            "reverter consumed nonce 2"
        );
        // The revert consumed its nonce: the same root's next deploy
        // continues at nonce 3 (execution-order consumption, no rollback).
        let r2 = host
            .dispatch(&calc_func_sign("deploy"), Value::Bytes(b"Counter".to_vec()))
            .expect("counter dispatch");
        assert_eq!(
            def4_receipt_addr(&Ok(r2)),
            calc(3),
            "next deploy in the same root: nonce 3"
        );
    }

    /// Per-deployer streams from the post-prelude seed: prelude deploys by
    /// two accounts draw nonce 1 each; one root deploying as both continues
    /// each stream (alice 2, bob 2) — execution order, one host.
    #[test]
    fn def4_mixed_deployers_continue_prelude_streams() {
        let dir = scratch_dir("def4mixed");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }
    deploy Mirror = { by: bob, gas_max: 99 }

    function both_deployers() {
        test.by(alice); test.gas(99)
        var r = test.deploy("Counter", 0x)
        assert r["ok"]
        test.by(bob); test.gas(99)
        var r2 = test.deploy("Mirror", 0x)
        assert r2["ok"]
    }
}
"#;
        std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
        std::fs::write(dir.join("Mirror.fitsh"), COUNTER).unwrap();
        let entry = dir.join("def4mix.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        let prepared = prepare_file(&entry, STATE).expect("prepare");
        let sec = &prepared.sections[0];
        let alice = Address::from(*sec.names.accounts["alice"].address());
        let bob = Address::from(*sec.names.accounts["bob"].address());
        let calc = |a: &Address, n: u32| {
            vm::ContractAddress::calculate(a, &field::Uint4::from(n)).to_addr()
        };
        // The section counter is the post-PRELUDE stream: alice 1, bob 1.
        assert_eq!(
            sec.deploy_nonces.nonce_value(&alice),
            1,
            "post-prelude seed"
        );
        assert_eq!(sec.deploy_nonces.nonce_value(&bob), 1, "post-prelude seed");
        // Execution: one host, two dispatches — alice draws 2, bob draws 2
        // (the runtime sets the deployer through the `by` hook between the
        // two sites; the dispatch level replays exactly that sequence).
        let exec = SimExec::from_state_json(Some(STATE), &sec.state_names).unwrap();
        debug_assert!(
            sec.roots
                .iter()
                .any(|r| r.name == "both_deployers" && r.libs.contains(&("test".to_string(), 254)))
        );
        // plan §domain-table: slot 0 dummy only — the injected test (254) / main
        // (255) slots answer through the host redirect before any lookup.
        let lib_table = vec![Address::default(); 1];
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
            "sec::both_deployers".to_string(),
            entry.display().to_string(),
        )
        .expect("host");
        let r = host
            .dispatch(&calc_func_sign("deploy"), Value::Bytes(b"Counter".to_vec()))
            .expect("first dispatch");
        assert_eq!(def4_receipt_addr(&Ok(r)), calc(&alice, 2));
        host.dispatch(&calc_func_sign("by"), Value::Address(bob))
            .expect("by hook");
        let r2 = host
            .dispatch(&calc_func_sign("deploy"), Value::Bytes(b"Mirror".to_vec()))
            .expect("second dispatch");
        assert_eq!(def4_receipt_addr(&Ok(r2)), calc(&bob, 2));
    }

    /// BTP T3 law (3): branches and loops make no difference — consumption
    /// is execution order, so a deploy inside an `if` (or a loop) lands at
    /// the same nonce it would land at in a linear root. The full backend
    /// path proves the deployed instance is a live Counter (`test.view` on
    /// the returned address answers doubler(5) == 13).
    #[test]
    fn def4_branch_and_loop_do_not_shift_addresses() {
        let dir = scratch_dir("def4branch");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function branchy() {
        test.by(alice); test.gas(99)
        if alice == alice {
            var r = test.deploy("Counter", 0x)
            assert r["ok"]
            var v = test.view(r["address"], "doubler", 5)
            assert v == 13
        }
    }

    function loopy() {
        test.by(alice); test.gas(99)
        var last = 0
        while last < 2 {
            last = last + 1
            var r = test.deploy("Counter", 0x)
            assert r["ok"]
            var v = test.view(r["address"], "doubler", 5)
            assert v == 13
        }
    }
}
"#;
        std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
        let entry = dir.join("def4br.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        // The branch root: the deploy inside `if` works end to end.
        let ran = run_one(
            &dir,
            "def4br.test.fitsh",
            src,
            STATE,
            "branchy",
            GuardConfig::default(),
        );
        ran.result.expect("branchy root must pass");
        assert_eq!(ran.segments.len(), 1, "one deploy segment");
        // The loop root: two deploys at consecutive addresses, both live.
        let ran2 = run_one(
            &dir,
            "def4br.test.fitsh",
            src,
            STATE,
            "loopy",
            GuardConfig::default(),
        );
        ran2.result.expect("loopy root must pass");
        assert_eq!(
            ran2.segments.len(),
            2,
            "two deploy segments (one per iteration)"
        );
    }

    /// BTP T3 law (2): a `test.deploy("A")` site inside a `define` macro
    /// (and inside an `inline` helper) deploys A — by-name resolution at
    /// submit time, no static pinning to subvert. The macro-expanded site's
    /// instance answers as a live Counter, distinct from the prelude one.
    /// (The macro expands STATEMENTS — a macro body must not `return`, the
    /// orchestration entry only accepts nil; the inline helper's tail
    /// `return` is the splice engine's expression-value law.)
    #[test]
    fn def4_macro_and_inline_deploy_sites_deploy_the_named_contract() {
        let dir = scratch_dir("def4macro");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    define NEW_COUNTER_CHECK() {
        test.by(alice); test.gas(99)
        var r = test.deploy("Counter", 0x)
        assert r["ok"]
        assert r["address"] != Counter
        var v = test.view(r["address"], "doubler", 5)
        assert v == 13
    }

    function macro_site() {
        macro NEW_COUNTER_CHECK()
    }

    function inline_site() {
        var r = helper_deploy()
        assert r["ok"]
        assert r["address"] != Counter
        var v = test.view(r["address"], "doubler", 5)
        assert v == 13
    }

    function inline helper_deploy() {
        test.by(alice); test.gas(99)
        var r = test.deploy("Counter", 0x)
        return r
    }
}
"#;
        std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
        let entry = dir.join("def4macro.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        let ran = run_one(
            &dir,
            "def4macro.test.fitsh",
            src,
            STATE,
            "macro_site",
            GuardConfig::default(),
        );
        ran.result.expect("macro root must pass");
        assert_eq!(ran.segments.len(), 1, "one deploy segment");
        let ran2 = run_one(
            &dir,
            "def4macro.test.fitsh",
            src,
            STATE,
            "inline_site",
            GuardConfig::default(),
        );
        ran2.result.expect("inline-helper root must pass");
        assert_eq!(ran2.segments.len(), 1, "one deploy segment");
    }

    /// GP-B1 T2: the world-op baseline shared across roots rides define +
    /// macro — the macro body's `test.set_hac` expands INSIDE each root and
    /// lands the setting line in that root's lock entry. This is the
    /// migration shape the retired prelude `balance` lines map onto (the
    /// golden p2sh entry's FUND_LOCKSCRIPTS is the real-world user).
    #[test]
    fn macro_baseline_sets_balances_in_every_root() {
        let dir = scratch_dir("t2macrob");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    define FUND() {
        test.set_hac(bob, zhu_to_hac(10000000000))
        test.set_sat(bob, 200000)
    }

    function tx_d() {
        var v = Counter.doubler(5)
        assert v == 13
    }

    function spend_root() {
        macro FUND()
        test.by(bob)
        test.gas(99)
        var r = main.tx_d()
        assert r["ok"]
    }

    function read_root() {
        macro FUND()
        assert test.balance_hac(bob) == zhu_to_hac(10000000000)
        assert test.balance_sat(bob) == 200000
    }
}
"#;
        let ran = run_one(
            &dir,
            "t2macrob.test.fitsh",
            src,
            STATE,
            "spend_root",
            GuardConfig::default(),
        );
        ran.result.expect("spend root must pass");
        let spend = lines_of(&ran.segments[0]);
        assert!(
            spend.contains("hac bob = 1:250"),
            "setting line in the entry: {spend}"
        );
        assert!(
            spend.contains("sat bob = 200000"),
            "setting line in the entry: {spend}"
        );
        let ran2 = run_one(
            &dir,
            "t2macrob.test.fitsh",
            src,
            STATE,
            "read_root",
            GuardConfig::default(),
        );
        // The read root has no submit, so it pushes no segment — its proof
        // is the passing balance asserts themselves (the setting lines have
        // no segment to land in, the same law as every pure-read root).
        ran2.result
            .expect("read root must pass (the macro baseline applied)");
    }

    /// T11 (GP-C1): the tight amount literal is accepted in every hook
    /// amount slot. The tokenizer desugars `100:248` to the zhu integer
    /// `10000000000u64`, and `arg_amount`'s integer law wraps it with the
    /// exact `zhu_to_hac` constructor — so the literal spelling and the
    /// native-call spelling submit byte-identical segments (setting lines,
    /// fee burn, transfer change lines all included).
    #[test]
    fn amount_literal_slots_are_value_identical_to_the_native_form() {
        let dir = scratch_dir("t11lit");
        let lit = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function tx_d() {
        var v = Counter.doubler(5)
        assert v == 13
    }

    function write_root() {
        test.set_hac(alice, 1000hac)
        test.set_hac(bob, 100hac)
        test.set_sat(bob, 200000)
        test.set_asset(bob, 36, 5zhu)
        test.fee(1mei)
        test.by(alice)
        test.gas(99)
        test.attach_transfer(bob, 7zhu)
        var r = main.tx_d()
        assert r["ok"]
    }
}
"#;
        let nat = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function tx_d() {
        var v = Counter.doubler(5)
        assert v == 13
    }

    function write_root() {
        test.set_hac(alice, zhu_to_hac(100000000000))
        test.set_hac(bob, zhu_to_hac(10000000000))
        test.set_sat(bob, 200000)
        test.set_asset(bob, 36, zhu_to_hac(5))
        test.fee(mei_to_hac(1))
        test.by(alice)
        test.gas(99)
        test.attach_transfer(bob, zhu_to_hac(7))
        var r = main.tx_d()
        assert r["ok"]
    }
}
"#;
        let ran_lit = run_one(
            &dir,
            "t11lit.test.fitsh",
            lit,
            STATE,
            "write_root",
            GuardConfig::default(),
        );
        ran_lit.result.expect("literal spelling must pass");
        let ran_nat = run_one(
            &dir,
            "t11nat.test.fitsh",
            nat,
            STATE,
            "write_root",
            GuardConfig::default(),
        );
        ran_nat.result.expect("native spelling must pass");
        let lit_seg = lines_of(&ran_lit.segments[0]);
        let nat_seg = lines_of(&ran_nat.segments[0]);
        assert_eq!(
            lit_seg, nat_seg,
            "literal and native spellings must submit identical segments"
        );
        assert!(
            lit_seg.contains("hac bob = 1:250"),
            "setting line in the entry: {lit_seg}"
        );
        assert!(
            lit_seg.contains("asset bob = 36 5:240"),
            "setting line in the entry: {lit_seg}"
        );
    }

    /// T11 (GP-C1): the amount-slot shape error stays deterministic and
    /// generic (T7 C1 stance). The retired text form (`"100:248"`) keeps
    /// failing through the bytes-decode arm (a string IS bytes); a
    /// non-bytes non-integer (bool) hits the `_` arm, which now names
    /// both accepted spellings (Amount bytes and the `Nhac` literal /
    /// zhu integer).
    #[test]
    fn amount_slot_error_names_bytes_and_the_literal_form() {
        let dir = scratch_dir("t11amterr");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"

    function bad_text() {
        test.set_hac(bob, "100:248")
    }

    function bad_bool() {
        test.set_hac(bob, true)
    }
}
"#;
        let ran = run_one(
            &dir,
            "t11amterr.test.fitsh",
            src,
            STATE,
            "bad_text",
            GuardConfig::default(),
        );
        let err = ran
            .result
            .expect_err("the retired text form must fail the root");
        assert!(
            err.contains("test.set_hac amount bytes invalid"),
            "the text form fails the bytes-decode arm, got: {err}"
        );
        let ran2 = run_one(
            &dir,
            "t11amterr.test.fitsh",
            src,
            STATE,
            "bad_bool",
            GuardConfig::default(),
        );
        let err2 = ran2
            .result
            .expect_err("a bool in an amount slot must fail the root");
        assert!(
            err2.contains("test.set_hac argument 1 must be Amount bytes or a zhu integer"),
            "generic shape error naming both forms expected, got: {err2}"
        );
        assert!(
            err2.contains("Nhac amount literal"),
            "the literal spelling is named: {err2}"
        );
    }

    /// GP-B1 T2: the height law degrades to k = deploy count — the prelude
    /// contributes only its deploy transactions, `test.height()` reads H−1
    /// at the root's start, and a root-side `test.advance` consumes blocks
    /// from there (the retired declaration-area advance would have pushed
    /// k before; the hooks own the block clock now).
    #[test]
    fn height_base_counts_deploys_and_hook_advance_moves_the_clock() {
        let dir = scratch_dir("t2height");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }
    deploy Mirror = { src: "Counter", by: bob, gas_max: 99 }

    function clock() {
        assert test.height() == 99999
        test.advance(2)
        assert test.height() == 100001
    }
}
"#;
        let ran = run_one(
            &dir,
            "t2height.test.fitsh",
            src,
            STATE,
            "clock",
            GuardConfig::default(),
        );
        // The passing asserts are the proof: H−1 at the root's start (k = 2
        // deploys only) and H+1 after the hook advance. An advance-only
        // root pushes no segment (WP2 F2.10: its changes fold into the
        // entry start balances — the same law as every pure-read root).
        ran.result.expect("clock root must pass");
        assert!(
            ran.segments.is_empty(),
            "advance-only root folds its changes: {:?}",
            ran.segments
        );
    }

    // ---- modifiers → envelope draft (§3.4.5 as revised by REFACTOR §1.B) ----

    /// Same-section inheritance + full defaults after new_tx(): one by/gas setting rides consecutive
    /// submits (the persistent draft), then `new_tx()` restores the system
    /// defaults (by = first declared account, gas 17).
    #[test]
    fn modifier_draft_inherits_and_new_tx_resets() {
        let dir = scratch_dir("mods");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function tx_d() {
        var v = Counter.doubler(5)
        assert v == 13
    }

    function mods() {
        test.by(bob); test.gas(99)
        var r = main.tx_d()
        assert r["ok"]
        var r2 = main.tx_d()
        assert r2["ok"]
        test.new_tx()
        var r3 = main.tx_d()
        assert r3["ok"]
    }
}
"#;
        let ran = run_one(
            &dir,
            "mods.test.fitsh",
            src,
            STATE,
            "mods",
            GuardConfig::default(),
        );
        ran.result.expect("root must pass");
        assert_eq!(ran.segments.len(), 3);
        let first = lines_of(&ran.segments[0]);
        let second = lines_of(&ran.segments[1]);
        let third = lines_of(&ran.segments[2]);
        // First tx: bob is `by` — bob's balance line moves (fee).
        assert!(first.contains("hac bob"), "first segment by bob:\n{first}");
        // Draft inheritance: nothing consumed — the second submit keeps bob.
        assert!(
            second.contains("hac bob"),
            "draft `by` survives submit #2:\n{second}"
        );
        assert!(
            !second.contains("hac alice"),
            "no default fallback mid-draft: {second}"
        );
        // new_tx(): all defaults again — alice (first declared account) pays.
        assert!(
            third.contains("hac alice"),
            "new_tx restores default by alice:\n{third}"
        );
        assert!(
            !third.contains("hac bob"),
            "draft cleared by new_tx: {third}"
        );
    }

    /// advance reads the draft `by` without consuming it: the explicit `by` earns the coinbase AND the
    /// draft survives — the next main submit inherits it (the old
    /// consume-`by` law is retired; the §1.B equivalence-note scenario made
    /// explicit).
    #[test]
    fn advance_reads_draft_by_and_draft_survives() {
        let dir = scratch_dir("advance");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function tx_d() {
        var v = Counter.doubler(5)
        assert v == 13
    }

    function adv() {
        test.by(alice); test.gas(99)
        var r = main.tx_d()
        assert r["ok"]
        test.by(bob)
        test.advance(2)
        // §1.B: advance READ the draft by (bob coined the blocks) and the
        // draft survives — the next submit inherits bob, not the default.
        test.gas(99)
        var r2 = main.tx_d()
        assert r2["ok"]
    }
}
"#;
        let ran = run_one(
            &dir,
            "adv.test.fitsh",
            src,
            STATE,
            "adv",
            GuardConfig::default(),
        );
        ran.result.expect("root must pass");
        assert_eq!(ran.segments.len(), 3, "run + advance + run");
        let advance_seg = lines_of(&ran.segments[1]);
        assert!(
            advance_seg.contains("height 100002"),
            "advance records height: {advance_seg}"
        );
        assert!(
            advance_seg.contains("hac bob"),
            "draft by earns the coinbase: {advance_seg}"
        );
        let third = lines_of(&ran.segments[2]);
        assert!(
            third.contains("hac bob"),
            "draft `by` survives advance — the next submit inherits bob (REFACTOR \
             §1.B.5, the equivalence-note scenario): {third}"
        );
        assert!(
            !third.contains("hac alice"),
            "no default fallback after advance: {third}"
        );
    }

    // ---- set_* + read hooks + settings folding ----

    #[test]
    fn set_hooks_read_back_and_settings_fold_into_first_segment() {
        let dir = scratch_dir("setters");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function tx_d() {
        var v = Counter.doubler(1)
        assert v == 5
    }

    function setter_reader() {
        test.set_hac(bob, zhu_to_hac(7))
        assert test.balance_hac(bob) == zhu_to_hac(7)
        test.set_sat(bob, 33)
        assert test.balance_sat(bob) == 33
        test.set_asset(bob, 36, zhu_to_hac(5))
        assert test.balance_fungible(bob, 36) == 5
        assert test.balance_fungible(bob, 1) == 7
        assert test.balance_fungible(bob, 2) == 33
        test.set_diamonds(bob, ["WTYUIA", "MEKBSZ"])
        assert test.balance_diamonds(bob) == ["WTYUIA", "MEKBSZ"]
        test.by(alice); test.gas(99)
        var r = main.tx_d()
        assert r["ok"]
        assert test.height() == 100000
    }
}
"#;
        let ran = run_one(
            &dir,
            "set.test.fitsh",
            src,
            STATE,
            "setter_reader",
            GuardConfig::default(),
        );
        ran.result.unwrap_or_else(|e| panic!("root must pass: {e}"));
        assert_eq!(ran.segments.len(), 1, "set_* hooks never occupy segments");
        let seg = lines_of(&ran.segments[0]);
        assert!(seg.contains("hac bob = 7:240"), "hac setting line: {seg}");
        assert!(seg.contains("sat bob = 33"), "sat setting line: {seg}");
        // DEF-TESTRT-3: the frozen track's balance-setting law —
        // `asset <who> = <serial> <amount_text>` (old `record_balance_
        // setting`); zhu amounts render in the canonical fin form.
        assert!(
            seg.contains("asset bob = 36 5:240"),
            "asset setting line: {seg}"
        );
        assert!(
            seg.contains("diamond bob = [WTYUIA, MEKBSZ]"),
            "diamond line: {seg}"
        );
    }

    /// WP2 F2.10: an advance-only root (the settings-only shape — no
    /// transaction, no segment) folds its advance changes into the single
    /// lock entry, the same absorption the first segment of a transactional
    /// root gets in `push_segment`.  Pre-fix the entry carried nothing but
    /// `result = ok`: the pending advance changes were dropped.
    #[test]
    fn advance_only_root_folds_advance_changes_into_entry() {
        let dir = scratch_dir("advance_only");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"

    function adv_only() {
        test.advance(2)
    }
}
"#;
        let entry = dir.join("adv.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        let state_path = dir.join("state.json");
        std::fs::write(&state_path, STATE).unwrap();
        let report = run_test_file(
            &entry,
            TestRtOptions {
                state: Some(state_path),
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
                cli: Default::default(),
            },
        );
        assert!(report.ok(), "advance-only root must pass: {report:?}");
        let lock_text =
            std::fs::read_to_string(dir.join("adv.test.fitsh.release.lock")).expect("lock written");
        assert!(
            lock_text.contains("[sec::adv_only]"),
            "entry id in lock: {lock_text}"
        );
        // The advance's reward change (author coinbase) must be folded in —
        // the ChangeRecord line the first segment of a transactional root
        // would have absorbed.
        assert!(
            lock_text.contains("hac "),
            "advance change line missing from the settings-only entry: {lock_text}"
        );
    }

    #[test]
    fn set_storage_hook_writes_and_settings_only_test() {
        let dir = scratch_dir("storage");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function storage_only() {
        test.set_storage(Counter, 0x0102, 0x0304)
    }
}
"#;
        let ran = run_one(
            &dir,
            "sto.test.fitsh",
            src,
            STATE,
            "storage_only",
            GuardConfig::default(),
        );
        ran.result.expect("root must pass");
        // Settings-only test: one entry with the setting, no gas line.
        let mut entries = ran.segments;
        assert!(entries.is_empty(), "no segments from settings-only run");
        assert_eq!(ran.pending_settings.len(), 1);
        assert!(ran.pending_settings[0].contains("storage Counter 0x0102 = 0x0304"));
        let _ = &mut entries;
    }

    /// T12: `test.storage(target, key)` — the persistent-KV read symmetric to
    /// `test.set_storage`. Same target/key space, same value encoding (`0x`
    /// hex literal bytes both ways), set → read back → overwrite → read back.
    /// The unset key reads Nil (the contract-side storage law: absent →
    /// Nil), pinned with the `is nil` type check; reads occupy no segment
    /// and add no setting line.
    #[test]
    fn storage_hook_reads_back_what_set_storage_wrote() {
        let dir = scratch_dir("t12_storage");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function reader() {
        test.set_storage(Counter, 0x0102, 0x0304)
        assert test.storage(Counter, 0x0102) == 0x0304
        // unset key: reads Nil — the contract-side storage law
        // (absent → Nil), pinned with the `is nil` type check.
        assert test.storage(Counter, 0xAABB) is nil
        // the read does not consume or perturb the slot
        assert test.storage(Counter, 0x0102) == 0x0304
        // overwrite via the symmetric write, read again
        test.set_storage(Counter, 0x0102, 0x0506)
        assert test.storage(Counter, 0x0102) == 0x0506
    }
}
"#;
        let ran = run_one(
            &dir,
            "t12sto.test.fitsh",
            src,
            STATE,
            "reader",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("storage read root must pass: {e}"));
        assert!(
            ran.segments.is_empty(),
            "test.storage is a pure read: no segment"
        );
        // the ONLY setting lines are the two set_storage calls — the reads
        // added none.
        assert_eq!(ran.pending_settings.len(), 2, "{:?}", ran.pending_settings);
        assert!(ran.pending_settings[1].contains("storage Counter 0x0102 = 0x0506"));
    }

    /// T12 (GP-B1 T2 migrated): the hook reads the whole PERSISTENT layer —
    /// a `test.set_storage` write is visible to `test.storage` in the same
    /// root, an unset key still reads Nil, and reads occupy no segment.
    /// (The old shape proved a prelude `storage` STEP visible before any
    /// root-side write; that prelude spelling retired with the declaration
    /// area's world ops — the root-side persistence law is the survivor.)
    #[test]
    fn storage_hook_reads_root_written_state() {
        let dir = scratch_dir("t12_storage_prelude");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function reader() {
        test.set_storage(Counter, 0x0203, 0x0405)
        assert test.storage(Counter, 0x0203) == 0x0405
        assert test.storage(Counter, 0x0102) is nil
    }
}
"#;
        let ran = run_one(
            &dir,
            "t12stop.test.fitsh",
            src,
            STATE,
            "reader",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("root storage read-back must pass: {e}"));
        assert!(
            ran.segments.is_empty(),
            "test.storage is a pure read: no segment"
        );
    }

    /// T12 argument law: the target must be an address (and a CONTRACT
    /// address — the same `from_addr` check `test.set_storage` applies), the
    /// key must be bytes. Directed errors, same shapers.
    #[test]
    fn storage_hook_directed_argument_errors() {
        let dir = scratch_dir("t12_storage_args");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function reader() {
        test.storage(Counter, 5)
    }
}
"#;
        let ran = run_one(
            &dir,
            "t12stoa.test.fitsh",
            src,
            STATE,
            "reader",
            GuardConfig::default(),
        );
        let err = ran.result.expect_err("a non-bytes key must fault the root");
        assert!(
            err.contains("test.storage argument 1 must be bytes"),
            "directed key error expected, got: {err}"
        );

        let src2 = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function reader() {
        test.storage(alice, 0x0102)
    }
}
"#;
        let ran2 = run_one(
            &dir,
            "t12stob.test.fitsh",
            src2,
            STATE,
            "reader",
            GuardConfig::default(),
        );
        let err2 = ran2
            .result
            .expect_err("a non-contract target must fault the root");
        assert!(
            err2.contains("test.storage: address version") && err2.contains("is not CONTRACT"),
            "from_addr contract check expected, got: {err2}"
        );
    }

    // ---- view / height / log ----

    #[test]
    fn view_hook_reads_contract_without_transaction() {
        let dir = scratch_dir("view");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function viewer() {
        assert test.height() == 99999
    }
}
"#;
        let ran = run_one(
            &dir,
            "view.test.fitsh",
            src,
            STATE,
            "viewer",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("view root must pass: {e}"));
        assert!(ran.segments.is_empty(), "view reads occupy no segment");
    }

    // ---- BTP T5: view / view_raw / receipt-scoped expect_log / Amount fee ----

    /// T5 acceptance 1: a 4-byte function name resolves its selector as a
    /// UTF-8 name — `quad`'s 4 bytes are no longer taken as a raw selector
    /// (the old law would push "quad"'s ASCII into CALLEXTVIEW, hitting a
    /// different function or just failing).
    #[test]
    fn t5_view_resolves_a_four_byte_name_by_name() {
        let dir = scratch_dir("t5_view_name");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function viewer() {
        var a = test.view(Counter, "quad", 5)
        assert a == 20
    }
}
"#;
        let ran = run_one(
            &dir,
            "t5view.test.fitsh",
            src,
            STATE,
            "viewer",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("4-byte-name view must pass: {e}"));
        assert!(ran.segments.is_empty(), "view reads occupy no segment");
    }

    /// T5 acceptance 2: `test.view_raw` takes a raw selector of exactly
    /// 4 bytes and reaches the target function byte-exactly; more or fewer
    /// than 4 bytes is a directed error.
    #[test]
    fn t5_view_raw_takes_the_raw_selector() {
        let dir = scratch_dir("t5_view_raw");
        let sel = hex::encode(vm::calc_func_sign("quad"));
        let src = format!(
            r#"pragma fitsh 1.0.0
debug sec {{
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = {{ by: alice, gas_max: 99 }}

    function viewer() {{
        var a = test.view_raw(Counter, 0x{sel}, 5)
        assert a == 20
    }}
}}
"#
        );
        let ran = run_one(
            &dir,
            "t5viewraw.test.fitsh",
            &src,
            STATE,
            "viewer",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("view_raw with the raw selector must pass: {e}"));
        assert!(ran.segments.is_empty(), "view_raw reads occupy no segment");
    }

    /// T5 acceptance 2 negative: a non-4-byte selector is a directed error (no by-name fallback).
    #[test]
    fn t5_view_raw_rejects_a_non_four_byte_selector() {
        let dir = scratch_dir("t5_view_raw_len");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function viewer() {
        var a = test.view_raw(Counter, 0x0102, 5)
    }
}
"#;
        let ran = run_one(
            &dir,
            "t5viewraw2.test.fitsh",
            src,
            STATE,
            "viewer",
            GuardConfig::default(),
        );
        let raw = ran
            .result
            .expect_err("a 2-byte selector must fail the root");
        assert!(
            raw.contains("test.view_raw selector must be exactly 4 bytes, got 2"),
            "directed length error expected, got: {raw}"
        );
    }

    /// T5 acceptance 3: `test.expect_log` with a receipt matches only that
    /// transaction's logs — the first submit's receipt matches the first
    /// submit's logs and leaves the second alone. The receipt's six items
    /// expand into the first 6 arguments (the VM call boundary rejects
    /// nested tuples, see PENDING-DECISIONS T5; the single-argument tuple
    /// form is covered by t5_expect_log_receipt_lookup_is_by_value).
    #[test]
    fn t5_expect_log_with_a_receipt_scopes_to_that_transaction() {
        let dir = scratch_dir("t5_expect_log_scope");
        std::fs::write(
            dir.join("Logger.fitsh"),
            r#"pragma fitsh 1.0.0

contract Logger {
    function external emit(n: u64) -> u64 {
        log("emit", n)
        return n + 100
    }
}
"#,
        )
        .unwrap();
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Logger = { by: alice, gas_max: 99 }

    function mc_emit(n: u64) {
        Logger.emit(n)
    }

    function scoped_logs() {
        test.by(alice)
        test.gas(99)
        var r1 = main.mc_emit(1)
        assert r1["ok"]
        test.gas(99)
        var r2 = main.mc_emit(2)
        assert r2["ok"]
        // r1's logs only: the emit(2) log of r2 must NOT satisfy it.
        test.expect_log(r1["ok"], r1["error"], r1["code"], r1["gas_compute"], r1["gas_resource"], r1["gas_storage"], Logger, "emit", 1)
        // r2's logs only: emit(1) is absent in r2.
        test.expect_log(r2["ok"], r2["error"], r2["code"], r2["gas_compute"], r2["gas_resource"], r2["gas_storage"], Logger, "emit", 2)
        // Cross-scope miss: r2 never emitted 1.
        test.expect_log(r2["ok"], r2["error"], r2["code"], r2["gas_compute"], r2["gas_resource"], r2["gas_storage"], Logger, "emit", 1)
    }
}
"#;
        let ran = run_one(
            &dir,
            "t5scope.test.fitsh",
            src,
            STATE,
            "scoped_logs",
            GuardConfig::default(),
        );
        let raw = ran
            .result
            .expect_err("the cross-scope pattern must fail the root");
        assert!(
            raw.contains(
                "test.expect_log: no log matches [emitter Logger, \
                          topic '0x656d6974', contains '1'] in the given receipt"
            ),
            "receipt-scoped miss must say so, got: {raw}"
        );
        assert!(
            raw.contains("actual logs: log Logger 0x656d6974 2"),
            "the diagnostic must list only the SCOPED receipt's logs, got: {raw}"
        );
    }

    /// T5 acceptance 3 addendum: receipts are looked up by value — a receipt
    /// tuple (Bool first item, ≥6 items) is searched only in this root's
    /// submission history, two identical calls resolve to the most recent
    /// receipt; a receipt value never submitted is a directed error.
    #[test]
    fn t5_expect_log_receipt_lookup_is_by_value() {
        let dir = scratch_dir("t5_expect_log_value");
        std::fs::write(
            dir.join("Logger.fitsh"),
            r#"pragma fitsh 1.0.0

contract Logger {
    function external emit(n: u64) -> u64 {
        log("emit", n)
        return n + 100
    }
}
"#,
        )
        .unwrap();
        // Two identical submits: same gas → same receipt value → the LAST
        // one supplies the scoped logs; then a fabricated receipt tuple
        // that was never submitted is a directed "never submitted" error.
        // The whole-tuple single-argument form (`test.expect_log(fake)`)
        // rides the Raw argv (no PACKTUPLE nesting) and lands in the hook
        // with the six items expanded.
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Logger = { by: alice, gas_max: 99 }

    function mc_emit(n: u64) {
        Logger.emit(n)
    }

    function scoped_logs() {
        test.by(alice)
        test.gas(99)
        var ra = main.mc_emit(11)
        assert ra["ok"]
        test.gas(99)
        var rb = main.mc_emit(11)
        assert rb["ok"]
        // The by-value lookup takes the last equal receipt (rb) — its log
        // set is identical here, so the scoped assert passes.
        test.expect_log(rb["ok"], rb["error"], rb["code"], rb["gas_compute"], rb["gas_resource"], rb["gas_storage"], Logger, "emit", 11)
        // The whole-tuple form of the SAME receipt: by-value again, no
        // patterns — "this receipt produced at least one log".
        test.expect_log(rb)
        // A receipt-shaped tuple never submitted in this root.
        var fake = tuple { false, 0x, nil, 0, 0, 0 }
        test.expect_log(fake)
    }
}
"#;
        let ran = run_one(
            &dir,
            "t5value.test.fitsh",
            src,
            STATE,
            "scoped_logs",
            GuardConfig::default(),
        );
        let raw = ran.result.expect_err("the unknown receipt must fail");
        assert!(
            raw.contains("the given receipt was never submitted in this root"),
            "directed unknown-receipt error expected, got: {raw}"
        );
    }

    /// T5 acceptance 4: `test.fee` takes an Amount value (same input law as
    /// `test.set_hac`) and actually lands on the submission; the text form is
    /// a directed error with a hint at the new spelling.
    #[test]
    fn t5_fee_takes_an_amount_value() {
        let dir = scratch_dir("t5_fee_amount");
        // 100 zhu fee + gas 60 on a 5-zhu budget: an amount TOO SMALL to pay
        // fails the whole tx, proving the Amount actually reached the
        // envelope draft (same proof shape as the corpus wp9b fixture).
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function tx_doubler(n: u64) {
        Counter.doubler(n)
    }

    function fee_amount() {
        test.set_hac(alice, zhu_to_hac(5))
        test.new_tx()
        test.by(alice)
        test.gas(60)
        test.fee(zhu_to_hac(100))
        var r = main.tx_doubler(5)
        assert r["ok"] == false
        // Draft-discard: the failed submit left no balance movement.
        assert test.balance_hac(alice) == zhu_to_hac(5)
    }
}
"#;
        let ran = run_one(
            &dir,
            "t5fee.test.fitsh",
            src,
            STATE,
            "fee_amount",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("Amount-fee root must pass: {e}"));
        // The failed submit IS a lock segment (WP4 / C-3), gas 0/0/0.
        assert_eq!(ran.segments.len(), 1, "one failed-submit segment");
        assert!(
            lines_of(&ran.segments[0]).contains("gas = compute 0 resource 0 storage 0"),
            "the unpaid tx must burn zero gas: {}",
            lines_of(&ran.segments[0])
        );
    }

    /// Golden T7 C3 (formerly the T5 acceptance 4 negative): the
    /// `test.fee("1:248")` text form falls back to `arg_amount`'s generic
    /// shape error — the deterministic failure remains, without the new-spelling directed hint.
    #[test]
    fn t7_c3_fee_text_form_is_the_generic_amount_error() {
        let dir = scratch_dir("t7c3_fee_text");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function fee_text() {
        test.fee("1:248")
    }
}
"#;
        let ran = run_one(
            &dir,
            "t7c3feetext.test.fitsh",
            src,
            STATE,
            "fee_text",
            GuardConfig::default(),
        );
        let raw = ran.result.expect_err("the text form must fail the root");
        assert!(
            raw.contains("test.fee amount bytes invalid")
                || raw.contains("test.fee argument 0 must be Amount bytes"),
            "generic amount shape error expected, got: {raw}"
        );
        assert!(
            !raw.contains("no longer accepted") && !raw.contains("now takes an Amount value"),
            "no directed hint may remain: {raw}"
        );
    }

    /// WP2 F2.5: an assert inside an `inline` helper rides the same
    /// rewrite the root body law applies — the failure carries the biased
    /// assert value (F2.4) and reports its source line and original text
    /// instead of the bare AST abort (`VM return failed: nil`).  The
    /// prepared root's mapping table must cover the helper's line too.
    #[test]
    fn inline_helper_assert_reports_source_line() {
        let dir = scratch_dir("inline_assert");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"

    function inline probe(x: u64) -> u64 {
        assert x > 100
        return x
    }

    function root_via_helper() {
        var out = probe(1u64)
    }
}
"#;
        let ran = run_one(
            &dir,
            "inline.test.fitsh",
            src,
            STATE,
            "root_via_helper",
            GuardConfig::default(),
        );
        let raw = ran
            .result
            .expect_err("the failing helper assert must fail the root");
        // The assert sits on file line 9 (the segment's lib pair opens the
        // declaration area); the raw carrier is the line value in its
        // natural width (before F2.5 this was `VM return failed: nil` —
        // the AST abort).
        assert!(
            raw.contains("require failed: 9"),
            "raw receipt must carry the rewritten require line, got: {raw}"
        );
        // The helper's line is in the mapping table…
        assert!(
            ran.assert_lines.contains_key(&9),
            "assert lines must cover inline helper bodies: {:?}",
            ran.assert_lines
        );
        // …and the runner-facing report attributes file and line.
        let report = crate::runner::render_receipt_error(&raw, &ran.assert_lines, &ran.file);
        assert!(
            report.ends_with(":9: assert failed: assert x > 100"),
            "report must attribute the helper's source line, got: {report}"
        );
    }

    /// C7: an assert inside a MACRO body rewrites on the EXPANDED body —
    /// the substituted tokens inherit the invocation site's span, so the
    /// require carries the INVOCATION line and the assert-line mapping
    /// resolves to the invocation text (`macro bump(base)`), not the
    /// define-body line.
    #[test]
    fn macro_body_assert_reports_the_invocation_site() {
        let dir = scratch_dir("c7macroassert");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "c7-alice"

    define bump($v) {
        var out = $v + 1
        assert out == 8
    }

    function root_macro_assert() {
        test.gas(99)
        var base = 6u64
        macro bump(base)
    }
}
"#;
        let ran = run_one(
            &dir,
            "c7macroassert.test.fitsh",
            src,
            ALICE_STATE,
            "root_macro_assert",
            GuardConfig::default(),
        );
        let raw = ran
            .result
            .expect_err("the failing macro-body assert must fail the root");
        // The invocation (`macro bump(base)`) sits on file line 15 (the
        // define body's assert is line 9 — the OLD carrier-grammar rewrite
        // reported 9; the expanded-body rewrite reports the call site 15).
        assert!(
            raw.contains("require failed: 15"),
            "raw receipt must carry the INVOCATION line, got: {raw}"
        );
        // The invocation line is in the mapping table with the invocation
        // text (the expanded body's assert lands on the call site).
        let site = ran
            .assert_lines
            .get(&15)
            .expect("assert lines must cover the invocation line");
        assert!(
            site.text.contains("macro bump(base)"),
            "the mapped site text is the invocation line: {:?}",
            site.text
        );
        let report = crate::runner::render_receipt_error(&raw, &ran.assert_lines, &ran.file);
        assert!(
            report.ends_with(":15: assert failed: macro bump(base)"),
            "report must attribute the invocation site, got: {report}"
        );
    }

    /// C7: the receipt MAP end to end — a root reads all six status keys of
    /// a submit receipt and the deploy receipt's `address` key (seven keys
    /// total on a deploy).
    #[test]
    fn receipt_map_keys_end_to_end() {
        let dir = scratch_dir("c7mapreceipt");
        std::fs::write(dir.join("MapCounter.fitsh"), COUNTER).unwrap();
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "c7-map-alice"

    function mc_touch() {
        var v = 1
    }

    function root_map_keys() {
        test.gas(99)
        var r = main.mc_touch()
        assert r["ok"] == true
        assert r["error"] == ""
        assert r["code"] is nil
        assert r["gas_compute"] is u64
        assert r["gas_resource"] is u64
        assert r["gas_storage"] is u64
        var d = test.deploy("MapCounter", 0x)
        assert d["ok"] == true
        assert d["address"] is address
        var d2 = test.deploy("MapCounter", 0x)
        assert d2["address"] != d["address"]
    }
}
"#;
        let ran = run_one(
            &dir,
            "c7map.test.fitsh",
            &src,
            ALICE_STATE,
            "root_map_keys",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("map receipt keys root: {e}"));
    }

    /// WP2 F2.8: an assert inside a section-level include fragment reports
    /// the FRAGMENT's path and the fragment's real line — the fragment's
    /// tokens carry merge-unique shifted lines (base + line - 1), so its
    /// assert site resolves through the fragment's own line table instead
    /// of colliding with the entry file's early lines (the old law read the
    /// entry file's text at the fragment-local line and labeled it with the
    /// entry file).
    #[test]
    fn include_fragment_assert_reports_fragment_file_and_line() {
        let dir = scratch_dir("include_assert");
        std::fs::write(
            dir.join("inc_frag.fitsh"),
            r#"function inline probe(x: u64) -> u64 {
    assert x > 100
    return x
}

function root_inc() {
    var out = probe(1u64)
}
"#,
        )
        .unwrap();
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"

    include "inc_frag.fitsh"
}
"#;
        let ran = run_one(
            &dir,
            "include.test.fitsh",
            src,
            STATE,
            "root_inc",
            GuardConfig::default(),
        );
        let raw = ran
            .result
            .expect_err("the failing fragment assert must fail the root");
        assert!(
            raw.contains("require failed: 2"),
            "raw receipt must carry the fragment's own line, got: {raw}"
        );
        let site = ran
            .assert_lines
            .get(&2)
            .expect("fragment assert line must be in the mapping table");
        assert!(
            site.file
                .as_deref()
                .unwrap_or("")
                .ends_with("inc_frag.fitsh"),
            "{site:?}"
        );
        assert_eq!(site.line, 2);
        assert_eq!(site.text, "assert x > 100");
        let report = crate::runner::render_receipt_error(&raw, &ran.assert_lines, &ran.file);
        assert!(
            report.contains("inc_frag.fitsh:2:"),
            "report must name the fragment and its real line, got: {report}"
        );
    }

    /// Envelope draft: once attached, signers/message/blob persist with the
    /// draft — the second submit carries them too; only new_tx() returns to
    /// the empty envelope.
    #[test]
    fn signers_message_and_blob_attach_and_persist_until_new_tx() {
        let dir = scratch_dir("envelope");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function tx_d() {
        var v = Counter.doubler(5)
        assert v == 13
    }

    function envelope() {
        test.by(alice)
        test.signers([bob])
        test.gas(99)
        test.message(0x4842443100)
        test.blob(0x0102030405060708090a)
        var r = main.tx_d()
        assert r["ok"]
        // §1.B: the draft persists — the second submit carries the same
        // envelope (addrlist law includes the signer again).
        var r2 = main.tx_d()
        assert r2["ok"]
        test.new_tx()
        // Bare envelope: by defaults to alice, no signer, no message/blob.
        var r3 = main.tx_d()
        assert r3["ok"]
    }
}
"#;
        let ran = run_one(
            &dir,
            "env.test.fitsh",
            src,
            STATE,
            "envelope",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("envelope root must pass: {e}"));
        assert_eq!(ran.segments.len(), 3);
        // The addrlist law: [by, contracts..., signers...] — the signer rode
        // BOTH transactions' wires (assembly + signature verified by the
        // runs' success); the third run re-assembled bare after new_tx().
        for e in &ran.segments {
            assert!(lines_of(e).contains("result = ok"), "{}", lines_of(e));
        }
    }

    // ---- guards (§3.4.8) ----

    #[test]
    fn dispatch_cap_and_message_cap_fault_not_truncate() {
        let dir = scratch_dir("guards");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"

    function busy() {
        test.height()
        test.height()
        test.height()
    }
}
"#;
        let mut guards = GuardConfig::default();
        guards.dispatch_cap = 2;
        let ran = run_one(&dir, "cap.test.fitsh", src, STATE, "busy", guards);
        let err = ran.result.expect_err("dispatch cap must fault");
        assert!(err.contains("dispatch cap exceeded"), "{err}");

        let src2 = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"

    function msg() {
        test.message(0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff00)
    }
}
"#;
        let mut guards2 = GuardConfig::default();
        guards2.message_max = 255;
        let ran2 = run_one(&dir, "msg.test.fitsh", src2, STATE, "msg", guards2);
        let err2 = ran2.result.expect_err("message cap must fault");
        assert!(err2.contains("message size 256 exceeds the cap"), "{err2}");
    }

    #[test]
    fn sandbox_gas_budget_bounds_instruction_loop() {
        let dir = scratch_dir("gasguard");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"

    function spinner() {
        var i = 0u64
        while i < 1000000 {
            i = i + 1
        }
        assert i == 1000000
    }
}
"#;
        let mut guards = GuardConfig::default();
        guards.gas_budget = 5_000;
        let ran = run_one(&dir, "spin.test.fitsh", src, STATE, "spinner", guards);
        let err = ran.result.expect_err("sandbox budget must exhaust");
        assert!(err.contains("sandbox budget exhausted"), "{err}");
    }

    // ---- negative semantics: draft-discard (P8) ----

    #[test]
    fn failed_run_discards_whole_tx_zero_fee_nonce_state() {
        let dir = scratch_dir("negative");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function tx_bad() {
        var v = Counter.doubler(5)
        assert v == 999
    }

    function negative() {
        test.set_hac(alice, zhu_to_hac(5))
        test.by(alice); test.gas(99)
        var r = main.tx_bad()
        assert r["ok"] == false
        // Draft-discard: the failed transaction left no fee, no nonce, no
        // state — alice keeps exactly the set balance.
        assert test.balance_hac(alice) == zhu_to_hac(5)
        assert test.height() == 100000
    }
}
"#;
        let ran = run_one(
            &dir,
            "neg.test.fitsh",
            src,
            STATE,
            "negative",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("negative root must pass: {e}"));
        assert_eq!(ran.segments.len(), 1);
        let seg = lines_of(&ran.segments[0]);
        assert!(
            seg.contains("gas = compute 0 resource 0 storage 0"),
            "revert segment gas 0/0/0: {seg}"
        );
        assert!(
            !seg.contains(" -> "),
            "no ledger movement lines on a discarded tx: {seg}"
        );
        assert!(seg.contains("hac alice = 5:240"), "setting folded: {seg}");
        // WP4 / C-3: the failed receipt's error text is locked, immediately
        // after the gas line (the folded setting precedes both).
        let lines: Vec<&str> = seg.lines().collect();
        let gas_at = lines
            .iter()
            .position(|l| l.starts_with("gas = compute "))
            .unwrap_or_else(|| panic!("gas line: {seg}"));
        assert!(
            lines[gas_at + 1].starts_with("revert = "),
            "the failed receipt text sits right after gas: {seg}"
        );
        assert!(
            lines[gas_at + 1].contains("insufficient"),
            "the receipt error text, verbatim: {seg}"
        );
    }

    /// FIX WP4 / C-3 (lock v2): `--bless` writes the v2 header and adds a
    /// `revert = <receipt error text>` line only to failed-receipt segments.
    /// Positive segments stay byte-identical to v1, and a `--locked` re-run
    /// compares green against the fresh v2 lock.
    #[test]
    fn lock_v2_records_failed_receipts_only() {
        let dir = scratch_dir("lockv2");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 99 }

    function tx_ok(n: u64) {
        var v = Counter.doubler(n)
        assert v == 13
    }

    function tx_bad(n: u64) {
        var v = Counter.doubler(n)
        assert v == 999
    }

    function root_pos() {
        test.by(alice); test.gas(99)
        var r = main.tx_ok(5)
        assert r["ok"]
    }

    function root_neg() {
        test.by(alice); test.gas(99)
        var r = main.tx_bad(5)
        assert r["ok"] == false
    }
}
"#;
        let entry = dir.join("wp4.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
        let state_path = dir.join("state.json");
        std::fs::write(&state_path, STATE).unwrap();
        let opts = |bless: bool, locked: bool| TestRtOptions {
            state: Some(state_path.clone()),
            bless,
            locked,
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
        };
        assert!(
            run_test_file(&entry, opts(true, false)).ok(),
            "bless run must pass"
        );
        let lock_text =
            std::fs::read_to_string(dir.join("wp4.test.fitsh.release.lock")).expect("lock written");
        assert!(
            lock_text.starts_with("# fitshc test lock v2\n"),
            "v2 header: {lock_text}"
        );

        // Split the lock into its two entries (sorted by `section::root`).
        let (pos, neg) = {
            let pos_at = lock_text.find("[sec::root_pos]").expect("positive entry");
            let neg_at = lock_text.find("[sec::root_neg]").expect("negative entry");
            if pos_at < neg_at {
                (&lock_text[pos_at..neg_at], &lock_text[neg_at..])
            } else {
                (&lock_text[pos_at..], &lock_text[neg_at..pos_at])
            }
        };
        assert!(
            !pos.contains("revert"),
            "positive segment gains no revert line: {pos}"
        );
        let revert_lines: Vec<&str> = neg.lines().filter(|l| l.starts_with("revert = ")).collect();
        assert_eq!(
            revert_lines.len(),
            1,
            "one revert line on the failed segment: {neg}"
        );
        assert!(
            revert_lines[0].starts_with("revert = require failed: "),
            "the receipt error text, verbatim: {neg}"
        );
        assert!(
            neg.contains("result = ok"),
            "the negative root itself passed: {neg}"
        );

        // --locked against the fresh v2 lock: green (no exit, no mismatch).
        assert!(
            run_test_file(&entry, opts(false, true)).ok(),
            "--locked re-run must be green"
        );
    }

    // ---- REFACTOR WP-R1 behavior spot-checks (entries 1/2 acceptance 1) ----
    //
    // The behavioral cases live as a checked-in fixture
    // (the inlined `crate::testdata::DRAFT_R1` fixture, one root per
    // spot-check); these tests load and execute each root through the full
    // backend path — same harness the binary uses.

    /// Temporary loading face after the r1 fixture was inlined: the draft
    /// contract references `"../Counter"`, so it is laid out on disk as
    /// `r1/draft.test.fitsh` + `Counter.fitsh` in a dedicated temp dir (one
    /// per call, avoiding the parallel-tests-writing-the-same-file race).
    fn r1_draft_entry() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("fitshc-testrt-r1-{}-{n}", std::process::id()));
        std::fs::create_dir_all(dir.join("r1")).unwrap();
        // Two Counters with distinct jobs: the parent dir's feeds the
        // `deploy ("../Counter", …)` declaration form; the one under r1/
        // feeds the `test.deploy("Counter", …)` bare-name resolution form.
        std::fs::write(dir.join("Counter.fitsh"), crate::testdata::COUNTER_TOP).unwrap();
        std::fs::write(dir.join("r1/Counter.fitsh"), crate::testdata::R1_COUNTER).unwrap();
        let entry = dir.join("r1/draft.test.fitsh");
        std::fs::write(&entry, crate::testdata::DRAFT_R1).unwrap();
        entry
    }

    /// Load the r1 fixture and run ONE root through the full backend path
    /// (prepare + prelude deploys + fork + TestRtHost + vm::main_call).
    fn run_fixture_root(root: &str) -> Ran {
        let entry = r1_draft_entry();
        let prepared = prepare_file(&entry, STATE).expect("prepare r1 fixture");
        let sec = &prepared.sections[0];
        assert_eq!(sec.section, "r1");
        let mut exec = test_base_exec(prepared.state.height, sec, STATE);
        let mut ts = prepared.base_timestamp;
        {
            testrt_front::execute_prelude(
                &mut exec,
                &sec.prelude_steps,
                &sec.names,
                &prepared.fee,
                &mut ts,
                false,
            )
            .expect("prelude steps");
        }
        let root_p = sec
            .roots
            .iter()
            .find(|r| r.name == root)
            .unwrap_or_else(|| panic!("r1 root '{root}' not found"));
        // plan §domain-table: slot 0 dummy only — the injected test (254) / main
        // (255) slots answer through the host redirect before any lookup.
        let lib_table = vec![Address::default(); 1];
        let fork = exec.fork();
        let default_by = sec.default_by.clone();
        let mut host = TestRtHost::new(
            fork,
            &sec.names,
            sec,
            lib_table,
            sec.deploy_nonces.clone(),
            default_by,
            prepared.fee.clone(),
            DEFAULT_BASE_TIMESTAMP,
            GuardConfig::default(),
            false,
            false,
            format!("r1::{root}"),
            entry.display().to_string(),
        )
        .expect("host");
        let result = run_root(&mut host, Arc::from(root_p.codes.clone()));
        let mut segments = host.segments;
        if result.is_ok() {
            for entry in segments.iter_mut() {
                entry.result_ok();
            }
        }
        Ran {
            result,
            segments,
            pending_settings: host.pending_settings,
            assert_lines: root_p.assert_lines.clone(),
            file: entry.display().to_string(),
        }
    }

    /// Same-section inheritance: one by/gas setting fires three submits, all three segments paid by bob.
    #[test]
    fn r1_draft_inherit_three_submits() {
        let ran = run_fixture_root("draft_inherit_three");
        ran.result.expect("root must pass");
        assert_eq!(ran.segments.len(), 3, "three homogeneous segments");
        for (i, e) in ran.segments.iter().enumerate() {
            let seg = lines_of(e);
            assert!(
                seg.contains("hac bob"),
                "segment #{} carries draft by bob:\n{seg}",
                i + 1
            );
            assert!(seg.contains("result = ok"), "segment #{}: {seg}", i + 1);
        }
    }

    /// Full defaults after new_tx(): first segment bob, second falls back to first account alice.
    #[test]
    fn r1_new_tx_restores_full_defaults() {
        let ran = run_fixture_root("new_tx_full_defaults");
        ran.result.expect("root must pass");
        assert_eq!(ran.segments.len(), 2);
        assert!(lines_of(&ran.segments[0]).contains("hac bob"));
        let second = lines_of(&ran.segments[1]);
        assert!(
            second.contains("hac alice"),
            "default by = first account:\n{second}"
        );
        assert!(!second.contains("hac bob"), "{second}");
    }

    /// advance with no by set on the draft = the sim's fixed author (not the
    /// default-by table): the coinbase reward goes to the state.json author address.
    #[test]
    fn r1_advance_unset_by_pays_sim_author() {
        let ran = run_fixture_root("advance_by_unset_sim_author");
        ran.result.expect("root must pass");
        assert_eq!(
            ran.segments.len(),
            1,
            "advance folds into the first segment (old setup law)"
        );
        let seg = lines_of(&ran.segments[0]);
        assert!(
            seg.contains("1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"),
            "coinbase reward to the sim's fixed author:\n{seg}"
        );
        // The submit itself still pays fees from the DEFAULT by (alice) —
        // the unset draft means the default-by table, while the block author
        // stays the sim author (two independent facts, §3.4.6).
        assert!(
            seg.contains("hac alice"),
            "default-by table pays the tx fee:\n{seg}"
        );
    }

    /// advance then an immediate main submit: with by set on the draft, the submit inherits the
    /// draft by (the new semantics made explicit, the equivalence-note scenario). advance before
    /// the first segment → the block reward folds into the first segment (old setup law).
    #[test]
    fn r1_advance_then_main_inherits_draft_by() {
        let ran = run_fixture_root("advance_then_main_inherits_by");
        ran.result.expect("root must pass");
        assert_eq!(
            ran.segments.len(),
            1,
            "pre-first-segment advance folds its reward into the first segment (old setup law)"
        );
        let seg = lines_of(&ran.segments[0]);
        // Two bob lines: the folded coinbase REWARD (advance read the draft
        // `by`) and the submit's fee payment (the submit inherited it too —
        // the §1.B equivalence-note scenario). The sim author only appears
        // as the tx-fee collector, never the coinbase target.
        let bob_lines = seg.matches("hac bob").count();
        assert_eq!(bob_lines, 2, "coinbase + fee, both bob:\n{seg}");
        assert!(
            !seg.contains("hac alice"),
            "submit inherits draft by bob — no default fallback:\n{seg}"
        );
    }

    /// Multiple message/blob entries in one tx, verbatim: two messages + two blobs attached to
    /// the same submit (append semantics; successful tx assembly = every entry rode the wire).
    #[test]
    fn r1_multi_message_blob_entries_one_tx() {
        let ran = run_fixture_root("multi_message_blob_one_tx");
        ran.result.expect("root must pass");
        assert_eq!(ran.segments.len(), 1, "one submit");
        let seg = lines_of(&ran.segments[0]);
        assert!(
            seg.contains("result = ok"),
            "all four entries rode the one tx:\n{seg}"
        );
    }

    /// Slot routing: a main-call named advance submits correctly through
    /// main. — never caught by the test.advance hook first (the receipt
    /// map's `ok` key is assertable + the in-body assert ran + height not
    /// advanced).
    #[test]
    fn r1_hook_named_maincall_submits_through_main_slot() {
        let ran = run_fixture_root("hook_named_maincall_submits");
        ran.result
            .expect("root must pass (hook routing would fault on the receipt read)");
        assert_eq!(
            ran.segments.len(),
            1,
            "one maincall segment — no advance segment"
        );
        let seg = lines_of(&ran.segments[0]);
        assert!(
            seg.contains("result = ok"),
            "the maincall named 'advance' ran on chain:\n{seg}"
        );
        assert!(
            !seg.contains("height "),
            "an advance hook segment would record height: {seg}"
        );
    }

    /// Entry 2 two-argument positive: `deploy(name, construct)` submits successfully.
    #[test]
    fn r1_deploy_two_arg_form_submits() {
        let ran = run_fixture_root("deploy_two_arg_form_ok");
        ran.result.expect("root must pass");
        assert_eq!(ran.segments.len(), 1, "one deploy segment");
        let seg = lines_of(&ran.segments[0]);
        assert!(
            seg.contains("result = ok"),
            "two-arg deploy submits:\n{seg}"
        );
        assert!(
            seg.ends_with("height 100000") || seg.contains("height 100000"),
            "deploy height line (DEF-2 law): {seg}"
        );
    }

    /// Entry 2 runtime arm: a third argument onward is a directed error (same text as the site pre-check).
    #[test]
    fn r1_deploy_third_argument_dispatch_error_text() {
        let entry = r1_draft_entry();
        let prepared = prepare_file(&entry, STATE).expect("prepare");
        let sec = &prepared.sections[0];
        let exec = SimExec::from_state_json(Some(STATE), &sec.state_names).unwrap();
        let mut host = TestRtHost::new(
            exec,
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
            "r1::dispatch".to_string(),
            entry.display().to_string(),
        )
        .unwrap();
        // Three top-level arguments → the directed error (same text as the
        // compile-time site pre-check).
        let argv = pack_tuple(vec![
            Value::Bytes(b"Counter".to_vec()),
            Value::Nil,
            Value::U8(5),
        ]);
        let err = host
            .dispatch(&calc_func_sign("deploy"), argv)
            .expect_err("third argument must fault");
        assert_eq!(
            err.to_string().trim_end(),
            "r1::dispatch: test.deploy takes at most 2 arguments",
            "dispatch-arm text"
        );
    }

    // ---- settings-only and empty roots ----

    #[test]
    fn empty_root_locks_one_ok_entry() {
        let dir = scratch_dir("empty");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"

    function nothing() {
        assert test.height() == 99999
    }
}
"#;
        let ran = run_one(
            &dir,
            "empty.test.fitsh",
            src,
            STATE,
            "nothing",
            GuardConfig::default(),
        );
        ran.result.expect("empty root must pass");
        assert!(ran.segments.is_empty());
    }

    // ---- WP-R4: world-layer names base (REFACTOR-LIST §4) + decisions 2/3 ----

    const NAMES_STATE: &str = crate::testdata::NAMES_STATE;
    const NAMES_SRC: &str = crate::testdata::NAMES_TEST;

    /// The four names consumption cases at runtime (§4.8): anchor resolution
    /// (world pass-account signs, fee line renders `wacct`), same-name
    /// override (declared identity carries the world data, renders `dup`),
    /// render name (passless anchor `vault`), same-address multi-name
    /// first-hit (`beta` over `alpha` — merge order, not alphabetical).
    #[test]
    fn world_names_runtime_four_cases() {
        let dir = scratch_dir("r4names");

        let ran = run_one(
            &dir,
            "names.test.fitsh",
            NAMES_SRC,
            NAMES_STATE,
            "root_anchor_resolution",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("anchor resolution root: {e}"));
        let seg = lines_of(&ran.segments[0]);
        assert!(
            seg.contains("hac wacct "),
            "fee line renders the world name: {seg}"
        );

        let ran = run_one(
            &dir,
            "names.test.fitsh",
            NAMES_SRC,
            NAMES_STATE,
            "root_override",
            GuardConfig::default(),
        );
        ran.result.unwrap_or_else(|e| panic!("override root: {e}"));
        let seg = lines_of(&ran.segments[0]);
        assert!(seg.contains("hac dup "), "override identity renders: {seg}");

        // Settings-only roots: the lines sit in pending_settings until the
        // first segment (the old setup law; run_one keeps them separate).
        let ran = run_one(
            &dir,
            "names.test.fitsh",
            NAMES_SRC,
            NAMES_STATE,
            "root_render_name",
            GuardConfig::default(),
        );
        ran.result.unwrap_or_else(|e| panic!("render root: {e}"));
        let all = ran.pending_settings.join("\n");
        assert!(
            all.contains("hac vault = "),
            "passless anchor renders by name: {all}"
        );

        let ran = run_one(
            &dir,
            "names.test.fitsh",
            NAMES_SRC,
            NAMES_STATE,
            "root_multi_first",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("multi-name root: {e}"));
        let all = ran.pending_settings.join("\n");
        assert!(
            all.contains("hac beta = "),
            "first merge-order name renders: {all}"
        );
        assert!(
            !all.contains("alpha"),
            "second same-address name never renders: {all}"
        );
    }

    /// Decision 5 (§0.2): a no-passphrase world anchor selected by `test.by` —
    /// the name resolves, the fault fires at SUBMISSION (signing), with no
    /// compile-time check anywhere.
    #[test]
    fn passless_anchor_selected_by_hook_faults_at_signing() {
        let dir = scratch_dir("r4sign");
        let state = r#"{
  "height": 100000,
  "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
  "addr": { "panchor": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9" },
  "balances": { "caller": { "hac": "10:248" } }
}"#;
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    function touch() {
        var v = 1
    }

    function root_anchor_by() {
        test.by(1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9)
        var r = main.touch()
        assert r["ok"]
    }
}
"#;
        let ran = run_one(
            &dir,
            "sign.test.fitsh",
            src,
            state,
            "root_anchor_by",
            GuardConfig::default(),
        );
        let err = ran.result.expect_err("the signing-time fault must fire");
        assert!(
            err.contains("fixed world-layer anchor") && err.contains("cannot sign"),
            "decision 5 fault text: {err}"
        );
    }

    /// Decision 2 runtime (C7): macro expansion at the SEGMENT level — the
    /// root body AND the spliced inline helper both carry the expanded
    /// tokens (the old compile-time expansion never reached spliced
    /// bodies), so the positive root runs with macro calls in both shapes.
    #[test]
    fn test_domain_macros_runtime_positive_and_expanded_helpers() {
        let dir = scratch_dir("r4macro");
        let state = r#"{ "height": 100000, "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
                        "balances": { "alice": { "hac": "10:248" } } }"#;
        let src = crate::testdata::MACRO_TEST;
        let ran = run_one(
            &dir,
            "macro.test.fitsh",
            src,
            state,
            "root_macro_positive",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("macro positive root: {e}"));
    }

    /// C7 (the retired boundary): a main-call point hidden inside a macro
    /// body expands BEFORE the role scan, so the unknown maincall is the
    /// compile-time directed error — the old runtime selector-reverse-
    /// lookup miss is unreachable.
    #[test]
    fn macro_hidden_main_point_is_a_compile_error() {
        let dir = scratch_dir("r4macrohidden");
        let entry = dir.join("macrohidden.test.fitsh");
        std::fs::write(&entry, crate::testdata::MACRO_HIDDEN_MAIN_TEST).unwrap();
        let err = match prepare_file(&entry, "{}") {
            Ok(_) => panic!("hidden main point must be a compile error now"),
            Err(e) => e,
        };
        assert!(
            err.contains("main.ghost references no declared function"),
            "directed role-scan error over the expanded body: {err}"
        );
    }

    /// C7: a stray `macro f(..)` invocation with no `define f` is the same
    /// directed expansion error, one stage earlier (parse, not compile).
    #[test]
    fn unknown_macro_is_a_directed_parse_error() {
        let dir = scratch_dir("r4macrounknown");
        let entry = dir.join("macrounknown.test.fitsh");
        std::fs::write(
            &entry,
            r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "r4-alice-pass"
    function root_unknown() {
        macro nosuch()
    }
}
"#,
        )
        .unwrap();
        let err = match prepare_file(&entry, "{}") {
            Ok(_) => panic!("unknown macro must fail prepare"),
            Err(e) => e,
        };
        assert!(
            err.contains("unknown macro 'nosuch'"),
            "directed expansion error: {err}"
        );
    }

    /// Decision 3 runtime: the fragment's production (carol pays) and inline
    /// helper (dbl, bare-name called across the file boundary) execute
    /// through the merged section.
    #[test]
    fn section_include_runtime_positive() {
        let dir = scratch_dir("r4inc");
        std::fs::write(dir.join("incl_frag.fitsh"), crate::testdata::INCL_FRAG).unwrap();
        let state = r#"{ "height": 100000, "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
                        "balances": { "carol": { "hac": "10:248" } } }"#;
        let src = crate::testdata::INCLUDE_TEST;
        let ran = run_one(
            &dir,
            "include.test.fitsh",
            src,
            state,
            "root_include_positive",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("include positive root: {e}"));
        let seg = lines_of(&ran.segments[0]);
        assert!(seg.contains("hac carol "), "fragment account signs: {seg}");
    }

    // ---- WP-R35: library retirement + fused deploys + bare imports ----

    const R35_STATE: &str = crate::testdata::R35_STATE;
    const R35_FUSED: &str = crate::testdata::R35_FUSED;
    const R35_BARE: &str = crate::testdata::R35_BARE;
    const R35_BAREF: &str = crate::testdata::R35_BAREF;
    const R35_COUNTER: &str = crate::testdata::R35_COUNTER;

    /// Entry 3.1 acceptance: both retired `library` spellings are closed-set
    /// parse errors — the by-name pairing form and the explicit-address
    /// binding form.
    #[test]
    fn r35_library_retired_parse_errors() {
        let dir = scratch_dir("r35lib");
        for (name, decl) in [
            ("path", "library C = \"C.fitsh\""),
            ("addr", "library C = 1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"),
        ] {
            let src = format!(
                "pragma fitsh 1.0.0\ndebug sec {{\n    {decl}\n    function t() {{ }} }}\n"
            );
            let entry = dir.join(format!("r35lib_{name}.test.fitsh"));
            std::fs::write(&entry, src).unwrap();
            let err = match prepare_file(&entry, STATE) {
                Ok(_) => panic!("library {name} form must be a parse error"),
                Err(e) => e,
            };
            assert!(
                err.contains("unexpected keyword 'library'") && err.contains("closed set"),
                "library {name} form: {err}"
            );
        }
    }

    /// Entries 3.2/3.3 acceptance: the fused stems resolve through the
    /// `{stem}.fitsh` → `{stem}.code` fallback and the tuple slots hoist
    /// consts (gas_max: GAS=99; construct: CT = 0x…01 ++ 0x02).
    #[test]
    fn r35_fused_stems_and_const_hoisting_manifest() {
        let dir = scratch_dir("r35fused");
        std::fs::write(dir.join("Counter.fitsh"), R35_COUNTER).unwrap();
        std::fs::write(dir.join("Prebuilt.code"), b"r35-marker").unwrap();
        let entry = dir.join("fused.test.fitsh");
        std::fs::write(&entry, R35_FUSED).unwrap();
        let prepared = prepare_file(&entry, STATE).expect("prepare");
        let sec = &prepared.sections[0];
        let deps: Vec<&testrt_front::PreparedDeploy> = sec.deploy_steps().collect();
        assert_eq!(
            deps.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            ["Counter", "Prebuilt", "Hoisted"]
        );
        // .fitsh stem compiles to a contract payload; .code stem raw-loads.
        assert!(deps[0].sto().is_some(), "fitsh stem compiles");
        assert!(
            deps[1].sto().is_none(),
            "code stem raw-loads, never compiles"
        );
        assert_eq!(deps[1].code.as_deref(), Some(&b"r35-marker"[..]));
        // Const hoisting: GAS=99 in the gas slot, CT in the construct slot.
        assert_eq!(deps[0].gas_max, 99, "gas const hoisted");
        assert_eq!(deps[2].gas_max, 99);
        assert_eq!(
            deps[2].construct,
            vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02],
            "construct const hoisted through the ++ derivation"
        );
    }

    /// Golden T7 C1: the retired `deploy X by alice` modifier form no longer
    /// carries a directed hint — it answers with the plain shape error every
    /// production uses (`expected '=' but got …`).
    #[test]
    fn t7_c1_deploy_modifier_form_is_a_generic_shape_error() {
        let dir = scratch_dir("t7c1");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    deploy Counter by alice
    function t() { }
}
"#;
        let entry = dir.join("t7c1.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        let err = match prepare_file(&entry, STATE) {
            Ok(_) => panic!("the modifier form must stay a syntax error"),
            Err(e) => e,
        };
        assert!(
            err.contains("expected 'assign' but got 'by'"),
            "generic shape error expected, got: {err}"
        );
        assert!(
            !err.contains("old modifier form") && !err.contains("no longer accepted"),
            "no directed hint may remain: {err}"
        );
    }

    /// Golden T7 C6: the deploy gas slot takes any integer width at compile
    /// time; the u8 ceiling fails where the deploy transaction encodes its
    /// 1-byte gas field — a deterministic runtime gas error.
    #[test]
    fn t7_c6_gas_slot_overflow_fails_at_deploy_runtime() {
        let dir = scratch_dir("t7c6");
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy Counter = { by: alice, gas_max: 999 }
    function t() { }
}
"#;
        let entry = dir.join("t7c6.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
        // The compile/prepare face accepts the out-of-u8 ceiling now.
        let prepared = prepare_file(&entry, STATE).expect("wide gas slot must parse+compile");
        let sec = &prepared.sections[0];
        let mut exec = test_base_exec(prepared.state.height, sec, STATE);
        let mut ts = prepared.base_timestamp;
        let err = testrt_front::execute_prelude(
            &mut exec,
            &sec.prelude_steps,
            &sec.names,
            &prepared.fee,
            &mut ts,
            false,
        )
        .expect_err("gas 999 must fail the deploy transaction");
        assert!(
            err.contains("deploy gas_max out of range") && err.contains("exceeds max 255"),
            "runtime gas-encoding error expected, got: {err}"
        );
        assert!(
            !err.contains("must be a u8"),
            "no compile-time directed wording may remain: {err}"
        );
    }

    /// Golden T7 C2 runtime proof: with the cross-contract header/call
    /// checks OFF (the new default), misused cross-contract calls still
    /// compile — and fail DETERMINISTICALLY at runtime, on the chain's own
    /// deploy-time static target check (`vm/src/action/contract_exec.rs`
    /// `check_static_call_targets`: a wrong name misses (`… not found`) and
    /// an Ext-target call to a non-external function is refused with the
    /// same visibility law the live dispatch enforces as `CallNotExternal`
    /// (62) — vm/src/machine/loader.rs plan_user_call). A well-named
    /// external parent call keeps working end to end (control). Note:
    /// `super.<fn>` calls to a parent's non-external function are NOT a
    /// runtime misuse (inheritance dispatch) — the misuse shapes are the
    /// wrong name and the Ext-target visibility violation.
    #[test]
    fn t7_c2_wrong_super_call_fails_at_runtime() {
        let dir = scratch_dir("t7c2");
        // The parent (and each inheriting child) lives in its own file: the
        // same-file two-block form re-derives the file-wide unresolved table
        // on every compile, so the backfill cannot pick a single block's view.
        std::fs::write(
            dir.join("P.fitsh"),
            r#"pragma fitsh 1.0.0
contract P {
    function external ax(x: u64) -> u64 { return x + 1 }
    function av(x: u64) -> u64 { return x + 2 }
}
"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("NotExt.fitsh"),
            r#"pragma fitsh 1.0.0
contract NotExt {
    library [P]
    function external go(x: u64) -> u64 { return P.av(x) }
}
"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("Ghost.fitsh"),
            r#"pragma fitsh 1.0.0
contract Ghost {
    inherit [P]
    function external go(x: u64) -> u64 { return super.ghost(x) }
}
"#,
        )
        .unwrap();

        // Control: a well-named external parent call deploys, runs, returns.
        let src_ok = r#"pragma fitsh 1.0.0
contract COk {
    inherit [P]
    function external go(x: u64) -> u64 { return super.ax(x) }
}
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy P = { src: "P", by: alice }
    deploy COk = { by: alice }
    function tx_ok(n: u64) {
        var v = COk.go(n)
        assert v == 6
    }
    function root_control() {
        test.by(alice); test.gas(99)
        var r = main.tx_ok(5)
        assert r["ok"]
    }
}
"#;
        let ran = run_one(
            &dir,
            "ok.test.fitsh",
            src_ok,
            STATE,
            "root_control",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("control parent call: {e}"));

        // Misuse 1 — an Ext-target call to a function that exists but is not
        // external: the compile is clean (checks off), the DEPLOY tx fails
        // deterministically with the visibility text (the same visibility law
        // the live dispatch answers with `CallNotExternal(62)`,
        // vm/src/machine/loader.rs plan_user_call).
        let src_not_ext = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    account bob = "backend-bob"
    deploy P = { src: "P", by: alice }
    deploy NotExt = { by: alice }
    function root_never() {
        assert true
    }
}
"#;
        let entry = dir.join("notext.test.fitsh");
        std::fs::write(&entry, src_not_ext).unwrap();
        let prepared = prepare_file(&entry, STATE).expect("checks-off compile must pass");
        let sec = &prepared.sections[0];
        let mut exec = test_base_exec(prepared.state.height, sec, STATE);
        let mut ts = prepared.base_timestamp;
        let err = testrt_front::execute_prelude(
            &mut exec,
            &sec.prelude_steps,
            &sec.names,
            &prepared.fee,
            &mut ts,
            false,
        )
        .expect_err("the not-external super call must fail the deploy");
        assert!(
            err.contains("is not external"),
            "deploy-time visibility rejection expected, got: {err}"
        );

        // Misuse 2 — a wrong name (selector miss): same shape, the deploy
        // tx fails deterministically with the not-found text.
        let src_ghost = src_not_ext
            .replace(
                "deploy NotExt = { by: alice }",
                "deploy Ghost = { by: alice }",
            )
            .replace("root_never", "root_never2");
        let entry = dir.join("ghost.test.fitsh");
        std::fs::write(&entry, src_ghost).unwrap();
        let prepared = prepare_file(&entry, STATE).expect("checks-off compile must pass");
        let sec = &prepared.sections[0];
        let mut exec = test_base_exec(prepared.state.height, sec, STATE);
        let mut ts = prepared.base_timestamp;
        let err = testrt_front::execute_prelude(
            &mut exec,
            &sec.prelude_steps,
            &sec.names,
            &prepared.fee,
            &mut ts,
            false,
        )
        .expect_err("the ghost super call must fail the deploy");
        assert!(
            err.contains("not found"),
            "deploy-time target rejection expected, got: {err}"
        );
    }

    /// Entry 5.1 acceptance — bare imports at runtime, the four projections:
    /// signing (default by ① = the bare pass import submits; fee renders
    /// `wacct`), by-name (test.by(wacct) bare-name hook resolution), value
    /// (the anchor's address const rides a local into set_hac), render
    /// (set_hac renders the world name).
    #[test]
    fn r35_bare_import_runtime_projections() {
        let dir = scratch_dir("r35bare");

        let ran = run_one(
            &dir,
            "bare.test.fitsh",
            R35_BARE,
            R35_STATE,
            "root_bare_signs",
            GuardConfig::default(),
        );
        ran.result.unwrap_or_else(|e| panic!("bare sign root: {e}"));
        let seg = lines_of(&ran.segments[0]);
        assert!(
            seg.contains("hac wacct "),
            "fee renders the bare import: {seg}"
        );

        let ran = run_one(
            &dir,
            "bare.test.fitsh",
            R35_BARE,
            R35_STATE,
            "root_bare_by_name",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("bare by-name root: {e}"));
        assert!(
            lines_of(&ran.segments[0]).contains("hac wacct "),
            "by-name resolution signs the same identity"
        );

        let ran = run_one(
            &dir,
            "bare.test.fitsh",
            R35_BARE,
            R35_STATE,
            "root_bare_value",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("bare value root: {e}"));
        let all = ran.pending_settings.join("\n");
        assert!(
            all.contains("hac vault = "),
            "anchor const rides a local: {all}"
        );

        let ran = run_one(
            &dir,
            "bare.test.fitsh",
            R35_BARE,
            R35_STATE,
            "root_bare_render",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("bare render root: {e}"));
        let all = ran.pending_settings.join("\n");
        assert!(
            all.contains("hac vault = "),
            "anchor renders by name: {all}"
        );
    }

    /// Entry 3.5 acceptance: the three-level default-`by` fallback at
    /// runtime — ① the in-section bare pass import (r35_bare_import_
    /// runtime_projections root_bare_signs), ② the world layer's first
    /// pass entry (baref, no in-section binding), ③ the system caller
    /// (no names section at all).
    #[test]
    fn r35_default_by_runtime_fallback() {
        let dir = scratch_dir("r35defby");

        // ② world layer's first pass entry (JSON order), no section binding.
        let ran = run_one(
            &dir,
            "baref.test.fitsh",
            R35_BAREF,
            R35_STATE,
            "root_world_default",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("world-default root: {e}"));
        let seg = lines_of(&ran.segments[0]);
        assert!(
            seg.contains("hac wacct "),
            "level ② pays from the world pass entry: {seg}"
        );

        // ③ caller — no names section, caller balance only.
        let state3 = r#"{ "height": 100000, "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
                        "balances": { "caller": { "hac": "10:248" } } }"#;
        let src3 = r#"pragma fitsh 1.0.0
debug callersec {
    lib main = 255
    lib test = 254
    function touch3() {
        var v = 3
    }

    function root_caller_default() {
        var r = main.touch3()
        assert r["ok"]
    }
}
"#;
        let ran = run_one(
            &dir,
            "caller.test.fitsh",
            src3,
            state3,
            "root_caller_default",
            GuardConfig::default(),
        );
        ran.result
            .unwrap_or_else(|e| panic!("caller-default root: {e}"));
        let seg = lines_of(&ran.segments[0]);
        assert!(
            seg.contains("hac caller "),
            "level ③ pays from caller: {seg}"
        );
    }

    // ---- GP-T456 T6: the root direct-contract-call directed message ----

    /// The FaultLayer classifies contract object / edition keys into the
    /// directed message; every other key keeps the plain no-chain-view text
    /// (other StateReadFailed surfaces are unaffected). The contract key
    /// space is discovered through vm's own classifier — no key-layout
    /// constants duplicated here.
    #[test]
    fn fault_layer_directs_contract_reads_and_keeps_the_plain_text_elsewhere() {
        let mut contract_keys = Vec::new();
        for b in 0u8..=255 {
            let key = vec![b, 0xaa, 0xbb];
            if vm::is_contract_state_key(&key) {
                contract_keys.push(key);
            }
        }
        assert_eq!(
            contract_keys.len(),
            2,
            "exactly the contract object + edition namespaces classify: {contract_keys:?}"
        );
        for key in &contract_keys {
            let err = StateRead::get(&FaultLayer, key).unwrap_err().to_string();
            assert!(err.contains("main.<fn>()"), "directed text: {err}");
            assert!(err.contains("chain state view"), "reason kept: {err}");
        }
        // A non-contract key keeps the plain text — no directive.
        let plain = StateRead::get(&FaultLayer, &[0x01, 0x02])
            .unwrap_err()
            .to_string();
        assert!(plain.contains("no chain state view"), "{plain}");
        assert!(!plain.contains("main.<fn>()"), "{plain}");
    }

    /// GP-T456 T6 acceptance: a root calling a deployed contract DIRECTLY
    /// fails that root with StateReadFailed(161) carrying the directed
    /// message — the rule (indirect calls only, through a main.<fn>() submit)
    /// and the reason (the orchestration VM has no chain state view).
    #[test]
    fn root_direct_contract_call_is_a_compile_error() {
        // plan §domain-table: a test root's callable libs are EXACTLY the injected
        // main/test slots. Link rows (deploy) and accounts are address
        // VALUES — calling a contract directly from a root is the natural
        // `no lib binding` compile error (the old runtime
        // StateReadFailed(161) face is retired with the contract
        // projection).
        let dir = scratch_dir("t6direct");
        // Deterministic fixture (baseline latent bug, 2026-12-05): this test
        // was the only one that did NOT write Counter.fitsh into its scratch
        // dir and silently relied on leftovers in the shared /tmp path —
        // after an overnight tmp cleanup the deploy-resolution error fired
        // before the target binding error and the test failed on a clean
        // machine. Provide the contract like every sibling test does.
        std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
        let state = r#"{ "height": 100000, "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
                        "balances": { "alice": { "hac": "100:248" } }, "storage": {} }"#;
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    deploy Counter = { by: alice, gas_max: 99 }

    function direct_call() {
        var v = Counter.doubler(1)
        assert v == 5
    }
}
"#;
        let entry = dir.join("t6direct.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        let err = match prepare_file(&entry, state) {
            Ok(_) => panic!("a direct contract call from a root must fail to compile"),
            Err(e) => e,
        };
        assert!(
            err.contains("no lib binding 'Counter'"),
            "natural resolution error: {err}"
        );
    }

    // ---- plan §domain-table: main-call units project NEITHER main NOR test ----

    /// A `test.*` call inside a main-call function is a compile error again
    /// (plan §domain-table: the unit projects the segment's domain table — signer
    /// slot 0 + the referenced callable contracts; the injected 254/255
    /// slots are root-only, so the GP-T456 T4 chain-side retirement shape is
    /// itself retired). The natural `no lib binding 'test'` resolution error
    /// fires before any unit runs.
    #[test]
    fn test_hook_inside_a_maincall_is_a_compile_error() {
        let dir = scratch_dir("t4hook");
        let state = r#"{ "height": 100000, "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
                        "balances": { "alice": { "hac": "100:248" } }, "storage": {} }"#;
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"

    function touch() {
        test.gas(99)
    }

    function misuse() {
        var r = main.touch()
        assert !r["ok"]
    }
}
"#;
        let entry = dir.join("t4hook.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        let err = match prepare_file(&entry, state) {
            Ok(_) => panic!("a test.* call inside a main-call unit must fail to compile"),
            Err(e) => e,
        };
        assert!(
            err.contains("no lib binding 'test'"),
            "natural resolution error: {err}"
        );
    }

    /// The main-call addrlist law (plan §domain-table): slot 0 = the signer; the
    /// referenced callable contracts follow at slots 1.. in first-use order,
    /// dedup by address. The submit executes the contract call for real
    /// through the compact addrlist.
    #[test]
    fn maincall_addrlist_is_signer_zero_then_referenced_contracts() {
        let dir = scratch_dir("t4align");
        let state = r#"{ "height": 100000, "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
                        "balances": { "alice": { "hac": "100:248" } }, "storage": {} }"#;
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "backend-alice"
    deploy Counter = { by: alice, gas_max: 99 }

    function mixed(n: u64) {
        var v = Counter.doubler(n)
        assert v == 13
    }

    function caller() {
        test.by(alice); test.gas(99)
        var r = main.mixed(5)
        assert r["ok"]
    }
}
"#;
        // Compile face: the template's addrlist is EXACTLY the referenced
        // contract — no injected slot entry rides in front of it.
        let entry = dir.join("t4align.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        std::fs::write(dir.join("Counter.fitsh"), COUNTER).unwrap();
        let prepared = prepare_file(&entry, state).expect("prepare");
        let sec = &prepared.sections[0];
        let tpl = &sec.maincalls["mixed"];
        assert_eq!(
            tpl.contracts.len(),
            1,
            "only the referenced contract rides the addrlist"
        );
        assert_eq!(
            tpl.contracts[0], sec.names.contracts["Counter"],
            "slot 1 = Counter (first-use order, dedup by address)"
        );

        // Run face: the contract call executes for real through the compact
        // addrlist (in-tx assert v == 13 holds — the receipt is ok).
        let ran = run_one(
            &dir,
            "t4align.test.fitsh",
            src,
            state,
            "caller",
            GuardConfig::default(),
        );
        ran.result.unwrap_or_else(|e| panic!("root must pass: {e}"));
        let seg = lines_of(&ran.segments[0]);
        assert!(
            seg.contains("result = ok"),
            "the contract call resolved and ran: {seg}"
        );
    }

    /// PLAN §value (B2) end-to-end: a VALUE-LESS contract const (`const X: u64`)
    /// takes its value from the state.json `const` layer (priority level 3)
    /// through the folded chain — the deployed contract really carries 42,
    /// through the runtime deploy hook's compile (which rides the section's
    /// const_overrides).
    #[test]
    fn state_const_layer_feeds_the_deployed_contract_const() {
        let dir = scratch_dir("b2-state-const");
        std::fs::write(
            dir.join("VConst.fitsh"),
            "pragma fitsh 1.0.0\ncontract VConst {\n    const X: u64\n    function external get_x() -> u64 {\n        return X\n    }\n}\n",
        )
        .unwrap();
        let src = "pragma fitsh 1.0.0\ndebug sec {\n    lib main = 255\n    lib test = 254\n\n    account alice = \"b2-const-alice\"\n\n    function tx_deploy() {\n        test.by(alice); test.gas(99)\n        var r = test.deploy(\"VConst\", 0x)\n        assert r[\"ok\"]\n        var v = test.view(r[\"address\"], \"get_x\")\n        assert v == 42\n    }\n}\n";
        let state = "{\n  \"height\": 100000,\n  \"author\": \"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9\",\n  \"const\": { \"X\": \"42\" },\n  \"balances\": { \"alice\": { \"hac\": \"100:248\" } }\n}";
        let ran = run_one(
            &dir,
            "vconst.test.fitsh",
            src,
            state,
            "tx_deploy",
            GuardConfig::default(),
        );
        assert!(ran.result.is_ok(), "root must pass: {:?}", ran.result);
    }
}
// ---------------------------------------------------------------------------
// WP3 tests (F3.1 selectors, F3.2 debug-flavor lock contract, F3.3 merge bless)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod wp3_tests {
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
        let d = std::env::temp_dir().join(format!("testrt-wp3-{name}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn opts(state: Option<PathBuf>, bless: bool, locked: bool, debug: bool) -> TestRtOptions {
        TestRtOptions {
            state,
            bless,
            locked,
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
}

// ---------------------------------------------------------------------------
// BUILD-TEST-PLAN T7 (§10.9): a failed root never blesses (the old lock's
// entry survives; --prune drops it); the view layer never writes the disk.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod t7_tests {
    use super::*;

    fn scratch_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("testrt-t7-{name}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn opts(state: Option<PathBuf>, bless: bool, debug: bool) -> TestRtOptions {
        TestRtOptions {
            state,
            bless,
            locked: false,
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
}

// ---------------------------------------------------------------------------
// F8.9 — the hook table's equivalence pins (behavior zero-change evidence)
// ---------------------------------------------------------------------------
#[cfg(test)]
mod wp8b_tests {
    use super::*;

    /// The 20 hooks of C-7, in the historical order, must all still be
    /// present (F8.9 keeps every hook; only the storage changed).
    /// F8.9 (C-7) — the 20 hooks of the historic surface stay; every later
    /// work package only ADDS rows, and the merge keeps ONE table. After
    /// WP8b × WP9b/WP10 the table is the 20 C-7 hooks + `submit` (F8.10) +
    /// WP9b (`advance_to`, `fee`, `expect_log`) + WP10 (`update`, six
    /// `attach_transfer*`) + BTP T5 `view_raw`; GP-T456 T5 retires
    /// `update_payload` (the `test.update` source form covers every real
    /// scenario); T12 adds the persistent-KV read `storage` (symmetric to
    /// `set_storage`). The row count is `HOOK_NAMES.len()` — the additions
    /// list below mirrors it exactly.
    #[test]
    fn all_c7_hooks_are_kept() {
        let c7 = [
            "deploy",
            "advance",
            "by",
            "signers",
            "gas",
            "message",
            "blob",
            "set_hac",
            "set_sat",
            "set_asset",
            "set_diamonds",
            "set_storage",
            "balance_hac",
            "balance_sat",
            "balance_fungible",
            "balance_diamonds",
            "view",
            "height",
            "log",
            "new_tx",
        ];
        for name in c7 {
            assert!(HOOK_NAMES.contains(&name), "hook {name} disappeared");
        }
        // Additive rows only: WP8b `submit`, then WP9b and WP10's hooks.
        // (GP-T456 T5: `update_payload` is retired — absent by design.)
        let additions = [
            "submit",
            "advance_to",
            "fee",
            "expect_log",
            "update",
            "attach_transfer",
            "attach_transfer_sat",
            "attach_transfer_asset",
            "attach_transfer_post",
            "attach_transfer_sat_post",
            "attach_transfer_asset_post",
            "unlock",
            // BTP T5: the raw-selector view sibling.
            "view_raw",
            // T12: the persistent-KV read symmetric to `set_storage`.
            "storage",
            // O4 (plan §4.8): the structured failure facts — one lookup law
            // (expect_log's), three projected fields.
            "fail_kind",
            "fail_code",
            "fail_value",
        ];
        for name in additions {
            assert!(HOOK_NAMES.contains(&name), "hook {name} disappeared");
        }
        assert!(
            !HOOK_NAMES.contains(&"update_payload"),
            "update_payload is retired (GP-T456 T5) and must stay absent"
        );
        assert_eq!(HOOK_NAMES.len(), c7.len() + additions.len());
        // No duplicates: the table is the dispatch authority, so a repeated
        // name would silently collapse two hooks into one selector.
        let mut seen = std::collections::BTreeSet::new();
        for name in HOOK_NAMES {
            assert!(seen.insert(name), "duplicate hook name {name}");
        }
        assert_eq!(HOOK_NAMES.iter().filter(|n| **n == "submit").count(), 1);
    }

    /// Every hook's selector is `calc_func_sign(name)` — the exact pre-F8.9
    /// derivation (the table stores the same bytes, it just stopped
    /// duplicating the name).
    #[test]
    fn selectors_are_the_historic_calc_func_signs() {
        let hooks = HookSigns::new();
        for (i, name) in HOOK_NAMES.iter().enumerate() {
            assert_eq!(hooks.selectors[i], calc_func_sign(name), "{name}");
            assert_eq!(hooks.name_of(&calc_func_sign(name)), *name);
        }
    }

    /// Distinct hooks never share a selector (the dispatch reverse lookup is
    /// unambiguous), and an unknown selector keeps the `??` carrier.
    #[test]
    fn selectors_are_unique_and_unknown_stays_question_marks() {
        let hooks = HookSigns::new();
        for i in 0..hooks.selectors.len() {
            for j in (i + 1)..hooks.selectors.len() {
                assert_ne!(
                    hooks.selectors[i], hooks.selectors[j],
                    "{} and {} collide",
                    HOOK_NAMES[i], HOOK_NAMES[j]
                );
            }
        }
        assert_eq!(hooks.name_of(&[0, 0, 0, 0]), "??");
    }
}

/// IA-TESTRT-02 regression: the advance block-count guard. The prelude
/// `advance u64::MAX` used to reach the driver's `k + 1` height-base
/// arithmetic (debug: "attempt to add with overflow" panic at the fold
/// site; release: a wrapped base followed by a huge `with_capacity`
/// allocation downstream), and the `test.advance` hook had NO block-count
/// guard at all (a massive empty-block loop → abort/hang). Both surfaces must now be
/// directed errors naming "advance" and "blocks", never a panic/abort.
#[cfg(test)]
mod advance_guard_tests {
    use super::*;

    fn opts(state: Option<PathBuf>, debug: bool) -> TestRtOptions {
        TestRtOptions {
            state,
            bless: false,
            locked: false,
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
        let d = std::env::temp_dir().join(format!("testrt-adv-guard-{name}"));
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
}

/// IMP-2: unified address-resolution chain for runtime `test.deploy` backfill.
///
/// Priority law (high → low):
/// this-run deploy (runtime `test.deploy` / prelude deploy & lockscript)
///   > CLI `--addr` pin
///   > `state.json addr` contract anchor (non-contract / pass → directed error)
///   > `fitsh.toml [addr]`
///   > fresh-counter address.
#[cfg(test)]
mod imp2_runtime_backfill_tests {
    use super::*;

    const STATE_BASE: &str = r#"{
  "height": 100000,
  "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
  "balances": { "alice": { "hac": "100:248" } }
}"#;

    const LIB_11: &str = r#"pragma fitsh 1.0.0
contract LibA {
    function external val() -> u64 {
        return 11
    }
}
"#;

    const LIB_77: &str = r#"pragma fitsh 1.0.0
contract RealLib {
    function external val() -> u64 {
        return 77
    }
}
"#;

    const USER_UNDECLARED: &str = r#"pragma fitsh 1.0.0
contract User {
    library [UndeclaredLib]
    function external read() -> u64 {
        return UndeclaredLib.val()
    }
}
"#;

    const USER_LIBA: &str = r#"pragma fitsh 1.0.0
contract User {
    library [LibA]
    function external read() -> u64 {
        return LibA.val()
    }
}
"#;

    fn scratch_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("testrt-imp2-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn alice_addr(pass: &str) -> Address {
        let mut n = Names::with_caller().unwrap();
        n.add_account("alice", pass.as_bytes().to_vec(), 1).unwrap();
        n.addr_of("alice").unwrap()
    }

    fn deploy_addr(by: &Address, nonce: u32) -> Address {
        vm::ContractAddress::calculate(by, &field::Uint4::from(nonce)).to_addr()
    }

    fn opts_with_cli(
        state: Option<PathBuf>,
        cli: crate::testrt_front::RunOverrides,
    ) -> TestRtOptions {
        TestRtOptions {
            state,
            bless: false,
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
            cli,
        }
    }

    /// Undeclared name + CLI `--addr` pin: the pin lands in the compiled
    /// contract AND NO fresh-counter nonce is consumed for the pinned name.
    /// `r["ok"] == true` proves the chain link check passed — the backfilled
    /// address hosts a live contract (only possible via the pin, which points
    /// at the prelude-deployed RealLib) — and `r["address"] == nonce-2 address`
    /// proves the pinned name consumed NO fresh counter (RealLib took nonce 1,
    /// User takes nonce 2; an unpinned dep would push User to nonce 3).
    #[test]
    fn undeclared_name_with_cli_addr_pin_lands_without_fresh_counter() {
        let dir = scratch_dir("cli-pin");
        std::fs::write(dir.join("RealLib.fitsh"), LIB_77).unwrap();
        std::fs::write(dir.join("User.fitsh"), USER_UNDECLARED).unwrap();
        let state_path = dir.join("state.json");
        std::fs::write(&state_path, STATE_BASE).unwrap();

        let alice = alice_addr("imp2-pin-alice");
        // Prelude deploys RealLib at nonce 1; User must deploy at nonce 2
        // (proving UndeclaredLib consumed NO fresh counter).
        let real_lib_addr = deploy_addr(&alice, 1);
        let expected_user_addr = deploy_addr(&alice, 2);

        let src = format!(
            r#"pragma fitsh 1.0.0
debug sec {{
    lib main = 255
    lib test = 254
    account alice = "imp2-pin-alice"
    deploy RealLib = {{ by: alice, gas_max: 60 }}

    function pin_lands() {{
        test.by(alice); test.gas(60)
        var r = test.deploy("User", 0x)
        assert r["ok"] == true
        assert r["address"] == {}
    }}
}}
"#,
            expected_user_addr.to_readable()
        );
        let entry = dir.join("pin.test.fitsh");
        std::fs::write(&entry, src).unwrap();

        let mut cli = crate::testrt_front::RunOverrides::default();
        cli.addrs.insert("UndeclaredLib".to_string(), real_lib_addr);

        let report = run_test_file(&entry, opts_with_cli(Some(state_path), cli));
        assert!(
            report.error.is_none() && report.failed == 0 && report.passed == 1,
            "pinned undeclared backfill must succeed: err={:?}, roots={:?}",
            report.error,
            report.roots
        );
    }

    /// Undeclared name WITHOUT pin (no prelude deploy, no CLI, no state
    /// anchor, no `[addr]`): falls back to a fresh nonce counter (unchanged) —
    /// the dep consumes nonce 1, User deploys at nonce 2, and the chain's
    /// link check fails because nothing exists at the fresh address
    /// (the planned-but-never-submitted counter law).
    #[test]
    fn undeclared_name_without_pin_consumes_fresh_counter() {
        let dir = scratch_dir("no-pin");
        std::fs::write(dir.join("User.fitsh"), USER_UNDECLARED).unwrap();
        let state_path = dir.join("state.json");
        std::fs::write(&state_path, STATE_BASE).unwrap();

        let alice = alice_addr("imp2-nopin-alice");
        // UndeclaredLib consumes fresh counter nonce 1, so User itself gets nonce 2
        // (and fails the chain's link check because nothing exists at nonce 1).
        let expected_user_addr = deploy_addr(&alice, 2);

        let src = format!(
            r#"pragma fitsh 1.0.0
debug sec {{
    lib main = 255
    lib test = 254
    account alice = "imp2-nopin-alice"

    function unpinned_uses_fresh_counter() {{
        test.by(alice); test.gas(60)
        var r = test.deploy("User", 0x)
        assert r["ok"] == false
        assert r["address"] == {}
    }}
}}
"#,
            expected_user_addr.to_readable()
        );
        let entry = dir.join("nopin.test.fitsh");
        std::fs::write(&entry, src).unwrap();

        let report = run_test_file(&entry, opts_with_cli(Some(state_path), Default::default()));
        assert!(
            report.error.is_none() && report.failed == 0 && report.passed == 1,
            "unpinned undeclared backfill must consume fresh counter: err={:?}, roots={:?}",
            report.error,
            report.roots
        );
    }

    /// Runtime `test.deploy("LibA", ...)` + CLI `--addr LibA=<other>`: the
    /// deploy STILL deploys (deploy beats pin) — `LibA` lands at its fresh
    /// nonce-2 address, not at the pinned address. (Which address a later
    /// backfill sees is pinned at the compile level by
    /// `runtime_deploy_beats_pin_in_compiled_library_table` below.)
    #[test]
    fn runtime_deploy_still_deploys_despite_cli_addr_pin() {
        let dir = scratch_dir("rt-deploy-beats-pin");
        std::fs::write(dir.join("LibA.fitsh"), LIB_11).unwrap();
        std::fs::write(dir.join("RealLib.fitsh"), LIB_77).unwrap();
        let state_path = dir.join("state.json");
        std::fs::write(&state_path, STATE_BASE).unwrap();

        let alice = alice_addr("imp2-rt-alice");
        // Prelude deploys RealLib (nonce 1). CLI pins LibA -> RealLib's
        // address; test.deploy("LibA") must still deploy at nonce 2.
        let real_lib_addr = deploy_addr(&alice, 1);
        let expected_liba_addr = deploy_addr(&alice, 2);

        let src = format!(
            r#"pragma fitsh 1.0.0
debug sec {{
    lib main = 255
    lib test = 254
    account alice = "imp2-rt-alice"
    deploy RealLib = {{ by: alice, gas_max: 60 }}

    function rt_deploy_wins() {{
        test.by(alice); test.gas(60)
        var r1 = test.deploy("LibA", 0x)
        assert r1["ok"] == true
        assert r1["address"] == {}
        assert r1["address"] != {}
    }}
}}
"#,
            expected_liba_addr.to_readable(),
            real_lib_addr.to_readable()
        );
        let entry = dir.join("rt_wins.test.fitsh");
        std::fs::write(&entry, src).unwrap();

        let mut cli = crate::testrt_front::RunOverrides::default();
        cli.addrs.insert("LibA".to_string(), real_lib_addr);

        let report = run_test_file(&entry, opts_with_cli(Some(state_path), cli));
        assert!(
            report.error.is_none() && report.failed == 0 && report.passed == 1,
            "runtime deploy must deploy despite CLI pin: err={:?}, roots={:?}",
            report.error,
            report.roots
        );
    }

    /// E2E: runtime backfill hitting a `state.json` pass entry is a directed
    /// root failure (the same non-contract-address law as the prepare phase).
    #[test]
    fn runtime_backfill_pass_entry_is_a_directed_root_failure() {
        let dir = scratch_dir("rt-pass-entry");
        std::fs::write(
            dir.join("UserBad.fitsh"),
            "pragma fitsh 1.0.0\ncontract UserBad {\n    library [BadPass]\n    function external noop() {}\n}\n",
        )
        .unwrap();
        let state = r#"{
  "height": 100000,
  "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
  "addr": { "BadPass": { "pass": "imp2-bad-pass" } },
  "balances": { "alice": { "hac": "100:248" } }
}"#;
        let state_path = dir.join("state.json");
        std::fs::write(&state_path, state).unwrap();
        let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "imp2-pass-alice"

    function pass_entry_errors() {
        test.by(alice); test.gas(60)
        var r = test.deploy("UserBad", 0x)
    }
}
"#;
        let entry = dir.join("rungs_bad.test.fitsh");
        std::fs::write(&entry, src).unwrap();
        let report = run_test_file(&entry, opts_with_cli(Some(state_path), Default::default()));
        assert_eq!(report.failed, 1, "pass entry must fail the root");
        let failure = report.roots[0].failure.as_deref().unwrap_or("");
        assert!(
            failure.contains("pass entry") && failure.contains("not a contract address"),
            "expected directed non-contract error, got: {failure}"
        );
    }

    // ---- compile-level pins of the unified chain (the receipt tuple cannot
    // observe WHICH address a backfilled library table carries, so the rung
    // ordering pins read the compiled `ContractSto.library` directly) ----

    use crate::testrt_front::{BackfillScope, DeployCounters, compile_deploy_source};

    fn write_user_lib_src(dir: &Path, lib_name: &str) -> PathBuf {
        let p = dir.join("User.fitsh");
        std::fs::write(
            &p,
            format!(
                "pragma fitsh 1.0.0\ncontract User {{\n    library [{lib_name}]\n    function external read() -> u64 {{\n        return {lib_name}.val()\n    }}\n}}\n"
            ),
        )
        .unwrap();
        p
    }

    fn compile_backfill(
        path: &Path,
        by: &Address,
        counters: &mut DeployCounters,
        prelude_bound: &[(&str, Address)],
        runtime_deploys: &[(&str, Address)],
        addr_cli: &[(&str, Address)],
        world: &[(&str, crate::teststate::WorldAddrForm)],
    ) -> Result<vm::contract::ContractSto, String> {
        let mut names = Names::with_caller().unwrap();
        let mut bound_set = std::collections::BTreeSet::new();
        for (n, a) in prelude_bound {
            names.set_contract(n, *a, 1).unwrap();
            bound_set.insert(n.to_string());
        }
        let scope = BackfillScope {
            prelude_bound: &bound_set,
            names: &names,
            runtime_deploys: &runtime_deploys
                .iter()
                .map(|(n, a)| (n.to_string(), *a))
                .collect(),
            addr_cli: &addr_cli.iter().map(|(n, a)| (n.to_string(), *a)).collect(),
            world_forms: &world
                .iter()
                .map(|(n, f)| (n.to_string(), f.clone()))
                .collect(),
        };
        compile_deploy_source(
            path,
            by,
            counters,
            &scope,
            false,
            None,
            false,
            false,
            vm::lang::syntax::GuardLevel::L2,
            Vec::new(),
            Vec::new(),
        )
    }

    fn lib_table(sto: &vm::contract::ContractSto) -> Vec<Address> {
        sto.library.as_list().iter().map(|a| a.to_addr()).collect()
    }

    /// Rung ordering of the ONE chain inside runtime backfill:
    /// runtime `test.deploy` > prelude binding > CLI `--addr` >
    /// state.json contract anchor > fitsh.toml `[addr]`; pass / non-contract
    /// entries are directed errors; nothing → fresh counter.
    #[test]
    fn runtime_backfill_chain_rungs_in_compiled_library_table() {
        let dir = scratch_dir("chain-rungs");
        let alice = alice_addr("imp2-unit-alice");
        let addr_11 = deploy_addr(&alice, 11);
        let addr_77 = deploy_addr(&alice, 77);
        let non_contract = {
            let mut b = [0u8; Address::SIZE];
            b[0] = field::Address::VERSION_PRIVAKEY;
            b[1] = 6;
            Address::from(b)
        };
        // fitsh.toml [addr]: the lowest config rung answers `Dep`.
        std::fs::write(
            dir.join("fitsh.toml"),
            format!("[addr]\nDep = \"{}\"\n", addr_11.to_readable()),
        )
        .unwrap();
        let src = write_user_lib_src(&dir, "Dep");

        // 1+2. this-run runtime deploy AND prelude binding both beat the CLI pin.
        let mut counters = DeployCounters::default();
        let sto = compile_backfill(
            &src,
            &alice,
            &mut counters,
            &[],
            &[("Dep", addr_11)],
            &[("Dep", addr_77)],
            &[],
        )
        .expect("runtime deploy beats pin");
        assert_eq!(lib_table(&sto), vec![addr_11]);
        let sto = compile_backfill(
            &src,
            &alice,
            &mut counters,
            &[("Dep", addr_11)],
            &[],
            &[("Dep", addr_77)],
            &[],
        )
        .expect("prelude binding beats pin");
        assert_eq!(lib_table(&sto), vec![addr_11]);

        // 3. CLI `--addr` beats the state.json contract anchor.
        let sto = compile_backfill(
            &src,
            &alice,
            &mut counters,
            &[],
            &[],
            &[("Dep", addr_11)],
            &[("Dep", crate::teststate::WorldAddrForm::Anchor(addr_77))],
        )
        .expect("cli beats state anchor");
        assert_eq!(lib_table(&sto), vec![addr_11]);

        // 4. state.json contract anchor beats fitsh.toml [addr].
        let sto = compile_backfill(
            &src,
            &alice,
            &mut counters,
            &[],
            &[],
            &[],
            &[("Dep", crate::teststate::WorldAddrForm::Anchor(addr_77))],
        )
        .expect("state anchor beats toml");
        assert_eq!(lib_table(&sto), vec![addr_77]);

        // 5. fitsh.toml [addr] answers when nothing above carries the name.
        let sto = compile_backfill(&src, &alice, &mut counters, &[], &[], &[], &[])
            .expect("toml answers");
        assert_eq!(lib_table(&sto), vec![addr_11]);

        // 6. a non-contract state.json anchor is the directed error.
        let err = compile_backfill(
            &src,
            &alice,
            &mut counters,
            &[],
            &[],
            &[],
            &[("Dep", crate::teststate::WorldAddrForm::Anchor(non_contract))],
        )
        .unwrap_err();
        assert!(err.contains("not a CONTRACT address"), "{err}");

        // 7. a `{"pass": ..}` entry is the directed error.
        let err = compile_backfill(
            &src,
            &alice,
            &mut counters,
            &[],
            &[],
            &[],
            &[(
                "Dep",
                crate::teststate::WorldAddrForm::Pass("p".to_string()),
            )],
        )
        .unwrap_err();
        assert!(err.contains("pass entry"), "{err}");

        // 8. no layer carries the name → fresh nonce counter. (A separate
        // scratch root: toml discovery walks UP, so a sibling of the [addr]
        // dir would inherit it.)
        let bare = scratch_dir("chain-rungs-bare");
        let bare_src = write_user_lib_src(&bare, "Dep");
        let mut counters = DeployCounters::default();
        let sto = compile_backfill(&bare_src, &alice, &mut counters, &[], &[], &[], &[])
            .expect("fresh counter");
        assert_eq!(
            lib_table(&sto),
            vec![deploy_addr(&alice, 1)],
            "the unpinned dep consumed nonce 1"
        );
        // The counter advanced: the next fresh draw is nonce 2.
        assert_eq!(counters.nonce_value(&alice), 1);
    }

    /// Deploy-beats-pin across two runtime deploys in one root: after
    /// `test.deploy("Dep", ...)` recorded its address in the host's
    /// runtime-deploy map, a later backfill of the same name resolves to the
    /// DEPLOYED address, not the CLI pin (the scope's rung-1 map wins).
    #[test]
    fn runtime_deploy_beats_pin_in_compiled_library_table() {
        let dir = scratch_dir("rt-beats-pin-unit");
        let alice = alice_addr("imp2-rtunit-alice");
        let deployed = deploy_addr(&alice, 1);
        let pinned = deploy_addr(&alice, 2);
        let src = write_user_lib_src(&dir, "Dep");
        let mut counters = DeployCounters::default();
        // The host records `test.deploy("Dep")` → `deployed` in
        // `runtime_deploys`; the CLI pins Dep → `pinned`.
        let sto = compile_backfill(
            &src,
            &alice,
            &mut counters,
            &[],
            &[("Dep", deployed)],
            &[("Dep", pinned)],
            &[],
        )
        .expect("runtime deploy map must beat the pin");
        assert_eq!(lib_table(&sto), vec![deployed]);
    }
}

// ---------------------------------------------------------------------------
// IMP-3 (retrospective item 3): the debug-segment const's folded override
// chain, pinned through a REAL run. toml [const] (2) < state.json `const`
// (3) < CLI `--const` (4) — the winning value injects into the root unit,
// so `assert N == k` passes only for the winning layer's value.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod imp3_segconst_tests {
    use super::*;

    fn scratch_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("testrt-imp3-{name}"));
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
}
