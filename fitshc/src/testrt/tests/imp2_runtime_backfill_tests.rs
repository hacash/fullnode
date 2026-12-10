// IMP-2: unified address-resolution chain for runtime `test.deploy` backfill.
//
// Priority law (high → low):
// this-run deploy (runtime `test.deploy` / prelude deploy & lockscript)
//   > CLI `--addr` pin
//   > `state.json addr` contract anchor (non-contract / pass → directed error)
//   > `fitsh.toml [addr]`
//   > fresh-counter address.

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

fn opts_with_cli(state: Option<PathBuf>, cli: crate::testrt_front::RunOverrides) -> TestRtOptions {
    TestRtOptions {
        state,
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
    let sto =
        compile_backfill(&src, &alice, &mut counters, &[], &[], &[], &[]).expect("toml answers");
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
