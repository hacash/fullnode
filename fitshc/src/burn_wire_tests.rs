//! C9 wire-B (plan tasks 8/9/10) wiring pins — the burn law end to end
//! through the test track: deploy-map braces burn, the fallback recompiles,
//! the priority chain folds, `.code` + bindings is a directed failure, the
//! CompileKey split keeps instances apart, the lockscript lane rebuilds the
//! merkle, the records land in the lock header, and `test.update` reuses the
//! recorded bindings. The differential law everywhere: the burned artifact
//! equals a full recompile that carries the same binding, byte for byte —
//! pinned against the VARIANT-SOURCE compile (the binding value written as
//! the source default), which is non-circular by construction.

use std::path::PathBuf;

use field::Encode;
use vm::lang::syntax::GuardLevel;

use crate::testrt_front::{RunOverrides, prepare_file_in_flavor};

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fitshc-burn-wire-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// One typed const referenced from an if — the canonical burnable slot.
const CTRL: &str = r#"pragma fitsh 1.0.0
contract C {
    const X: u64 = 200
    function external f(a: u64) -> u64 {
        var t = 0
        if a > X { t = X + a } else { t = a - 1 }
        return t + X
    }
}
"#;

fn ctrl_with(x: &str) -> String {
    CTRL.replace("const X: u64 = 200", &format!("const X: u64 = {x}"))
}

fn entry_with(deploy_line: &str) -> String {
    format!(
        r#"pragma fitsh 1.0.0
debug S {{
    account alice = "wireb-alice"
    {deploy_line}
    function root() {{
        assert true
    }}
}}
"#
    )
}

/// Prepare one deploy file. `c_src` is the sibling c.fitsh; `toml_const` is
/// an optional `fitsh.toml` `[const] X = ..`; `cli` the CLI const layer.
fn prepare_deploy(
    tag: &str,
    c_src: &str,
    entry_src: &str,
    toml_const: Option<&str>,
    cli: &[(&str, &str)],
) -> Result<crate::testrt_front::PreparedFile, String> {
    let dir = scratch(tag);
    std::fs::write(dir.join("c.fitsh"), c_src).unwrap();
    let entry = dir.join("t.test.fitsh");
    std::fs::write(&entry, entry_src).unwrap();
    if let Some(v) = toml_const {
        std::fs::write(dir.join("fitsh.toml"), format!("[const]\nX = {v}\n")).unwrap();
    }
    let mut overrides = RunOverrides::default();
    for (n, v) in cli {
        overrides.parse_const_arg(&format!("{n}={v}")).unwrap();
    }
    prepare_file_in_flavor(
        &entry,
        "{}",
        false,
        false,
        false,
        GuardLevel::L2,
        &overrides,
    )
}

/// The deployed contract's `ContractSto` (the deploy tx payload).
fn deploy_sto(p: &crate::testrt_front::PreparedFile) -> &vm::contract::ContractSto {
    let sec = p.sections.first().expect("one section");
    for step in &sec.prelude_steps {
        // `PreparedStep` is a type alias of `PreparedDeploy` (deploys are
        // the only step kind).
        if step.name == "C" {
            return &step.sto;
        }
    }
    panic!("no deploy of C in the prepared steps");
}

/// The differential, pinned against the VARIANT-SOURCE compile: burning
/// `X = v` into the template equals compiling the same unit with `v` as the
/// source default (no braces), byte for byte.
fn assert_brace_equals_recompile(tag: &str, v: &str) {
    let plain = prepare_deploy(
        &format!("{tag}-plain"),
        &ctrl_with(v),
        &entry_with("deploy C = { src: \"c\", by: alice }"),
        None,
        &[],
    )
    .unwrap_or_else(|e| panic!("plain {v}: {e}"));
    let burned = prepare_deploy(
        &format!("{tag}-burn"),
        CTRL,
        &entry_with(&format!("deploy C = {{ src: \"c\", by: alice, X: {v} }}")),
        None,
        &[],
    )
    .unwrap_or_else(|e| panic!("burned {v}: {e}"));
    assert_eq!(
        deploy_sto(&burned).encode(),
        deploy_sto(&plain).encode(),
        "brace binding X={v} must equal the variant-source recompile"
    );
}

/// The plan-task-8 positive in both directions: a shrink and a growth
/// binding burn, and the artifacts are byte-identical to the recompiles.
#[test]
fn brace_bindings_burn_equal_recompile_shrink_and_growth() {
    assert_brace_equals_recompile("shrink", "5");
    assert_brace_equals_recompile("growth", "100000");
}

/// A binding on a non-burnable slot (bare unsuffixed const — no declared
/// width) falls back to the recompile; the artifact is still exactly the
/// recompile with the same binding (the warning prints to stderr).
#[test]
fn non_burnable_binding_recompiles_to_the_same_bytes() {
    const UNTYPED: &str = r#"pragma fitsh 1.0.0
contract C {
    const X = 200
    function external f(a: u64) -> u64 {
        var t = 0
        if a > X { t = X + a } else { t = a - 1 }
        return t + X
    }
}
"#;
    let untyped_with = |x: &str| UNTYPED.replace("const X = 200", &format!("const X = {x}"));
    let plain = prepare_deploy(
        "nb-plain",
        &untyped_with("7"),
        &entry_with("deploy C = { src: \"c\", by: alice }"),
        None,
        &[],
    )
    .unwrap_or_else(|e| panic!("plain: {e}"));
    let recompiled = prepare_deploy(
        "nb-burn",
        UNTYPED,
        &entry_with("deploy C = { src: \"c\", by: alice, X: 7 }"),
        None,
        &[],
    )
    .unwrap_or_else(|e| panic!("recompiled: {e}"));
    assert_eq!(
        deploy_sto(&recompiled).encode(),
        deploy_sto(&plain).encode(),
        "the non-burnable fallback serves the full recompile"
    );
}

/// A precompiled `.code` deploy source has no burn logic: bindings on it
/// are a directed failure (plan task 8).
#[test]
fn code_source_takes_no_bindings() {
    let dir = scratch("code-bind");
    std::fs::write(dir.join("u.code"), b"not-a-sto").unwrap();
    let entry = dir.join("t.test.fitsh");
    std::fs::write(
        &entry,
        entry_with("deploy C = { src: \"u\", by: alice, X: 1 }"),
    )
    .unwrap();
    let err = match prepare_file_in_flavor(
        &entry,
        "{}",
        false,
        false,
        false,
        GuardLevel::L2,
        &Default::default(),
    ) {
        Ok(_) => panic!(".code + bindings must fail"),
        Err(e) => e,
    };
    assert!(err.contains("takes no bindings"), "{err}");
}

/// The plan-task-9 priority chain: braces > CLI > fitsh.toml > source
/// default — each layer's value observable in the artifact bytes.
#[test]
fn priority_chain_braces_beat_cli_beat_toml() {
    let sto_of = |tag: &str, entry: &str, toml: Option<&str>, cli: &[(&str, &str)]| {
        deploy_sto(
            &prepare_deploy(tag, CTRL, entry, toml, cli).unwrap_or_else(|e| panic!("{tag}: {e}")),
        )
        .encode()
    };
    let no_braces = &entry_with("deploy C = { src: \"c\", by: alice }");
    // braces 1 > cli 2 > toml 3.
    let full = sto_of(
        "prio-full",
        &entry_with("deploy C = { src: \"c\", by: alice, X: 1 }"),
        Some("3"),
        &[("X", "2")],
    );
    let want_1 = deploy_sto(
        &prepare_deploy("prio-want1", &ctrl_with("1"), no_braces, None, &[])
            .unwrap_or_else(|e| panic!("want1: {e}")),
    )
    .encode();
    assert_eq!(full, want_1, "braces win over CLI and toml");
    // cli 2 > toml 3.
    let cli_layer = sto_of("prio-cli", no_braces, Some("3"), &[("X", "2")]);
    let want_2 = deploy_sto(
        &prepare_deploy("prio-want2", &ctrl_with("2"), no_braces, None, &[])
            .unwrap_or_else(|e| panic!("want2: {e}")),
    )
    .encode();
    assert_eq!(cli_layer, want_2, "CLI wins over toml");
    // toml 3 alone.
    let toml_layer = sto_of("prio-toml", no_braces, Some("3"), &[]);
    let want_3 = deploy_sto(
        &prepare_deploy("prio-want3", &ctrl_with("3"), no_braces, None, &[])
            .unwrap_or_else(|e| panic!("want3: {e}")),
    )
    .encode();
    assert_eq!(toml_layer, want_3, "toml rides the chain");
}

/// The CompileKey split: two deploys of ONE source with different braces
/// share the template compile and land on separate instances — each artifact
/// equals its own variant-source compile, and they differ from each other.
#[test]
fn one_template_two_instances_do_not_cross() {
    let entry = r#"pragma fitsh 1.0.0
debug S {
    account alice = "wireb-alice"
    deploy A = { src: "c", by: alice, X: 5 }
    deploy B = { src: "c", by: alice, X: 100000 }
    function root() {
        assert true
    }
}
"#;
    let p = prepare_deploy("key-split", CTRL, entry, None, &[]).unwrap_or_else(|e| panic!("{e}"));
    let sec = p.sections.first().unwrap();
    let mut stos: Vec<Vec<u8>> = Vec::new();
    for step in &sec.prelude_steps {
        stos.push(step.sto.encode());
    }
    assert_eq!(stos.len(), 2, "two deploys planned");
    let a5 = deploy_sto(
        &prepare_deploy(
            "key-a",
            &ctrl_with("5"),
            &entry_with("deploy C = { src: \"c\", by: alice }"),
            None,
            &[],
        )
        .unwrap_or_else(|e| panic!("{e}")),
    )
    .encode();
    let b100k = deploy_sto(
        &prepare_deploy(
            "key-b",
            &ctrl_with("100000"),
            &entry_with("deploy C = { src: \"c\", by: alice }"),
            None,
            &[],
        )
        .unwrap_or_else(|e| panic!("{e}")),
    )
    .encode();
    assert_eq!(stos[0], a5, "instance A == its variant compile");
    assert_eq!(stos[1], b100k, "instance B == its variant compile");
    assert_ne!(stos[0], stos[1], "instances never cross");
}

/// A brace name with no slot in the unit is the plan-task-9 hard error.
#[test]
fn unknown_brace_slot_is_a_directed_error() {
    let err = match prepare_deploy(
        "unknown-slot",
        CTRL,
        &entry_with("deploy C = { src: \"c\", by: alice, NOSUCH: 1 }"),
        None,
        &[],
    ) {
        Ok(_) => panic!("unknown brace slot must fail"),
        Err(e) => e,
    };
    assert!(err.contains("no slot named 'NOSUCH'"), "{err}");
}

/// A duplicate brace key is a parse error.
#[test]
fn duplicate_brace_binding_key_is_an_error() {
    let err = match prepare_deploy(
        "dup-brace",
        CTRL,
        &entry_with("deploy C = { src: \"c\", by: alice, X: 1, X: 2 }"),
        None,
        &[],
    ) {
        Ok(_) => panic!("duplicate binding must fail"),
        Err(e) => e,
    };
    assert!(err.contains("overridden twice"), "{err}");
}

/// Task 12's build law rides the fallback: a value-less const no binding
/// covers compiles nowhere — the unit errors with the directed
/// "no override provides one" (never a shipped placeholder).
#[test]
fn unbound_value_less_const_errors_not_placeholder_ships() {
    let src = r#"pragma fitsh 1.0.0
contract C {
    const X: u64 = 200
    const Y: u64
    function external f(a: u64) -> u64 {
        var t = 0
        if a > X { t = X + a } else { t = a - 1 }
        return t + X + Y
    }
}
"#;
    let err = match prepare_deploy(
        "unbound-placeholder",
        src,
        &entry_with("deploy C = { src: \"c\", by: alice, X: 5 }"),
        None,
        &[],
    ) {
        Ok(_) => panic!("an unbound value-less const must fail the deploy"),
        Err(e) => e,
    };
    assert!(
        err.contains("no initial value and no override provides one"),
        "{err}"
    );
    // And bound, the same unit burns like any other.
    let plain = prepare_deploy(
        "unbound-plain",
        &src.replace("const X: u64 = 200", "const X: u64 = 5")
            .replace("const Y: u64", "const Y: u64 = 9"),
        &entry_with("deploy C = { src: \"c\", by: alice }"),
        None,
        &[],
    )
    .unwrap_or_else(|e| panic!("plain: {e}"));
    let burned = prepare_deploy(
        "unbound-burn",
        src,
        &entry_with("deploy C = { src: \"c\", by: alice, X: 5, Y: 9 }"),
        None,
        &[],
    )
    .unwrap_or_else(|e| panic!("burned: {e}"));
    assert_eq!(deploy_sto(&burned).encode(), deploy_sto(&plain).encode());
}

/// One unit may not name a value slot and an address slot alike (plan
/// task 9): a same-name const × library row is a redeclaration error.
#[test]
fn value_and_address_slot_same_name_is_a_redeclaration() {
    let src = r#"pragma fitsh 1.0.0
contract C {
    const X = 5
    library [X]
    function external f(a: u64) -> u64 {
        return a
    }
}
"#;
    let err = match prepare_deploy(
        "same-name",
        src,
        &entry_with("deploy C = { src: \"c\", by: alice }"),
        None,
        &[],
    ) {
        Ok(_) => panic!("same-name slots must fail"),
        Err(e) => e,
    };
    assert!(err.contains("may not share a name"), "{err}");
}

/// The lockscript lane burns through `burn_lockscript` (lockbox patches +
/// `finish_lockscript` merkle rebuild): the bound instance's address equals
/// the variant-source instantiation's, a different binding moves it.
#[test]
fn lockscript_brace_burn_rebuilds_the_same_script() {
    const LKS: &str = r#"pragma fitsh 1.0.0
lockscript lks {
    const K: u64 = 200
    function claim(w: bytes, kind: u16, to: address, sat) {
        require 1, kind == 12
        require 1, sat <= K
    }
}
"#;
    let lks_with = |k: &str| LKS.replace("const K: u64 = 200", &format!("const K: u64 = {k}"));
    let entry = |bind: &str| {
        format!(
            r#"pragma fitsh 1.0.0
debug S {{
    account P = lks {{ {bind} }}
    function root() {{
        assert true
    }}
}}
"#
        )
    };
    let prepare_lks = |tag: &str, src: String, bind: &str| {
        let dir = scratch(tag);
        std::fs::write(dir.join("lks.fitsh"), src).unwrap();
        let entry_path = dir.join("t.test.fitsh");
        std::fs::write(&entry_path, entry(bind)).unwrap();
        prepare_file_in_flavor(
            &entry_path,
            "{}",
            false,
            false,
            false,
            GuardLevel::L2,
            &Default::default(),
        )
        .unwrap_or_else(|e| panic!("{tag}: {e}"))
    };
    let addr = |p: &crate::testrt_front::PreparedFile| {
        p.sections
            .first()
            .unwrap()
            .names
            .addr_of("P")
            .expect("lockscript instance bound")
    };
    let burned = addr(&prepare_lks("lks-burn", LKS.to_string(), "K: 5"));
    let plain = addr(&prepare_lks("lks-plain", lks_with("5"), ""));
    assert_eq!(burned, plain, "the burned script equals the recompiled one");
    let grown = addr(&prepare_lks("lks-grow", LKS.to_string(), "K: 100000"));
    assert_ne!(grown, burned, "a different binding moves the script");
}

/// Plan task 10: the burn record lands in the blessed lock header (`# burn
/// ...`), `--locked` stays green over it (compare ignores the provenance
/// lines; the entries pin the behavior).
#[test]
fn burn_record_lands_in_the_lock_header_and_locked_stays_green() {
    const STATE: &str = r#"{
    "height": 100000,
    "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
    "balances": {
        "alice": { "hac": "100:248" }
    }
}"#;
    let dir = scratch("lock-record");
    std::fs::write(dir.join("c.fitsh"), CTRL).unwrap();
    let entry = dir.join("rec.test.fitsh");
    std::fs::write(
        &entry,
        r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "wireb-alice"
    deploy C = { src: "c", by: alice, X: 5, gas_max: 200 }
    function root() {
        assert true
    }
}
"#,
    )
    .unwrap();
    let mk_opts = |bless: bool, locked: bool| crate::testrt::TestRtOptions {
        state: Some(dir.join("state.json")),
        bless,
        locked,
        ignore_lock_height: false,
        debug_mode: false,
        guards: Default::default(),
        selectors: Vec::new(),
        json: false,
        prune: false,
        assert_lines: false,
        require_as_assert: false,
        guard_level: GuardLevel::L2,
        verbose: false,
        cli: Default::default(),
    };
    std::fs::write(dir.join("state.json"), STATE).unwrap();
    let first = crate::testrt::run_test_file(&entry, mk_opts(true, false));
    assert!(
        first.ok(),
        "bless run: error={:?} failed={} mismatches={:?}",
        first.error,
        first.failed,
        first.lock_mismatches
    );
    let lock_text = std::fs::read_to_string(first.lock_path.clone()).expect("bless wrote the lock");
    let burn_line = lock_text
        .lines()
        .find(|l| l.starts_with("# burn "))
        .expect("the burn record rides the lock header");
    // The unit label is the SOURCE stem (the burn unit); the state and the
    // hashes ride the same line.
    assert!(
        burn_line.contains(" c "),
        "the record names the unit: {burn_line}"
    );
    assert!(burn_line.contains("burned"), "{burn_line}");
    // `--locked` over the same file: the provenance lines never gate.
    let second = crate::testrt::run_test_file(&entry, mk_opts(false, true));
    assert!(
        second.ok() && second.lock_mismatches.is_empty(),
        "locked run: error={:?} mismatches={:?}",
        second.error,
        second.lock_mismatches
    );
}

/// The unmatched-binding sweep: names that matched no unit are reported,
/// names that did are not (the compile lane folds its hits).
#[test]
fn unmatched_binding_sweep_reports_only_unmatched_names() {
    crate::testrt_front::binding_sweep_begin();
    crate::testrt_front::binding_hits_fold(&["X".to_string()].into_iter().collect());
    let unmatched =
        crate::testrt_front::binding_sweep_report(&["X".to_string(), "NOSUCH".to_string()]);
    assert_eq!(unmatched, vec!["NOSUCH".to_string()]);
    crate::testrt_front::binding_sweep_begin();
    let unmatched_again = crate::testrt_front::binding_sweep_report(&["X".to_string()]);
    assert_eq!(
        unmatched_again,
        vec!["X".to_string()],
        "begin clears the hit set — a fresh file sweeps fresh"
    );
}

/// The recorded-binding reuse (plan task 10): a `test.update` recompiles its
/// source against the recorded table of the target name — the revision
/// carries the deployed unit's binding, not the new source's default.
#[test]
fn test_update_reuses_the_recorded_bindings() {
    const C: &str = r#"pragma fitsh 1.0.0
contract C {
    const X: u64 = 200
    function external get() -> u64 {
        return X + 1
    }
    abstract Append() {
        require 72, tx_main_addr() == storage_load(0x05)
    }
    abstract Construct(data: bytes) {
        storage_new(0x05, tx_main_addr(), 100)
    }
}
"#;
    const C2: &str = r#"pragma fitsh 1.0.0
contract C {
    const X: u64 = 9
    function external get() -> u64 {
        return X + 1
    }
    function external triple(n: u64) -> u64 {
        return n * 3
    }
    abstract Append() {
        require 72, tx_main_addr() == storage_load(0x05)
    }
    abstract Construct(data: bytes) {
        storage_new(0x05, tx_main_addr(), 100)
    }
}
"#;
    const STATE: &str = r#"{
    "height": 100000,
    "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
    "balances": {
        "alice": { "hac": "100:248" }
    }
}"#;
    let dir = scratch("update-reuse");
    std::fs::write(dir.join("c.fitsh"), C).unwrap();
    std::fs::write(dir.join("c2.fitsh"), C2).unwrap();
    let entry = dir.join("upd.test.fitsh");
    std::fs::write(
        &entry,
        r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254
    account alice = "wireb-alice"
    deploy C = { src: "c", by: alice, X: 5, gas_max: 200 }
    // A maincall returns no value (a non-zero return is the error code) —
    // the assertion lives in the segment function; C projects into the
    // maincall's lib table (the bare-call closure).
    function pre_check() {
        var v = C.get()
        assert v == 6
    }
    function post_check() {
        // The recorded binding (X = 5) survives the revision: the new code
        // answers 6, not c2's default 10 — and the new function proves the
        // update actually landed (without the reuse the diff would be the
        // X 5→9 rewrite plus the new function).
        var v = C.get()
        assert v == 6
        var t = C.triple(7)
        assert t == 21
    }
    function pre() {
        main.pre_check()
    }
    function up() {
        // test.* hooks run in root bodies directly (a maincall projects no
        // test binding). The update rides the owner's draft (alice deployed).
        test.new_tx()
        test.by(alice); test.gas(200)
        var r = test.update(C, "c2")
        assert r["ok"]
    }
    function post() {
        main.post_check()
    }
}
"#,
    )
    .unwrap();
    std::fs::write(dir.join("state.json"), STATE).unwrap();
    // Default mode compares against the lock: bless first (the burn record
    // rides the header), then the plain comparison run.
    let blessed = crate::testrt::run_test_file(
        &entry,
        crate::testrt::TestRtOptions {
            state: Some(dir.join("state.json")),
            bless: true,
            locked: false,
            ignore_lock_height: false,
            debug_mode: false,
            guards: Default::default(),
            selectors: Vec::new(),
            json: false,
            prune: false,
            assert_lines: false,
            require_as_assert: false,
            guard_level: GuardLevel::L2,
            verbose: true,
            cli: Default::default(),
        },
    );
    assert!(blessed.ok(), "bless run: error={:?}", blessed.error);
    let report = crate::testrt::run_test_file(
        &entry,
        crate::testrt::TestRtOptions {
            state: Some(dir.join("state.json")),
            bless: false,
            locked: false,
            ignore_lock_height: false,
            debug_mode: false,
            guards: Default::default(),
            selectors: Vec::new(),
            json: false,
            prune: false,
            assert_lines: false,
            require_as_assert: false,
            guard_level: GuardLevel::L2,
            verbose: true,
            cli: Default::default(),
        },
    );
    assert!(
        report.ok(),
        "update reuse: error={:?} failed={} mismatches={:?} roots={:?}",
        report.error,
        report.failed,
        report.lock_mismatches,
        report
            .roots
            .iter()
            .map(|r| (r.id.as_str(), r.ok, r.failure.clone()))
            .collect::<Vec<_>>()
    );
}

// ---------------------------------------------------------------------------
// C9 wire-C (plan task 11): the address-slot face end to end through the
// test track. The differential law everywhere: the burned instance equals
// the variant-source compile with the address written inline, byte for byte.
// ---------------------------------------------------------------------------

/// One bare-name library slot — the address slot the braces bind.
const LIB_SRC: &str = r#"pragma fitsh 1.0.0
contract C {
    library [Callee]
    function external f(a: u64) -> u64 { return a }
}
"#;

fn lib_src_with(addr: &str) -> String {
    LIB_SRC.replace("library [Callee]", &format!("library [Callee: {addr}]"))
}

const ADDR_A: &str = "emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS";
const ADDR_B: &str = "Qo9NqVzymnbkpEw2SwxEtmXbwrMYhbis9";
/// An account-type (non-contract) address — the directed-error face.
const ADDR_ACCOUNT: &str = "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9";

/// A deploy braces an address slot: the template's placeholder library row
/// burns; the artifact equals the inline-addressed variant source.
#[test]
fn address_brace_binding_burns_equal_inline_variant() {
    let plain = deploy_sto(
        &prepare_deploy(
            "addr-plain",
            &lib_src_with(ADDR_A),
            &entry_with("deploy C = { src: \"c\", by: alice }"),
            None,
            &[],
        )
        .unwrap_or_else(|e| panic!("plain: {e}")),
    )
    .encode();
    let burned = deploy_sto(
        &prepare_deploy(
            "addr-burn",
            LIB_SRC,
            &entry_with(&format!(
                "deploy C = {{ src: \"c\", by: alice, Callee: {ADDR_A} }}"
            )),
            None,
            &[],
        )
        .unwrap_or_else(|e| panic!("burned: {e}")),
    )
    .encode();
    assert_eq!(
        burned, plain,
        "the address brace binding must equal the inline variant"
    );
    // A different address moves the library row (non-vacuous).
    let other = deploy_sto(
        &prepare_deploy(
            "addr-other",
            LIB_SRC,
            &entry_with(&format!(
                "deploy C = {{ src: \"c\", by: alice, Callee: {ADDR_B} }}"
            )),
            None,
            &[],
        )
        .unwrap_or_else(|e| panic!("other: {e}")),
    )
    .encode();
    assert_ne!(other, plain, "a different address lands in the table");
}

/// The address road of the unified chain: `fitsh.toml [addr]` and the CLI
/// `--addr` pin resolve the bare slot (each layer observable in the bytes,
/// CLI above toml — plan task 9's priority).
#[test]
fn address_chain_layers_toml_below_cli() {
    let sto_of = |tag: &str, entry: &str, toml: Option<String>, cli: Option<&str>| {
        let dir = scratch(tag);
        std::fs::write(dir.join("c.fitsh"), LIB_SRC).unwrap();
        let entry_path = dir.join("t.test.fitsh");
        std::fs::write(&entry_path, entry).unwrap();
        if let Some(t) = toml {
            std::fs::write(dir.join("fitsh.toml"), t).unwrap();
        }
        let mut overrides = RunOverrides::default();
        if let Some(a) = cli {
            overrides.parse_addr_arg(&format!("Callee={a}")).unwrap();
        }
        deploy_sto(
            &prepare_file_in_flavor(
                &entry_path,
                "{}",
                false,
                false,
                false,
                GuardLevel::L2,
                &overrides,
            )
            .unwrap_or_else(|e| panic!("{tag}: {e}")),
        )
        .encode()
    };
    let no_braces = &entry_with("deploy C = { src: \"c\", by: alice }");
    let toml_doc = format!("[addr]\nCallee = \"{ADDR_B}\"\n");
    // CLI pins A over the toml's B.
    let cli_layer = sto_of("addr-cli", no_braces, Some(toml_doc.clone()), Some(ADDR_A));
    let want_cli = deploy_sto(
        &prepare_deploy("addr-want-cli", &lib_src_with(ADDR_A), no_braces, None, &[])
            .unwrap_or_else(|e| panic!("want-cli: {e}")),
    )
    .encode();
    assert_eq!(cli_layer, want_cli, "CLI --addr wins over [addr]");
    // The toml layer alone answers B.
    let toml_layer = sto_of("addr-toml", no_braces, Some(toml_doc), None);
    let want_toml = deploy_sto(
        &prepare_deploy(
            "addr-want-toml",
            &lib_src_with(ADDR_B),
            no_braces,
            None,
            &[],
        )
        .unwrap_or_else(|e| panic!("want-toml: {e}")),
    )
    .encode();
    assert_eq!(toml_layer, want_toml, "[addr] rides the chain");
}

/// D2 ruling (2026-12-07): a `--const`/`[const]` Address value is a
/// first-class address binding. The bare slot takes it without any
/// `--addr`/state layer and without drawing an implicit dependency deploy.
#[test]
fn const_address_value_burns_the_bare_slot() {
    let burned = deploy_sto(
        &prepare_deploy(
            "addr-const",
            LIB_SRC,
            &entry_with("deploy C = { src: \"c\", by: alice }"),
            None,
            &[("Callee", ADDR_A)],
        )
        .unwrap_or_else(|e| panic!("const address binding: {e}")),
    )
    .encode();
    let plain = deploy_sto(
        &prepare_deploy(
            "addr-const-want",
            &lib_src_with(ADDR_A),
            &entry_with("deploy C = { src: \"c\", by: alice }"),
            None,
            &[],
        )
        .unwrap_or_else(|e| panic!("inline variant: {e}")),
    )
    .encode();
    assert_eq!(
        burned, plain,
        "the const Address value must bind the bare slot like --addr"
    );
}

/// D3 ruling: a non-contract Address value on an address slot is user-input
/// class — a hard, directed error (no fallback, no panic).
#[test]
fn const_non_contract_address_is_a_hard_error() {
    let err = match prepare_deploy(
        "addr-const-account",
        LIB_SRC,
        &entry_with("deploy C = { src: \"c\", by: alice }"),
        None,
        &[("Callee", ADDR_ACCOUNT)],
    ) {
        Ok(_) => panic!("a non-contract const address must fail"),
        Err(e) => e,
    };
    assert!(err.contains("not CONTRACT"), "{err}");
}

/// D3 ruling: a fallback recompile must carry the SAME merged binding table
/// (including value-road Address values) — never a sim/placeholder address.
#[test]
fn fallback_keeps_the_const_address_binding() {
    const FALLBACK_SRC: &str = r#"pragma fitsh 1.0.0
contract C {
    const U = 1
    const X: u64 = 1
    library [Callee]
    function external f() -> u64 { return U + X }
}
"#;
    let variant = FALLBACK_SRC
        .replace("const U = 1", "const U = 5")
        .replace("const X: u64 = 1", "const X: u64 = 7")
        .replace("library [Callee]", &format!("library [Callee: {ADDR_A}]"));
    let want = deploy_sto(
        &prepare_deploy(
            "fallback-want",
            &variant,
            &entry_with("deploy C = { src: \"c\", by: alice }"),
            None,
            &[],
        )
        .unwrap_or_else(|e| panic!("variant: {e}")),
    )
    .encode();
    let fallback = deploy_sto(
        &prepare_deploy(
            "fallback-run",
            FALLBACK_SRC,
            &entry_with("deploy C = { src: \"c\", by: alice }"),
            None,
            &[("U", "5"), ("X", "7"), ("Callee", ADDR_A)],
        )
        .unwrap_or_else(|e| panic!("fallback: {e}")),
    )
    .encode();
    assert_eq!(
        fallback, want,
        "the fallback must bake the const Address value, not a placeholder"
    );
}

/// D4 ruling (2026-12-07): the file-wide unresolved list is scoped to the
/// deployed unit — another block's bare library name is not this deploy's
/// dependency and must not be resolved/deployed.
#[test]
fn multi_unit_unresolved_names_do_not_leak() {
    const MULTI: &str = r#"pragma fitsh 1.0.0
contract A {
    library [DupA]
    function external a() -> u64 { return 1 }
}
contract B {
    library [DupB: emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS]
    function external f() -> u64 { return 1 }
}
"#;
    let prepared = prepare_deploy(
        "multi-unit-scope",
        MULTI,
        &entry_with("deploy B = { src: \"c\", by: alice }"),
        None,
        &[],
    )
    .unwrap_or_else(|e| panic!("deploying B must not resolve A's DupA: {e}"));
    let sto = prepared
        .sections
        .first()
        .and_then(|s| s.prelude_steps.iter().find(|d| d.name == "B"))
        .map(|d| &d.sto)
        .expect("B's prepared deploy");
    assert_eq!(
        sto.library.as_list()[0].to_addr().to_readable(),
        "emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS"
    );
}

/// A brace address binding that is not a CONTRACT address is a directed
/// error (plan task 5's compat face front-loaded at plan time).
#[test]
fn brace_non_contract_address_is_a_directed_error() {
    let err = match prepare_deploy(
        "addr-account",
        LIB_SRC,
        &entry_with(&format!(
            "deploy C = {{ src: \"c\", by: alice, Callee: {ADDR_ACCOUNT} }}"
        )),
        None,
        &[],
    ) {
        Ok(_) => panic!("a non-contract address must fail"),
        Err(e) => e,
    };
    assert!(err.contains("not a contract address"), "{err}");
}

/// A non-address value on an address slot is a directed error too.
#[test]
fn brace_int_on_address_slot_is_a_directed_error() {
    let err = match prepare_deploy(
        "addr-int",
        LIB_SRC,
        &entry_with("deploy C = { src: \"c\", by: alice, Callee: 5 }"),
        None,
        &[],
    ) {
        Ok(_) => panic!("an int on an address slot must fail"),
        Err(e) => e,
    };
    assert!(
        err.contains("an address slot takes a contract address, got 5"),
        "{err}"
    );
}

/// Two library slots resolved to ONE address (plan C9 task 5: resolved-equal
/// is a duplicate) refuse. D3 ruling (2026-12-07): a duplicate resolved
/// address is user-input class, so the burn reports it as a hard error (no
/// fallback); the message names the colliding table.
#[test]
fn duplicate_resolved_addresses_fail_the_deploy() {
    const TWO_LIBS: &str = r#"pragma fitsh 1.0.0
contract C {
    library [Callee]
    library [Backup]
    function external f(a: u64) -> u64 { return a }
}
"#;
    let err = match prepare_deploy(
        "addr-dup",
        TWO_LIBS,
        &entry_with(&format!(
            "deploy C = {{ src: \"c\", by: alice, Callee: {ADDR_A}, Backup: {ADDR_A} }}"
        )),
        None,
        &[],
    ) {
        Ok(_) => panic!("duplicate resolved addresses must fail"),
        Err(e) => e,
    };
    assert!(err.contains("appears twice"), "{err}");
}

/// The lockscript lane's lib face end to end: a bare `library [Dep]` slot
/// bound through the instance braces burns; the instance address equals the
/// inline-addressed variant's (the leaf libs feed the rebuilt merkle).
#[test]
fn lockscript_lib_brace_burn_rebuilds_the_same_script() {
    const LKS: &str = r#"pragma fitsh 1.0.0
lockscript lks {
    library [Dep]
    function claim() {
        var g $20 = 1
        codecall Dep.guard
        end
    }
}
"#;
    let lks_with = |addr: &str| LKS.replace("library [Dep]", &format!("library [Dep: {addr}]"));
    let entry = |bind: &str| {
        format!(
            r#"pragma fitsh 1.0.0
debug S {{
    account P = lks {{ {bind} }}
    function root() {{
        assert true
    }}
}}
"#
        )
    };
    let prepare_lks = |tag: &str, src: String, bind: &str| {
        let dir = scratch(tag);
        std::fs::write(dir.join("lks.fitsh"), src).unwrap();
        let entry_path = dir.join("t.test.fitsh");
        std::fs::write(&entry_path, entry(bind)).unwrap();
        prepare_file_in_flavor(
            &entry_path,
            "{}",
            false,
            false,
            false,
            GuardLevel::L2,
            &Default::default(),
        )
        .unwrap_or_else(|e| panic!("{tag}: {e}"))
    };
    let addr = |p: &crate::testrt_front::PreparedFile| {
        p.sections
            .first()
            .unwrap()
            .names
            .addr_of("P")
            .expect("lockscript instance bound")
    };
    let burned = addr(&prepare_lks(
        "lks-lib-burn",
        LKS.to_string(),
        &format!("Dep: {ADDR_A}"),
    ));
    let plain = addr(&prepare_lks("lks-lib-plain", lks_with(ADDR_A), ""));
    assert_eq!(burned, plain, "the burned script equals the recompiled one");
    let other = addr(&prepare_lks(
        "lks-lib-other",
        LKS.to_string(),
        &format!("Dep: {ADDR_B}"),
    ));
    assert_ne!(other, burned, "a different address moves the script");
}

/// The wire-B fallback treatment of an unknown lockscript brace name retires
/// to the plan-task-9 hard error (the same law the contract lane applies).
#[test]
fn unknown_lockscript_brace_slot_is_a_directed_error() {
    const LKS: &str = r#"pragma fitsh 1.0.0
lockscript lks {
    function claim() {
        require 1, true
    }
}
"#;
    let dir = scratch("lks-unknown");
    std::fs::write(dir.join("lks.fitsh"), LKS).unwrap();
    let entry_path = dir.join("t.test.fitsh");
    let entry = r#"pragma fitsh 1.0.0
debug S {
    account P = lks { NOSUCH: 1 }
    function root() {
        assert true
    }
}
"#;
    std::fs::write(&entry_path, entry).unwrap();
    let err = match prepare_file_in_flavor(
        &entry_path,
        "{}",
        false,
        false,
        false,
        GuardLevel::L2,
        &Default::default(),
    ) {
        Ok(_) => panic!("an unknown lockscript brace name must fail"),
        Err(e) => e,
    };
    assert!(err.contains("no slot named 'NOSUCH'"), "{err}");
}

/// The state.json anchor road lands in the SAME unified table (plan task 9
/// after task 11): a contract anchor resolves the bare library slot through
/// the chain — the burned artifact equals the inline-addressed variant. The
/// three chain roads (state.json / [addr] toml / CLI --addr) share one
/// priority: this pin covers the state layer, the CLI-over-state order
/// rides the same merge law as the values.
#[test]
fn state_anchor_resolves_the_library_slot_through_the_chain() {
    const STATE: &str = r#"{
    "height": 100000,
    "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
    "balances": {
        "alice": { "hac": "100:248" }
    },
    "addr": { "Callee": "emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS" }
}"#;
    let dir = scratch("state-anchor");
    std::fs::write(dir.join("c.fitsh"), LIB_SRC).unwrap();
    let entry = dir.join("t.test.fitsh");
    std::fs::write(&entry, entry_with("deploy C = { src: \"c\", by: alice }")).unwrap();
    std::fs::write(dir.join("state.json"), STATE).unwrap();
    let burned = deploy_sto(
        &prepare_file_in_flavor(
            &entry,
            STATE,
            false,
            false,
            false,
            GuardLevel::L2,
            &Default::default(),
        )
        .unwrap_or_else(|e| panic!("state-anchor burn: {e}")),
    )
    .encode();
    let plain = deploy_sto(
        &prepare_deploy(
            "state-anchor-plain",
            &lib_src_with(ADDR_A),
            &entry_with("deploy C = { src: \"c\", by: alice }"),
            None,
            &[],
        )
        .unwrap_or_else(|e| panic!("plain: {e}")),
    )
    .encode();
    assert_eq!(
        burned, plain,
        "the state.json anchor rides the unified chain into the address slot"
    );
}
