// ---------------------------------------------------------------------------
// BTP T6: the retired step-DSL parser's equivalent coverage, migrated to
// the ONE parser (`parse_section_body`). The old `testdsl` tests pinned:
// account/deploy/settings parsing, ordered settings, file-global error
// positions and unclosed-block errors — the same shapes, new spellings.
// ---------------------------------------------------------------------------

use std::path::{Path, PathBuf};

use super::compose::{prepare_file_in_flavor, prepare_prelude};
use super::parse::parse_section_body;
use super::{DeployRt, SectionRt, StepRt};
use crate::teststate::ArgLiteral;

fn parse(body: &str) -> Result<SectionRt, String> {
    parse_with(body, &[])
}

/// IMP-3: parse with a folded const-override chain armed (the same input
/// shape `merge_const_overrides` produces for the real prepare paths).
fn parse_with(
    body: &str,
    over: &[(String, vm::fitshc::ConstOverride)],
) -> Result<SectionRt, String> {
    let section = vm::fitshc::DebugSection {
        name: "s".to_string(),
        body_text: body.to_string(),
        header_line: 10,
        body_start_line: 11,
        body_tokens: Vec::new(),
        body_spans: Vec::new(),
        files: Vec::new(),
        file_lines: Vec::new(),
    };
    parse_section_body(&section, "x.test.fitsh", over)
}

/// The old `parses_account_deploy_and_ordered_settings`, migrated twice:
/// GP-B1 T3 put the deploy on the map form; GP-B1 T2 made the deploy the
/// ONLY ordered prelude step — the world writes below the deploy now
/// parse as the closed-set error (the roots' `test.*` hooks own them).
#[test]
fn parses_account_and_deploy_steps() {
    let rt = parse(
        r#"
        account alice = "alice-pass"
        account bob = "bob-pass"

        deploy Pool = { by: alice, gas_max: 60, construct: 0x01 }
        deploy Pool2 = { by: bob, gas_max: 60 }
    "#,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rt.accounts.len(), 2);
    assert_eq!(rt.steps.len(), 2, "deploys are the only prelude steps");
    let kinds: Vec<&str> = rt
        .steps
        .iter()
        .map(|s| match s {
            StepRt::Deploy(_) => "deploy",
        })
        .collect();
    assert_eq!(kinds, ["deploy", "deploy"]);
    match rt.steps.first() {
        Some(StepRt::Deploy(d)) => {
            assert_eq!(d.name, "Pool");
            assert_eq!(d.by.as_deref(), Some("alice"));
            assert_eq!(d.gas, Some(60));
            assert_eq!(d.construct.as_deref(), Some(&[0x01][..]));
        }
        other => panic!("expected deploy first, got {other:?}"),
    }
    match rt.steps.last() {
        Some(StepRt::Deploy(d)) => {
            assert_eq!(d.name, "Pool2");
            assert_eq!(d.by.as_deref(), Some("bob"));
        }
        other => panic!("expected deploy last, got {other:?}"),
    }
}

/// The key/value byte conversion (BTP T6): bytes verbatim, integers in
/// the chain's minimal big-endian uint-key form.
#[test]
fn storage_literals_become_chain_key_bytes() {
    assert_eq!(ArgLiteral::Bytes(vec![0x01]).to_storage_bytes(), [0x01]);
    assert_eq!(ArgLiteral::Int(255).to_storage_bytes(), [255]);
    assert_eq!(ArgLiteral::Int(256).to_storage_bytes(), [1, 0]);
    assert_eq!(ArgLiteral::Int(0).to_storage_bytes(), [0]);
}

/// GP-B1 T3: the map deploy grammar — keys in any order, each at
/// most once, optional commas, `{ }` = all defaults; the `src` slot
/// carries a stem (C6: exact `.fitsh` / `.code` names too — resolved at
/// the deploy-source resolution); const names ride the gas_max/construct
/// slots.
#[test]
fn deploy_map_form_keys_any_order_and_defaults() {
    let rt = parse(
        r#"
        const GAS_C = 60
        deploy A = { }
        deploy B = { gas_max: 30 }
        deploy C = { construct: 0xfeed, by: alice, gas_max: GAS_C }
        deploy D = { src: "stem/Source", by: alice }
    "#,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let ds: Vec<&DeployRt> = rt
        .steps
        .iter()
        .map(|s| match s {
            StepRt::Deploy(d) => d,
        })
        .collect();
    assert_eq!(ds.len(), 4);
    let (a, b, c, d) = (ds[0], ds[1], ds[2], ds[3]);
    assert!(
        a.lib_path.is_none() && a.by.is_none() && a.gas.is_none() && a.construct.is_none(),
        "{{ }} is the all-defaults deploy"
    );
    assert_eq!(b.gas, Some(30));
    assert_eq!(c.by.as_deref(), Some("alice"));
    assert_eq!(c.gas, Some(60), "const name rides the gas_max slot");
    assert_eq!(c.construct.as_deref(), Some(&[0xfe, 0xed][..]));
    assert_eq!(d.lib_path.as_deref(), Some("stem/Source"));
}

/// GP-B1 T3: the old positional tuple form is retired — the RHS opens
/// the map body, so `(...)` misses at the plain `{` shape error (the
/// same generic shape every production answers with; the fused
/// `("stem", …)` spelling retires with it).
#[test]
fn retired_tuple_form_is_the_plain_shape_error() {
    for src in [
        "deploy A = (alice)",
        "deploy A = (alice, 99)",
        "deploy A = (\"Stem\", alice, 99)",
    ] {
        let err = match parse(src) {
            Err(e) => e,
            Ok(_) => panic!("tuple form {src:?} must be rejected"),
        };
        assert!(err.contains("expected '{'"), "{src}: {err}");
    }
}

/// GP-B1 T3: duplicate map keys (and the retired `gas` spelling) are
/// directed errors naming the deploy and the key. C9 wire-B (plan task 9)
/// re-homed the UNKNOWN-key face: a non-built-in key is a brace BINDING —
/// accepted at parse, matched against the unit's slot tables at plan time
/// (the plan-time unknown-name error is pinned in
/// `burn_wire_tests::unknown_brace_slot_is_a_directed_error`).
#[test]
fn deploy_map_duplicate_keys_and_retired_gas_are_directed() {
    for (src, needle) in [
        (
            "deploy A = { by: alice, by: bob }",
            "duplicate map key 'by'",
        ),
        (
            "deploy A = { src: \"s\", src: \"t\" }",
            "duplicate map key 'src'",
        ),
        (
            "deploy A = { gas_max: 1, gas_max: 2 }",
            "duplicate map key 'gas_max'",
        ),
        (
            "deploy A = { construct: 0x0102, construct: 0x0304 }",
            "duplicate map key 'construct'",
        ),
        // C6: the bare `gas` key spelling is retired with a directed
        // error naming the `gas_max` replacement.
        ("deploy A = { gas: 1 }", "map key 'gas' is retired"),
        ("deploy A = { gas: 1 }", "write 'gas_max'"),
    ] {
        let err = match parse(src) {
            Err(e) => e,
            Ok(_) => panic!("{src:?} must be a directed error"),
        };
        assert!(err.contains(needle), "{src}: want '{needle}' in: {err}");
    }
    // C9 wire-B: a non-built-in key parses as a binding (the value grammar
    // is the lockscript instance map's — account name / integer / bool /
    // address); builtins keep winning by match order.
    let s = parse("deploy A = { to: alice, FLAG: true }").expect("non-built-in keys are bindings");
    // `StepRt` carries the deploy step alone — the pattern is irrefutable,
    // so the binding needs no `else` arm.
    let crate::testrt_front::StepRt::Deploy(dep) = &s.steps[0];
    assert_eq!(
        dep.bindings,
        vec![
            (
                "to".to_string(),
                crate::lockscript::InstanceConst::Account("alice".to_string()),
            ),
            (
                "FLAG".to_string(),
                crate::lockscript::InstanceConst::Bool(true),
            ),
        ],
        "unknown keys ride the brace-binding table verbatim"
    );
}

/// Golden T7 C1: the retired `deploy X by alice` modifier form answers
/// with the plain shape error (no directed hint at the map spelling).
#[test]
fn old_deploy_modifier_form_is_a_generic_shape_error() {
    let err = match parse(
        r#"
        account alice = "alice-pass"
        deploy Pool by alice construct 0x01
    "#,
    ) {
        Err(e) => e,
        Ok(_) => panic!("should fail"),
    };
    assert!(err.contains("expected 'assign'"), "{err}");
    assert!(
        !err.contains("no longer accepted") && !err.contains("modifier form"),
        "no directed hint may remain: {err}"
    );
}

/// The retired `expect_revert` gets a directed error pointing at the
/// receipt-assertion shape.
#[test]
fn expect_revert_is_a_directed_error() {
    let err = match parse(
        r#"
        account alice = "alice-pass"
        expect_revert
    "#,
    ) {
        Err(e) => e,
        Ok(_) => panic!("should fail"),
    };
    assert!(
        err.contains("expect_revert is no longer supported"),
        "{err}"
    );
    assert!(err.contains("r[\"ok\"] == false"), "{err}");
}

/// C7: a positional receipt subscript on a receipt-carrying name is the
/// directed retire error (receipts are maps; `r["ok"]` is the successor).
#[test]
fn receipt_subscripts_are_a_directed_retire_error() {
    let err = match parse(
        r#"
    lib main = 255
    lib test = 254
    account alice = "alice-pass"

    function touch() {
        var v = 1
    }
    function root() {
        var r = main.touch()
        assert r[0] == false
    }
"#,
    ) {
        Err(e) => e,
        Ok(_) => panic!("receipt subscripts must fail parse"),
    };
    assert!(err.contains("receipt subscripts are retired"), "{err}");
    assert!(err.contains("r[\"ok\"]"), "{err}");
    // A deploy receipt's address key is part of the same law.
    let err = match parse(
        r#"
    lib main = 255
    lib test = 254
    account alice = "alice-pass"

    function root() {
        var d = test.deploy("C", 0x)
        var v = test.view(d[6], "get_x")
    }
"#,
    ) {
        Err(e) => e,
        Ok(_) => panic!("deploy receipt address subscripts must fail parse"),
    };
    assert!(err.contains("receipt subscripts are retired"), "{err}");
    // The non-receipt spellings stay legal: a list subscript on a
    // non-receipt name, and the map key read on a receipt.
    parse(
        r#"
    lib main = 255
    lib test = 254
    account alice = "alice-pass"

    function touch() {
        var v = 1
    }
    function root() {
        var l = [1, 2]
        assert l[0] == 1
        var r = main.touch()
        assert r["ok"]
    }
"#,
    )
    .unwrap_or_else(|e| panic!("list subscripts and map reads stay legal: {e}"));
}

/// GP-B1 T2: the closed-set error names the six binding keywords and
/// points at the hooks (T9 D7: the Levenshtein "did you mean" suffix is
/// retired — the listing is the guidance). A retired `balance` /
/// `storage` / `advance` declaration line lands here as the same
/// unexpected-statement error.
#[test]
fn closed_set_error_lists_the_six_keywords_and_the_hook_pointers() {
    for src in [
        "acount alice = \"alice-pass\"",
        // (plain integer mantissa: a tight `N:unit` amount would die in the
        // tokenizer's retirement error before this parser-level pin fires)
        "balance bob hac = 5",
        "balance bob sat = 200000",
        "storage App 0x0102 = 0x0304",
        "advance 2",
        "advance by bob 1",
    ] {
        let err = match parse(src) {
            Err(e) => e,
            Ok(_) => panic!("{src:?} must be rejected"),
        };
        assert!(
            // §8.6.5: `struct` joined the closed declaration set.
            err.contains("account / define / include / deploy / const / lib / struct / function"),
            "{src}: {err}"
        );
        assert!(err.contains("test.* hooks"), "{src}: {err}");
        assert!(!err.contains("did you mean"), "{src}: {err}");
    }
}

/// Error positions are file-global (the old parser's pinned law): the
/// body starts at line 11, so relative line 2 reports as 12.
#[test]
fn error_positions_are_file_global() {
    let err = match parse("\n            nonsense here\n        ") {
        Err(e) => e,
        Ok(_) => panic!("should fail"),
    };
    assert!(err.starts_with("line 12:"), "{err}");
}

/// An unclosed function declaration is an error (the old `test` block
/// unclosed error's equivalent under the function grammar).
#[test]
fn unclosed_function_is_an_error() {
    let err = match parse(
        r#"
        account alice = "alice-pass"
        function root() {
            test.advance(1)
    "#,
    ) {
        Err(e) => e,
        Ok(_) => panic!("should fail"),
    };
    assert!(err.contains("not closed"), "{err}");
}

/// End to end through prepare_prelude: the deploys (the only prelude
/// steps, GP-B1 T2) resolve their names and reach the executor in
/// source order.
#[test]
fn prepare_prelude_produces_ordered_resolved_steps() {
    // pid-suffixed like the txbuild/testrt precedents: parallel test
    // runs (other worktrees on this machine share /tmp) must not wipe
    // each other's fixture mid-compile.
    let dir =
        std::env::temp_dir().join(format!("fitshc-parse-tests-prelude-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("C.fitsh"),
        "pragma fitsh 1.0.0\ncontract C {\n    function external noop() {\n    }\n}\n",
    )
    .unwrap();
    let entry = dir.join("p.test.fitsh");
    std::fs::write(
        &entry,
        r#"pragma fitsh 1.0.0
debug sec {
account alice = "backend-alice"
deploy C = { by: alice, gas_max: 60 }
deploy C2 = { src: "C", by: alice, gas_max: 60 }

lib main = 255
lib test = 254

function root() {
    assert test.height() == 99999
}
}
"#,
    )
    .unwrap();
    // The parser consumes the SECTION BODY only (everything after the
    // `debug sec {` header line, up to the section's closing brace), so
    // the same text is cut here.
    let full = std::fs::read_to_string(&entry).unwrap();
    let raw_body = full.split_once("debug sec {\n").map(|(_, b)| b).unwrap();
    let body = raw_body
        .strip_suffix("\n}\n")
        .or_else(|| raw_body.strip_suffix("}\n"))
        .unwrap_or(raw_body)
        .to_string();
    let state = crate::teststate::parse_state_json("{}").unwrap();
    let ctx = prepare_prelude(
        &parse_section_body(
            &vm::fitshc::DebugSection {
                name: "sec".to_string(),
                body_text: body,
                header_line: 2,
                body_start_line: 3,
                body_tokens: Vec::new(),
                body_spans: Vec::new(),
                files: Vec::new(),
                file_lines: Vec::new(),
            },
            "p.test.fitsh",
            &[],
        )
        .unwrap(),
        &state.addr,
        false,
        &entry,
        &[],
        false,
        false,
        vm::lang::syntax::GuardLevel::L2,
        Default::default(),
        Vec::new(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let names: Vec<String> = ctx.steps.iter().map(|d| d.name.clone()).collect();
    assert_eq!(names, ["C", "C2"], "deploys resolve and keep source order");
}

// ------------------------------------------------------------------
// IA-TESTRT-01/02 retirement (GP-B1 T2): the prelude `balance` /
// `advance` spellings left the declaration area, so their parse-side
// u64 bound / block-cap guards retired with them. The bounds live on
// the hook surface now: `test.set_sat` takes a u64 (the vm's arg_u64
// rejects wider values — the backend's error-not-truncation law),
// `test.advance` / `test.advance_to` keep the ADVANCE_BLOCKS_MAX cap
// (`testrt::backend_tests::hook_advance_above_the_cap_is_a_directed_
// root_failure` pins it). The parser answers every retired spelling
// with the closed-set error (pinned above).
// ------------------------------------------------------------------
// Plan §preprocess — per-scope include dedup. `include "path"` is spliced by
// the ONE loader (`include::load_source`) BEFORE any parse runs; the
// second, section-parser-internal expansion is gone. The law, pinned
// end-to-end through `prepare_file_in_flavor` below: within ONE scope
// (one debug section / one contract block / one file's top level) the
// same normalized path splices ONCE (a repeat include is a no-op);
// different scopes are independent (the same shared fragment splices
// into each); only a back-edge on the CURRENT expansion stack is a
// cycle. (The loader's own unit tests in `include.rs` pin the same
// shapes one layer lower.)
// ------------------------------------------------------------------

fn include_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fitshc-inc-tests-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(name), text).unwrap();
}

fn prepare(dir: &Path, entry: &str) -> Result<usize, String> {
    prepare_file_in_flavor(
        &dir.join(entry),
        "{}",
        false,
        false,
        false,
        vm::lang::syntax::GuardLevel::L2,
        &Default::default(),
    )
    .map(|p| p.sections.len())
}

/// The same file included twice in ONE debug section: the second include is
/// a no-op — the fragment's names are declared once and the prepare
/// succeeds (a double splice would answer `duplicate const`).
#[test]
fn section_include_repeat_in_one_scope_is_a_noop() {
    let dir = include_dir("ps-repeat");
    write_file(&dir, "frag.fitsh", "const FROM_FRAG = 1\n");
    write_file(
        &dir,
        "t.test.fitsh",
        r#"pragma fitsh 1.0.0
debug S {
include "frag.fitsh"
include "frag.fitsh"
function root_ok() {
    assert FROM_FRAG == 1
}
}
"#,
    );
    prepare(&dir, "t.test.fitsh").unwrap_or_else(|e| panic!("repeat include is a no-op: {e}"));
}

/// Two debug sections each including the same fragment: the scopes are
/// independent — each section gets its own splice (a wrong shared-scope
/// dedup would leave section T2 without FROM_FRAG).
#[test]
fn two_sections_each_get_the_fragment() {
    let dir = include_dir("ps-two-segments");
    write_file(&dir, "frag.fitsh", "const FROM_FRAG = 1\n");
    write_file(
        &dir,
        "t.test.fitsh",
        r#"pragma fitsh 1.0.0
debug T1 {
include "frag.fitsh"
function root_one() {
    assert FROM_FRAG == 1
}
}
debug T2 {
include "frag.fitsh"
function root_two() {
    assert FROM_FRAG == 1
}
}
"#,
    );
    let sections =
        prepare(&dir, "t.test.fitsh").unwrap_or_else(|e| panic!("independent section scopes: {e}"));
    assert_eq!(sections, 2, "both sections prepared");
}

/// Diamond assembled inside ONE scope: the section includes B and C, and B
/// and C each include D — D merges once (a double splice would answer
/// `duplicate const 'FROM_D'`), and the section's root still sees it.
#[test]
fn diamond_inside_one_scope_merges_once() {
    let dir = include_dir("ps-diamond-one-scope");
    write_file(&dir, "d.frag", "const FROM_D = 1\n");
    write_file(&dir, "b.frag", "include \"d.frag\"\nconst FROM_B = 1\n");
    write_file(&dir, "c.frag", "include \"d.frag\"\nconst FROM_C = 1\n");
    write_file(
        &dir,
        "t.test.fitsh",
        r#"pragma fitsh 1.0.0
debug S {
include "b.frag"
include "c.frag"
function root_ok() {
    assert FROM_D == 1
    assert FROM_B == 1
    assert FROM_C == 1
}
}
"#,
    );
    prepare(&dir, "t.test.fitsh")
        .unwrap_or_else(|e| panic!("one-scope diamond merges D once: {e}"));
}

/// The SAME diamond assembled across two DIFFERENT scopes (T1 through B,
/// T2 through C): each scope gets its own D — fine, never a cycle.
#[test]
fn diamond_across_scopes_is_fine() {
    let dir = include_dir("ps-diamond-two-scopes");
    write_file(&dir, "d.frag", "const FROM_D = 1\n");
    write_file(&dir, "b.frag", "include \"d.frag\"\nconst FROM_B = 1\n");
    write_file(&dir, "c.frag", "include \"d.frag\"\nconst FROM_C = 1\n");
    write_file(
        &dir,
        "t.test.fitsh",
        r#"pragma fitsh 1.0.0
debug T1 {
include "b.frag"
function root_one() {
    assert FROM_D == 1
}
}
debug T2 {
include "c.frag"
function root_two() {
    assert FROM_D == 1
}
}
"#,
    );
    let sections = prepare(&dir, "t.test.fitsh")
        .unwrap_or_else(|e| panic!("cross-scope diamond is fine: {e}"));
    assert_eq!(sections, 2);
}

/// A → B → A inside one scope (the section includes B, B includes the
/// entry file): a back-edge on the CURRENT expansion stack is a cycle and
/// errors with the `A -> B -> A` shape.
#[test]
fn cycle_inside_one_scope_errors() {
    let dir = include_dir("ps-cycle");
    write_file(
        &dir,
        "t.test.fitsh",
        r#"pragma fitsh 1.0.0
debug S {
include "b.frag"
function root_ok() {
    assert 1 == 1
}
}
"#,
    );
    write_file(&dir, "b.frag", "include \"t.test.fitsh\"\n");
    let err = match prepare(&dir, "t.test.fitsh") {
        Err(e) => e,
        Ok(_) => panic!("A→B→A is a cycle and must error"),
    };
    assert!(err.contains("include cycle"), "{err}");
    assert!(err.contains("->"), "{err}");
}

/// File-top dedup: the whole top level of the compilation is ONE scope, so
/// the file-level diamond (entry→fb→fd, entry→fc→fd) merges D once — the
/// old duplicate-section rejection is gone; sections D, B, M prepare.
#[test]
fn file_top_diamond_merges_once_and_prepares() {
    let dir = include_dir("ps-file-diamond");
    write_file(
        &dir,
        "m.test.fitsh",
        r#"pragma fitsh 1.0.0
include "fb.fitsh"
include "fc.fitsh"
debug M {
function mroot() {
    assert 1 == 1
}
}
"#,
    );
    write_file(
        &dir,
        "fb.fitsh",
        r#"include "fd.fitsh"
debug B {
function broot() {
    assert 1 == 1
}
}
"#,
    );
    write_file(
        &dir,
        "fc.fitsh",
        r#"include "fd.fitsh"
debug C {
function croot() {
    assert 1 == 1
}
}
"#,
    );
    write_file(
        &dir,
        "fd.fitsh",
        r#"debug D {
function droot() {
    assert 1 == 1
}
}
"#,
    );
    let sections = prepare(&dir, "m.test.fitsh")
        .unwrap_or_else(|e| panic!("the file-top diamond merges D once: {e}"));
    assert_eq!(sections, 4, "sections D, B, C, M all prepared");
}

/// A true file-level cycle (entry→cy→entry) reports "cycle" (the
/// load_source expansion stack).
#[test]
fn file_include_cycle_still_errors() {
    let dir = include_dir("ps-file-cycle");
    write_file(
        &dir,
        "c.test.fitsh",
        r#"pragma fitsh 1.0.0
include "cy.fitsh"
debug M {
function mroot() {
    assert 1 == 1
}
}
"#,
    );
    write_file(
        &dir,
        "cy.fitsh",
        r#"include "c.test.fitsh"
debug X {
function xroot() {
    assert 1 == 1
}
}
"#,
    );
    let err = match prepare(&dir, "c.test.fitsh") {
        Err(e) => e,
        Ok(_) => panic!("entry→cy→entry is a true cycle and must error"),
    };
    assert!(err.contains("cycle"), "{err}");
}

// ---------------------------------------------------------------------------
// plan §domain-table: `lib <name> = <slot>` slot declarations in debug segments.
// ---------------------------------------------------------------------------

/// The corpus canonical shape: the pair `lib main = 255` + `lib test = 254`
/// as the first declarations inside `debug <name> { .. }` (that order,
/// 4-space indent) parses and lands in the segment's domain table verbatim
/// (call indexes are fixed at unit projection, never at declaration).
#[test]
fn lib_slot_pair_parses_at_segment_top() {
    let rt = parse(
        r#"
    lib main = 255
    lib test = 254
    account alice = "alice-pass"

    function root() {
        test.gas(99)
        var r = main.submit()
        assert r["ok"]
    }

    function submit() {
        var v = 1
    }
"#,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let slots: Vec<(String, u8)> = rt.libs.iter().map(|l| (l.name.clone(), l.slot)).collect();
    assert_eq!(
        slots,
        [("main".to_string(), 255), ("test".to_string(), 254)]
    );
    // Same pair in the reverse order is the same table (position is not
    // policed; the values are).
    let rt = parse(
        r#"
    lib test = 254
    lib main = 255

    function root() {
        test.height()
    }
"#,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rt.libs.len(), 2);
}

/// Wrong slot numbers for the reserved pair are errors, exact values only.
#[test]
fn reserved_pair_slots_are_exact() {
    for (line, want) in [
        ("lib main = 1", "lib main must declare slot 255"),
        ("lib main = 254", "lib main must declare slot 255"),
        ("lib test = 255", "lib test must declare slot 254"),
        ("lib test = 1", "lib test must declare slot 254"),
    ] {
        let src = format!(
            r#"
    {line}

    function root() {{
        test.height()
    }}
"#
        );
        let err = match parse(&src) {
            Err(e) => e,
            Ok(_) => panic!("{line} must be rejected"),
        };
        assert!(err.contains(want), "{line}: {err}");
    }
}

/// No other name may take the injected band's two harness slots; the rest
/// of the band (200..=253) is also harness-owned — other names stay in the
/// user band (0..=199).
#[test]
fn other_names_cannot_take_the_injected_slots() {
    for line in [
        "lib foo = 255",
        "lib foo = 254",
        "lib foo = 250",
        "lib foo = 200",
    ] {
        let src = format!("\n    {line}\n");
        let err = match parse(&src) {
            Err(e) => e,
            Ok(_) => panic!("{line} must be rejected"),
        };
        assert!(err.contains("reserved injected slot"), "{line}: {err}");
    }
    // A user-band row is a legal table entry (T3: projects into root libs).
    let rt = parse("\n    lib foo = 7\n    lib bar = 199\n").unwrap_or_else(|e| panic!("{e}"));
    let slots: Vec<(String, u8)> = rt.libs.iter().map(|l| (l.name.clone(), l.slot)).collect();
    assert_eq!(slots, [("foo".to_string(), 7), ("bar".to_string(), 199)]);
}

/// Slot overflow and non-integer slots are shape errors.
#[test]
fn lib_slot_range_and_shape() {
    let err = match parse("\n    lib foo = 256\n") {
        Err(e) => e,
        Ok(_) => panic!("256 must be rejected"),
    };
    assert!(err.contains("does not fit u8"), "{err}");
    let err = match parse("\n    lib foo = \"x\"\n") {
        Err(e) => e,
        Ok(_) => panic!("string slot must be rejected"),
    };
    assert!(err.contains("expects an integer slot"), "{err}");
    let err = match parse("\n    lib = 5\n") {
        Err(e) => e,
        Ok(_) => panic!("nameless lib must be rejected"),
    };
    assert!(err.contains("lib name"), "{err}");
}

/// Duplicate lib declarations are errors (one slot line per name).
#[test]
fn duplicate_lib_name_is_an_error() {
    let err = match parse("\n    lib foo = 5\n    lib foo = 6\n") {
        Err(e) => e,
        Ok(_) => panic!("duplicate lib must be rejected"),
    };
    assert!(err.contains("duplicate lib 'foo'"), "{err}");
}

/// plan §7.1: one slot binds at most once per segment — two different
/// names claiming the same slot is a binding conflict (mirrors the
/// function-body `bind_lib` law); the reserved pair itself stays exact and
/// cannot collide (255 != 254).
#[test]
fn duplicate_lib_slot_is_an_error() {
    let err = match parse("\n    lib foo = 5\n    lib bar = 5\n") {
        Err(e) => e,
        Ok(_) => panic!("duplicate lib slot must be rejected"),
    };
    assert!(err.contains("duplicate lib slot 5"), "{err}");
    // The harness pair keeps its exact slots and different names: legal.
    let rt = parse("\n    lib main = 255\n    lib test = 254\n")
        .unwrap_or_else(|e| panic!("the reserved pair stays legal: {e}"));
    assert_eq!(rt.libs.len(), 2);
}

/// plan §domain-table: a segment using `main.` / `test.` without the pair at its
/// top is a compile error — main and test independently.
#[test]
fn missing_slot_declarations_are_compile_errors() {
    let src = r#"
    function root() {
        var r = main.touch()
        assert r["ok"]
    }

    function touch() {
        var v = 1
    }
"#
    .to_string();
    let err = match parse(&src) {
        Err(e) => e,
        Ok(_) => panic!("main without decl must be rejected"),
    };
    assert!(err.contains("never declares 'lib main = 255'"), "{err}");
    let src = r#"
    function root() {
        test.height()
    }
"#
    .to_string();
    let err = match parse(&src) {
        Err(e) => e,
        Ok(_) => panic!("test without decl must be rejected"),
    };
    assert!(err.contains("never declares 'lib test = 254'"), "{err}");
    // Declaring one of the pair does not satisfy the other.
    let src = r#"
    lib main = 255

    function root() {
        test.height()
        var r = main.touch()
        assert r["ok"]
    }

    function touch() {
        var v = 1
    }
"#
    .to_string();
    let err = match parse(&src) {
        Err(e) => e,
        Ok(_) => panic!("half the pair must be rejected"),
    };
    assert!(err.contains("never declares 'lib test = 254'"), "{err}");
    // The check covers inline helpers and main-calls too (the unit scope).
    let src = r#"
    lib main = 255

    function inline touch() {
        test.height()
    }

    function submit() {
        var v = 1
    }
"#
    .to_string();
    let err = match parse(&src) {
        Err(e) => e,
        Ok(_) => panic!("helper-only test use must be rejected"),
    };
    assert!(err.contains("never declares 'lib test = 254'"), "{err}");
}

/// plan §domain-table: in a debug segment's declaration area `test` and `main` are
/// forbidden as names for accounts, deploys, consts, functions and macros
/// (anything that would collide with the slot lines). `lib` rows themselves
/// are the declarations and pass.
#[test]
fn main_and_test_names_are_reserved_in_debug_segments() {
    for (decl, kind) in [
        ("account main = \"m-pass\"", "account"),
        ("account test = \"t-pass\"", "account"),
        ("deploy main = { }", "deploy"),
        ("const main = 0x01", "const"),
        ("const test = 0x01", "const"),
        ("define main($v) { var x = $v }", "macro"),
        ("define test($v) { var x = $v }", "macro"),
    ] {
        let src = format!("\n    lib main = 255\n    lib test = 254\n    {decl}\n");
        let err = match parse(&src) {
            Err(e) => e,
            Ok(_) => panic!("{decl} must be rejected"),
        };
        assert!(err.contains("reserved harness slot name"), "{kind}: {err}");
    }
    // Functions too (the plan retires the old function-name exemption).
    let src = r#"
    lib main = 255
    lib test = 254

    function main() {
        var v = 1
    }
"#
    .to_string();
    let err = match parse(&src) {
        Err(e) => e,
        Ok(_) => panic!("function main must be rejected"),
    };
    assert!(err.contains("reserved harness slot name"), "{err}");
    let src = r#"
    lib main = 255
    lib test = 254

    function test() {
        var v = 1
    }
"#
    .to_string();
    let err = match parse(&src) {
        Err(e) => e,
        Ok(_) => panic!("function test must be rejected"),
    };
    assert!(err.contains("reserved harness slot name"), "{err}");
    // Names OTHER than the pair may still be used freely.
    parse(
        r#"
    lib main = 255
    lib test = 254

    function maintest() {
        var v = 1
    }
"#,
    )
    .unwrap_or_else(|e| panic!("{e}"));
}

// ---------------------------------------------------------------------------
// PLAN §value (B2): section const syntax (`: <type>` / bool), the const
// override chain folding, the state.json const layer and the §deploy-and-world
// [deploy]-section isolation.
// ---------------------------------------------------------------------------

/// The section const gains the optional declared type and bool literals
/// (`const FLAG: bool = true`); a literal outside the declared family is a
/// parse error.
#[test]
fn section_const_typed_and_bool_forms() {
    let rt = parse(
        r#"
        const FLAG: bool = true
        const OFF = false
        const N: u64 = 7
        const RAW: bytes = 0x0a0b
        const EMPTY: bytes = 0x
        const WHO: address = 1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9
    "#,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let vals: Vec<vm::Value> = rt.consts.iter().map(|c| c.value.clone()).collect();
    assert_eq!(
        vals,
        vec![
            vm::Value::Bool(true),
            vm::Value::Bool(false),
            vm::Value::U8(7),
            vm::Value::Bytes(vec![0x0a, 0x0b]),
            vm::Value::Bytes(Vec::new()),
            vm::Value::Address(
                field::Address::from_readable("1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9").unwrap()
            ),
        ]
    );
    // Family mismatch: a bool literal on an integer const.
    let err = match parse("const N: u64 = true") {
        Err(e) => e,
        Ok(_) => panic!("a bool literal must not fit an integer const"),
    };
    assert!(err.contains("does not fit the declared type"), "{err}");
    // Unknown type token.
    let err = match parse("const N: list = 1") {
        Err(e) => e,
        Ok(_) => panic!("'list' is not a const type"),
    };
    assert!(err.contains("type invalid"), "{err}");
}

/// The const override chain folds low → high: layered fitsh.toml (2) <
/// state.json (3) < CLI (4); same-name later layers replace earlier ones.
#[test]
fn const_override_chain_folds_low_to_high() {
    use vm::fitshc::ConstOverride;
    let layer = |n: &str, v: u128| vec![(n.to_string(), ConstOverride::Int(v))];
    let merged = super::merge_const_overrides(&[
        layer("A", 1),
        vec![
            ("A".to_string(), ConstOverride::Int(2)),
            ("B".to_string(), ConstOverride::Int(2)),
        ],
        vec![("B".to_string(), ConstOverride::Int(3))],
    ]);
    let get = |n: &str| {
        merged
            .iter()
            .find(|(name, _)| name == n)
            .map(|(_, v)| v.clone())
            .unwrap()
    };
    assert_eq!(get("A"), ConstOverride::Int(2), "state.json beat [const]");
    assert_eq!(get("B"), ConstOverride::Int(3), "CLI beat state.json");
}

/// The state.json const layer carries contract-version `addr` entries as
/// address values plus each `const` entry (later = wins within level 3).
#[test]
fn state_const_layer_carries_anchors_and_consts() {
    use vm::fitshc::ConstOverride;
    let mut cbytes = [0u8; field::Address::SIZE];
    cbytes[0] = field::Address::VERSION_CONTRACT;
    cbytes[1] = 9;
    let canchor = field::Address::from(cbytes);
    let state = crate::teststate::parse_state_json(&format!(
        r#"{{
  "addr": {{ "c": "{}" }},
  "const": {{ "c": "true", "k": "0x01" }}
}}"#,
        canchor.to_readable()
    ))
    .unwrap_or_else(|e| panic!("{e}"));
    let layer = super::state_const_layer(&state);
    assert_eq!(
        layer,
        vec![
            ("c".to_string(), ConstOverride::Address(canchor)),
            ("c".to_string(), ConstOverride::Bool(true)),
            ("k".to_string(), ConstOverride::Bytes(vec![0x01])),
        ]
    );
}

/// The state.json const layer feeds a VALUE-LESS contract const (PLAN §value:
/// the initial value is optional; the chain — here the state.json layer —
/// supplies it; without any layer the prepare fails with the directed
/// error).
#[test]
fn state_json_const_layer_feeds_a_valueless_const() {
    let dir = include_dir("b2-valueless");
    let src = r#"pragma fitsh 1.0.0
contract C {
    const X: u64
    function external get_x() -> u64 {
        return X
    }
}
debug sec {
    lib main = 255
    lib test = 254

    function touch() {
        var v = 1
    }
    function root_touch() {
        var r = main.touch()
        assert r["ok"]
    }
}
"#;
    write_file(&dir, "v.test.fitsh", src);
    // With the state.json const entry the prepare succeeds (the entry
    // compile resolves the const through the folded chain).
    let ok = prepare_file_in_flavor(
        &dir.join("v.test.fitsh"),
        r#"{ "const": { "X": "42" } }"#,
        false,
        false,
        false,
        vm::lang::syntax::GuardLevel::L2,
        &Default::default(),
    );
    assert!(
        ok.is_ok(),
        "state.json const layer must feed the value-less const: {:?}",
        ok.err()
    );
    // Without any override layer the entry compile fails with the
    // directed all-sources-empty error.
    let err = match prepare_file_in_flavor(
        &dir.join("v.test.fitsh"),
        "{}",
        false,
        false,
        false,
        vm::lang::syntax::GuardLevel::L2,
        &Default::default(),
    ) {
        Err(e) => e,
        Ok(_) => panic!("a value-less const without any override layer must fail"),
    };
    assert!(
        err.contains("no initial value") && err.contains("no override provides one"),
        "{err}"
    );
}

/// §deploy-and-world (PLAN): the test path NEVER falls back to the fitsh.toml
/// `[deploy]` section — an omitted `construct` is empty, the fee/gas ride
/// the test defaults, the nonce stays the per-deployer counter. Pinned
/// white-box through the prepared deploy step.
#[test]
fn test_path_ignores_fitsh_toml_deploy_section() {
    let dir = include_dir("b2-no-deploy-fallback");
    write_file(
        &dir,
        "fitsh.toml",
        r#"[deploy]
fee = "9:248"
nonce = 7
construct_argv = "0xdeadbeef"
by = "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"
"#,
    );
    write_file(
        &dir,
        "C.fitsh",
        r#"pragma fitsh 1.0.0
contract C {
    function external noop() {
    }
}
"#,
    );
    write_file(
        &dir,
        "p.test.fitsh",
        r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254

    account alice = "no-fallback-alice"
    deploy C = { by: alice }

    function touch() {
        var v = 1
    }
    function root_touch() {
        var r = main.touch()
        assert r["ok"]
    }
}
"#,
    );
    let entry = dir.join("p.test.fitsh");
    let state = crate::teststate::parse_state_json("{}").unwrap();
    // The parser consumes the SECTION BODY only — cut the text the same way
    // `parses_account_and_deploy_steps`' sibling test does.
    let full = std::fs::read_to_string(&entry).unwrap();
    let raw_body = full.split_once("debug sec {\n").map(|(_, b)| b).unwrap();
    let body = raw_body
        .strip_suffix("\n}\n")
        .unwrap_or(raw_body)
        .to_string();
    let rt = parse_section_body(
        &vm::fitshc::DebugSection {
            name: "sec".to_string(),
            body_text: body,
            header_line: 2,
            body_start_line: 3,
            body_tokens: Vec::new(),
            body_spans: Vec::new(),
            files: Vec::new(),
            file_lines: Vec::new(),
        },
        "p.test.fitsh",
        &[],
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let ctx = prepare_prelude(
        &rt,
        &state.addr,
        false,
        &entry,
        &[],
        false,
        false,
        vm::lang::syntax::GuardLevel::L2,
        Default::default(),
        Vec::new(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ctx.steps.len(), 1);
    let dep = &ctx.steps[0];
    assert!(
        dep.construct.is_empty(),
        "the [deploy] construct_argv (0xdeadbeef) must NOT fall back into the test path, got 0x{}",
        hex::encode(&dep.construct)
    );
    assert_eq!(
        dep.gas_max,
        u64::from(crate::plan::DEFAULT_GAS_MAX),
        "the gas rides the test default, not any [deploy] value"
    );
    assert_eq!(
        dep.by, "alice",
        "the deployer stays the declared account, not [deploy] by"
    );
}

// ---------------------------------------------------------------------------
// IMP-3 (retrospective item 3): debug-segment consts join the override
// chain — a value-less `const NAME[: ty]` resolves through the SAME folded
// chain as contract consts (source init < fitsh.toml [const] < state.json
// `const`/contract-addr anchors < CLI --const), a written initial value is
// the lowest-priority default, and the family law applies to chain-fed
// values exactly like to literals.
// ---------------------------------------------------------------------------

/// White-box matrix: every folded-chain source shape feeds a value-less
/// segment const. The per-source e2e feed (toml / state.json / CLI actually
/// reaching this parser) is pinned by `imp3_valueless_segment_const_e2e_…`
/// below; the fold order itself is pinned by
/// `const_override_chain_folds_low_to_high`.
#[test]
fn valueless_section_const_takes_the_folded_chain() {
    use vm::fitshc::ConstOverride;
    let mut cbytes = [0u8; field::Address::SIZE];
    cbytes[0] = field::Address::VERSION_CONTRACT;
    cbytes[1] = 7;
    let anchor = field::Address::from(cbytes);

    let chain = vec![
        // toml `[const]` shape (integer)
        ("N".to_string(), ConstOverride::Int(9)),
        // state.json `const` shapes (bool / bytes)
        ("FLAG".to_string(), ConstOverride::Bool(true)),
        ("RAW".to_string(), ConstOverride::Bytes(vec![0x0a, 0x0b])),
        // state.json contract-version anchor shape (address)
        ("K".to_string(), ConstOverride::Address(anchor)),
        // CLI `--const` shape (integer)
        ("CLI".to_string(), ConstOverride::Int(3)),
    ];
    let rt = parse_with(
        r#"
        const N: u64
        const FLAG: bool
        const RAW: bytes
        const K: address
        const CLI
    "#,
        &chain,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let vals: Vec<vm::Value> = rt.consts.iter().map(|c| c.value.clone()).collect();
    assert_eq!(
        vals,
        vec![
            vm::Value::U8(9),
            vm::Value::Bool(true),
            vm::Value::Bytes(vec![0x0a, 0x0b]),
            vm::Value::Address(anchor),
            vm::Value::U8(3),
        ]
    );
}

/// All sources empty → the SAME directed error shape as the contract const,
/// naming the const.
#[test]
fn valueless_section_const_all_sources_empty_directed_error() {
    let err = match parse_with("const MISSING: u64", &[]) {
        Err(e) => e,
        Ok(_) => panic!("a value-less const without any layer must fail"),
    };
    assert!(
        err.contains("no initial value") && err.contains("no override provides one"),
        "{err}"
    );
    assert!(err.contains("'MISSING'"), "{err}");
    // The untyped value-less form hits the same directed error.
    let err = match parse_with("const ALSO", &[]) {
        Err(e) => e,
        Ok(_) => panic!("a value-less untyped const without any layer must fail"),
    };
    assert!(err.contains("'ALSO'"), "{err}");
}

/// A written initial value still compiles (level 1) and a same-name chain
/// entry replaces it — the lowest-priority default law.
#[test]
fn written_section_const_value_is_the_lowest_priority_default() {
    use vm::fitshc::ConstOverride;
    let rt = parse_with(
        "const N = 1\nconst KEEP: u64 = 2",
        &[("N".to_string(), ConstOverride::Int(7))],
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        rt.consts[0].value,
        vm::Value::U8(7),
        "the chain entry replaces the written default"
    );
    assert_eq!(
        rt.consts[1].value,
        vm::Value::U8(2),
        "no chain entry for KEEP: the written value stands"
    );
}

/// Family mismatch on the override path: a bool value on a `: u64` const
/// answers the existing directed family error — the segment's strict family
/// law (stricter than the contract const's cast law) applies to chain-fed
/// values exactly like to literals, whether the const was value-less or
/// carried a written default that the override replaces.
#[test]
fn override_family_mismatch_is_the_directed_family_error() {
    use vm::fitshc::ConstOverride;
    for body in ["const N: u64", "const N: u64 = 1"] {
        let err = match parse_with(body, &[("N".to_string(), ConstOverride::Bool(true))]) {
            Err(e) => e,
            Ok(_) => panic!("a bool value must not fit an integer const ({body})"),
        };
        assert!(err.contains("does not fit the declared type"), "{err}");
    }
    // Well-typed chain values still pass the family table.
    let ok = parse_with("const N: u64", &[("N".to_string(), ConstOverride::Int(5))])
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ok.consts[0].value, vm::Value::U8(5));
}

/// Plan §3.3 / D5 parity in debug sections: uint narrowing checks range
/// (`const X: u8 = 300` and override `300` fail with overflow), `Address <-> Bytes`
/// shares one cluster with 21B/version validation, and overriding an untyped
/// default (`const N = 1`) with a cross-cluster value fails.
#[test]
fn section_const_same_cluster_range_and_addr_bytes_parity() {
    use vm::fitshc::ConstOverride;

    let err = match parse("const X: u8 = 300") {
        Err(e) => e,
        Ok(_) => panic!("300 overflows u8"),
    };
    assert!(err.contains("integer 300 overflows u8"), "{err}");

    let err = match parse_with("const X: u8", &[("X".to_string(), ConstOverride::Int(300))]) {
        Err(e) => e,
        Ok(_) => panic!("override 300 overflows u8"),
    };
    assert!(err.contains("integer 300 overflows u8"), "{err}");

    let err = match parse_with(
        "const N = 1",
        &[("N".to_string(), ConstOverride::Bool(true))],
    ) {
        Err(e) => e,
        Ok(_) => panic!("bool override on untyped int default must fail"),
    };
    assert!(err.contains("does not fit the declared type"), "{err}");

    // Same-cluster Address <-> Bytes works on both literal and override paths.
    let mut raw = [0u8; field::Address::SIZE];
    raw[0] = field::Address::VERSION_CONTRACT;
    raw[field::Address::SIZE - 1] = 0x55;
    let addr = field::Address::from(raw);
    let addr_hex = format!("0x{}", hex::encode(addr.as_bytes()));

    let rt = parse(&format!(
        "const B: bytes = {}\nconst A: address = {addr_hex}",
        addr.to_readable()
    ))
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        rt.consts[0].value,
        vm::Value::Bytes(addr.as_bytes().to_vec())
    );
    assert_eq!(rt.consts[1].value, vm::Value::Address(addr));

    // Invalid Bytes -> Address fails validation.
    let err = match parse("const A: address = 0x0102") {
        Err(e) => e,
        Ok(_) => panic!("2-byte bytes must not convert to address"),
    };
    assert!(!err.is_empty());
}

/// IMP-3 e2e: each real source layer feeds a value-less segment const
/// through the actual prepare path — fitsh.toml `[const]`, state.json
/// `const`, a state.json contract-version anchor (typed `: address`), CLI
/// `--const` — and all-sources-empty fails with the directed error naming
/// the const. (The winning-value ordering is pinned end-to-end through a
/// real run in `testrt::tests::imp3_segment_const_chain_priority_end_to_
/// end`.)
#[test]
fn imp3_valueless_segment_const_e2e_sources() {
    let src_with = |decl: &str| {
        format!(
            r#"pragma fitsh 1.0.0
debug sec {{
    lib main = 255
    lib test = 254

    {decl}

    function touch() {{
        var v = 1
    }}
    function root_touch() {{
        var r = main.touch()
        assert r["ok"]
    }}
}}
"#
        )
    };
    let prep = |dir: &Path, entry: &str, state: &str, cli: &super::RunOverrides| {
        prepare_file_in_flavor(
            &dir.join(entry),
            state,
            false,
            false,
            false,
            vm::lang::syntax::GuardLevel::L2,
            cli,
        )
    };

    // (a) all sources empty → the directed error, through the real path.
    {
        let dir = include_dir("imp3-empty");
        write_file(&dir, "s.test.fitsh", &src_with("const N: u64"));
        let err = match prep(&dir, "s.test.fitsh", "{}", &Default::default()) {
            Err(e) => e,
            Ok(_) => panic!("all sources empty must fail"),
        };
        assert!(
            err.contains("no initial value") && err.contains("no override provides one"),
            "{err}"
        );
        assert!(err.contains("'N'"), "{err}");
    }
    // (b) fitsh.toml [const] (level 2).
    {
        let dir = include_dir("imp3-toml");
        write_file(&dir, "fitsh.toml", "[const]\nN = \"7\"\n");
        write_file(&dir, "s.test.fitsh", &src_with("const N: u64"));
        prep(&dir, "s.test.fitsh", "{}", &Default::default())
            .unwrap_or_else(|e| panic!("toml [const] must feed the segment const: {e}"));
    }
    // (c) state.json `const` (level 3).
    {
        let dir = include_dir("imp3-state");
        write_file(&dir, "s.test.fitsh", &src_with("const N: u64"));
        prep(
            &dir,
            "s.test.fitsh",
            r#"{ "const": { "N": "7" } }"#,
            &Default::default(),
        )
        .unwrap_or_else(|e| panic!("state.json const must feed the segment const: {e}"));
    }
    // (d) state.json contract-version anchor (level 3): the CONSISTENT
    // choice — the segment const sees the same feed as the contract const,
    // so a same-name anchor supplies an `: address` const. The anchor on a
    // differently-typed const family-errors (the strict segment law).
    {
        let dir = include_dir("imp3-anchor");
        let mut cb = [0u8; field::Address::SIZE];
        cb[0] = field::Address::VERSION_CONTRACT;
        cb[1] = 5;
        let anchor = field::Address::from(cb);
        let state = format!(r#"{{ "addr": {{ "K": "{}" }} }}"#, anchor.to_readable());
        write_file(&dir, "s.test.fitsh", &src_with("const K: address"));
        prep(&dir, "s.test.fitsh", &state, &Default::default()).unwrap_or_else(|e| {
            panic!("state.json anchor must feed the `: address` segment const: {e}")
        });
        write_file(&dir, "k.test.fitsh", &src_with("const K: u64"));
        let err = match prep(&dir, "k.test.fitsh", &state, &Default::default()) {
            Err(e) => e,
            Ok(_) => panic!("an anchor address must not fit a `: u64` const"),
        };
        assert!(err.contains("does not fit the declared type"), "{err}");
    }
    // (e) CLI `--const` (level 4).
    {
        let dir = include_dir("imp3-cli");
        write_file(&dir, "s.test.fitsh", &src_with("const N: u64"));
        let cli = super::RunOverrides {
            addrs: Default::default(),
            consts: vec![("N".to_string(), vm::fitshc::ConstOverride::Int(7))],
        };
        prep(&dir, "s.test.fitsh", "{}", &cli)
            .unwrap_or_else(|e| panic!("CLI --const must feed the segment const: {e}"));
    }
}

// ---------------------------------------------------------------------------
// §8.6.5 (m2-scanfix): `struct` declarations in the closed set + `ref T`
// type tokens on segment function signatures.
// ---------------------------------------------------------------------------

use super::{SectionFieldTy, SectionStructRt};
use vm::ValueTy;

/// A struct declaration parses and registers (name + fields + line), and a
/// segment function may carry `ref T` / struct-name types on both the
/// parameter and the return side — the signature rides the WP-C scanner's
/// R6 tail grammar, the wire bases are `Compo` (ref form) and `bytes`
/// (value form, plan §8.2/D-S1).
#[test]
fn parses_struct_declarations_and_ref_typed_functions() {
    let rt = parse(
        r#"
        struct Point { x: u64, y: u64 }
        struct `Token` { owner: address, payload: bytes }
        struct Pair { left: Point, right: ref Point, tag: bytes }
        function grow(t: ref Token) -> ref Token { return t }
        function mk(p: Point) -> Point { return p }
        lib main = 255
    "#,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let want_structs: Vec<SectionStructRt> = vec![
        SectionStructRt {
            name: "Point".to_string(),
            fields: vec![
                ("x".to_string(), SectionFieldTy::Scalar(ValueTy::U64)),
                ("y".to_string(), SectionFieldTy::Scalar(ValueTy::U64)),
            ],
            line: rt.structs[0].line,
        },
        SectionStructRt {
            name: "Token".to_string(),
            fields: vec![
                (
                    "owner".to_string(),
                    SectionFieldTy::Scalar(ValueTy::Address),
                ),
                (
                    "payload".to_string(),
                    SectionFieldTy::Scalar(ValueTy::Bytes),
                ),
            ],
            line: rt.structs[1].line,
        },
        SectionStructRt {
            name: "Pair".to_string(),
            fields: vec![
                (
                    "left".to_string(),
                    SectionFieldTy::Named("Point".to_string()),
                ),
                (
                    "right".to_string(),
                    SectionFieldTy::RefNamed("Point".to_string()),
                ),
                ("tag".to_string(), SectionFieldTy::Scalar(ValueTy::Bytes)),
            ],
            line: rt.structs[2].line,
        },
    ];
    assert_eq!(
        rt.structs, want_structs,
        "structs register with their fields"
    );
    let grow = rt.functions.iter().find(|f| f.name == "grow").unwrap();
    assert_eq!(grow.params, vec![("t".to_string(), ValueTy::Compo)]);
    assert_eq!(grow.ret_ty, Some(ValueTy::Compo));
    let mk = rt.functions.iter().find(|f| f.name == "mk").unwrap();
    assert_eq!(mk.params, vec![("p".to_string(), ValueTy::Bytes)]);
    assert_eq!(mk.ret_ty, Some(ValueTy::Bytes));
}

/// The closed-set laws hold for struct declarations too: one namespace
/// (a struct re-declares, or collides with a const), no empty struct, no
/// duplicate fields, unclosed braces diagnosed, and a raw (escaped)
/// struct name binds its text.
#[test]
fn struct_declarations_follow_the_closed_set_laws() {
    // (SectionRt carries a non-Debug IR node box, so the error side is
    // extracted with a match, not `unwrap_err`.)
    let err_of = |src: &str| match parse(src) {
        Ok(_) => panic!("expected the closed-set rejection: {src}"),
        Err(e) => e,
    };
    // duplicate struct name
    let err = err_of("struct P { x: u64 }\nstruct P { y: u64 }\n");
    assert!(err.contains("duplicate name 'P'"), "{err}");
    // collision with a const
    let err = err_of("struct K { x: u64 }\nconst K = 1\n");
    assert!(err.contains("duplicate name 'K'"), "{err}");
    // collision with a lib row
    let err = err_of("struct main { x: u64 }\n");
    assert!(err.contains("reserved harness slot name"), "{err}");
    // empty struct (D-S8)
    let err = err_of("struct Empty { }\n");
    assert!(err.contains("has no fields"), "{err}");
    // duplicate field
    let err = err_of("struct P { x: u64, x: bytes }\n");
    assert!(err.contains("duplicate field 'x'"), "{err}");
    // unclosed declaration
    let err = err_of("struct P { x: u64\n");
    assert!(
        err.contains("not closed") || err.contains("expected") || err.contains("struct field"),
        "{err}"
    );
    // reserved keyword in a struct field NAME needs the escape
    let rt = parse("struct P { `type`: bytes, ok: u64 }\n").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rt.structs[0].fields[0].0, "type");
}

/// A bodyless `function` in front of a `struct` declaration is the
/// missing-`{` shape error (the sibling-declaration law grew with the
/// closed set) — the struct's `{ .. }` must not become the function body.
#[test]
fn struct_is_a_sibling_declaration_for_bodyless_functions() {
    let err = match parse("function f(a: u64)\nstruct P { x: u64 }\n") {
        Ok(_) => panic!("expected the missing-body error"),
        Err(e) => e,
    };
    assert!(
        err.contains("has no { .. } body"),
        "the function must answer the missing-body error, got: {err}"
    );
}

// ------------------------------------------------------------------
// G-13 (CHANGES: test-track warning parity with the build path): a
// varlen struct whose fixed head exceeds the 255-byte value-form
// envelope carries the C1/D2-a advisory. On the build path it rides
// ParseState::warnings; the test track used to drop it — the section's
// own struct table resolved through the no-warning wrapper, and the
// entry compile's TestsCompile warnings had no reader. Both carriers
// now surface (PreparedSection::warnings + the printed compile
// warnings). Unit face below: the section field carries the advisory;
// a legal table carries none.
// ------------------------------------------------------------------

#[test]
fn g13_varlen_head_advisory_rides_the_section_warnings() {
    let dir = include_dir("g13-big-head");
    let fields: Vec<String> = (0..33).map(|i| format!("f{i}: u64")).collect();
    let src = format!(
        "pragma fitsh 1.0.0\n debug sec {{\n    struct Big {{ {}, blob: bytes }}\n    \
         lib main = 255\n    lib test = 254\n    function t1() {{ assert 1 == 1 }}\n}}\n",
        fields.join(", ")
    );
    write_file(&dir, "big.test.fitsh", &src);
    let prepared = prepare_file_in_flavor(
        &dir.join("big.test.fitsh"),
        "{}",
        false,
        false,
        false,
        vm::lang::syntax::GuardLevel::L2,
        &Default::default(),
    )
    .expect("prepare");
    let warnings = &prepared.sections[0].warnings;
    assert_eq!(
        warnings.len(),
        1,
        "exactly the oversized-head advisory: {warnings:?}"
    );
    assert!(
        warnings[0].contains("struct 'Big'") && warnings[0].contains("fixed head"),
        "advisory must name the struct and the fixed head: {}",
        warnings[0]
    );

    // Negative face: a legal varlen table (head 8 ≤ 255) carries no warning.
    let small = "pragma fitsh 1.0.0\n debug sec {\n    struct Small { a: u64, blob: bytes }\n    \
         lib main = 255\n    lib test = 254\n    function t1() { assert 1 == 1 }\n}\n";
    write_file(&dir, "small.test.fitsh", small);
    let prepared = prepare_file_in_flavor(
        &dir.join("small.test.fitsh"),
        "{}",
        false,
        false,
        false,
        vm::lang::syntax::GuardLevel::L2,
        &Default::default(),
    )
    .expect("prepare");
    assert!(
        prepared.sections[0].warnings.is_empty(),
        "a legal table must stay warning-free: {:?}",
        prepared.sections[0].warnings
    );
}

// ---------------------------------------------------------------------------
// F8.10 × T5: the inline `test.submit` primitive's map form (the runtime
// hook's one named spelling — `hook_submit_map`). The frontend statically
// extracts the `"call"` key's string-literal value for the role
// classification; every non-static shape is a directed compile error.
// ---------------------------------------------------------------------------

const SUBMIT_MAP_SECTION: &str = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254

    function {CALLED}() {
        var v = 1
    }
    function root_submit() {
        var r = test.submit(map { "call": "add_ok_tx" })
        assert r["ok"]
    }
}
"#;

fn prepare_submit(dir: &Path, name: &str, src: &str) -> Result<usize, String> {
    write_file(dir, name, src);
    prepare_file_in_flavor(
        &dir.join(name),
        "{}",
        false,
        false,
        false,
        vm::lang::syntax::GuardLevel::L2,
        &Default::default(),
    )
    .map(|p| p.sections.len())
}

/// The T5 map form (`test.submit(map { "call": "add_ok_tx" })`) compiles and
/// classifies the named function as a maincall: with the function declared
/// the prepare succeeds; with it missing, the classification's own directed
/// error names `main.add_ok_tx` — proving the name was actually collected,
/// not merely tolerated.
#[test]
fn submit_map_form_compiles_and_collects_the_maincall_name() {
    // Positive face: the named maincall is declared — the section prepares.
    let src = SUBMIT_MAP_SECTION.replace("{CALLED}", "add_ok_tx");
    let dir = include_dir("submit-map-ok");
    prepare_submit(&dir, "ok.test.fitsh", &src)
        .unwrap_or_else(|e| panic!("map-form submit must compile: {e}"));

    // Negative face: the same section without the declaration — the
    // collected name surfaces as the missing-maincall directed error.
    let missing = src.replace("    function add_ok_tx() {\n        var v = 1\n    }\n", "");
    let dir = include_dir("submit-map-missing");
    let err = match prepare_submit(&dir, "missing.test.fitsh", &missing) {
        Err(e) => e,
        Ok(_) => panic!("an undeclared submit map name must fail the classification"),
    };
    assert!(
        err.contains("main.add_ok_tx references no declared function"),
        "{err}"
    );
}

/// A variable first argument (`test.submit(m)`) is a directed compile
/// error — F8.10's classification is compile-time, so the name must come
/// from an inline map literal, and the error says so.
#[test]
fn submit_variable_argument_is_directed_to_the_inline_map_form() {
    let dir = include_dir("submit-map-var");
    let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254

    function add_ok_tx() {
        var v = 1
    }
    function root_submit() {
        var m = map { "call": "add_ok_tx" }
        var r = test.submit(m)
        assert r["ok"]
    }
}
"#;
    let err = match prepare_submit(&dir, "var.test.fitsh", src) {
        Err(e) => e,
        Ok(_) => panic!("a variable submit argument must be a directed compile error"),
    };
    assert!(
        err.contains("statically known") && err.contains("map literal"),
        "{err}"
    );
}

/// The map form only classifies a STATIC name: a computed `"call"` value
/// (here a variable reference) is a directed compile error naming the
/// string-literal requirement. A map WITHOUT `"call"` is the envelope-only
/// track (pinned separately below), so this test covers the non-literal
/// face only.
#[test]
fn submit_map_non_literal_call_value_is_directed() {
    // `"call"` bound to a variable — not statically known.
    let dir = include_dir("submit-map-nonlit");
    let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254

    function add_ok_tx() {
        var v = 1
    }
    function root_submit() {
        var name = "add_ok_tx"
        var r = test.submit(map { "call": name })
        assert r["ok"]
    }
}
"#;
    let err = match prepare_submit(&dir, "nonlit.test.fitsh", src) {
        Err(e) => e,
        Ok(_) => panic!("a computed \"call\" value must be a directed compile error"),
    };
    assert!(
        err.contains("plain string literal") && err.contains("statically known"),
        "{err}"
    );
}

/// Retirement ruling 5: every positional `test.submit` spelling (the bare
/// string and the two-positional shape) is a directed compile error — the
/// runtime hook only accepts zero args or one map, so these spellings used
/// to compile green and fault at run time. The copy names the three legal
/// shapes (draft maincall, map form, envelope-only).
#[test]
fn submit_positional_spellings_retire_to_directed_errors() {
    let body = |arg: &str| {
        format!(
            r#"pragma fitsh 1.0.0
debug sec {{
    lib main = 255
    lib test = 254

    function add_ok_tx() {{
        var v = 1
    }}
    function root_submit() {{
        var r = test.submit({arg})
        assert r["ok"]
    }}
}}
"#
        )
    };
    for (tag, arg) in [
        ("bare-string", r#""add_ok_tx""#),
        ("two-positional", r#""add_ok_tx", []"#),
    ] {
        let dir = include_dir(&format!("submit-positional-{tag}"));
        let src = body(arg);
        let err = match prepare_submit(&dir, "positional.test.fitsh", &src) {
            Err(e) => e,
            Ok(_) => panic!("positional {tag} must be a directed compile error"),
        };
        assert!(
            err.contains("positional test.submit(\"<name>\", …) is retired"),
            "{tag}: {err}"
        );
        assert!(
            err.contains("main.<name>(..)")
                && err.contains("\"call\"")
                && err.contains("envelope-only"),
            "{tag} copy must name the three legal shapes: {err}"
        );
    }
}

/// Retirement ruling 6: a map literal WITHOUT a `"call"` key is
/// envelope-only-with-overrides at runtime — the classification passes it
/// on the same track as bare `test.submit()` (no name collected): the
/// section prepares even though the name a positional spelling would have
/// carried is nowhere declared.
#[test]
fn submit_map_without_call_is_envelope_only_and_collects_no_name() {
    let dir = include_dir("submit-map-nocall");
    let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254

    function root_submit() {
        var r = test.submit(map { "gas": 60 })
        assert r["ok"]
    }
}
"#;
    prepare_submit(&dir, "nocall.test.fitsh", src)
        .unwrap_or_else(|e| panic!("a call-less map must ride the envelope-only track: {e}"));
}

/// Envelope-only submit does not regress: `test.submit()` in a root with no
/// user-written maincall prepares unchanged (the U1 scaffold's spelling).
#[test]
fn submit_envelope_only_still_prepares() {
    let dir = include_dir("submit-map-envelope");
    let src = r#"pragma fitsh 1.0.0
debug sec {
    lib main = 255
    lib test = 254

    function root_envelope() {
        assert test.submit()["ok"]
    }
}
"#;
    prepare_submit(&dir, "envelope.test.fitsh", src)
        .unwrap_or_else(|e| panic!("envelope-only submit must still compile: {e}"));
}
