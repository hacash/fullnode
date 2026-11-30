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
    parse_section_body(&section, Path::new("/tmp/x.test.fitsh"), "x.test.fitsh")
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

        deploy Pool = { by: alice, gas: 60, construct: 0x01 }
        deploy Pool2 = { by: bob, gas: 60 }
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
/// most once, optional commas, `{ }` = all defaults; the fused stem
/// slots as `src:`; const names ride the gas/construct slots.
#[test]
fn deploy_map_form_keys_any_order_and_defaults() {
    let rt = parse(
        r#"
        const GAS_C = 60
        deploy A = { }
        deploy B = { gas: 30 }
        deploy C = { construct: 0xfeed, by: alice, gas: GAS_C }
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
    assert_eq!(c.gas, Some(60), "const name rides the gas slot");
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

/// GP-B1 T3: duplicate and unknown map keys are directed errors naming
/// the deploy and the key.
#[test]
fn deploy_map_duplicate_and_unknown_keys_are_directed() {
    for (src, needle) in [
        (
            "deploy A = { by: alice, by: bob }",
            "duplicate map key 'by'",
        ),
        (
            "deploy A = { src: \"s\", src: \"t\" }",
            "duplicate map key 'src'",
        ),
        ("deploy A = { gas: 1, gas: 2 }", "duplicate map key 'gas'"),
        (
            "deploy A = { construct: 0x0102, construct: 0x0304 }",
            "duplicate map key 'construct'",
        ),
    ] {
        let err = match parse(src) {
            Err(e) => e,
            Ok(_) => panic!("{src:?} must be a directed error"),
        };
        assert!(err.contains(needle), "{src}: want '{needle}' in: {err}");
    }
    let err = match parse("deploy A = { to: alice }") {
        Err(e) => e,
        Ok(_) => panic!("unknown key must be a directed error"),
    };
    assert!(err.contains("unknown map key 'to'"), "{err}");
    assert!(err.contains("src / by / gas / construct"), "{err}");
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
    assert!(err.contains("r[0] == false"), "{err}");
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
        "balance bob hac = 5:248",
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
            err.contains("account / define / include / deploy / const / function"),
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
deploy C = { by: alice, gas: 60 }
deploy C2 = { src: "C", by: alice, gas: 60 }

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
            &entry,
            "p.test.fitsh",
        )
        .unwrap(),
        &state.names,
        false,
        &entry,
        &[],
        false,
        false,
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
// IA-TESTFR-06: section-level `include` is a once-per-file text
// merge. A DIAMOND (A→B, A→C, B→D, C→D) is NOT a cycle: D merges
// once and its repeat include is a no-op. Only a file on the
// CURRENT expansion stack is a true cycle and errors.
// ------------------------------------------------------------------

fn include_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fitshc-inc-tests-{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn parse_in_dir(dir: &Path, origin: &str, body: &str) -> Result<SectionRt, String> {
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
    parse_section_body(&section, &dir.join(origin), origin)
}

/// The diamond A→B, A→C, B→D, C→D expands: D's declarations appear ONCE
/// (merged through b), the repeat include inside c is a no-op. (GP-B1
/// T2: the fragments used to carry `advance` steps — retired — a const
/// binding now plays the merge marker.)
#[test]
fn section_include_diamond_expands_and_merges_once() {
    let dir = include_dir("diamond");
    std::fs::write(dir.join("d.frag"), "const FROM_D = 1\n").unwrap();
    std::fs::write(dir.join("b.frag"), "include \"d.frag\"\nconst FROM_B = 1\n").unwrap();
    std::fs::write(dir.join("c.frag"), "include \"d.frag\"\nconst FROM_C = 1\n").unwrap();
    let rt = parse_in_dir(
        &dir,
        "a.test.fitsh",
        "include \"b.frag\"\ninclude \"c.frag\"\n",
    )
    .unwrap_or_else(|e| panic!("a diamond include is not a cycle: {e}"));
    let names: Vec<&str> = rt.consts.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        ["FROM_D", "FROM_B", "FROM_C"],
        "D merges once (via b), then b's own const, then c's — c's repeat \
         include of D is a no-op"
    );
}

/// The same file twice in one section: the second include is a no-op
/// (once-per-file text merge), not an error.
#[test]
fn section_include_repeat_is_a_noop_not_an_error() {
    let dir = include_dir("repeat");
    std::fs::write(dir.join("b.frag"), "const FROM_B = 1\nconst FROM_B2 = 2\n").unwrap();
    let rt = parse_in_dir(
        &dir,
        "a.test.fitsh",
        "include \"b.frag\"\ninclude \"b.frag\"\n",
    )
    .unwrap_or_else(|e| panic!("a repeated include is not a cycle: {e}"));
    let names: Vec<&str> = rt.consts.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        ["FROM_B", "FROM_B2"],
        "the fragment merges exactly once"
    );
}

/// A true cycle that never touches the entry file (B→C→B) still
/// reports "cycle".
#[test]
fn section_include_true_cycle_off_entry_still_reports_cycle() {
    let dir = include_dir("cycle-bcb");
    std::fs::write(dir.join("b.frag"), "include \"c.frag\"\n").unwrap();
    std::fs::write(dir.join("c.frag"), "include \"b.frag\"\n").unwrap();
    let err = match parse_in_dir(&dir, "a.test.fitsh", "include \"b.frag\"\n") {
        Err(e) => e,
        Ok(_) => panic!("B→C→B is a true on-stack cycle and must error"),
    };
    assert!(err.contains("cycle"), "{err}");
}

/// A→B→A: the entry file is on the expansion stack from the start, so
/// a fragment including its own entry reports "cycle" — cleanly, at
/// the include line (the old path first spliced the whole entry text
/// into the body and died on an unrelated parse error).
#[test]
fn section_include_cycle_through_the_entry_reports_cycle() {
    let dir = include_dir("cycle-entry");
    std::fs::write(dir.join("a.test.fitsh"), "debug s {\n}\n").unwrap();
    std::fs::write(dir.join("b.frag"), "include \"a.test.fitsh\"\n").unwrap();
    let err = match parse_in_dir(&dir, "a.test.fitsh", "include \"b.frag\"\n") {
        Err(e) => e,
        Ok(_) => panic!("A→B→A is a true on-stack cycle and must error"),
    };
    assert!(err.contains("cycle"), "{err}");
}

// ------------------------------------------------------------------
// IA-TESTFR-06 (file level, documented as-is): a FILE-level include
// is a text splice by `include::load_source` into ONE compilation —
// included files' debug sections ride the entry compile (observed:
// sections=[D, B, M], includes=[] for entry→fb→fd), so a diamond
// across files is rejected by the vm's single-compilation
// duplicate-section law with the ACCURATE message (never "cycle"),
// and a true cycle is caught by load_source's own expansion stack.
// ------------------------------------------------------------------

fn write_file(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(name), text).unwrap();
}

/// Entry→fb→fd, entry→fc→fd: the vm rejects the doubled section D by
/// NAME at the second splice point — accurate wording, no "cycle"
/// false positive (the wording bug this audit item is about lives in
/// the SECTION-level include only).
#[test]
fn file_include_diamond_reports_duplicate_section_not_cycle() {
    let dir = include_dir("file-diamond");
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
    let err = match prepare_file_in_flavor(&dir.join("m.test.fitsh"), "{}", false, false, false) {
        Err(e) => e,
        Ok(_) => panic!("a file-level diamond double-splices D and must error"),
    };
    assert!(
        err.contains("duplicate debug section 'D'"),
        "names the doubled section: {err}"
    );
    assert!(
        !err.contains("cycle"),
        "a diamond is never reported as a cycle: {err}"
    );
}

/// A true file-level cycle (entry→cy→entry) reports "cycle" (the
/// load_source expansion stack).
#[test]
fn file_include_cycle_still_errors() {
    let dir = include_dir("file-cycle");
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
    let err = match prepare_file_in_flavor(&dir.join("c.test.fitsh"), "{}", false, false, false) {
        Err(e) => e,
        Ok(_) => panic!("entry→cy→entry is a true cycle and must error"),
    };
    assert!(err.contains("cycle"), "{err}");
}
