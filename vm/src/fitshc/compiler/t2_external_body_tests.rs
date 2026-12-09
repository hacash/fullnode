//! T2: function/abstract bodies in external `.fi` texts — splice semantics,
//! signature comparison and error positions.
use super::*;
use crate::fitshc::ExternalBody;

fn bodies(pairs: &[(&str, &str)]) -> Vec<ExternalBody> {
    pairs
        .iter()
        .map(|(name, text)| ExternalBody {
            name: (*name).to_string(),
            file: format!("{name}.fi"),
            text: text.to_string(),
        })
        .collect()
}

fn compile_split(entry: &str, ext: &[ExternalBody]) -> Ret<FitshCompileOutput> {
    compile_with_rv64im_and_warnings_at(Some("c.fitsh"), entry, &[], ext, &[]).map(|(o, _)| o)
}

fn sto_of(output: &FitshCompileOutput) -> crate::contract::ContractSto {
    output.0.clone().into_sto()
}

/// The core T2 guarantee: a split body splices into exactly the bytes the
/// inline contract produces (single-file builds stay byte-identical).
#[test]
fn split_function_is_byte_identical_to_inline() {
    let inline = r#"
pragma fitsh 1.0.0
contract Split {
    function external ping(a: u64) -> u64 {
        var t = a + a
        return t + 1
    }
}
"#;
    let split = r#"
pragma fitsh 1.0.0
contract Split {
    function external ping(a: u64) -> u64
}
"#;
    let body = "function external ping(a: u64) -> u64 {\n    var t = a + a\n    return t + 1\n}\n";
    let inline_out = crate::fitshc::compile(inline).unwrap();
    let split_out = compile_split(split, &bodies(&[("ping", body)])).unwrap();
    assert_eq!(sto_of(&inline_out), sto_of(&split_out));
}

#[test]
fn split_abstract_is_byte_identical_to_inline() {
    let inline = r#"
pragma fitsh 1.0.0
contract Split {
    abstract PermitHACD(to: address, count: u32, names: bytes) {
        require 1001, count > 0
    }
}
"#;
    let split = r#"
pragma fitsh 1.0.0
contract Split {
    abstract PermitHACD(to: address, count: u32, names: bytes)
}
"#;
    let body = "abstract PermitHACD(to: address, count: u32, names: bytes) {\n    require 1001, count > 0\n}\n";
    let inline_out = crate::fitshc::compile(inline).unwrap();
    let split_out = compile_split(split, &bodies(&[("PermitHACD", body)])).unwrap();
    assert_eq!(sto_of(&inline_out), sto_of(&split_out));
}

/// An inline body in the entry wins; the external text is never consulted
/// (even when one is supplied).
#[test]
fn inline_body_wins_over_external_text() {
    let entry = r#"
pragma fitsh 1.0.0
contract Split {
    function external ping(a: u64) -> u64 { return a + 1 }
}
"#;
    let evil = "function external ping(a: u64) -> u64 { return 999 }\n";
    let inline_out = crate::fitshc::compile(entry).unwrap();
    let out = compile_split(entry, &bodies(&[("ping", evil)])).unwrap();
    assert_eq!(sto_of(&inline_out), sto_of(&out));
}

/// Signature mismatch reports the position on both sides
/// (entry `file:line:col` and body file `file:line:col`).
#[test]
fn signature_mismatch_reports_both_positions() {
    let entry =
        "pragma fitsh 1.0.0\ncontract Split {\n    function external ping(a: u64) -> u64\n}\n";
    let body = "function external ping(a: u32) -> u64 { return a }\n";
    let err = match compile_split(entry, &bodies(&[("ping", body)])) {
        Ok(_) => panic!("expected signature mismatch"),
        Err(e) => e.to_string(),
    };
    // entry line 3: `function external ping(a: u64)` — `u64` at col 33
    assert!(err.contains("c.fitsh:3:"), "{err}");
    // body file line 1 — `u32` at col 33
    assert!(err.contains("ping.fi:1:"), "{err}");
    assert!(err.contains("'u64'"), "{err}");
    assert!(err.contains("'u32'"), "{err}");
}

/// Modifier mismatch (external dropped in the body file) is a mismatch.
#[test]
fn modifier_mismatch_is_reported_on_both_sides() {
    let entry =
        "pragma fitsh 1.0.0\ncontract Split {\n    function external ping(a: u64) -> u64\n}\n";
    let body = "function ping(a: u64) -> u64 { return a }\n";
    let err = match compile_split(entry, &bodies(&[("ping", body)])) {
        Ok(_) => panic!("expected signature mismatch"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("c.fitsh:3:14"), "{err}");
    assert!(err.contains("ping.fi:1:10"), "{err}");
}

/// Length mismatch (extra parameter) reports both ends.
#[test]
fn parameter_count_mismatch_is_reported() {
    let entry =
        "pragma fitsh 1.0.0\ncontract Split {\n    function external ping(a: u64) -> u64\n}\n";
    let body = "function external ping(a: u64, b: u64) -> u64 { return a + b }\n";
    let err = match compile_split(entry, &bodies(&[("ping", body)])) {
        Ok(_) => panic!("expected signature mismatch"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("signature differs"), "{err}");
    assert!(err.contains("ping.fi:1:"), "{err}");
    assert!(err.contains("c.fitsh:3:"), "{err}");
}

/// Errors inside a body use the body file's own line numbers.
#[test]
fn body_errors_carry_body_file_line_numbers() {
    let entry = "pragma fitsh 1.0.0\ncontract Split {\n    function ping(a: u64) -> u64\n}\n";
    // line 1: signature; line 2: statement; line 3: unknown symbol
    let body = "function ping(a: u64) -> u64 {\n    var t = 1\n    return missing_var\n}\n";
    let err = match compile_split(entry, &bodies(&[("ping", body)])) {
        Ok(_) => panic!("expected body error"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("ping.fi:3:"), "{err}");
    assert!(!err.contains("c.fitsh:4"), "{err}");
}

#[test]
fn missing_external_body_is_an_error() {
    let entry = "pragma fitsh 1.0.0\ncontract Split {\n    function ping(a: u64) -> u64\n}\n";
    let err = match compile_split(entry, &[]) {
        Ok(_) => panic!("expected missing-body error"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("function 'ping'"), "{err}");
    assert!(err.contains("without a body"), "{err}");
}

#[test]
fn body_file_must_hold_exactly_one_definition() {
    let entry = "pragma fitsh 1.0.0\ncontract Split {\n    function ping(a: u64) -> u64\n}\n";
    let body =
        "function ping(a: u64) -> u64 { return a }\nfunction pong(a: u64) -> u64 { return a }\n";
    let err = match compile_split(entry, &bodies(&[("ping", body)])) {
        Ok(_) => panic!("expected exactly-one error"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("exactly one"), "{err}");
    assert!(err.contains("ping.fi:2:"), "{err}");
}

#[test]
fn body_file_without_brace_is_rejected() {
    let entry = "pragma fitsh 1.0.0\ncontract Split {\n    function ping(a: u64) -> u64\n}\n";
    let err = match compile_split(entry, &bodies(&[("ping", "function ping(a: u64) -> u64")])) {
        Ok(_) => panic!("expected no-brace error"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("contains no '{'"), "{err}");
}

/// `function rv64im` declarations never take a body file: the bodyless
/// rv64im form still demands `external_rv64im` bytes.
#[test]
fn rv64im_declarations_do_not_take_body_files() {
    let entry =
        "pragma fitsh 1.0.0\ncontract Split {\n    function rv64im k(data: bytes) -> bytes\n}\n";
    let ext = bodies(&[(
        "k",
        "function rv64im k(data: bytes) -> bytes { return data }",
    )]);
    let err = match compile_split(entry, &ext) {
        Ok(_) => panic!("expected rv64im rejection"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("rv64im function 'k'"), "{err}");
}

/// const / define from the entry are visible in the body file. Consts
/// keep declare-then-use (they ride the sequential parse); macros are
/// collected block-wide BEFORE any body compiles (plan §preprocess), so a
/// `define` anywhere in the block — before or after the bodyless
/// declaration, in an included fragment — reaches the body file.
#[test]
fn consts_and_macros_flow_into_body_files() {
    let entry = r#"
pragma fitsh 1.0.0
contract Split {
    const BASE = 10
    define double($x, $out) {
        var t = $x + $x
        var $out = t
    }
    function external ping(a: u64) -> u64
}
"#;
    let body = "function external ping(a: u64) -> u64 {\n    macro double(a, out)\n    return out + BASE\n}\n";
    let out = compile_split(entry, &bodies(&[("ping", body)])).unwrap();
    let sto = sto_of(&out);
    let f = sto
        .userfuncs
        .iter()
        .find(|f| f.sign.0 == crate::rt::calc_func_sign("ping"))
        .expect("ping");
    assert!(!f.code_stuff.data.is_empty());
}

/// A missing-`{` typo keeps the pre-T2 diagnostic instead of being read
/// as a bodyless declaration.
#[test]
fn missing_brace_typo_keeps_expected_diagnostic() {
    let src = "pragma fitsh 1.0.0\ncontract D {\n    function f() return 1 }\n}\n";
    let err = match crate::fitshc::compile(src) {
        Ok(_) => panic!("expected missing-brace error"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("expected '{' but got 'return'"), "{err}");
}

/// Plan §preprocess: macros are collected per block AFTER include completes
/// and BEFORE any function body compiles — a `define` declared AFTER the
/// bodyless declaration (the old sequential law hid it) expands in the
/// body file exactly like one declared before.
#[test]
fn macro_declared_after_use_is_visible_in_body_file() {
    let entry = r#"
pragma fitsh 1.0.0
contract Split {
    function external ping(a: u64) -> u64
    define double($x, $out) {
        var t = $x + $x
        var $out = t
    }
}
"#;
    let body =
        "function external ping(a: u64) -> u64 {\n    macro double(a, out)\n    return out\n}\n";
    let out = compile_split(entry, &bodies(&[("ping", body)])).unwrap();
    let sto = sto_of(&out);
    assert!(
        sto.userfuncs
            .iter()
            .any(|f| f.sign.0 == crate::rt::calc_func_sign("ping")),
        "the body file compiled against the block-wide macro table"
    );
}

/// Plan §preprocess (.fi law): a body file may hold a PAIRED double-half
/// function (`function debug` / `function release`); after flavor
/// trimming exactly one function remains and its word-for-word signature
/// matches the declaration — each artifact keeps its own half.
#[test]
fn paired_flavor_halves_in_body_file_split_per_flavor() {
    use field::Encode as _;
    let entry = r#"
pragma fitsh 1.0.0
contract Split {
    function external probe(n: u64) -> u64
}
"#;
    let body = r#"function external debug probe(n: u64) -> u64 {
    log('d', n)
    return n + 1
}
function external release probe(n: u64) -> u64 {
    return n + 2
}
"#;
    let ext = bodies(&[("probe", body)]);
    let fc = compile_with_rv64im_flavor_at(
        Some("c.fitsh"),
        entry,
        &[],
        &ext,
        &[] as &[ExternalHeader],
        false,
        &[],
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let sign = crate::rt::calc_func_sign("probe");
    let code_of = |sto: &crate::contract::ContractSto| {
        sto.userfuncs
            .iter()
            .find(|f| f.sign.0 == sign)
            .map(|f| f.code_stuff.data.clone())
            .expect("probe in both artifacts")
    };
    let d_sto = fc.debug.0.into_sto();
    let r_sto = fc.release.0.into_sto();
    let d = code_of(&d_sto);
    let r = code_of(&r_sto);
    assert_ne!(d, r, "each flavor keeps its own half");
    // The debug half really carries the debug log (differs from the
    // release half's `n + 2`), not just a layout difference.
    assert_ne!(d_sto.encode(), r_sto.encode());
}

/// Plan §preprocess (.fi law): after flavor trimming exactly ONE function
/// must remain — a body file carrying only the OTHER flavor's half
/// leaves nothing and is rejected.
#[test]
fn body_file_with_only_the_wrong_flavor_half_is_rejected() {
    let entry = r#"
pragma fitsh 1.0.0
contract Split {
    function external probe(n: u64) -> u64
}
"#;
    let body = r#"function external release probe(n: u64) -> u64 {
    return n + 2
}
"#;
    let ext = bodies(&[("probe", body)]);
    let err = match compile_with_rv64im_flavor_at(
        Some("c.fitsh"),
        entry,
        &[],
        &ext,
        &[] as &[ExternalHeader],
        true, // debug flavor: the release-only half trims away whole
        &[],
    ) {
        Ok(_) => panic!("a release-only half must not fill a debug compile"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("contains no '{'"), "{err}");
}

/// A const declared *after* the bodyless declaration is not visible in
/// its body file — declare-then-use, same as inline bodies.
#[test]
fn const_declared_after_use_is_not_visible() {
    let entry = "pragma fitsh 1.0.0\ncontract Split {\n    function ping(a: u64) -> u64\n    const BASE = 10\n}\n";
    let body = "function ping(a: u64) -> u64 { return BASE }\n";
    let err = match compile_split(entry, &bodies(&[("ping", body)])) {
        Ok(_) => panic!("expected unknown-symbol error"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("BASE"), "{err}");
}
