//! I1–I3 / K5–K8 acceptance gates (plan §7.2, §7.3, §7.3.1, §9.13①②).
//!
//! I1  `function inner` retires with a directed `inline` error in every form.
//! I3  `function inline` keeps its splice law (same bytes as the monolith).
//! K5  `` `name` `` is consumed at every identifier position; selectors take
//!     bare keywords AND raw identifiers with identical selector bytes.
//! K7  decompiled output of keyword-named identifiers is legal source that
//!     recompiles to the same bytes.
//! K8  unescaped upgraded keywords at non-selector identifier positions
//!     answer the backtick migration hint; illegal raw identifiers have
//!     directed lexical errors.

#![cfg(test)]

use crate::Token::*;
use crate::lang::{Tokenizer, format_ircode_to_lang, lang_to_bytecode};
use crate::rt::{KwTy, Token, calc_func_sign};

fn compile_contract(src: &str) -> crate::contract::ContractSto {
    crate::fitshc::compile(src)
        .unwrap_or_else(|e| panic!("corpus must compile: {e}\n---\n{src}"))
        .0
        .into_sto()
}

fn compile_err(src: &str) -> String {
    match crate::fitshc::compile(src) {
        Ok(_) => panic!("expected a compile error:\n{src}"),
        Err(e) => e.to_string(),
    }
}

fn code_of(sto: &crate::contract::ContractSto, name: &str) -> Vec<u8> {
    let sign = calc_func_sign(name);
    sto.userfuncs
        .iter()
        .find(|f| f.sign.0 == sign)
        .unwrap_or_else(|| panic!("missing function {name}"))
        .code_stuff
        .data
        .to_vec()
}

// ---------------------------------------------------------------------------
// I1 — the `function inner` spelling is retired with a directed error.
// ---------------------------------------------------------------------------

#[test]
fn i1_function_inner_retires_with_inline_pointer_in_every_form() {
    let forms = [
        "pragma fitsh 1.0.0\ncontract C {\n    function inner a() { }\n}\n",
        "pragma fitsh 1.0.0\ncontract C {\n    function inner external a() { }\n}\n",
        "pragma fitsh 1.0.0\ncontract C {\n    function inner ircode a() { return 1 }\n}\n",
        "pragma fitsh 1.0.0\ncontract C {\n    function inner bytecode a() { 0x00 }\n}\n",
        "pragma fitsh 1.0.0\ncontract C {\n    function inner rv64im a() = 0x00\n}\n",
        "pragma fitsh 1.0.0\ncontract C {\n    function inline inner a() { }\n}\n",
        "pragma fitsh 1.0.0\ncontract C {\n    abstract inner a() { }\n}\n",
    ];
    for src in forms {
        let err = compile_err(src);
        assert!(
            err.contains("retired") && err.contains("inline"),
            "retirement error must point at `inline`: {err}\n---\n{src}"
        );
    }
}

/// §7.2: `inner` stays a reserved keyword — the bare form fails everywhere,
/// while the §7.3.1 escape `` `inner` `` names a function/variable `inner`.
#[test]
fn i1_inner_stays_reserved_but_escapes() {
    // Bare use as a name fails with the K8 hint (which points at the escape).
    let err = compile_err(
        "pragma fitsh 1.0.0\ncontract C {\n    function go() -> u64 { var inner = 1 return inner }\n}\n",
    );
    assert!(err.contains("`inner`"), "{err}");
    // Escaped form compiles (the function NAMED inner; a body-local of the
    // same name would collide with the unit-function namespace, which is
    // ordinary redeclaration law, not a keyword matter).
    let sto = compile_contract(
        "pragma fitsh 1.0.0\ncontract C {\n    function `inner`() -> u64 {\n        var v = 1\n        return v\n    }\n}\n",
    );
    assert!(!code_of(&sto, "inner").is_empty());
}

// ---------------------------------------------------------------------------
// I3 — `function inline` keeps its splice law.
// ---------------------------------------------------------------------------

#[test]
fn i3_function_inline_splices_like_a_plain_unit_function() {
    // The splice law (WP-C): a bare-name call splices the callee body — an
    // `inline` helper and a plain unit function with the same body produce
    // byte-identical caller code, and the caller bytes equal the hand-written
    // monolith twin of that splice (`{ var p = n return p + 1 }`).
    let helper = "pragma fitsh 1.0.0\ncontract C {\n    function inline add1(x: u64) -> u64 {\n        return x + 1\n    }\n    function go(n: u64) -> u64 {\n        return add1(n)\n    }\n}\n";
    let plain = "pragma fitsh 1.0.0\ncontract C {\n    function add1(x: u64) -> u64 {\n        return x + 1\n    }\n    function go(n: u64) -> u64 {\n        return add1(n)\n    }\n}\n";
    let twin = "pragma fitsh 1.0.0\ncontract C {\n    function go(n: u64) -> u64 {\n        return { var p = n p + 1 }\n    }\n}\n";
    let a = code_of(&compile_contract(helper), "go");
    assert_eq!(
        a,
        code_of(&compile_contract(plain), "go"),
        "inline == plain unit fn splice"
    );
    assert_eq!(
        a,
        code_of(&compile_contract(twin), "go"),
        "splice == hand-written twin"
    );
}

// ---------------------------------------------------------------------------
// K5 — raw identifiers at every identifier position; selector pass-through.
// ---------------------------------------------------------------------------

#[test]
fn k5_raw_identifiers_bind_at_every_declaration_position() {
    let mut bytes = [0u8; field::Address::SIZE];
    bytes[0] = field::Address::VERSION_CONTRACT;
    bytes[1] = 0x11;
    let addr = field::Address::from(bytes).to_readable();
    let src = format!(
        "pragma fitsh 1.0.0\ncontract `release` {{\n    const `debug` = 1\n    function `ref`(`define`: u64) -> u64 {{\n        var `account` = 2\n        let `macro` = 3\n        bind `inline` = 4\n        lib `rv64im` = 1: {addr}\n        return `debug` + `define` + `account` + `macro` + `inline`\n    }}\n}}\n"
    );
    let sto = compile_contract(&src);
    assert!(
        !code_of(&sto, "ref").is_empty(),
        "escaped fn + params compile"
    );
}

/// A 30–34 character raw identifier never takes the address recognition —
/// it stays the name text.
#[test]
fn k5_raw_identifier_skips_address_recognition() {
    let name = "qo9nqvzymnbkpew2swxetmxbwrmyhbis9";
    let src = format!(
        "pragma fitsh 1.0.0\ncontract C {{\n    function `{name}`() -> u64 {{ return 1 }}\n    function go() -> u64 {{ return self.`{name}`() }}\n}}\n"
    );
    let sto = compile_contract(&src);
    assert!(
        !code_of(&sto, name).is_empty(),
        "a 33-char raw identifier is a NAME, not an Address token"
    );
}

/// §9.13①: selector positions keep the bare-keyword pass-through AND take
/// the raw identifier form — both produce the same selector bytes.
#[test]
fn k5_selector_bare_keyword_and_raw_agree() {
    let raw_caller = "pragma fitsh 1.0.0\ncontract C {\n    function `release`(n: u64) -> u64 { return n }\n    function go() -> u64 { return self.`release`(1) }\n}\n";
    let bare_caller = "pragma fitsh 1.0.0\ncontract C {\n    function `release`(n: u64) -> u64 { return n }\n    function go() -> u64 { return self.release(1) }\n}\n";
    assert_eq!(
        code_of(&compile_contract(raw_caller), "go"),
        code_of(&compile_contract(bare_caller), "go"),
        "``self.`release`(1)`` and `self.release(1)` are the same selector"
    );
}

/// The tokenizer's raw-identifier law: contents, errors, no keyword/address
/// lookup.
#[test]
fn k5_raw_identifier_tokenization_law() {
    let toks = |src: &str| Tokenizer::new(src.as_bytes()).parse().unwrap();
    // Keyword-named content is a RawIdentifier, never a Keyword token.
    assert_eq!(
        toks("`release`"),
        vec![RawIdentifier("release".to_string())]
    );
    // Non-keyword content works the same.
    assert_eq!(toks("`x_1`"), vec![RawIdentifier("x_1".to_string())]);
    // $ is not a legal raw character.
    let err = Tokenizer::new(b"`$x`")
        .parse()
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(err.contains("raw identifier format invalid"), "{err}");
    assert!(err.contains("illegal character"), "{err}");
    // Empty.
    let err = Tokenizer::new(b"``")
        .parse()
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(err.contains("raw identifier format invalid"), "{err}");
    // Digit first.
    let err = Tokenizer::new(b"`9x`")
        .parse()
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(err.contains("raw identifier format invalid"), "{err}");
    // Unclosed (EOF and newline both close the scan without a backtick).
    for src in ["`abc", "`abc\nx"] {
        let err = Tokenizer::new(src.as_bytes())
            .parse()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            err.contains("not closed") && err.contains('`'),
            "{src}: {err}"
        );
    }
}

// ---------------------------------------------------------------------------
// K7 — decompiled keyword-named output is legal source, byte-stable.
// ---------------------------------------------------------------------------

#[test]
fn k7_decompiled_keyword_names_are_escaped_and_recompile() {
    // Compile a body with a keyword-named local + parameter through the
    // source-map-backed path and decompile with the map: the names must come
    // out escaped and the text must recompile to the same bytes.
    let (ircode, smap) =
        crate::lang::lang_to_ircode_with_sourcemap("var `release` = 7\nreturn `release`")
            .expect("body compiles");
    let printed = format_ircode_to_lang(&ircode, Some(&smap)).expect("decompiles");
    assert!(
        printed.contains("`release`"),
        "the keyword-named local must render escaped: {printed}"
    );
    let recodes = lang_to_bytecode(&printed).expect("decompiled output is legal source");
    assert_eq!(
        recodes,
        lang_to_bytecode("var `release` = 7\nreturn `release`").unwrap(),
        "K7 roundtrip: decompile -> recompile is byte-stable"
    );
}

// ---------------------------------------------------------------------------
// K8 — unescaped upgraded keywords answer the backtick migration hint.
// ---------------------------------------------------------------------------

#[test]
fn k8_unescaped_keyword_names_hint_the_backtick_escape() {
    let cases = [
        // var name
        (
            "pragma fitsh 1.0.0\ncontract C {\n    function go() -> u64 { var release = 1 return release }\n}\n",
            "release",
        ),
        // function name
        (
            "pragma fitsh 1.0.0\ncontract C {\n    function release() -> u64 { return 1 }\n}\n",
            "release",
        ),
        // const name at contract level
        (
            "pragma fitsh 1.0.0\ncontract C {\n    const macro = 1\n    function go() -> u64 { return macro }\n}\n",
            "macro",
        ),
        // parameter name
        (
            "pragma fitsh 1.0.0\ncontract C {\n    function go(ref: u64) -> u64 { return ref }\n}\n",
            "ref",
        ),
        // expression position
        (
            "pragma fitsh 1.0.0\ncontract C {\n    function go() -> u64 { return debug(1) }\n}\n",
            "debug",
        ),
    ];
    for (src, kw) in cases {
        let err = compile_err(src);
        assert!(
            err.contains(&format!("`{kw}`")),
            "the K8 hint must name the backtick escape `{kw}`: {err}\n---\n{src}"
        );
    }
}

/// The K8 hint is scoped to the §7.3-upgraded words — a hard keyword at an
/// expression start keeps the generic error (the `include` pin depends on
/// it).
#[test]
fn k8_hint_scoped_to_upgraded_words() {
    let err = compile_err(
        "pragma fitsh 1.0.0\ncontract C {\n    function go() -> u64 { include \"x\" return 1 }\n}\n",
    );
    assert!(
        err.contains("unsupported token"),
        "non-upgraded keywords keep the generic expression-start error: {err}"
    );
}

/// §9.13②: `macro` dispatches as a keyword; a macro NAME may be escaped and
/// the invocation accepts raw identifier arguments.
#[test]
fn k5_macro_dispatch_and_escaped_macro_name() {
    let src = "pragma fitsh 1.0.0\ncontract C {\n    define `release`($v) {\n        var q = $v\n    }\n    function go() {\n        var n = 1\n        macro `release`(n)\n    }\n}\n";
    let sto = compile_contract(src);
    assert!(!code_of(&sto, "go").is_empty());
}

/// Keyword-text token helpers stay law-true.
#[test]
fn token_helpers_describe_raw_identifiers() {
    let t = Token::RawIdentifier("release".to_string());
    assert_eq!(t.ident_text(), Some("release"));
    assert!(!t.is_keyword());
    assert_eq!(
        crate::lang::token_desc(&t),
        "'`release`'",
        "error descriptions show the escaped spelling"
    );
    assert_eq!(
        crate::lang::token_text(&t),
        "`release`",
        "rendered declaration text re-parses"
    );
    assert_eq!(crate::lang::escape_ident_name("release"), "`release`");
    assert_eq!(crate::lang::escape_ident_name("plain"), "plain");
    assert_eq!(KwTy::build("ref"), Ok(KwTy::Ref));
}

/// Selector naming: a bare keyword selector resolves to its source spelling
/// (`Self_` was misspelled `self_` before §7.3 — the fix is pinned here).
#[test]
fn selector_keyword_uses_the_source_spelling() {
    assert_eq!(
        crate::lang::selector_name_text(&Keyword(KwTy::Self_)),
        Some("self".to_string()),
        "the Self_ spelling defect is fixed"
    );
    assert_eq!(
        crate::lang::selector_name_text(&Keyword(KwTy::View)),
        Some("view".to_string())
    );
    assert_eq!(
        crate::lang::selector_name_text(&RawIdentifier("release".to_string())),
        Some("release".to_string())
    );
    assert_eq!(
        crate::lang::selector_name_text(&Identifier("log".to_string())),
        Some("log".to_string())
    );
}
