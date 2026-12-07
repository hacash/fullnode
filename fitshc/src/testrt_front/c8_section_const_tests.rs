//! C8 (FITSH-SYNTAX-REVISION plan v1.5, task 4): section consts ride the
//! SAME definition-style constant expression the contract const runs
//! (`vm::lang::parse_const_expr`) — integer ops over the shared C3 folder,
//! type suffixes, earlier const names, and the `++` bytes chain. The
//! segment's own laws stay: natural-width node faces
//! (`validate_section_const_ty`), the value-less override chain, and the
//! written-default < override priority.

use super::SectionRt;
use super::parse::parse_section_body;
use vm::fitshc::ConstOverride;

fn parse_with(body: &str, over: &[(String, ConstOverride)]) -> Result<SectionRt, String> {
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

fn const_value(rt: &SectionRt, name: &str) -> vm::Value {
    rt.consts
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("const {name}"))
        .value
        .clone()
}

#[test]
fn c8_section_const_integer_expression_folds() {
    let rt = parse_with("const B = 2 + 3 * 4", &[]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(const_value(&rt, "B"), vm::Value::U8(14));
}

#[test]
fn c8_section_const_cross_reference_and_precedence() {
    let rt = parse_with("const A = 6\nconst B = A * 7", &[]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(const_value(&rt, "B"), vm::Value::U8(42));
    // Parens + right-assoc POW: `(2 + 3) ** 2` = 25, `2 ** 3 ** 2` = 512.
    let rt = parse_with("const C = (2 + 3) ** 2\nconst D = 2 ** 3 ** 2", &[])
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(const_value(&rt, "C"), vm::Value::U8(25));
    assert_eq!(const_value(&rt, "D"), vm::Value::U16(512));
}

#[test]
fn c8_section_const_suffix_and_width_law() {
    // The suffix face joins the section const surface (same definition
    // grammar as the contract const).
    let rt = parse_with("const N = 5u8", &[]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(const_value(&rt, "N"), vm::Value::U8(5));
    // The declared-width range check rides the written default BEFORE an
    // override replaces it (same law as contract consts).
    let err = match parse_with("const C: u8 = 255 + 1", &[]) {
        Err(e) => e,
        Ok(_) => panic!("the ill-typed section const must fail"),
    };
    assert!(err.contains("overflows u8"), "{err}");
}

#[test]
fn c8_section_const_bytes_chain_and_int_refs() {
    // The `++` chain keeps its face (bytes literals + earlier const names),
    // and an integer const name may now feed an arithmetic default.
    let rt = parse_with(
        "const T = \"xy\"\nconst S = \"ab\" ++ T ++ \"cd\"\nconst N = 10 / 2",
        &[],
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(const_value(&rt, "S"), vm::Value::Bytes(b"abxycd".to_vec()));
    assert_eq!(const_value(&rt, "N"), vm::Value::U8(5));
    // A uint under `++` refuses (the chain's directed error).
    let err = match parse_with("const N = 5\nconst S = \"ab\" ++ N", &[]) {
        Err(e) => e,
        Ok(_) => panic!("the ill-typed section const must fail"),
    };
    assert!(err.contains("'++'"), "{err}");
    // An unknown reference refuses.
    let err = match parse_with("const B = MISSING + 1", &[]) {
        Err(e) => e,
        Ok(_) => panic!("the ill-typed section const must fail"),
    };
    assert!(err.contains("unknown const 'MISSING'"), "{err}");
    // The definition-site shared-folder errors land here too.
    let err = match parse_with("const B = 1 / 0", &[]) {
        Err(e) => e,
        Ok(_) => panic!("a constant zero divisor must fail"),
    };
    assert!(err.contains("divides by zero"), "{err}");
}

#[test]
fn c8_section_const_override_still_replaces_an_expression_default() {
    // `A * 7` = 42 (natural U8 face) — the CLI/toml layer replaces it; the
    // same-cluster family check keeps rejecting a cross-cluster override.
    let rt = parse_with(
        "const A = 6\nconst B = A * 7",
        &[("B".to_string(), ConstOverride::Int(9))],
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(const_value(&rt, "B"), vm::Value::U8(9));
    // The untyped value-less const keeps riding the chain without a type
    // annotation (the segment's own law — the C8 no-default-requires-type
    // rule is the contract const's).
    let rt = parse_with("const CLI", &[("CLI".to_string(), ConstOverride::Int(3))])
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(const_value(&rt, "CLI"), vm::Value::U8(3));
}

#[test]
fn c8_section_const_expression_is_self_delimiting() {
    // The expression stops at the next declaration — the sibling tokens are
    // untouched.
    let rt = parse_with("const B = 2 + 3\nconst C = 4", &[]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(const_value(&rt, "B"), vm::Value::U8(5));
    assert_eq!(const_value(&rt, "C"), vm::Value::U8(4));
}
