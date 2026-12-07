//! C8 (FITSH-SYNTAX-REVISION plan v1.5): named-constant references do not
//! fold at use sites. The rule set: constant DEFINITION sites always
//! evaluate at compile time (plan C8 task 3 — the shared folder, the `++`
//! chain, cross-constant references, the declared-width range check, and
//! "no default requires a type"); function bodies keep folding between bare
//! literals only (C3), while a constant reference rides the read-only
//! variable face (`IRNodeConstRef`) — byte-transparent, never a fold
//! participant, with the comparison width-alignment casts preserved
//! (plan C8 task 1) and the provable-failure warning (plan C8 task 2).

use crate::rt::Bytecode;

fn compile_ok(src: &str) {
    match crate::fitshc::compile(src) {
        Ok(_) => {}
        Err(e) => panic!("expected compile success for:\n{src}\nerror: {e}"),
    }
}

fn compile_err(src: &str) -> String {
    match crate::fitshc::compile(src) {
        Ok(_) => panic!("expected compile failure, but succeeded for:\n{src}"),
        Err(e) => e.to_string(),
    }
}

fn compile_warn(src: &str) -> Vec<String> {
    match crate::fitshc::compile_with_warnings(src) {
        Ok((_, warnings)) => warnings,
        Err(e) => panic!("expected compile success for:\n{src}\nerror: {e}"),
    }
}

fn function_code(src: &str, name: &str) -> Vec<u8> {
    let (contract, ..) = crate::fitshc::compile(src).unwrap();
    let sto = contract.into_sto();
    sto.userfuncs
        .iter()
        .find(|f| f.sign.0 == crate::rt::calc_func_sign(name))
        .unwrap_or_else(|| panic!("compiled function {name}"))
        .code_stuff
        .data
        .to_vec()
}

fn count_window(code: &[u8], window: &[u8]) -> usize {
    code.windows(window.len())
        .filter(|w| **w == *window)
        .count()
}

fn wrap(body: &str) -> String {
    wrap_ty(body, "u64")
}

fn wrap_ty(body: &str, ret: &str) -> String {
    format!(
        r#"
pragma fitsh 1.0.0
contract A {{
    const N = 100
    function external f() -> {ret} {{ {body} }}
}}
"#
    )
}

// ---------------------------------------------------------------------------
// Task 1 — the entry Keep law. A constant reference folds nothing: `X + 1`
// keeps the reference's push chain AND the literal, with the ADD emitted.
// ---------------------------------------------------------------------------

#[test]
fn c8_const_reference_plus_literal_does_not_fold() {
    // `return N + 1` — unfolded face: the const's chain (PU8 100), the P1
    // literal, then the ADD. The bare-literal twin `return 100 + 1` folds
    // to a single PU8 101 (C3) — the two must differ now.
    let const_face = function_code(&wrap("return N + 1"), "f");
    let literal_twin = function_code(&wrap("return 100 + 1"), "f");
    assert_ne!(
        const_face, literal_twin,
        "a const reference must not participate in the literal fold"
    );
    // The unfolded shape: push 100 (PU8), push 1 (P1), ADD — in order.
    assert_eq!(count_window(&const_face, &[Bytecode::PU8 as u8, 100]), 1);
    assert_eq!(count_window(&const_face, &[Bytecode::ADD as u8]), 1);
}

#[test]
fn c8_two_const_references_do_not_fold() {
    // `N + N` — two independent references (two chains), one ADD. The
    // reference count (2) is what C9's region table reconciles against.
    let face = function_code(&wrap("return N + N"), "f");
    assert_eq!(count_window(&face, &[Bytecode::PU8 as u8, 100]), 2);
    assert_eq!(count_window(&face, &[Bytecode::ADD as u8]), 1);
}

#[test]
fn c8_bare_reference_is_byte_identical_to_the_inlined_literal() {
    // A plain reference emits exactly the const's chain — byte-identical to
    // the pre-C8 inline face and to the bare literal twin.
    let reference = function_code(&wrap("return N"), "f");
    let literal = function_code(&wrap("return 100"), "f");
    assert_eq!(reference, literal, "the marker is byte-transparent");
}

#[test]
fn c8_const_reference_shift_does_not_fold() {
    // `N << 2` — the shift stays a runtime op (the pre-C3 face for
    // non-pairs), not the C3 folded shift.
    let face = function_code(&wrap("return N << 2"), "f");
    assert_eq!(count_window(&face, &[Bytecode::BSHL as u8]), 1);
    let folded_twin = function_code(&wrap("return 100 << 2"), "f");
    assert_ne!(face, folded_twin, "const shift must not fold");
}

// ---------------------------------------------------------------------------
// Task 1 — the comparison carve-out. `X < literal` keeps the
// width-alignment casts the bare-literal face has (kept as-is).
// ---------------------------------------------------------------------------

#[test]
fn c8_const_comparison_keeps_the_width_alignment_cast_face() {
    // `var b = N < 300`: the const chain (PU8 100) vs the PU16 300 literal —
    // the alignment casts the literal pair gets must appear here too, and
    // the byte shape must equal the bare-literal twin's (`100 < 300`).
    let reference = function_code(&wrap_ty("var b = N < 300 return b", "bool"), "f");
    let literal_twin = function_code(&wrap_ty("var b = 100 < 300 return b", "bool"), "f");
    assert_eq!(
        reference, literal_twin,
        "a const reference comparison rides the same width-aligned face as the literal pair"
    );
    // And the runtime compare survives (not folded to a constant bool).
    assert_eq!(count_window(&reference, &[Bytecode::LT as u8]), 1);
}

// ---------------------------------------------------------------------------
// Task 2 — the provable-failure diagnostic: compile-time decidable runtime
// faults on constant pairs are WARNINGS, never errors.
// ---------------------------------------------------------------------------

#[test]
fn c8_u64_max_plus_one_warns_but_compiles() {
    let src = r#"
pragma fitsh 1.0.0
contract A {
    const M: u64 = 18446744073709551615
    const ONE = 1
    function external f() -> u64 { return M + ONE }
}
"#;
    compile_ok(src);
    let warnings = compile_warn(src);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("provably fails at runtime") && w.contains("18446744073709551615")),
        "u64max + 1 must warn: {warnings:?}"
    );
}

#[test]
fn c8_const_div_zero_warns_but_compiles() {
    let src = r#"
pragma fitsh 1.0.0
contract A {
    const D = 0
    function external f() -> u64 { var x = 10 / D return x }
}
"#;
    compile_ok(src);
    let warnings = compile_warn(src);
    assert!(
        warnings.iter().any(|w| w.contains("division by zero")),
        "a constant zero divisor at a use site must warn: {warnings:?}"
    );
}

#[test]
fn c8_const_op_success_produces_no_warning() {
    // A fitting pair folds nothing but must stay silent.
    let src = r#"
pragma fitsh 1.0.0
contract A {
    const A1 = 6
    const B1 = 7
    function external f() -> u64 { return A1 + B1 }
}
"#;
    let warnings = compile_warn(src);
    assert!(
        !warnings
            .iter()
            .any(|w| w.contains("provably fails at runtime")),
        "a fitting constant pair must not warn: {warnings:?}"
    );
}

// ---------------------------------------------------------------------------
// Co-existence — G4 (C2) still runs before the Keep branch: cross-cluster
// pairs with a constant operand stay compile errors.
// ---------------------------------------------------------------------------

#[test]
fn c8_g4_cross_cluster_with_const_operand_still_errors() {
    let err = compile_err(&wrap("return N + true"));
    assert!(
        err.contains("crosses scalar clusters"),
        "G4 must fire on a const operand: {err}"
    );
    let err = compile_err(&wrap("return N == \"xx\""));
    assert!(
        err.contains("crosses scalar clusters"),
        "G4 must fire on const-vs-bytes comparison: {err}"
    );
}

// ---------------------------------------------------------------------------
// Task 3 — the definition-site constant expression. Everything folds NOW
// with the shared C3 math; the const's stored node is its single folded
// face, so a body reference emits exactly the folded literal.
// ---------------------------------------------------------------------------

#[test]
fn c8_const_expression_folds_at_the_definition_site() {
    // `const B = 2 + 3 * 4` == `const B = 14` — a body reference emits the
    // folded face, byte-identical to the plain-literal twin.
    let expr_face = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    const B = 2 + 3 * 4
    function external f() -> u64 { return B }
}
"#,
        "f",
    );
    let twin = function_code(&wrap("return 14"), "f");
    assert_eq!(
        expr_face, twin,
        "the definition site folds with the shared folder"
    );
}

#[test]
fn c8_const_expression_cross_constant_reference_folds() {
    // `const B = N + 1` — N's compile-time value (100) substitutes in and
    // the pair folds to 101 (C3 untyped widen: PU8 floor, natural U8).
    let face = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    const N = 100
    const B = N + 1
    function external f() -> u64 { return B }
}
"#,
        "f",
    );
    let twin = function_code(&wrap("return 101"), "f");
    assert_eq!(
        face, twin,
        "a definition-site const reference takes the const's compile-time value and folds"
    );
}

#[test]
fn c8_const_expression_precedence_and_parens() {
    // `(2 + 3) * 4` = 20 (parens), `2 ** 3 ** 2` = 512 (POW right-assoc).
    let paren = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    const B = (2 + 3) * 4
    function external f() -> u64 { return B }
}
"#,
        "f",
    );
    assert_eq!(paren, function_code(&wrap("return 20"), "f"));
    let pow = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    const B = 2 ** 3 ** 2
    function external f() -> u64 { return B }
}
"#,
        "f",
    );
    assert_eq!(pow, function_code(&wrap("return 512"), "f"));
}

#[test]
fn c8_const_expression_width_law_matches_the_body_folder() {
    // Typed face: `const B: u16 = 255 + 1` — the untyped pair folds to the
    // widen face (PU16 256), then the annotation checks the fit (fits u16
    // exactly, no cast node). `const C: u8 = 255 + 1` refuses.
    let ok = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    const B: u16 = 255 + 1
    function external f() -> u64 { return B }
}
"#,
        "f",
    );
    assert_eq!(ok, function_code(&wrap("return 256"), "f"));
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    const C: u8 = 255 + 1
    function external f() -> u64 { return C }
}
"#,
    );
    assert!(
        err.contains("overflows u8"),
        "the declared-width range check must refuse: {err}"
    );
}

#[test]
fn c8_const_expression_div_zero_and_underflow_are_definition_errors() {
    // The shared folder's compile errors apply at the definition site too.
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    const B = 1 / 0
    function external f() -> u64 { return 1 }
}
"#,
    );
    assert!(err.contains("divides by zero"), "{err}");
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    const B = 1 - 2
    function external f() -> u64 { return 1 }
}
"#,
    );
    assert!(err.contains("underflows"), "{err}");
}

#[test]
fn c8_const_expression_unknown_reference_and_closed_grammar() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    const B = UNKNOWN + 1
    function external f() -> u64 { return 1 }
}
"#,
    );
    assert!(err.contains("unknown const 'UNKNOWN'"), "{err}");
    // Comparisons are not part of the constant surface — the grammar is
    // closed and the leftover tokens surface as a parse error.
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    const B = 1 < 2
    function external f() -> u64 { return 1 }
}
"#,
    );
    assert!(!err.is_empty(), "a comparison RHS must not silently pass");
    // Cross-cluster int+bool is refused by the expression's own law.
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    const B = true + 1
    function external f() -> u64 { return 1 }
}
"#,
    );
    assert!(err.contains("expects integer operands"), "{err}");
}

#[test]
fn c8_const_bytes_chain_at_the_definition_site() {
    // The `++` chain — the test segment's derivation face — lands at the
    // contract const too: literals and earlier const names, ONE push_bytes.
    let src = r#"
pragma fitsh 1.0.0
contract A {
    const T = "xy"
    const S = "ab" ++ T ++ "cd"
    function external f() -> bytes { return S }
}
"#;
    compile_ok(src);
    let face = function_code(src, "f");
    let twin = function_code(&wrap_ty("return \"abxycd\"", "bytes"), "f");
    assert_eq!(face, twin, "the ++ chain evaluates to one bytes literal");
    // A uint operand under `++` refuses.
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    const N = 5
    const S = "ab" ++ N
    function external f() -> bytes { return S }
}
"#,
    );
    assert!(err.contains("'++'"), "{err}");
}

#[test]
fn c8_valueless_const_requires_a_type_annotation() {
    // a constant without a default must carry a type — the declared width is what a burn binding
    // and the C9 placeholder ride.
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    const N
    function external f() -> u64 { return 1 }
}
"#,
    );
    assert!(
        err.contains("no default value and no type annotation"),
        "{err}"
    );
    // With the annotation but no override, the pre-C8 all-sources-empty
    // error keeps its directed shape.
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    const N: u64
    function external f() -> u64 { return N }
}
"#,
    );
    assert!(err.contains("no initial value"), "{err}");
    // With the annotation and an override layer, the value-less const rides
    // the chain (the C9 placeholder shape compiles from the declared type).
    let typed = r#"
pragma fitsh 1.0.0
contract A {
    const N: u64
    function external f() -> u64 { return N }
}
"#;
    let (tokens, spans) = crate::lang::Tokenizer::new(typed.as_bytes())
        .parse_with_spans()
        .unwrap();
    let mut state = crate::fitshc::state::ParseState::with_spans(tokens, spans, None);
    state.const_overrides = vec![("N".to_string(), crate::fitshc::ConstOverride::Int(7))];
    crate::fitshc::parse_top::parse_top_level(&mut state)
        .expect("typed value-less const rides the override");
}

#[test]
fn c8_const_expression_override_faces() {
    // A same-name override still replaces an expression default.
    // The bare-unsuffixed-int spelling keeps the whole-uint-cluster law
    // (the pre-C8 `inferred_const_override_ty` face); an expression default
    // pins the override to its produced width.
    let bare = r#"
pragma fitsh 1.0.0
contract A {
    const B = 11
    function external f() -> u64 { return B }
}
"#;
    let _ = crate::fitshc::compile(bare).expect("bare spelling compiles");
    // `5 + 6` folds to the PU8 face → the override is pinned to u8 → 300 refuses.
    let err = compile_err_with_override(
        r#"
pragma fitsh 1.0.0
contract A {
    const B = 5 + 6
    function external f() -> u64 { return B }
}
"#,
        ("B", crate::fitshc::ConstOverride::Int(300)),
    );
    assert!(
        err.contains("overflows u8"),
        "an expression default pins the override width: {err}"
    );
}

fn compile_err_with_override(src: &str, over: (&str, crate::fitshc::ConstOverride)) -> String {
    // Same ParseState path the Golden T7 C4 tests arm (parse_top.rs's
    // `parse_with_override`).
    let (tokens, spans) = crate::lang::Tokenizer::new(src.as_bytes())
        .parse_with_spans()
        .unwrap();
    let mut state = crate::fitshc::state::ParseState::with_spans(tokens, spans, None);
    state.const_overrides = vec![(over.0.to_string(), over.1)];
    match crate::fitshc::parse_top::parse_top_level(&mut state) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected compile failure, but succeeded for:\n{src}"),
    }
}
