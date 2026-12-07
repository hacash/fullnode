//! CHANGES C2 (2026-12-04): L1 open-modeling-debt convergence — Unknown/Opaque
//! dichotomy behavior matrix.
//!
//! Compile-time guarantee (scheme 1): the obligation itself is the exhaustive
//! match — `syntax::call::ir_fn_return_l1` matches all 74 `IrFn` variants with
//! no wildcard, and `syntax::call::unmodeled_opcode_l1` names all 256
//! `Bytecode` variants with no wildcard. A new IrFn variant or Bytecode opcode
//! fails the build until it is classified; no test can (or needs to) simulate
//! that — the type system is the guard. The `ir_fn_opcode_table_roundtrips`
//! test in `syntax::call::r8_builtin_return_table_tests` pins the
//! macro-generated `IrFn::OPCODE_TABLE` coverage.
//!
//! Runtime-visible behavior matrix (scheme 2):
//! - `Unknown` = modeled-rule illegal combination (e.g. `Point + 1`,
//!   `Point[0]`) → hard compile error at pinned/exact positions;
//! - `Opaque` = table-unmodeled shape → `Dynamic` treatment: directed
//!   `as T` error at pinned/exact positions (desc "opaque"), passes framed
//!   boundaries;
//! - `Dynamic` permanent residents (storage_load etc.) keep the same two-sided
//!   behavior with desc "dynamic" (regression-pinned below).

use crate::fitshc::compile;

fn compile_err(src: &str) -> String {
    match compile(src) {
        Ok(_) => panic!("expected compile failure, but succeeded for:\n{src}"),
        Err(e) => e.to_string(),
    }
}

fn compile_ok(src: &str) {
    if let Err(e) = compile(src) {
        panic!("expected compile ok, got:\n{e}\nfor:\n{src}");
    }
}

const POINT_DECL: &str = "struct Point { x: u64, y: u64 }";

#[test]
fn modeled_rule_violation_unknown_hard_error_at_pinned_position() {
    // `Point + 1`: the arithmetic rule is modeled (uint widest) and the
    // operands violate it -> Unknown -> hard error with the `as u64` hint.
    let msg = compile_err(&format!(
        "pragma fitsh 1.0.0\ncontract T {{\n    {POINT_DECL}\n    function f(p: Point) -> u64 {{\n        var n: u64 = p + 1\n        return n\n    }}\n}}\n"
    ));
    assert!(
        msg.contains("got unknown value") && msg.contains("as u64"),
        "modeled-rule violation must stay Unknown (hard error with as-hint): {msg}"
    );

    // `Point[0]`: ITEMGET's rule models List/Map receivers; the parser
    // rejects a struct-value receiver even earlier (directed §8.8 C2/D8
    // error), and the L1 layer keeps Unknown for the same class of
    // modeled-rule violation on non-parser shapes.
    let msg = compile_err(&format!(
        "pragma fitsh 1.0.0\ncontract T {{\n    {POINT_DECL}\n    function f(p: Point) -> u64 {{\n        var n: u64 = p[0]\n        return n\n    }}\n}}\n"
    ));
    assert!(
        msg.contains("has no index access"),
        "`Point[0]` must be rejected with the directed index-access error: {msg}"
    );
}

#[test]
fn unmodeled_shape_opaque_directed_hint_at_pinned_position() {
    // `take_first(l)` is table-unmodeled (receiver-dependent) -> Opaque.
    // Pinned position: exact-match error with the directed `as u64` hint and
    // the C2 "opaque" descriptor.
    let msg = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function f() -> u64 {
        var l = new_list()
        append(l, 7u64)
        var n: u64 = take_first(l)
        return n
    }
}
"#,
    );
    assert!(
        msg.contains("got opaque value") && msg.contains("as u64"),
        "unmodeled shape at pinned position must draw the directed as-T hint with 'opaque' desc: {msg}"
    );
}

#[test]
fn unmodeled_shape_opaque_passes_framed_boundary() {
    // Same Opaque producer at the framed return boundary: allowed (Dynamic
    // treatment; zero exit-guard instructions for scalar returns).
    compile_ok(
        r#"
pragma fitsh 1.0.0
contract T {
    function f() -> u64 {
        var l = new_list()
        append(l, 7u64)
        return take_first(l)
    }
}
"#,
    );
}

#[test]
fn dynamic_resident_storage_load_two_sided_behavior() {
    // Permanent Dynamic resident (C2 negative list): pinned position errors with
    // the directed hint ("dynamic" desc), framed boundary passes.
    let msg = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function f() -> u64 {
        var n: u64 = storage_load(0x01)
        return n
    }
}
"#,
    );
    assert!(
        msg.contains("got dynamic value") && msg.contains("as u64"),
        "storage_load must stay Dynamic with the directed hint at pinned positions: {msg}"
    );

    compile_ok(
        r#"
pragma fitsh 1.0.0
contract T {
    function f() -> u64 {
        return storage_load(0x01)
    }
}
"#,
    );
}

#[test]
fn opaque_and_unknown_join_and_propagate_like_dynamic() {
    // Opaque propagates through an unannotated slot (like Dynamic/Unknown
    // RHS writes do) and degrades exactly like Dynamic at control-flow
    // joins: the later pinned read still errors, nothing infers a phantom
    // type from an unmodeled producer.
    let msg = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function f(c: bool) -> u64 {
        var l = new_list()
        append(l, 7u64)
        var q = take_first(l)
        if c { q = take_first(l) } else { q = take_first(l) }
        var n: u64 = q
        return n
    }
}
"#,
    );
    assert!(
        msg.contains("got opaque value") && msg.contains("as u64"),
        "Opaque must survive joins (Opaque join Opaque -> Opaque) and still error at pinned reads: {msg}"
    );
}
