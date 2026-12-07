//! C3 (FITSH-SYNTAX-REVISION plan v1.5): the constant-fold law for
//! two-operand literal arithmetic in function bodies. Every rule gets both
//! faces — the folded positive (byte-equal to its bare-literal twin, or to
//! the explicit-cast twin when the joined width is wider) and the directed
//! compile error. Named-constant references are NOT in scope here (they
//! stay unfolded per plan C8).
//!
//! Co-existence law with C2: the G4 cross-cluster check runs BEFORE the
//! fold (expr.rs `check_scalar_cluster_compat` → `combine_uint_literals`),
//! so the fold never sees a cross-cluster pair and G4 pins never see a
//! folded node replace their operands — both pinned below.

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

fn folded_equal_to_twin(folded_body: &str, twin_body: &str, why: &str) {
    let wrap = |body: &str| {
        format!(
            r#"
pragma fitsh 1.0.0
contract A {{
    function external f() -> u64 {{ {body} }}
}}
"#
        )
    };
    let folded = function_code(&wrap(folded_body), "f");
    let twin = function_code(&wrap(twin_body), "f");
    assert_eq!(folded, twin, "{why}");
}

// ---------------------------------------------------------------------------
// Rule 1 — both operands untyped: the fold WIDENS. It keeps the operands'
// joined width as a floor (`300 - 50` stays u16 — a written suffix equal to
// the natural encoding is invisible in the IR, and the floor is what keeps
// those spellings' width face) and widens only when the result outgrows it
// (`255 + 1` is u16, `1 << 10` is u16). The old face made untyped shifts
// with amount ≥ width runtime faults (`1 << 10` trapped Arithmetic-90);
// shifts fold into the same widen law now.
// ---------------------------------------------------------------------------

#[test]
fn c3_untyped_subtract_keeps_the_operand_floor() {
    // `300 - 50` → 250: the untyped fold never narrows below the operands
    // (a written suffix equal to the natural encoding is invisible in the
    // IR, so the floor is what keeps those spellings' width face), so the
    // result rides the u16 operand floor: CU16(PU8 250) — byte-equal to
    // the explicit-cast twin, not to the bare PU8 250.
    folded_equal_to_twin(
        "return 300 - 50",
        "return 250 as u16",
        "untyped subtract keeps the floor",
    );
}

#[test]
fn c3_untyped_fold_widens_when_the_result_outgrows_the_floor() {
    // The widen half of the law: a u16-floor subtract whose result needs
    // u32 (`0 - 1` refuses below; pick a fitting one) — `100000 * 100000`
    // = 10^10 outgrows both the u32/u8 floor and u32 itself → CU64.
    folded_equal_to_twin(
        "return 100000 * 100000",
        "return 10000000000",
        "untyped multiply widens past the operand floor",
    );
}

#[test]
fn c3_untyped_add_auto_widens() {
    // `255 + 1` → 256: past u8, the fold lands on the natural PU16.
    folded_equal_to_twin("return 255 + 1", "return 256", "untyped add auto-widens");
}

#[test]
fn c3_untyped_shift_auto_widens() {
    // The flagship fix: `1 << 10` used to be a guaranteed runtime fault
    // (same-width `checked_shl` with amount ≥ width) — it now folds to
    // 1024 at the result's natural u16.
    folded_equal_to_twin("return 1 << 10", "return 1024", "untyped shift auto-widens");
}

#[test]
fn c3_untyped_shift_right_past_the_width_folds_to_zero() {
    // `5 >> 300` is mathematically 0 — the unbounded-uint fold says so
    // (the old same-width face faulted at runtime). The u16 operand floor
    // survives the fold: CU16(P0), byte-equal to the cast twin.
    folded_equal_to_twin(
        "return 5 >> 300",
        "return 0 as u16",
        "wide right shift folds to zero",
    );
}

#[test]
fn c3_untyped_boundary_shift_127_folds_to_the_u128_literal() {
    // `1 << 127` fits u128 exactly: folds to the natural CU128(PBUF).
    folded_equal_to_twin(
        "return 1 << 127",
        "return 170141183460469231731687303715884105728",
        "boundary shift folds to the natural u128 encoding",
    );
}

// ---------------------------------------------------------------------------
// Rule 1's negative face — the existing exceeds-u128 error survives on the
// untyped face, shifts included.
// ---------------------------------------------------------------------------

#[test]
fn c3_untyped_add_exceeding_u128_is_a_compile_error() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u128 {
        return 340282366920938463463374607431768211455 + 1
    }
}
"#,
    );
    assert!(err.contains("exceeds u128"), "{err}");
}

#[test]
fn c3_untyped_shift_exceeding_u128_is_a_compile_error() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u128 {
        return 1 << 128
    }
}
"#,
    );
    assert!(err.contains("exceeds u128"), "{err}");
}

// ---------------------------------------------------------------------------
// Rule 2 — at least one operand typed: the result width is the MAX of the
// operand widths (the untyped side rides its natural width), and the result
// must fit it. Positive face first.
// ---------------------------------------------------------------------------

#[test]
fn c3_typed_fold_keeps_the_joined_width() {
    // `1u64 << 63` → 2^63 fits the joined u64: the fold is the natural
    // CU64(PBUF) — same width, zero extra cast. Byte-equal to the bare
    // literal twin.
    folded_equal_to_twin(
        "return 1u64 << 63",
        "return 9223372036854775808",
        "typed shift fold at the joined width",
    );
}

#[test]
fn c3_typed_cap_is_lifted_by_the_untyped_natural_width() {
    // `1u8 + 300`: the untyped side's natural width (u16) lifts the cap,
    // 301 fits → folds to the natural PU16.
    folded_equal_to_twin(
        "return 1u8 + 300",
        "return 301",
        "the untyped operand's natural width lifts the typed cap",
    );
}

#[test]
fn c3_typed_mixed_widths_take_the_max() {
    // `255u8 + 256`: joined width u8.max(natural u16) = u16, 511 fits.
    folded_equal_to_twin(
        "return 255u8 + 256",
        "return 511",
        "mixed typed/untyped widths join at the max",
    );
}

#[test]
fn c3_typed_fit_keeps_the_full_cast_when_the_target_is_wider() {
    // `100u64 + 200` → 300 at the joined u64: the value's natural encoding
    // (PU16) is narrower than the cap, so the fold pays the full CU64 —
    // byte-equal to the explicit-cast twin. (min_cast_tests pins the same
    // face from the G-09 angle; this is the C3 re-statement.)
    let wrap = |body: &str| {
        format!(
            r#"
pragma fitsh 1.0.0
contract A {{
    function external f() -> u64 {{ {body} }}
}}
"#
        )
    };
    let folded = function_code(&wrap("return 100u64 + 200"), "f");
    let twin = function_code(&wrap("return 300 as u64"), "f");
    assert_eq!(folded, twin, "typed fold at a wider cap pays the cast");
    assert_eq!(count_window(&folded, &[Bytecode::CU64 as u8]), 1);
}

// ---------------------------------------------------------------------------
// Rule 2's negative face — the result does not fit the joined width: a
// compile error directing to a wider type. This re-pins the old G-09
// `255u8 + 1u8` case, which used to silently widen to u16.
// ---------------------------------------------------------------------------

#[test]
fn c3_typed_add_overflow_is_a_compile_error() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u16 {
        return 255u8 + 1u8
    }
}
"#,
    );
    assert!(err.contains("does not fit 'u8'"), "{err}");
    assert!(err.contains("write a wider type"), "{err}");
}

#[test]
fn c3_typed_add_overflow_with_untyped_one_side_is_a_compile_error() {
    // `255u8 + 1`: the untyped side's natural width is u8, so the cap
    // stays u8 and 256 refuses.
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u16 {
        return 255u8 + 1
    }
}
"#,
    );
    assert!(err.contains("does not fit 'u8'"), "{err}");
}

#[test]
fn c3_typed_shift_overflow_is_a_compile_error() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u16 {
        return 1u8 << 8
    }
}
"#,
    );
    assert!(err.contains("does not fit 'u8'"), "{err}");
}

// ---------------------------------------------------------------------------
// Rule 3 — division/modulo by zero of literals is a compile error, in dead
// branches too. The old rule kept the node and let the runtime Arithmetic
// fault fire (or never).
// ---------------------------------------------------------------------------

#[test]
fn c3_division_by_zero_is_a_compile_error() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u64 {
        return 1 / 0
    }
}
"#,
    );
    assert!(err.contains("divides by zero"), "{err}");
}

#[test]
fn c3_modulo_by_zero_is_a_compile_error() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u64 {
        return 7 % 0
    }
}
"#,
    );
    assert!(err.contains("divides by zero"), "{err}");
    assert!(err.contains("% 0"), "{err}");
}

#[test]
fn c3_division_by_zero_in_a_dead_branch_is_a_compile_error() {
    // `1 == 0` stays a runtime comparison (never folded), so the branch
    // never executes — the law still rejects the constant zero divisor at
    // compile time.
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u64 {
        if 1 == 0 {
            return 1 / 0
        }
        return 0
    }
}
"#,
    );
    assert!(err.contains("divides by zero"), "{err}");
}

// ---------------------------------------------------------------------------
// Rule 3 — literal underflow is a compile error, dead branches included.
// ---------------------------------------------------------------------------

#[test]
fn c3_subtract_underflow_is_a_compile_error() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u64 {
        return 1 - 2
    }
}
"#,
    );
    assert!(err.contains("underflows"), "{err}");
}

#[test]
fn c3_subtract_underflow_in_a_dead_branch_is_a_compile_error() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u64 {
        if 1 == 2 {
            return 5 - 7
        }
        return 0
    }
}
"#,
    );
    assert!(err.contains("underflows"), "{err}");
}

// ---------------------------------------------------------------------------
// Stability: literal comparisons are NOT folded (plan C8 keeps the compare
// width-alignment casts and the runtime op); `++` on literals is likewise
// untouched.
// ---------------------------------------------------------------------------

#[test]
fn c3_literal_comparison_stays_a_runtime_op() {
    let code = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> bool {
        return 1 < 2
    }
}
"#,
        "f",
    );
    assert_eq!(
        count_window(&code, &[Bytecode::LT as u8]),
        1,
        "literal comparison keeps the runtime LT op"
    );
    assert_eq!(
        count_window(&code, &[Bytecode::PTRUE as u8]),
        0,
        "literal comparison must not fold to a constant bool"
    );
}

#[test]
fn c3_literal_concat_stays_a_runtime_op() {
    let code = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> bytes {
        return 0x01 ++ 0x02
    }
}
"#,
        "f",
    );
    assert_eq!(
        count_window(&code, &[Bytecode::CAT as u8]),
        1,
        "literal ++ keeps the runtime CAT op"
    );
}

// ---------------------------------------------------------------------------
// Co-existence with C2/G4: the cross-cluster check runs BEFORE the fold, so
// a literal-vs-bool pair is G4's compile error, never a fold misfire.
// ---------------------------------------------------------------------------

#[test]
fn c3_g4_rejects_cross_cluster_literal_arithmetic_before_the_fold() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u64 {
        return 1 + true
    }
}
"#,
    );
    assert!(err.contains("crosses scalar clusters"), "{err}");
    assert!(err.contains("'u8' vs 'bool'"), "{err}");
}

#[test]
fn c3_g4_rejects_cross_cluster_literal_comparison_before_the_fold() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> bool {
        return 1 == true
    }
}
"#,
    );
    assert!(err.contains("crosses scalar clusters"), "{err}");
}
