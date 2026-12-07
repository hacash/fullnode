//! C2 (FITSH-SYNTAX-REVISION plan v1.5): compile-time checks armed at EVERY
//! guard level and every function kind — they are zero-byte and unconditional.
//!
//! Each G item gets a negative case (the directed compile error) and a
//! positive twin (the well-typed program still compiles, ideally with no
//! new bytes). The suite compiles through the public fitshc entries:
//! [`crate::fitshc::compile`] (default posture) and
//! [`compile_at_level`] for per-level runs (G2's unarmed-level proofs).

use crate::lang::syntax::GuardLevel;

/// Compile `src` at guard level `level` (no headers, no addr overrides —
/// the vm-internal test shape `compile_with_rv64im_flavor_at_opts` exists for).
fn compile_at_level(level: GuardLevel, src: &str) -> Result<(), String> {
    crate::fitshc::compiler::compile_with_rv64im_flavor_at_opts(
        Some("c2_checks.fitsh"),
        src,
        &[],
        &[],
        &[],
        false,
        &[],
        false,
        level,
        false,
        &[],
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}

fn compile_err_at_level(level: GuardLevel, src: &str) -> String {
    match compile_at_level(level, src) {
        Ok(_) => panic!("expected compile failure, but succeeded for:\n{src}"),
        Err(e) => e,
    }
}

// ---------------------------------------------------------------------------
// G1 + G2: scalar return types ride `ret_l1` (G1, state.rs) and the exit
// guard's compile-time checks run BEFORE the arming decision (G2, expr.rs),
// so a cross-cluster `return` errors at every level and every function kind.
// ---------------------------------------------------------------------------

/// G1/G2 headline: `-> u64 { return "x" }` on the armed external boundary is
/// a compile error (the bytes literal is not in the u64 cluster).
#[test]
fn g1_scalar_return_bytes_for_u64_is_a_compile_error() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function external f() -> u64 { return "x" }
}
"#;
    let err = compile_err_at_level(GuardLevel::L2, src);
    assert!(err.contains("return value expects 'u64'"), "{err}");
    assert!(err.contains("got 'bytes'"), "{err}");
}

/// G2 essence: the same body on an UNARMED boundary (L0 arms nothing, and a
/// non-external instance function at L2 is state-isolated — no exit guard)
/// still fails the compile. Before C2 both compiled silently.
#[test]
fn g2_scalar_return_checked_on_unarmed_level_l0() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function external f() -> u64 { return "x" }
}
"#;
    let err = compile_err_at_level(GuardLevel::L0, src);
    assert!(err.contains("cross-cluster return"), "{err}");
}

/// G2 must not turn `return nil` into an error: nil is the null value of
/// every slot type. The chain sim's MultiSigWallet (and kin) return nil from
/// an `-> address` function; that face predates C2 and keeps compiling at
/// every level.
#[test]
fn g2_nil_return_is_compatible_with_any_declared_scalar() {
    for ty in ["address", "bytes", "bool", "u64"] {
        let src = format!(
            "pragma fitsh 1.0.0\ncontract M {{ function external f() -> {ty} {{ return nil }} }}\n"
        );
        for level in [
            GuardLevel::L0,
            GuardLevel::L1,
            GuardLevel::L2,
            GuardLevel::L3,
        ] {
            compile_at_level(level, &src).unwrap_or_else(|e| {
                panic!("-> {ty} {{ return nil }} must compile at {level:?}: {e}")
            });
        }
    }
}

#[test]
fn g2_scalar_return_checked_on_instance_internal_function() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function internal_f() -> u64 { return "x" }
    function external g() -> u64 { return self.internal_f() }
}
"#;
    let err = compile_err_at_level(GuardLevel::L2, src);
    assert!(err.contains("cross-cluster return"), "{err}");
}

/// Positive twins: same-cluster scalar returns compile at every level.
#[test]
fn g1_same_cluster_scalar_returns_still_compile() {
    let narrowing = r#"
pragma fitsh 1.0.0
contract M {
    function external f(x: u64) -> u8 { return x as u8 }
    function external g() -> bytes { return "ok" }
    function external h() -> u64 { return 1u8 }
}
"#;
    compile_at_level(GuardLevel::L2, narrowing)
        .unwrap_or_else(|e| panic!("same-cluster returns must compile: {e}"));
    compile_at_level(GuardLevel::L0, narrowing)
        .unwrap_or_else(|e| panic!("same-cluster returns must compile at L0: {e}"));
}

/// Zero-byte law: a scalar return on the ARMED external boundary emits no
/// runtime guard bytes — L2 and L0 artifacts of the same body are identical.
#[test]
fn g2_scalar_return_emits_zero_guard_bytes_when_armed() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function external f(x: u64) -> u64 { return x }
}
"#;
    let at = |level| {
        crate::fitshc::compiler::compile_with_rv64im_flavor_at_opts(
            Some("c2_checks.fitsh"),
            src,
            &[],
            &[],
            &[],
            false,
            &[],
            false,
            level,
            false,
            &[],
        )
        .unwrap_or_else(|e| panic!("level {:?} must compile: {e}", level.name()))
        .release
        .0
        .into_sto()
    };
    let l0 = at(GuardLevel::L0);
    let l2 = at(GuardLevel::L2);
    let bytes = |sto: crate::contract::ContractSto| -> Vec<u8> {
        sto.userfuncs[0].code_stuff.data.to_vec()
    };
    assert_eq!(
        bytes(l0),
        bytes(l2),
        "scalar exit check must be zero-byte at every level"
    );
}

/// G2 hoists the struct-shape checks too: cross-nominal `ref` freeze and
/// container exact-match fail on unarmed levels as well.
#[test]
fn g2_struct_and_container_checks_on_unarmed_level() {
    let cross_nominal = r#"
pragma fitsh 1.0.0
contract M {
    struct Point { x: u64, y: u64 }
    struct Vec2 { x: u64, y: u64 }
    function external f(q: ref Vec2) -> Point { return q }
}
"#;
    let err = compile_err_at_level(GuardLevel::L0, cross_nominal);
    assert!(err.contains("nominal struct mismatch"), "{err}");

    let container = r#"
pragma fitsh 1.0.0
contract M {
    function external f() -> list<u64> {
        var l: list<u8> = list { 1u8 }
        return l
    }
}
"#;
    let err = compile_err_at_level(GuardLevel::L0, container);
    assert!(
        err.contains("exact match") || err.contains("list<u64>"),
        "{err}"
    );
}

// ---------------------------------------------------------------------------
// G4: cross-cluster scalar arithmetic / comparison is a compile error at
// every level (`++` stays outside this law).
// ---------------------------------------------------------------------------

#[test]
fn g4_cross_cluster_arithmetic_is_a_compile_error() {
    // `u64 + bool` — the task-book defect shape.
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function external f(x: u64, flag: bool) -> u64 {
        return x + flag
    }
}
"#;
    let err = compile_err_at_level(GuardLevel::L2, src);
    assert!(err.contains("crosses scalar clusters"), "{err}");
    assert!(err.contains("'+'"), "{err}");
    // Same at the unarmed level (the check is level-independent).
    let err = compile_err_at_level(GuardLevel::L0, src);
    assert!(err.contains("crosses scalar clusters"), "{err}");
    // Literal pair: `1 + true`.
    let lit = r#"
pragma fitsh 1.0.0
contract M {
    function external f() -> u64 {
        return 1 + true
    }
}
"#;
    let err = compile_err_at_level(GuardLevel::L2, lit);
    assert!(err.contains("crosses scalar clusters"), "{err}");
}

#[test]
fn g4_cross_cluster_comparison_is_a_compile_error() {
    // `u64 == bytes` — the task-book defect shape.
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function external f(x: u64, b: bytes) -> bool {
        return x == b
    }
}
"#;
    let err = compile_err_at_level(GuardLevel::L2, src);
    assert!(err.contains("crosses scalar clusters"), "{err}");
    // Literal pair: `1 == true`.
    let lit = r#"
pragma fitsh 1.0.0
contract M {
    function external f() -> bool {
        return 1 == true
    }
}
"#;
    let err = compile_err_at_level(GuardLevel::L0, lit);
    assert!(err.contains("crosses scalar clusters"), "{err}");
}

#[test]
fn g4_same_cluster_operators_still_compile() {
    // uint × uint mixes freely; same-cluster comparisons pass; `++` keeps
    // its own base; `&&` on mixed-domain values stays logic (not G4).
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function external f(x: u8, y: u64, b: bytes) -> bytes {
        var same = x == y
        var lt = x < y
        var sum = x + y
        var wide = x * y
        var cat = "a" ++ "b"
        var buf = "x" ++ b
        return cat ++ buf
    }
    function external g(a: bool, n: u64) -> bool {
        return a && n > 0
    }
}
"#;
    compile_at_level(GuardLevel::L2, src)
        .unwrap_or_else(|e| panic!("same-cluster arithmetic and `++` must compile: {e}"));
}

// ---------------------------------------------------------------------------
// G7: a declared-return function whose execution falls to the compiler-
// appended implicit `end` is a compile error. Explicit `return`, a tail
// `codecall`, `end`/`abort`/`throw`, and a fully-terminating if/else are
// terminating paths; void functions keep falling to the implicit end.
// ---------------------------------------------------------------------------

#[test]
fn g7_fall_through_implicit_end_with_declared_return_is_an_error() {
    let cases = [
        // Empty body: the implicit end is the only statement.
        "function external f() -> u64 { }",
        // Non-terminating tail statements.
        "function external f() -> u64 { var x = 1 }",
        "function external f() -> u64 { require 1001, true }",
        // A one-armed if: the false path falls through to the implicit end.
        "function external f(x: bool) -> u64 { if x { return 1 } }",
        // A trailing while is not a listed terminator.
        "function external f() -> u64 { while false { } }",
    ];
    for body in cases {
        let src = format!("pragma fitsh 1.0.0\ncontract M {{ {body} }}");
        let err = compile_err_at_level(GuardLevel::L2, &src);
        assert!(
            err.contains("falls off the end"),
            "expected the G7 fall-through error for `{body}`, got: {err}"
        );
        assert!(
            err.contains("u64"),
            "the error should name the declared return type for `{body}`, got: {err}"
        );
    }
}

#[test]
fn g7_terminating_paths_still_compile() {
    let cases = [
        // Explicit return.
        "function external f() -> u64 { return 1 }",
        // Tail codecall is a listed terminator.
        "function external f() -> u64 { codecall 0.c() }",
        // end / abort / throw are listed terminators (hand-written end).
        "function external f() -> u64 { return 1 end }",
        "function external f() -> u64 { abort }",
        "function external f() -> u64 { throw 1 }",
        // A fully-terminating if/else terminates.
        "function external f(x: bool) -> u64 { if x { return 1 } else { return 2 } }",
        // A raw `bytecode { .. }` body carries the author's own exit opcodes,
        // so a declared return type does not make it a fall-through (G7
        // exemption; the appended `end` stays for byte stability).
        "function external ircode f() -> u8 { bytecode { PU8 17 SQRT RET } }",
        // Void functions keep falling to the implicit end.
        "function external f() { var x = 1 }",
        "function external f() { }",
    ];
    for body in cases {
        let src = format!("pragma fitsh 1.0.0\ncontract M {{ {body} }}");
        compile_at_level(GuardLevel::L2, &src)
            .unwrap_or_else(|e| panic!("`{body}` must still compile: {e}"));
    }
}

/// G7 fires on every function kind: an instance-internal (unarmed at L2)
/// function falls through just as loudly as the external boundary.
#[test]
fn g7_instance_internal_functions_are_checked_too() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function helper() -> u64 { var x = 1 }
    function external run() -> u64 { return self.helper() }
}
"#;
    let err = compile_err_at_level(GuardLevel::L2, src);
    assert!(err.contains("falls off the end"), "{err}");
}

// ---------------------------------------------------------------------------
// G8: literal arguments that overflow the declared parameter width are a
// compile error at the framed call boundary; variable narrowing stays a
// runtime matter.
// ---------------------------------------------------------------------------

#[test]
fn g8_literal_argument_overflow_is_a_compile_error() {
    // `self.k(300)` against `k(x: u8)` — the task-book defect shape.
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function k(x: u8) -> u64 { return x as u64 }
    function external run() -> u64 {
        return self.k(300)
    }
}
"#;
    let err = compile_err_at_level(GuardLevel::L2, src);
    assert!(err.contains("overflows"), "{err}");
    assert!(err.contains("'u8'"), "{err}");
    // A suffixed literal cannot sneak past either: the VALUE is what fails.
    let suffixed = r#"
pragma fitsh 1.0.0
contract M {
    function k(x: u8) -> u64 { return x as u64 }
    function external run() -> u64 {
        return self.k(300u32)
    }
}
"#;
    let err = compile_err_at_level(GuardLevel::L0, suffixed);
    assert!(err.contains("overflows"), "{err}");
    // Second-parameter positions are checked too.
    let second = r#"
pragma fitsh 1.0.0
contract M {
    function pair(a: u64, b: u16) -> u64 { return a + b as u64 }
    function external run() -> u64 {
        return self.pair(1, 70000)
    }
}
"#;
    let err = compile_err_at_level(GuardLevel::L2, second);
    assert!(err.contains("call argument 2"), "{err}");
}

#[test]
fn g8_fitting_literal_and_variable_narrowing_still_compile() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function k(x: u8) -> u64 { return x as u64 }
    function external run(v: u64) -> u64 {
        var a = self.k(200)
        var b = self.k(255u16)
        var c = self.k(v as u8)
        var d = self.k(1)
        return a + b + c + d
    }
}
"#;
    compile_at_level(GuardLevel::L2, src)
        .unwrap_or_else(|e| panic!("fitting literals and variable narrowing must compile: {e}"));
}

// ---------------------------------------------------------------------------
// G9: builtin parameter slots with a UNIQUE declared type are checked;
// multi-type slots are not.
// ---------------------------------------------------------------------------

#[test]
fn g9_size_param_rejects_u64() {
    // `size(1u64)` — the task-book defect shape: size's buffer slot is
    // uniquely `bytes`.
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function external run() -> u64 {
        return size(1u64)
    }
}
"#;
    let err = compile_err_at_level(GuardLevel::L2, src);
    assert!(err.contains("'size()' argument 1 expects 'bytes'"), "{err}");
    // The bytes-base family shares the law: `byte(<uint>, ..)`.
    let byte_fn = r#"
pragma fitsh 1.0.0
contract M {
    function external run() -> u64 {
        return byte(true, 0)
    }
}
"#;
    let err = compile_err_at_level(GuardLevel::L0, byte_fn);
    assert!(err.contains("expects 'bytes'"), "{err}");
    // Unknown-typed sources skip the slot (runtime owns them).
    let dynamic = r#"
pragma fitsh 1.0.0
contract M {
    function external run(v: u64) -> u64 {
        var n = size(v)
        return n
    }
}
"#;
    let err = compile_err_at_level(GuardLevel::L2, dynamic);
    // `v: u64` is a KNOWN uint scalar — G9 catches it too (unique slot).
    assert!(err.contains("expects 'bytes'"), "{err}");
}

#[test]
fn g9_bytes_param_and_multi_type_slots_still_compile() {
    // Correct bytes buffers pass; `length`/`clone` (tuple/list/map
    // receivers — multi-type slots) stay unchecked.
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function external run() -> u64 {
        var buf = "hello"
        var n = size(buf)
        var b = byte(buf, 0)
        var l = list { 1u64 }
        var m = map { 1u64: 2u64 }
        var ln = length(l)
        var c = clone(m)
        var frozen = size(buf ++ "x")
        return n + b + ln + frozen
    }
}
"#;
    compile_at_level(GuardLevel::L2, src)
        .unwrap_or_else(|e| panic!("bytes-param builtins and multi-type slots compile: {e}"));
}

/// G9 positions follow the source signatures: the cut family takes the
/// COUNT first and the buffer second (`buf_left(n, buf)`), so a uint count
/// in slot 0 is fine while a uint buffer in slot 1 is the defect.
#[test]
fn g9_cut_family_buffer_slot_is_position_two() {
    let ok = r#"
pragma fitsh 1.0.0
contract M {
    function external run() -> bytes {
        return buf_left(1, "abcdef")
    }
}
"#;
    compile_at_level(GuardLevel::L2, ok)
        .unwrap_or_else(|e| panic!("buf_left(n, buf) must compile: {e}"));
    let bad = r#"
pragma fitsh 1.0.0
contract M {
    function external run() -> bytes {
        return buf_right(1, 7u8)
    }
}
"#;
    let err = compile_err_at_level(GuardLevel::L2, bad);
    assert!(
        err.contains("'buf_right()' argument 2 expects 'bytes'"),
        "{err}"
    );
}

// ---------------------------------------------------------------------------
// G3: framed call argument checks no longer depend on the header-check
// master switch — with a signature table they run; without one they skip.
// Header LOADING stays switch-gated (--header-check / --header-path).
// These pins go through the LOADED entry with the switch explicitly off —
// the exact `fitshc build` default posture.
// ---------------------------------------------------------------------------

const G3_ADDR: &str = "Qo9NqVzymnbkpEw2SwxEtmXbwrMYhbis9";

fn compile_loaded(enabled: bool, src: &str) -> Result<(), String> {
    use crate::fitshc::LoadedCompile;
    let (tokens, spans) = crate::lang::Tokenizer::new(src.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())?;
    crate::fitshc::compiler::compile_with_rv64im_flavor_loaded(
        Some("c2_g3.fitsh"),
        src,
        LoadedCompile {
            files: Vec::new(),
            file_lines: Vec::new(),
            tokens,
            spans,
            only: None,
            header_checks_enabled: enabled,
        },
        &[],
        &[],
        &[],
        true,
        &[],
        false,
        GuardLevel::L2,
        false,
        &[],
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[test]
fn g3_own_signature_argument_check_runs_with_switch_off() {
    // `self.f(true)` against `f(x: u64)` with the master switch OFF (the
    // fitshc build default): the own-function framed check fires.
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function f(x: u64) -> u64 { return x }
    function external run() -> u64 {
        return self.f(true)
    }
}
"#;
    let err = compile_loaded(false, src).err().expect("must fail");
    assert!(err.contains("cross-cluster"), "{err}");
    // Positive twin with the switch off too.
    let ok_src = r#"
pragma fitsh 1.0.0
contract M {
    function f(x: u64) -> u64 { return x }
    function external run() -> u64 {
        return self.f(1)
    }
}
"#;
    compile_loaded(false, ok_src)
        .unwrap_or_else(|e| panic!("correct call with switch off must compile: {e}"));
}

#[test]
fn g3_arity_check_runs_with_switch_off() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function f(x: u64, y: u64) -> u64 { return x + y }
    function external run() -> u64 {
        return self.f(1)
    }
}
"#;
    let err = compile_loaded(false, src).err().expect("must fail");
    assert!(
        err.contains("declares 2 parameter(s) but is called with 1"),
        "{err}"
    );
    // G8 rides the same table: the literal-overflow check is switch-off too.
    let overflow = r#"
pragma fitsh 1.0.0
contract M {
    function k(x: u8) -> u64 { return x as u64 }
    function external run() -> u64 {
        return self.k(300)
    }
}
"#;
    let err = compile_loaded(false, overflow).err().expect("must fail");
    assert!(err.contains("overflows"), "{err}");
}

/// The name check keeps its master switch (G3 moves only the ARGUMENT
/// checks): an unknown own-function name stays silent with the switch off.
#[test]
fn g3_name_check_stays_switch_gated() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function f(x: u64) -> u64 { return x }
    function external run() -> u64 {
        return self.nosuch(1)
    }
}
"#;
    assert!(
        compile_loaded(false, src).is_ok(),
        "unknown name with switch off must stay silent (runtime dispatch owns it)"
    );
    let err = compile_loaded(true, src)
        .err()
        .expect("switch on must fail");
    assert!(err.contains("not found in this contract"), "{err}");
}

/// The C2 checks are guard-level-independent BY CONSTRUCTION (parse-time
/// and table-driven); this matrix pins the headline defects at all four
/// levels so a future emitter refactor cannot quietly re-gate them.
#[test]
fn c2_checks_identical_across_all_guard_levels() {
    let bad_return = r#"
pragma fitsh 1.0.0
contract M {
    function external f() -> u64 { return "x" }
}
"#;
    let bad_arith = r#"
pragma fitsh 1.0.0
contract M {
    function external f(x: u64) -> u64 { return x + "s" }
}
"#;
    let bad_fallthrough = r#"
pragma fitsh 1.0.0
contract M {
    function external f() -> u64 { var x = 1 }
}
"#;
    let bad_builtin = r#"
pragma fitsh 1.0.0
contract M {
    function external f() -> u64 { return size(1u64) }
}
"#;
    for level in [
        GuardLevel::L0,
        GuardLevel::L1,
        GuardLevel::L2,
        GuardLevel::L3,
    ] {
        for (label, src, needle) in [
            ("G1/G2", bad_return, "cross-cluster return"),
            ("G4", bad_arith, "crosses scalar clusters"),
            ("G7", bad_fallthrough, "falls off the end"),
            ("G9", bad_builtin, "expects 'bytes'"),
        ] {
            let err = compile_err_at_level(level, src);
            assert!(err.contains(needle), "{label:?} at {level:?}: {err}");
        }
    }
}
