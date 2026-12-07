//! M3-pin (plan §3.2 / D1 / D3 / D4 / D11 / A1 / A2 / A8 / A10):
//! L2 explicit `var/let : T` pinned annotations, exact `≡` checking, compound
//! assignment width checking, `let` immutability, unannotated local straight-line
//! & control-flow (`if`/`else`/`while`) join degradation, and A10 zero-byte
//! annotation-erasure parity.

use super::compile;
use crate::rt::calc_func_sign;

fn fn_bytes_from_contract(contract: crate::contract::Contract, fn_name: &str) -> Vec<u8> {
    let sto = contract.into_sto();
    let sign = calc_func_sign(fn_name);
    let func = sto
        .userfuncs
        .iter()
        .find(|f| f.sign.0 == sign)
        .unwrap_or_else(|| panic!("function '{fn_name}' not found"));
    func.code_stuff.data.to_vec()
}

fn compile_fn_bytes(src: &str, fn_name: &str) -> Vec<u8> {
    let (contract, _, _) =
        compile(src).unwrap_or_else(|e| panic!("compile failed for {fn_name}: {e}"));
    fn_bytes_from_contract(contract, fn_name)
}

fn compile_err(src: &str) -> String {
    match compile(src) {
        Ok(_) => panic!("expected compile error, but source compiled successfully:\n{src}"),
        Err(e) => e.to_string(),
    }
}

fn compile_ok(src: &str) {
    if let Err(e) = compile(src) {
        panic!("expected source to compile, got error: {e}\nsource:\n{src}");
    }
}

// =========================================================================
// A1: var/let exact matching (`≡`) + dangling annotation rejection (D11)
// =========================================================================

#[test]
fn a1_var_let_exact_positives() {
    compile_ok(
        r#"
pragma fitsh 1.0.0
contract A1Ok {
    struct Point { x: u64, y: u64 }

    function external probe(addr: address) -> u64 {
        var n: u64 = 1u64
        var n2: u64 = 1 as u64
        let c: u64 = 42u64
        var a: u8 = 'k'
        var flag: bool = true
        var cmp: bool = n == 1u64
        var neg: bool = !flag
        var raw: bytes = "hello"
        var empty: bytes = ""
        var cat: bytes = 0x01 ++ 0x02
        var who: address = addr
        var p: Point = Point { x: 1, y: 2 }
        var q: ref Point = ref Point { x: 1, y: 2 }
        n = n2 + c
        p = Point { x: 3, y: 4 }
        return n + (a as u64) + p.x + q.y + (cmp as u64) + (neg as u64)
            + (raw as u64) + (empty as u64) + (cat as u64) + (who as u64)
    }
}
"#,
    );
}

#[test]
fn a1_var_and_let_inexact_width_rejected() {
    for kw in ["var", "let"] {
        let src = format!(
            r#"
pragma fitsh 1.0.0
contract T {{
    function external f() -> u64 {{
        {kw} n: u64 = 1
        return n
    }}
}}
"#
        );
        let msg = compile_err(&src);
        assert!(
            msg.contains("u64") && msg.contains("u8") && msg.contains("1u64"),
            "unexpected diagnostic for `{kw} n: u64 = 1`: {msg}"
        );
    }
}

#[test]
fn a1_struct_form_and_nominal_mismatch_rejected() {
    // Point vs ref Point (CN2)
    let msg1 = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    function external f() -> u64 {
        var p: Point = ref Point { x: 1, y: 2 }
        return p.x
    }
}
"#,
    );
    assert!(
        msg1.contains("Point") && msg1.contains("ref Point"),
        "expected form mismatch diagnostic, got: {msg1}"
    );

    // ref Point vs Point
    let msg2 = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    function external f() -> u64 {
        var q: ref Point = Point { x: 1, y: 2 }
        return q.x
    }
}
"#,
    );
    assert!(
        msg2.contains("ref Point") && msg2.contains("Point"),
        "expected form mismatch diagnostic, got: {msg2}"
    );

    // Nominal mismatch: Vec2 vs Point
    let msg3 = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    struct Vec2 { x: u64, y: u64 }
    function external f() -> u64 {
        var p: Point = Vec2 { x: 1, y: 2 }
        return p.x
    }
}
"#,
    );
    assert!(
        msg3.contains("Point") && msg3.contains("Vec2"),
        "expected nominal mismatch diagnostic, got: {msg3}"
    );
}

#[test]
fn a1_dangling_annotated_var_or_let_rejected() {
    for kw in ["var", "let"] {
        let src = format!(
            r#"
pragma fitsh 1.0.0
contract T {{
    function external f() -> u64 {{
        {kw} x: u64
        return 0u64
    }}
}}
"#
        );
        let msg = compile_err(&src);
        assert!(
            msg.contains("initializer"),
            "expected missing-initializer diagnostic for `{kw} x: u64`: {msg}"
        );
    }
}

#[test]
fn a1_dynamic_or_unknown_rhs_and_bad_annotation_types_rejected() {
    // Unknown RHS (storage_load) cannot satisfy pinned `var n: u64`
    let msg_dyn = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external f() -> u64 {
        var n: u64 = storage_load(0x01)
        return n
    }
}
"#,
    );
    assert!(
        msg_dyn.contains("u64") && msg_dyn.contains("as u64"),
        "expected dynamic/unknown RHS diagnostic with `as u64` hint: {msg_dyn}"
    );

    // Re-assignment with inexact width fails
    let msg_reasg = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external f() -> u64 {
        var n: u64 = 1u64
        n = 2
        return n
    }
}
"#,
    );
    assert!(
        msg_reasg.contains("u64") && msg_reasg.contains("u8"),
        "expected inexact re-assignment diagnostic: {msg_reasg}"
    );

    // `ref list` rejected (C4)
    let msg_ref_list = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external f() -> u64 {
        var x: ref list = list {}
        return 0u64
    }
}
"#,
    );
    assert!(
        msg_ref_list.contains("exclusive to struct"),
        "expected C4 ref-container diagnostic: {msg_ref_list}"
    );

    // Unknown type name rejected
    let msg_unk = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external f() -> u64 {
        var x: NoSuchType = 1u64
        return 0u64
    }
}
"#,
    );
    assert!(
        msg_unk.contains("NoSuchType"),
        "expected unknown type diagnostic: {msg_unk}"
    );
}

#[test]
fn let_is_immutable_annotated_and_unannotated() {
    let msg1 = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external f() -> u64 {
        let x = 1u64
        x = 2u64
        return x
    }
}
"#,
    );
    assert!(msg1.contains("immutable"), "got: {msg1}");

    let msg2 = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external f() -> u64 {
        let x: u64 = 1u64
        x = 2u64
        return x
    }
}
"#,
    );
    assert!(msg2.contains("immutable"), "got: {msg2}");

    let msg3 = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external f() -> u64 {
        let x: u64 = 1u64
        x += 1
        return x
    }
}
"#,
    );
    assert!(msg3.contains("immutable"), "got: {msg3}");
}

// =========================================================================
// A2: mixed-width arithmetic vs exact compound assignment
// =========================================================================

#[test]
fn a2_mixed_width_arithmetic_and_compound_assignment() {
    // Positives: `var m = n + 1u128` infers u128; `n += 1` / `p.x += 5` pass.
    compile_ok(
        r#"
pragma fitsh 1.0.0
contract A2Ok {
    struct Point { x: u64, y: u64 }
    function external probe() -> u128 {
        var n: u64 = 10u64
        var m = n + 1u128
        var m_pinned: u128 = m
        n += 1
        n -= 2u16
        n *= 3u32
        n /= 1u64
        var p: Point = Point { x: 1, y: 2 }
        p.x += 5
        var q: ref Point = ref Point { x: 1, y: 2 }
        q.x += 5
        return m_pinned + (n as u128) + (p.x as u128) + (q.x as u128)
    }
}
"#,
    );

    // `m` inferred as u128 cannot bind to `u64`
    let msg_m = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external f() -> u64 {
        var n: u64 = 10u64
        var m = n + 1u128
        var bad: u64 = m
        return bad
    }
}
"#,
    );
    assert!(
        msg_m.contains("u64") && msg_m.contains("u128"),
        "expected u128->u64 mismatch: {msg_m}"
    );

    // `n += 1u128` widens u64 -> u128 ≢ u64 (CN19)
    for op in ["+=", "-=", "*=", "/="] {
        let src = format!(
            r#"
pragma fitsh 1.0.0
contract T {{
    function external f() -> u64 {{
        var n: u64 = 10u64
        n {op} 1u128
        return n
    }}
}}
"#
        );
        let msg = compile_err(&src);
        assert!(
            msg.contains("u128") && msg.contains("u64"),
            "expected compound widening error for `{op}`: {msg}"
        );
    }

    // `p.x += 1u128` fails for both value and ref struct (CN16/CN27)
    let msg_p = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    function external f() -> u64 {
        var p: Point = Point { x: 1, y: 2 }
        p.x += 1u128
        return p.x
    }
}
"#,
    );
    assert!(
        msg_p.contains("u128") && msg_p.contains("u64"),
        "got: {msg_p}"
    );

    // Compound assignment on non-uint pinned target fails
    let msg_non_uint = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external f() -> bytes {
        var s: bytes = "hi"
        s += 1
        return s
    }
}
"#,
    );
    assert!(msg_non_uint.contains("uint"), "got: {msg_non_uint}");

    // Compound assignment with unknown RHS on pinned local fails
    let msg_unk = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external f() -> u64 {
        var n: u64 = 10u64
        n += storage_load(0x01)
        return n
    }
}
"#,
    );
    assert!(msg_unk.contains("as u64"), "got: {msg_unk}");
}

// =========================================================================
// A8: L1/L2 two-layer model + straight-line + control-flow join degradation
// =========================================================================

#[test]
fn a8_two_layer_straight_line_and_unannotated_const() {
    compile_ok(
        r#"
pragma fitsh 1.0.0
contract A8Ok {
    struct Point { x: u64, y: u64 }
    const C_U8 = 1
    const C_U64: u64 = 1

    function inline area(p: Point) -> u64 {
        return p.x * p.y
    }

    function external probe() -> u64 {
        var p = Point { x: 1, y: 2 }
        var ar = area(p)
        var a: u64 = 1u64
        var q = a
        var k: u64 = q
        q = "hi"
        var s: bytes = q
        var c1: u8 = C_U8
        var c2: u64 = C_U64
        return ar + k + (c1 as u64) + c2 + (s as u64)
    }
}
"#,
    );

    // After `q = "hi"`, `var k2: u64 = q` must error
    let msg = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external probe() -> u64 {
        var a: u64 = 1u64
        var q = a
        var k: u64 = q
        q = "hi"
        var k2: u64 = q
        return k + k2
    }
}
"#,
    );
    assert!(
        msg.contains("u64") && msg.contains("bytes"),
        "expected bytes->u64 error after heterogeneous reassignment: {msg}"
    );

    // Unannotated `const X = 1` is U8, so `var k: u64 = X` errors
    let msg_c = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    const X = 1
    function external probe() -> u64 {
        var k: u64 = X
        return k
    }
}
"#,
    );
    assert!(
        msg_c.contains("u64") && msg_c.contains("u8"),
        "got: {msg_c}"
    );

    // Straight-line reassignment to unknown clears stale `known`
    let msg_stale = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external probe() -> u64 {
        var q = 1u64
        q = storage_load(0x01)
        var k: u64 = q
        return k
    }
}
"#,
    );
    assert!(msg_stale.contains("u64"), "got: {msg_stale}");
}

#[test]
fn a8_control_flow_if_else_join_degradation() {
    // `if` without else: heterogeneous reassignment degrades to Dynamic at join
    let msg_if = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external probe(flag: bool) -> u64 {
        var q = 1u64
        if flag {
            q = "hi"
        }
        var k2: u64 = q
        return k2
    }
}
"#,
    );
    assert!(
        msg_if.contains("dynamic") && msg_if.contains("u64"),
        "expected Dynamic join error after `if`: {msg_if}"
    );

    // `if/else`: different types in branches degrade to Dynamic at join
    let msg_ifelse = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external probe(flag: bool) -> u64 {
        var q = 1u64
        if flag {
            q = "hi"
        } else {
            q = 2u64
        }
        var k2: u64 = q
        return k2
    }
}
"#,
    );
    assert!(
        msg_ifelse.contains("dynamic") && msg_ifelse.contains("u64"),
        "expected Dynamic join error after `if/else`: {msg_ifelse}"
    );

    // `if/else` branch isolation + homogeneous join + terminating then-branch all PASS
    compile_ok(
        r#"
pragma fitsh 1.0.0
contract T {
    function external probe(flag: bool) -> u64 {
        var q = 1u64
        if flag {
            q = "hi"
            return 0u64
        }
        var k1: u64 = q

        var r = 1u64
        if flag {
            r = "hi"
        } else {
            var in_else: u64 = r
            r = in_else + 1u64
        }

        var h = 1u64
        if flag {
            h = 2u64
        } else {
            h = 3u64
        }
        var k2: u64 = h
        return k1 + k2
    }
}
"#,
    );
}

#[test]
fn a8_control_flow_while_loop_degradation_and_homogeneous_preservation() {
    // Heterogeneous reassignment inside `while` degrades `q` BEFORE the body runs
    // (back-edge sees Dynamic), so using `q` as `u64` at the top of the loop errors!
    let msg_inside = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external probe() -> u64 {
        var q = 1u64
        var i = 0u64
        while i < 2u64 {
            var k: u64 = q
            q = "hi"
            i += 1u64
        }
        return i
    }
}
"#,
    );
    assert!(
        msg_inside.contains("dynamic") && msg_inside.contains("u64"),
        "expected Dynamic error inside while body: {msg_inside}"
    );

    // Heterogeneous reassignment inside `while` also degrades `q` AFTER the loop
    let msg_after = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external probe() -> u64 {
        var q = 1u64
        var i = 0u64
        while i < 2u64 {
            q = "hi"
            i += 1u64
        }
        var k2: u64 = q
        return k2
    }
}
"#,
    );
    assert!(
        msg_after.contains("dynamic") && msg_after.contains("u64"),
        "expected Dynamic error after while loop: {msg_after}"
    );

    // Widening `+=` inside `while` degrades `n` to Dynamic
    let msg_widen = compile_err(
        r#"
pragma fitsh 1.0.0
contract T {
    function external probe() -> u64 {
        var n = 1
        var i = 0
        while i < 2 {
            n += 1u64
            i += 1
        }
        var k: u64 = n
        return k
    }
}
"#,
    );
    assert!(
        msg_widen.contains("dynamic") && msg_widen.contains("u64"),
        "expected Dynamic error after widening while loop: {msg_widen}"
    );

    // Homogeneous `while` loops preserve known types (both uint and struct)!
    compile_ok(
        r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    function external probe() -> u64 {
        var sum = 0u64
        var i = 0u64
        while i < 5u64 {
            sum += i
            i += 1u64
        }
        var out: u64 = sum

        var p = Point { x: 0u64, y: 0u64 }
        var j = 0u64
        while j < 3u64 {
            p = Point { x: p.x + 1u64, y: p.y }
            j += 1u64
        }
        var r: Point = p
        return out + r.x
    }
}
"#,
    );
}

// =========================================================================
// A10: annotation-erasure zero-byte parity
// =========================================================================

#[test]
fn a10_var_let_annotations_are_zero_byte_identical_to_unannotated() {
    let annotated = r#"
pragma fitsh 1.0.0
contract Parity {
    struct Point { x: u64, y: u64 }

    function inline add_scaled(a: u64, b: u64) -> u64 {
        var tmp: u64 = a + b
        let two: u64 = 2u64
        return tmp * two
    }

    function external work(flag: bool, addr: address) -> u64 {
        var n: u64 = 10u64
        let k: u64 = 1 as u64
        var ch: u8 = 'k'
        var ok: bool = flag && true
        var tag: bytes = "ok"
        var who: address = addr
        var p: Point = Point { x: 1, y: 2 }
        var q: ref Point = ref Point { x: 3, y: 4 }
        n += 1
        var scaled = add_scaled(n, k)
        if ok {
            n += 2u16
            p = Point { x: n, y: p.y }
        }
        var i: u64 = 0u64
        while i < 3u64 {
            n += i
            q.x += 1
            i += 1u64
        }
        var m = n + 1u128
        var m_pin: u128 = m
        return (m_pin as u64) + scaled + (ch as u64) + p.x + q.x + (size(tag) as u64) + (size(who) as u64)
    }
}
"#;

    let unannotated = r#"
pragma fitsh 1.0.0
contract Parity {
    struct Point { x: u64, y: u64 }

    function inline add_scaled(a: u64, b: u64) -> u64 {
        var tmp = a + b
        let two = 2u64
        return tmp * two
    }

    function external work(flag: bool, addr: address) -> u64 {
        var n = 10u64
        let k = 1 as u64
        var ch = 'k'
        var ok = flag && true
        var tag = "ok"
        var who = addr
        var p = Point { x: 1, y: 2 }
        var q = ref Point { x: 3, y: 4 }
        n += 1
        var scaled = add_scaled(n, k)
        if ok {
            n += 2u16
            p = Point { x: n, y: p.y }
        }
        var i = 0u64
        while i < 3u64 {
            n += i
            q.x += 1
            i += 1u64
        }
        var m = n + 1u128
        var m_pin = m
        return (m_pin as u64) + scaled + (ch as u64) + p.x + q.x + (size(tag) as u64) + (size(who) as u64)
    }
}
"#;

    let with_ann = compile_fn_bytes(annotated, "work");
    let without_ann = compile_fn_bytes(unannotated, "work");
    assert_eq!(
        with_ann, without_ann,
        "A10 violated: `var/let : T` annotations must emit zero bytes"
    );
    assert!(!with_ann.is_empty());
}

#[test]
fn debug_flavor_strips_annotated_var_declarations() {
    let src = r#"
pragma fitsh 1.0.0
contract FlavorPin {
    struct Point { x: u64, y: u64 }
    function external probe() -> u64 {
        debug var n: u64 = 1u64
        debug var p: Point = Point { x: 1, y: 2 }
        debug var q: ref Point = ref Point { x: 1, y: 2 }
        return 7u64
    }
}
"#;
    let res = super::compile_with_rv64im_flavor_at(None, src, &[], &[], &[], false, &[])
        .expect("flavor compile with debug annotated vars must succeed");
    let plain = compile_fn_bytes(
        r#"
pragma fitsh 1.0.0
contract FlavorPin {
    struct Point { x: u64, y: u64 }
    function external probe() -> u64 {
        return 7u64
    }
}
"#,
        "probe",
    );
    let rel_bytes = fn_bytes_from_contract(res.release.0, "probe");
    assert_eq!(
        rel_bytes, plain,
        "release flavor must strip debug annotated var declarations completely"
    );
}
