//! WP-C (TESTRT-PLAN §3.2.5/§3.2.3/§3.2.6, §4 WP-C): unit-function splice
//! tests. The golden tests compile an inline/plain-function call site and
//! the hand-written monolithic body and assert the emitted function bytes
//! are identical — the WP-C acceptance bar. The rest covers the two
//! compile-time checks (recursion cycles, modifier conflicts), the unified
//! bare-name resolution order, type-position errors and the redeclaration
//! namespace rules.

fn user_code(src: &str, name: &str) -> crate::sys::Ret<Vec<u8>> {
    user_code_named(src, name, &[])
}

fn user_code_named(
    src: &str,
    name: &str,
    addrs: &[(String, field::Address)],
) -> crate::sys::Ret<Vec<u8>> {
    let (contract, ..) = if addrs.is_empty() {
        crate::fitshc::compile(src)?
    } else {
        crate::fitshc::compile_with_names(src, addrs)?
    };
    let sto = contract.into_sto();
    Ok(sto
        .userfuncs
        .iter()
        .find(|f| f.sign.0 == crate::rt::calc_func_sign(name))
        .unwrap_or_else(|| panic!("missing function {name}"))
        .code_stuff
        .data
        .to_vec())
}

fn compile_err(src: &str) -> String {
    compile_err_named(src, &[])
}

fn compile_err_named(src: &str, addrs: &[(String, field::Address)]) -> String {
    let r = if addrs.is_empty() {
        crate::fitshc::compile(src)
    } else {
        crate::fitshc::compile_with_names(src, addrs)
    };
    match r {
        Ok(_) => panic!("expected compile error, got success:\n{src}"),
        Err(e) => e.to_string(),
    }
}

fn oracle_addr() -> field::Address {
    field::Address::from_readable("emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS").expect("oracle")
}

// ---------------------------------------------------------------------------
// Golden tests: spliced output == hand-written monolithic body, byte for byte
// ---------------------------------------------------------------------------

/// Straight-line helper, expression position, one parameter. The hygienic
/// name is deterministic (`__d2_x_0`: first fresh name of this body), so the
/// hand-written twin spells it the same and the bytes must match exactly.
#[test]
fn golden_straight_line_helper_expression_position() {
    let inlined = r#"
pragma fitsh 1.0.0
contract M {
    function inline d2(x: u64) -> u64 { return x * 2 }
    function entry(a: u64) -> u64 { return d2(a) + 1 }
}
"#;
    let hand = r#"
pragma fitsh 1.0.0
contract M {
    function entry(a: u64) -> u64 { return { var __d2_x_0 = a __d2_x_0 * 2 } + 1 }
}
"#;
    let a = user_code(inlined, "entry").expect("inlined compiles");
    let b = user_code(hand, "entry").expect("hand-written compiles");
    assert_eq!(a, b, "spliced bytes must equal the hand-written body");
}

/// Same helper spliced twice in one body: the hygiene counter makes the two
/// parameter slots distinct; the hand-written twin spells both.
#[test]
fn golden_two_splices_hygienic_counter() {
    let inlined = r#"
pragma fitsh 1.0.0
contract M {
    function inline d2(x: u64) -> u64 { return x * 2 }
    function entry(a: u64) -> u64 { return d2(a) + d2(a + 3) }
}
"#;
    let hand = r#"
pragma fitsh 1.0.0
contract M {
    function entry(a: u64) -> u64 {
        return { var __d2_x_0 = a __d2_x_0 * 2 } + { var __d2_x_1 = a + 3 __d2_x_1 * 2 }
    }
}
"#;
    let a = user_code(inlined, "entry").expect("inlined compiles");
    let b = user_code(hand, "entry").expect("hand-written compiles");
    assert_eq!(a, b);
}

/// Nested splice: the argument of the outer call is itself a splice — the
/// inner slot is allocated while parsing the argument (before the outer
/// binding), matching the hand-written nesting order.
#[test]
fn golden_nested_splice() {
    let inlined = r#"
pragma fitsh 1.0.0
contract M {
    function inline d2(x: u64) -> u64 { return x * 2 }
    function entry(a: u64) -> u64 { return d2(d2(a)) }
}
"#;
    let hand = r#"
pragma fitsh 1.0.0
contract M {
    function entry(a: u64) -> u64 {
        return { var __d2_x_1 = { var __d2_x_0 = a __d2_x_0 * 2 } __d2_x_1 * 2 }
    }
}
"#;
    let a = user_code(inlined, "entry").expect("inlined compiles");
    let b = user_code(hand, "entry").expect("hand-written compiles");
    assert_eq!(a, b);
}

/// Statement position + void helper: the splice is a statement block, the
/// value the body would produce is discarded exactly like the hand-written
/// statement block.
#[test]
fn golden_void_helper_statement_position() {
    let inlined = r#"
pragma fitsh 1.0.0
contract M {
    function inline emit(x: u64) { log('d', x) }
    function entry(a: u64) -> u64 { emit(a) emit(a + 1) return a }
}
"#;
    let hand = r#"
pragma fitsh 1.0.0
contract M {
    function entry(a: u64) -> u64 {
        { var __emit_x_0 = a log('d', __emit_x_0) }
        { var __emit_x_1 = a + 1 log('d', __emit_x_1) }
        return a
    }
}
"#;
    let a = user_code(inlined, "entry").expect("inlined compiles");
    let b = user_code(hand, "entry").expect("hand-written compiles");
    assert_eq!(a, b);
}

/// Value-position if-else with a `return` in each branch: the splice turns
/// each branch's tail `return` into the branch value (a transparent
/// marker); the hand-written twin is the plain if-else expression.
#[test]
fn golden_if_else_returns() {
    let inlined = r#"
pragma fitsh 1.0.0
contract M {
    function inline pick(x: u64, y: u64) -> u64 {
        if x > y { return x } else { return y }
    }
    function entry(a: u64) -> u64 { return pick(a, 7u64) }
}
"#;
    let hand = r#"
pragma fitsh 1.0.0
contract M {
    function entry(a: u64) -> u64 {
        return {
            var __pick_x_0 = a
            var __pick_y_1 = 7u64
            if __pick_x_0 > __pick_y_1 { __pick_x_0 } else { __pick_y_1 }
        }
    }
}
"#;
    let a = user_code(inlined, "entry").expect("inlined compiles");
    let b = user_code(hand, "entry").expect("hand-written compiles");
    assert_eq!(a, b);
}

/// Forward reference: the callee is declared after the caller — the block
/// pre-scan feeds the unit, so the splice resolves (§3.2.6 "contains every
/// function of the unit"). Also exercises a plain (non-inline) unit
/// function called by bare name — the §3.2.6 contract-unit capability.
#[test]
fn golden_forward_reference_plain_function() {
    let inlined = r#"
pragma fitsh 1.0.0
contract M {
    function entry(a: u64) -> u64 { return scale(a) }
    function scale(v: u64) -> u64 { return v * 10 }
}
"#;
    let hand = r#"
pragma fitsh 1.0.0
contract M {
    function entry(a: u64) -> u64 { return { var __scale_v_0 = a __scale_v_0 * 10 } }
}
"#;
    let a = user_code(inlined, "entry").expect("inlined compiles");
    let b = user_code(hand, "entry").expect("hand-written compiles");
    assert_eq!(a, b);
}

/// Local hygiene: a callee-local named exactly like a caller-local must not
/// capture it — the rename redirects every callee reference.
#[test]
fn golden_hygiene_local_names_do_not_collide() {
    let inlined = r#"
pragma fitsh 1.0.0
contract M {
    function inline plus(t: u64) -> u64 { var r = t + 1 return r }
    function entry(t: u64) -> u64 { var r = 100 return plus(5u64) + t + r }
}
"#;
    let hand = r#"
pragma fitsh 1.0.0
contract M {
    function entry(t: u64) -> u64 {
        var r = 100
        return { var __plus_t_0 = 5u64 var __plus_r_1 = __plus_t_0 + 1 __plus_r_1 } + t + r
    }
}
"#;
    let a = user_code(inlined, "entry").expect("inlined compiles");
    let b = user_code(hand, "entry").expect("hand-written compiles");
    assert_eq!(a, b);
}

/// An inline function may call a lib binding (§3.2.5: semantics follow the
/// splice site) — the spliced CALLEXT rides the caller's lib table.
#[test]
fn golden_inline_body_calls_lib() {
    let inlined = r#"
pragma fitsh 1.0.0
contract M {
    library [Oracle]
    function inline ask(x: u64) -> u64 { return Oracle:price(x) }
    function entry(a: u64) -> u64 { return ask(a) }
}
"#;
    let hand = r#"
pragma fitsh 1.0.0
contract M {
    library [Oracle]
    function entry(a: u64) -> u64 {
        return { var __ask_x_0 = a Oracle:price(__ask_x_0) }
    }
}
"#;
    let addrs = [("Oracle".to_string(), oracle_addr())];
    let a = user_code_named(inlined, "entry", &addrs).expect("inlined compiles");
    let b = user_code_named(hand, "entry", &addrs).expect("hand-written compiles");
    assert_eq!(a, b);
}

// ---------------------------------------------------------------------------
// Compile-time check 1: recursion / mutual-recursion cycles
// ---------------------------------------------------------------------------

#[test]
fn rejects_direct_recursion() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    function inline f(x: u64) -> u64 { return f(x) }
    function entry() -> u64 { return f(1u64) }
}
"#,
    );
    assert!(err.contains("recursive inline splice"), "{err}");
    assert!(err.contains("f -> f"), "{err}");
}

#[test]
fn rejects_mutual_recursion_cycle() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    function inline a(x: u64) -> u64 { return b(x) }
    function inline b(x: u64) -> u64 { return a(x) }
    function entry() -> u64 { return a(1u64) }
}
"#,
    );
    assert!(err.contains("recursive inline splice"), "{err}");
    assert!(err.contains("a -> b -> a"), "{err}");
}

#[test]
fn rejects_plain_function_self_recursion_by_bare_name() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    function loop1(x: u64) -> u64 { return loop1(x) }
}
"#,
    );
    assert!(err.contains("recursive inline splice"), "{err}");
}

/// A diamond (two calls to the same non-recursive helper) must splice fine —
/// cycle detection is about termination, not repetition.
#[test]
fn diamond_repetition_splices_fine() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function inline h(x: u64) -> u64 { return x + 1 }
    function inline g(x: u64) -> u64 { return h(x) + h(x) }
    function entry() -> u64 { return g(1u64) + g(2u64) }
}
"#;
    let _ = user_code(src, "entry").expect("diamond splices");
}

// ---------------------------------------------------------------------------
// Compile-time check 2: modifier conflicts
// ---------------------------------------------------------------------------

#[test]
fn rejects_inline_modifier_conflicts() {
    for decl in [
        "function inline external f() -> u64 { return 1 }",
        "function inline ircode f() -> u64 { return 1 }",
        "function inline bytecode f() { 0x }",
    ] {
        let src = format!(
            "pragma fitsh 1.0.0\ncontract M {{\n    {decl}\n    function entry() -> u64 {{ return 1 }}\n}}\n"
        );
        let err = compile_err(&src);
        assert!(err.contains("modifier conflict"), "{decl}: {err}");
    }
}

/// `abstract inline ...` is rejected by the same one-condition rule.
#[test]
fn rejects_abstract_inline_modifier_conflict() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    abstract inline check(x: u64) -> u32 { return 0 }
}
"#,
    );
    assert!(err.contains("modifier conflict"), "{err}");
    assert!(
        err.contains("'inline' cannot combine with 'abstract'"),
        "{err}"
    );
}

// ---------------------------------------------------------------------------
// Unified resolution order (§3.2.3) and type-position errors
// ---------------------------------------------------------------------------

/// Calling a const (type-position mismatch) is a compile error and never
/// pierces through to the native tables.
#[test]
fn calling_a_const_is_a_type_position_error() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    const addr = emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS
    function entry() -> u64 { return addr(1) }
}
"#,
    );
    assert!(err.contains("cannot call 'addr'"), "{err}");
    assert!(err.contains("constant"), "{err}");
}

/// Calling a local variable is a type-position error.
#[test]
fn calling_a_local_is_a_type_position_error() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    function entry() -> u64 { var x = 1 return x(2) }
}
"#,
    );
    assert!(err.contains("cannot call 'x'"), "{err}");
    assert!(err.contains("local variable"), "{err}");
}

/// A bare-name call of a lib binding must use a receiver form.
#[test]
fn calling_a_lib_bare_name_is_a_type_position_error() {
    let err = compile_err_named(
        r#"
pragma fitsh 1.0.0
contract M {
    library [Oracle]
    function entry() -> u64 { return Oracle(1) }
}
"#,
        &[("Oracle".to_string(), oracle_addr())],
    );
    assert!(err.contains("cannot call 'Oracle'"), "{err}");
    assert!(err.contains("library binding"), "{err}");
}

/// Using a function name in a value position is a type-position error.
#[test]
fn unit_function_in_value_position_is_a_type_position_error() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    function inline h(x: u64) -> u64 { return x }
    function entry() -> u64 { var g = h return 1 }
}
"#,
    );
    assert!(err.contains("not a value"), "{err}");
    assert!(err.contains("'h' is a function"), "{err}");
}

/// A miss at all three layers is the unified `not find: <name>` diagnostic.
#[test]
fn unified_not_find_diagnostic() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    function entry() -> u64 { return no_such_thing(1) }
}
"#,
    );
    assert!(err.contains("not find: no_such_thing"), "{err}");
    // Position prefix (line:col) present.
    assert!(err.contains(": not find:"), "{err}");
}

/// Arity mismatch on a splice is a compile error.
#[test]
fn splice_arity_mismatch_is_an_error() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    function inline h(x: u64, y: u64) -> u64 { return x + y }
    function entry() -> u64 { return h(1) }
}
"#,
    );
    assert!(err.contains("'h' declares 2 parameter(s)"), "{err}");
}

/// A local shadows a same-named native at a call site (§3.2.3 order: ①locals
/// before ③native) — the shadow wins, the call is a type-position error.
#[test]
fn local_shadows_native_at_call_site() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    function entry() -> u64 { var len = 3 return len(0x01) }
}
"#,
    );
    assert!(err.contains("cannot call 'len'"), "{err}");
    assert!(err.contains("local variable"), "{err}");
}

// ---------------------------------------------------------------------------
// Early return / end rules inside a spliced body
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// WP-R6 (REFACTOR-LIST §6): statement-position early return in spliced bodies
// ---------------------------------------------------------------------------

/// A bare `return` (void exit) in a statement-position splice is legal since
/// WP-R6: it degrades to a bare `JMPSL` to the block tail — no result slot,
/// no value handling (statement position, "void exit in statement position skips the result slot").
#[test]
fn stmt_position_bare_early_return_compiles() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function inline f(x: u64) {
        if x > 1 { return } else { log('d', x) }
    }
    function entry(a: u64) -> u64 { f(a) return 1 }
}
"#;
    let _ = user_code(src, "entry").expect("bare early return splices");
}

/// `return e` inside a while body of a spliced function: legal since WP-R6
/// (statement position, any depth). Value-position call site: SlotExit
/// degradation — `[e][PUT slot][JMPSL -> before GET]`, fall-through tail PUT
/// into the slot, block tail `[GET slot]`. The golden bytes pin the exact
/// shape (slot 2 = `__f_ret_2`: entry local 0, callee param 1, result 2).
#[test]
fn golden_expr_position_early_return_slot_exit() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function inline f(x: u64) -> u64 {
        while x > 0 {
            if x == 5 { return 42 }
            x = x - 1
        }
        return 7
    }
    function entry(a: u64) -> u64 { return f(a) }
}
"#;
    let codes = user_code(src, "entry").expect("early return in while splices");
    assert_eq!(
        codes,
        vec![
            0x7f, 0x03, 0x44, 0x7c, 0x00, // ALLOC 3, ROLL0, PUT 0 (param a)
            0x80, 0x7c, 0x01, // GET0, PUT 1 (callee param __f_x_1 = a)
            // while x > 0
            0x81, 0x24, 0xa5, 0xe6, 0x00, 0x1a, // GET1, P0, GT, BRSLN +26
            // if x == 5 { return 42 }
            0x81, 0x20, 0x05, 0xa2, // GET1, PU8 5, EQ
            0xe5, 0x00, 0x04, // BRSL +4 (true -> then)
            0xfe, // else: NOP
            0xe2, 0x00, 0x07, // else skip over then
            // early return 42: [42][PUT 2][JMPSL -> before GET]
            0x20, 0x2a, //
            0x7c, 0x02, //
            0xe2, 0x00, 0x0c, //
            // x = x - 1; loop back-edge
            0x81, 0x25, 0xb1, 0x7c, 0x01, 0xe2, 0xff, 0xe0, //
            // fall-through tail: [7][PUT 2], block tail [GET 2]
            0x20, 0x07, 0x7c, 0x02, //
            0x7b, 0x02, //
            0xee, // RET
        ],
        "SlotExit shape: early PUT+JMPSL, tail PUT, block-tail GET"
    );
}

/// Fully-terminating body (`splice_terminates`): the tail GET is omitted and
/// the early return keeps the value on the stack — `[42][JMPSL -> block end]`
/// (no PUT, no GET; the trailing value of the tail if-else is the branch
/// value). Golden bytes pin the omission.
#[test]
fn golden_fully_terminating_omits_get() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function inline f(x: u64) -> u64 {
        while x > 0 {
            if x == 5 { return 42 }
            x = x - 1
        }
        if x > 99 { return 1 } else { return 2 }
    }
    function entry(a: u64) -> u64 { return f(a) }
}
"#;
    let codes = user_code(src, "entry").expect("fully-terminating early return splices");
    assert_eq!(
        codes,
        vec![
            0x7f, 0x02, 0x44, 0x7c, 0x00, // ALLOC 2, ROLL0, PUT 0 (param a)
            0x80, 0x7c, 0x01, // GET0, PUT 1 (callee param)
            // while x > 0
            0x81, 0x24, 0xa5, 0xe6, 0x00, 0x19, //
            // if x == 5 { return 42 }
            0x81, 0x20, 0x05, 0xa2, //
            0xe5, 0x00, 0x04, 0xfe, 0xe2, 0x00, 0x06, //
            // early return 42: [42][JMPSL +21] — value stays on the stack, no PUT
            0x20, 0x2a, //
            0xe2, 0x00, 0x15, //
            // x = x - 1; loop back-edge
            0x42, 0x81, 0x25, 0xb1, 0x7c, 0x01, 0xe2, 0xff, 0xe1, //
            // tail if-else: branch values (transparent WP-C form), no GET
            0x81, 0x20, 0x63, 0xa5, 0xe5, 0x00, 0x04, //
            0x26, // else branch value 2
            0xe2, 0x00, 0x01, // skip over then
            0x25, // then branch value 1
            0xee, // RET
        ],
        "StackExit shape: no result slot, early value on the stack, no tail GET"
    );
}

/// Statement-position splice with a valued early return and a following
/// statement: VoidExit degradation — `[e][POP][JMPSL -> block end]`, no
/// result slot. Golden bytes pin the shape.
#[test]
fn golden_stmt_position_early_return_void_exit() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function inline f(x: u64) {
        if x > 1 { return 99 } else { log('d', x) }
        log('d', x + 1)
    }
    function entry(a: u64) -> u64 { f(a) return 1 }
}
"#;
    let codes = user_code(src, "entry").expect("void-exit early return splices");
    assert_eq!(
        codes,
        vec![
            0x7f, 0x02, 0x44, // ALLOC 2 (no result slot), param prelude
            0x7c, 0x00, // ROLL0, PUT 0 (entry param a)
            0x80, 0x7c, 0x01, // GET0, PUT 1 (callee param __f_x_1 = a)
            // if x > 1
            0x81, 0x25, 0xa5, // GET1, P1, GT
            0xe5, 0x00, 0x07, // BRSL +7 (true -> then)
            // else: log('d', x)
            0x20, 0x64, 0x81, 0x90, //
            0xe2, 0x00, 0x06, // else skip over then
            // early return 99: [99][POP][JMPSL -> block end]
            0x20, 0x63, // PU8 99
            0x42, // POP
            0xe2, 0x00, 0x06, // JMPSL +6 (skips else tail + trailing log)
            // trailing log — skipped by the early return's jump
            0x20, 0x64, 0x81, 0x25, 0xb0, 0x90, //
            0x25, 0xee, // P1, RET (entry returns 1)
        ],
        "VoidExit shape: [e][POP][JMPSL], no result slot"
    );
}

/// Nested while/break mix with multiple return points: the caller's while
/// (with a `break`) and a spliced block containing its own while with an
/// early return plus a fall-through tail return — two patched exit points
/// and a LoopPatch break coexist in one function (orthogonal patch lists).
#[test]
fn golden_while_break_mix_and_multi_return_patch() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function inline g(x: u64) -> u64 {
        while x > 0 { return x + 100 }
        return 0
    }
    function entry(a: u64) -> u64 {
        while a > 10 {
            a = a - 1
            if a == 12 { break }
        }
        return g(a)
    }
}
"#;
    let codes = user_code(src, "entry").expect("break + spliced early return coexist");
    assert_eq!(
        codes,
        vec![
            0x7f, 0x03, 0x44, // ALLOC 3 (result slot 2 = __g_ret_2), prelude
            0x7c, 0x00, // ROLL0, PUT 0 (a)
            // caller while a > 10
            0x80, 0x20, 0x0a, 0xa5, 0xe6, 0x00, 0x16, //
            // a = a - 1
            0x80, 0x25, 0xb1, 0x7c, 0x00, //
            // if a == 12 { break }
            0x80, 0x20, 0x0c, 0xa2, 0xe5, 0x00, 0x04, 0xfe, //
            0xe2, 0x00, 0x03, // break -> loop tail (LoopPatch)
            0xe2, 0x00, 0x03, // else skip over then
            0xe2, 0xff, 0xe3, // loop back-edge
            // spliced g(a): param binding
            0x80, 0x7c, 0x01, // GET0, PUT 1
            // g's while x > 0
            0x81, 0x24, 0xa5, 0xe6, 0x00, 0x0c, //
            // early return x + 100: [x+100][PUT 2][JMPSL -> before GET]
            0x81, 0x20, 0x64, 0xb0, // GET1, PU8 100, ADD
            0x7c, 0x02, //
            0xe2, 0x00, 0x06, //
            0xe2, 0xff, 0xee, // loop back-edge
            // fall-through tail: [0][PUT 2], block tail [GET 2]
            0x24, 0x7c, 0x02, //
            0x7b, 0x02, //
            0xee, // RET
        ],
        "caller break (LoopPatch) and spliced early returns (exit patch) coexist"
    );
}

#[test]
fn rejects_unreachable_after_tail_return() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    function inline f(x: u64) -> u64 { return x log('d', 1) }
    function entry() -> u64 { return f(2u64) }
}
"#,
    );
    assert!(err.contains("unreachable code after 'return'"), "{err}");
}

/// Statements after a fully-returning if-else expression are unreachable —
/// rejected instead of silently running after the splice "returned".
#[test]
fn rejects_statements_after_fully_returning_if_else() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    function inline f(x: u64) -> u64 {
        if x > 1 { return 10 } else { return 20 }
        return 30
    }
    function entry() -> u64 { return f(2u64) }
}
"#,
    );
    assert!(err.contains("unreachable code"), "{err}");
}

// ---------------------------------------------------------------------------
// WP-R7 (REFACTOR-LIST §7): block-scope slot rollback
// ---------------------------------------------------------------------------

/// ALLOC para of a compiled function body (first two bytes: `ALLOC n`).
fn alloc_para(codes: &[u8]) -> u8 {
    assert_eq!(codes[0], 0x7f, "body must start with ALLOC");
    codes[1]
}

/// Two sibling `{}` blocks each declare a local: the second block reuses the
/// first block's slot (WP-R7 rollback), so the frame stays at two slots
/// (param + one recycled slot) and both PUTs carry the same index. Pre-R7
/// the second block would have taken slot 2 and the ALLOC para would be 3.
#[test]
fn sibling_blocks_reuse_the_slot_segment() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function entry(a: u64) -> u64 {
        { var t = a }
        { var u = a }
        return a
    }
}
"#;
    let codes = user_code(src, "entry").expect("sibling blocks compile");
    assert_eq!(
        codes,
        vec![
            0x7f, 0x02, // ALLOC 2 (a + one recycled slot)
            0x44, 0x7c, 0x00, // ROLL0, PUT 0 (param a)
            0x80, 0x7c, 0x01, // block 1: GET0, PUT 1 (t)
            0x80, 0x7c, 0x01, // block 2: GET0, PUT 1 (u — slot reused)
            0x80, 0xee, // GET0, RET
        ],
        "sibling blocks share the slot segment"
    );
    assert_eq!(alloc_para(&codes), 2);
}

/// A name bound inside a block goes out of scope with the block: a sibling
/// block may redeclare the same name (pre-R7 this was "symbol 'i' already
/// bound"), and a reference after the block is a compile error instead of a
/// silent read of a recycled slot.
#[test]
fn sibling_blocks_redeclare_same_name_and_dead_name_is_not_find() {
    let ok = r#"
pragma fitsh 1.0.0
contract M {
    function entry(a: u64) -> u64 {
        { var i = a }
        { var i = a + 1 }
        return a
    }
}
"#;
    let _ = user_code(ok, "entry").expect("sibling same-name redeclaration compiles");

    let dead = r#"
pragma fitsh 1.0.0
contract M {
    function entry(a: u64) -> u64 {
        { var t = a }
        return t
    }
}
"#;
    let err = compile_err(dead);
    assert!(err.contains("not find: t"), "{err}");
}

/// Sequential splices of one inline helper reuse the same slot segment: the
/// second splice's parameter takes back the first splice's slot, so the ALLOC
/// para stays at two (param + one recycled slot; pre-R7: three). The bytes
/// stay byte-identical to the hand-written twin (golden law, WP-C).
#[test]
fn sequential_splices_reuse_the_slot_segment() {
    let inlined = r#"
pragma fitsh 1.0.0
contract M {
    function inline d2(x: u64) -> u64 { return x * 2 }
    function entry(a: u64) -> u64 { return d2(a) + d2(a + 3) }
}
"#;
    let hand = r#"
pragma fitsh 1.0.0
contract M {
    function entry(a: u64) -> u64 {
        return { var __d2_x_0 = a __d2_x_0 * 2 } + { var __d2_x_1 = a + 3 __d2_x_1 * 2 }
    }
}
"#;
    let a = user_code(inlined, "entry").expect("inlined compiles");
    let b = user_code(hand, "entry").expect("hand-written compiles");
    assert_eq!(a, b, "spliced bytes must equal the hand-written body");
    // Both splice scopes rolled back: one shared callee-param slot besides `a`.
    assert_eq!(alloc_para(&a), 2, "sequential splices reuse the slot");
}

/// A splice whose body nests blocks with locals, spliced twice: each splice
/// exit rolls back the whole segment (param + body locals, including the
/// nested-block ones), and the hand-written twin — which spells every
/// hygienic name and nests the same blocks — compiles byte-identically under
/// the same allocator + rollback (the WP-R7 red line: no splice-side-only
/// rollback; both sides share the scope mechanism). The nested scope is a
/// while body: in a value-position splice body a bare `{}` parses as a VALUE
/// block (its tail must be a value), while a while body is always a
/// statement block.
#[test]
fn splice_with_nested_block_locals_matches_handwritten_twin() {
    let inlined = r#"
pragma fitsh 1.0.0
contract M {
    function inline h(x: u64) -> u64 {
        var t = x + 1
        while t < 9 {
            var u = t + 1
            t = u
        }
        return t
    }
    function entry(a: u64) -> u64 { return h(a) + h(a + 1) }
}
"#;
    let hand = r#"
pragma fitsh 1.0.0
contract M {
    function entry(a: u64) -> u64 {
        return {
            var __h_x_0 = a
            var __h_t_1 = __h_x_0 + 1
            while __h_t_1 < 9 {
                var __h_u_2 = __h_t_1 + 1
                __h_t_1 = __h_u_2
            }
            __h_t_1
        } + {
            var __h_x_3 = a + 1
            var __h_t_4 = __h_x_3 + 1
            while __h_t_4 < 9 {
                var __h_u_5 = __h_t_4 + 1
                __h_t_4 = __h_u_5
            }
            __h_t_4
        }
    }
}
"#;
    let a = user_code(inlined, "entry").expect("inlined compiles");
    let b = user_code(hand, "entry").expect("hand-written compiles");
    assert_eq!(
        a, b,
        "spliced nested-block bytes equal the hand-written twin"
    );
}

/// Deep nesting: each level's locals roll back to its own watermark, so a
/// sibling after the nest reuses the innermost segment. The whole function
/// stays at two concurrent locals (`keep` + one recycled slot for x1/x2/x3/s;
/// pre-R7: five slots, ALLOC 6).
#[test]
fn deep_nesting_rolls_back_per_level() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function entry(a: u64) -> u64 {
        var keep = 0
        { var x1 = a + 1
            { var x2 = x1 + 1
                { var x3 = x2 + 1 keep = x3 } } }
        { var s = a + 2 }
        return keep
    }
}
"#;
    let codes = user_code(src, "entry").expect("deep nesting compiles");
    assert_eq!(
        alloc_para(&codes),
        5,
        "keep(1) + three live nesting levels; inner levels and the sibling recycle"
    );
}

/// 255 approach: 300 sibling blocks with distinct locals never exceed the
/// wall — the slots recycle, so the frame needs a single local slot. The
/// same source failed pre-R7 at slot 255 ("slot 255 exceeds limit").
#[test]
fn sibling_blocks_lift_the_255_wall() {
    let mut body = String::new();
    for i in 0..300 {
        body.push_str(&format!("{{ var v{i} = {i} }} "));
    }
    let src = format!(
        r#"
pragma fitsh 1.0.0
contract M {{
    function entry() -> u64 {{
        {body}
        return 7
    }}
}}
"#
    );
    let codes = user_code(&src, "entry").expect("300 sibling blocks compile");
    assert_eq!(alloc_para(&codes), 1, "all siblings share one slot");
}

/// The limit mechanism itself is unchanged: 255 concurrent locals in one
/// block compile (max slot index 254), the 256th hits the wall with the
/// pre-R7 message.
#[test]
fn concurrent_limit_unchanged_255_ok_256_rejected() {
    let mut ok_body = String::new();
    for i in 0..255 {
        ok_body.push_str(&format!("var w{i} = {i} "));
    }
    let ok = format!(
        r#"
pragma fitsh 1.0.0
contract M {{
    function entry() -> u64 {{
        {ok_body}
        return 7
    }}
}}
"#
    );
    let codes = user_code(&ok, "entry").expect("255 concurrent locals compile");
    assert_eq!(alloc_para(&codes), 255);

    let mut full_body = String::new();
    for i in 0..256 {
        full_body.push_str(&format!("var w{i} = {i} "));
    }
    let full = format!(
        r#"
pragma fitsh 1.0.0
contract M {{
    function entry() -> u64 {{
        {full_body}
        return 7
    }}
}}
"#
    );
    let err = compile_err(&full);
    assert!(err.contains("exceeds limit"), "{err}");
}

/// `end` as the body's natural fall-through (void helper) is fine.
#[test]
fn void_helper_with_explicit_end_splices() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function inline emit(x: u64) { log('d', x) end }
    function entry(a: u64) -> u64 { emit(a) return a }
}
"#;
    let _ = user_code(src, "entry").expect("tail end is the natural fall-through");
}

// ---------------------------------------------------------------------------
// Namespace rules (§3.2.3: one namespace for unit functions ∪ symbols)
// ---------------------------------------------------------------------------

#[test]
fn rejects_inline_redeclaration_against_const() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    const dup = 5
    function inline dup(x: u64) -> u64 { return x }
    function entry() -> u64 { return dup(1) }
}
"#,
    );
    assert!(err.contains("redeclaration"), "{err}");
}

#[test]
fn rejects_const_redeclaration_against_function() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    function dup(x: u64) -> u64 { return x }
    const dup = 5
    function entry() -> u64 { return dup(1) }
}
"#,
    );
    assert!(err.contains("redeclaration"), "{err}");
}

#[test]
fn rejects_inline_redeclaration_against_function() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    function dup(x: u64) -> u64 { return x }
    function inline dup(y: u64) -> u64 { return y }
    function entry() -> u64 { return 1 }
}
"#,
    );
    assert!(err.contains("redeclaration"), "{err}");
}

/// An inline function takes no function-table slot: the contract keeps only
/// the real function, and `self.<inline-name>` does not resolve.
#[test]
fn inline_function_has_no_function_table_identity() {
    let src = r#"
pragma fitsh 1.0.0
contract M {
    function inline h(x: u64) -> u64 { return x }
    function entry() -> u64 { return h(1u64) }
}
"#;
    let (contract, ..) = crate::fitshc::compile(src).expect("compiles");
    let sto = contract.into_sto();
    assert_eq!(sto.userfuncs.len(), 1, "only entry is in the table");
    // self.h() must not resolve: the T3 table excludes inline names.
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    function inline h(x: u64) -> u64 { return x }
    function entry() -> u64 { return self.h(1) }
}
"#,
    );
    assert!(err.contains("not found in this contract"), "{err}");
}

// ---------------------------------------------------------------------------
// Unit-composition driver interface (§3.2.6)
// ---------------------------------------------------------------------------

/// `scan_unit_functions` + `compile_unit_body` compose a custom unit: a
/// "test body" made of one root function plus the inline helpers only (the
/// WP-H shape) — the root splices the helper, the helper list is the whole
/// unit the driver passed. Demonstrates the interface from the outside.
#[test]
fn unit_composition_driver_interface_builds_custom_unit() {
    use crate::fitshc::{compile_unit_body, scan_unit_functions};
    use crate::lang::Tokenizer;

    let src = r#"
function root(a: u64) -> u64 { return helper(a) + 1 }
function helper(x: u64) -> u64 { return x * 2 }
function other(y: u64) -> u64 { return y }
"#;
    let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
    let all = scan_unit_functions(&tokens, &spans, None).unwrap();
    assert_eq!(all.len(), 3, "root, helper and other are all scanned");

    // The driver's decision: root + helper only ("other" is out of the
    // unit — a bare call to it inside this unit must not find).
    let unit: Vec<_> = all
        .iter()
        .filter(|f| f.name == "root" || f.name == "helper")
        .cloned()
        .collect();
    let root = all.iter().find(|f| f.name == "root").unwrap();

    let (_ir, compiled, _smap) = compile_unit_body(
        root.tokens.clone(),
        &root.spans,
        vec![("a".to_string(), crate::value::ValueTy::U64)],
        &[],
        &[],
        false,
        &[],
        None,
        &Default::default(),
        unit,
        &Default::default(),
    )
    .expect("custom unit compiles");
    let codes = match compiled {
        crate::fitshc::CompiledCode::Bytecode(c) => c,
        crate::fitshc::CompiledCode::IrCode(_) => panic!("expected bytecode, got ircode"),
    };
    assert!(!codes.is_empty());

    // And with "helper" out of the unit, the same root body must fail with
    // the unified not-find — the driver's composition is the only scope.
    let unit_without_helper: Vec<_> = all.iter().filter(|f| f.name == "root").cloned().collect();
    let err = match compile_unit_body(
        root.tokens.clone(),
        &root.spans,
        vec![("a".to_string(), crate::value::ValueTy::U64)],
        &[],
        &[],
        false,
        &[],
        None,
        &Default::default(),
        unit_without_helper,
        &Default::default(),
    ) {
        Ok(_) => panic!("helper out of unit must not resolve"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("not find: helper"), "{err}");
}

/// The scan excludes external / bytecode / rv64im / bodyless declarations
/// and flags inline ones.
#[test]
fn scan_unit_functions_exclusions_and_flags() {
    use crate::fitshc::scan_unit_functions;
    use crate::lang::Tokenizer;

    let src = r#"
function plain(a: u64) -> u64 { return a }
function inline help(b: u64) -> u64 { return b }
function ircode f1(c: u64) -> u64 { return c }
function external f2(d: u64) -> u64 { return d }
function bytecode f3() { CODE_CALL 0 0xe85fde5d }
function rv64im kern(data: bytes) -> bytes
function bodyless(e: u64) -> u64
"#;
    let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
    let got = scan_unit_functions(&tokens, &spans, None).unwrap();
    let mut names: Vec<(String, bool)> =
        got.iter().map(|f| (f.name.clone(), f.is_inline)).collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            ("f1".to_string(), false), // ircode: fitsh body, spliceable
            ("help".to_string(), true),
            ("plain".to_string(), false),
        ],
        "external/bytecode/rv64im/bodyless are excluded"
    );
}

/// Contract blocks are separate units: a bare call across sibling blocks
/// does not resolve (T6 multi-contract isolation, same rule for splicing).
#[test]
fn sibling_contract_blocks_are_separate_units() {
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract A {
    function entry() -> u64 { return mk(1) }
}
contract B {
    function mk(x: u64) -> u64 { return x }
}
"#,
    );
    assert!(err.contains("not find: mk"), "{err}");
}
