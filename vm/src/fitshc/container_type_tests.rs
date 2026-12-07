//! M3-container tests (plan §3.6 D9 / §3.1 / §3.4 / A6 / A10):
//! flat container annotations `list<T>` and `map<K, V>`, grammar & negative
//! matrix, pre-scanner `<...>` support, exact literal/index/map-key/builtin
//! checking, L1 propagation (including `coll[i].x = v` struct-item patches),
//! external Compo wire + zero-byte equivalence, and bare list/map compatibility.

use crate::fitshc::collect::{
    collect_bodyless_functions, scan_func_container_sigs, scan_func_shapes_with_rv64im,
    scan_unit_functions,
};
use crate::fitshc::compile;
use crate::fitshc::debug_flavor::{Flavor, strip_for_flavor};
use crate::ir::{ContainerElemShape, ContainerTypeShape};
use crate::lang::Tokenizer;
use crate::rt::{FnParamShape, calc_func_sign};
use crate::value::ValueTy;

fn function_code(src: &str, name: &str) -> Vec<u8> {
    let (contract, ..) = compile(src).unwrap_or_else(|e| panic!("expected compile ok, got: {e}"));
    let sto = contract.into_sto();
    let func = sto
        .userfuncs
        .iter()
        .find(|f| f.sign.0 == calc_func_sign(name))
        .unwrap_or_else(|| panic!("compiled function {name}"));
    func.code_stuff.data.to_vec()
}

/// CHANGES C4: compile one function's bytes at an explicit guard level (the
/// plain `compile` entry is pinned to the compiler default L2). The A10
/// container-annotation parity is LEVEL-RELATED since C5-2: L0/L1 keep the
/// zero-byte law (no boundary guards armed), L2+ carries the boundary walks
/// on `external` signatures ("annotation erasure waxes and wanes with the guards").
fn function_code_at_level(
    src: &str,
    name: &str,
    level: crate::lang::syntax::GuardLevel,
) -> Vec<u8> {
    let fc = crate::fitshc::compile_with_rv64im_flavor_at_opts(
        None,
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
    .unwrap_or_else(|e| panic!("expected compile ok, got: {e}"));
    let (contract, ..) = fc.release;
    let sto = contract.into_sto();
    let func = sto
        .userfuncs
        .iter()
        .find(|f| f.sign.0 == calc_func_sign(name))
        .unwrap_or_else(|| panic!("compiled function {name}"));
    func.code_stuff.data.to_vec()
}

fn compile_err(src: &str) -> String {
    match compile(src) {
        Ok(_) => panic!("expected compile failure, but succeeded for:\n{src}"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn grammar_valid_flat_list_and_map_types() {
    let src = r#"
pragma fitsh 1.0.0
contract FlatTypes {
    struct Point { x: u64, y: u64 }
    struct Token { id: u64, name: bytes }

    function external all_scalars(
        a: list<bool>,
        b: list<u8>,
        c: list<u16>,
        d: list<u32>,
        e: list<u64>,
        f: list<u128>,
        g: list<bytes>,
        h: list<address>,
        i: list<Point>,
        j: list<Token>,
    ) -> list<Point> {
        return i
    }

    function external map_keys_and_vals(
        m1: map<u8, bool>,
        m2: map<u16, u32>,
        m3: map<u32, u64>,
        m4: map<u64, u128>,
        m5: map<u128, bytes>,
        m6: map<bytes, address>,
        m7: map<address, Point>,
        m8: map<Point, Token>,
    ) -> (map<Point, Token>) {
        return m8
    }

    function external bare_dynamic(a: list, b: map) -> tuple {
        var x: list = list { 1, "mixed", true }
        var y: map = map { "k": 1, 2: "v" }
        var z: tuple = tuple { 1, "ok" }
        append(a, 1)
        append(a, "str")
        insert(b, "k", 1)
        insert(b, 2, "v")
        return z
    }
}
"#;
    let (contract, ..) = compile(src).expect("all valid flat container types compile");
    let sto = contract.into_sto();
    // Wire types of every list<T> / map<K, V> parameter and return stay ValueTy::Compo.
    let f1 = sto
        .userfuncs
        .iter()
        .find(|f| f.sign.0 == calc_func_sign("all_scalars"))
        .unwrap();
    let f1_ret = f1.pmdf.output_type().unwrap();
    let f1_params = f1.pmdf.param_types().unwrap();
    assert_eq!(f1_ret, Some(ValueTy::Compo));
    assert_eq!(f1_params, vec![ValueTy::Compo; 10]);

    let f2 = sto
        .userfuncs
        .iter()
        .find(|f| f.sign.0 == calc_func_sign("map_keys_and_vals"))
        .unwrap();
    assert_eq!(f2.pmdf.output_type().unwrap(), Some(ValueTy::Compo));
    assert_eq!(f2.pmdf.param_types().unwrap(), vec![ValueTy::Compo; 8]);
}

#[test]
fn grammar_rejects_nested_ref_tuple_nil_and_bool_map_key() {
    let cases: &[(&str, &str)] = &[
        // Nested containers (both signature and local var positions)
        (
            "contract C { function f(a: list<list<u8>>) -> u64 { return 0 } }",
            "nested container",
        ),
        (
            "contract C { function f() -> u64 { var l: list<list<u8>> = list { } return 0 } }",
            "nested container",
        ),
        (
            "contract C { function f(a: list<map<u64, u64>>) -> u64 { return 0 } }",
            "nested container",
        ),
        (
            "contract C { function f(a: map<u64, list<u8>>) -> u64 { return 0 } }",
            "nested container",
        ),
        (
            "contract C { function f(a: map<list<u8>, u64>) -> u64 { return 0 } }",
            "nested container",
        ),
        (
            "contract C { function f() -> map<u64, map<u64, u64>> { return map { } } }",
            "nested container",
        ),
        // Reference-form struct inside container
        (
            "contract C { struct Point { x: u64 } function f(a: list<ref Point>) -> u64 { return 0 } }",
            "reference-form structs are forbidden inside containers",
        ),
        (
            "contract C { struct Point { x: u64 } function f() -> u64 { var l: list<ref Point> = list { } return 0 } }",
            "reference-form structs are forbidden inside containers",
        ),
        (
            "contract C { struct Point { x: u64 } function f(a: map<ref Point, u64>) -> u64 { return 0 } }",
            "reference-form structs are forbidden inside containers",
        ),
        (
            "contract C { struct Point { x: u64 } function f(a: map<u64, ref Point>) -> u64 { return 0 } }",
            "reference-form structs are forbidden inside containers",
        ),
        // Tuple generic / tuple inside container
        (
            "contract C { function f(a: tuple<u64>) -> u64 { return 0 } }",
            "tuple<T...>",
        ),
        (
            "contract C { function f() -> u64 { var t: tuple<u64> = tuple { 1 } return 0 } }",
            "tuple<T...>",
        ),
        (
            "contract C { function f(a: list<tuple>) -> u64 { return 0 } }",
            "nested container/tuple",
        ),
        (
            "contract C { function f(a: map<u64, tuple>) -> u64 { return 0 } }",
            "nested container/tuple",
        ),
        // Nil / bool key / unknown type / arity / SG6 unclosed
        (
            "contract C { function f(a: list<nil>) -> u64 { return 0 } }",
            "nil",
        ),
        (
            "contract C { function f(a: map<nil, u64>) -> u64 { return 0 } }",
            "nil",
        ),
        (
            "contract C { function f(a: map<u64, nil>) -> u64 { return 0 } }",
            "nil",
        ),
        (
            "contract C { function f(a: map<bool, u64>) -> u64 { return 0 } }",
            "not a valid map key",
        ),
        (
            "contract C { function f() -> u64 { var m: map<bool, u64> = map { } return 0 } }",
            "not a valid map key",
        ),
        (
            "contract C { function f(a: list<NoSuch>) -> u64 { return 0 } }",
            "unknown container element type",
        ),
        (
            "contract C { function f() -> u64 { var l: list<u64, u64> = list { } return 0 } }",
            "takes exactly one",
        ),
        (
            "contract C { function f() -> u64 { var m: map<u64> = map { } return 0 } }",
            "expected ','",
        ),
        (
            "contract C { function f() -> u64 { var l: list<> = list { } return 0 } }",
            "unsupported symbol '<>'",
        ),
        (
            "contract C { function f() -> u64 { var l: list< > = list { } return 0 } }",
            "expected container element type",
        ),
        (
            "contract C { function f() -> u64 { var l: list<u64 = list { } return 0 } }",
            "expected '>'",
        ),
        // Deferred initialization rejected
        (
            "contract C { function f() -> u64 { var l: list<u64> return 0 } }",
            "must have an initializer",
        ),
        // `is list<T>` rejected
        (
            "contract C { function f(x: list) -> bool { return x is list<u64> } }",
            "does not support parameterized container type",
        ),
        // `ref list<u64>` rejected (C4)
        (
            "contract C { function f(x: ref list<u64>) -> u64 { return 0 } }",
            "exclusive to struct types",
        ),
    ];
    for (src, needle) in cases {
        let err = compile_err(src);
        assert!(
            err.contains(needle),
            "expected '{needle}' in error:\n  err: {err}\n  src: {src}"
        );
    }
}

#[test]
fn prescanners_and_debug_flavor_handle_angle_brackets() {
    let src = r#"
pragma fitsh 1.0.0
contract Scanned {
    struct Point { x: u64, y: u64 }
    function external split_sig(m: map<u64, bytes>, l: list<Point>) -> map<Point, u64>
    function inline helper(m: map<u64, bytes>, l: list<Point>) -> list<Point> {
        return l
    }
    function external run(m: map<u64, bytes>, l: list<Point>) -> map<u64, bytes> {
        debug var tmp: map<u64, u64> = map { 1u64: 2u64 }
        return m
    }
}
"#;
    let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();

    // `scan_func_shapes_with_rv64im`: comma inside `map<u64, bytes>` stays in param 1.
    let shapes = scan_func_shapes_with_rv64im(&tokens);
    assert_eq!(
        shapes[&calc_func_sign("split_sig")].shape,
        FnParamShape::Typed(2)
    );
    assert_eq!(shapes[&calc_func_sign("run")].shape, FnParamShape::Typed(2));

    // `collect_bodyless_functions`: `-> map<Point, u64>` skips whole.
    let bodyless = collect_bodyless_functions(src).unwrap();
    assert_eq!(bodyless.len(), 1);
    assert_eq!(bodyless[0].name, "split_sig");

    // `scan_unit_functions`: inline helper registers with full container sideband.
    let unit_fns = scan_unit_functions(&tokens, &spans, None).unwrap();
    assert_eq!(unit_fns.len(), 1);
    assert_eq!(unit_fns[0].name, "helper");
    assert_eq!(
        unit_fns[0].param_containers,
        vec![
            Some(ContainerTypeShape::Map(
                ContainerElemShape::Scalar(ValueTy::U64),
                ContainerElemShape::Scalar(ValueTy::Bytes),
            )),
            Some(ContainerTypeShape::List(ContainerElemShape::Struct(
                "Point".into()
            ))),
        ]
    );
    assert_eq!(
        unit_fns[0].ret_container,
        Some(ContainerTypeShape::List(ContainerElemShape::Struct(
            "Point".into()
        )))
    );

    // `scan_func_container_sigs`: compile-time exact table for call-site boundary checks.
    let (rets, params) = scan_func_container_sigs(&tokens);
    assert_eq!(
        rets.get(&calc_func_sign("split_sig")),
        Some(&ContainerTypeShape::Map(
            ContainerElemShape::Struct("Point".into()),
            ContainerElemShape::Scalar(ValueTy::U64),
        ))
    );
    assert_eq!(params.get(&calc_func_sign("run")).unwrap().len(), 2);

    // `debug_flavor`: release strips `debug var tmp: map<u64, u64> = map { 1u64: 2u64 }` cleanly
    // without cutting at the comma inside `map<u64, u64>` or `-> map<u64, bytes>`.
    let (rel_toks, _, info) = strip_for_flavor(tokens, spans, Flavor::Release, None).unwrap();
    assert!(info.markers_present);
    assert!(
        !rel_toks
            .iter()
            .any(|t| matches!(t, crate::Token::Identifier(s) if s == "tmp")),
        "debug-marked map declaration must be stripped whole in release flavor"
    );
}

#[test]
fn r5_hygiene_keeps_both_type_names_in_map_annotation() {
    // Inline function has parameter named `Val` colliding with struct `Val`
    // in `map<Key, Val>` — both `Key` and `Val` inside the `<...>` type
    // annotation must survive hygienic renaming untouched.
    let src = r#"
pragma fitsh 1.0.0
contract Hygiene {
    struct Key { k: u64 }
    struct Val { v: u64 }
    function inline make_map(Val: u64) -> map<Key, Val> {
        var m: map<Key, Val> = map { }
        var x = Val
        return m
    }
    function external run() -> u64 {
        var m = make_map(7u64)
        insert(m, Key { k: 1 }, Val { v: 7 })
        var got = m[Key { k: 1 }]
        return got.v
    }
}
"#;
    let _ = compile(src).expect("both K and V type names inside map<K, V> survive R5 hygiene");
}

#[test]
fn literals_exact_match_and_empty_containers() {
    // Valid typed literals and empty-container typing.
    let ok_src = r#"
pragma fitsh 1.0.0
contract LitOk {
    struct Point { x: u64, y: u64 }
    function external f() -> u64 {
        var l1: list<u64> = list { 1u64, 2u64 }
        var l2: list<u64> = [3u64, 4u64]
        var l3: list<u64> = list { }
        var l4: list<u64> = []
        var l5: list<u64> = new_list()
        var m1: map<u64, bytes> = map { 1u64: "a", 2u64: "b" }
        var m2: map<u64, bytes> = map { }
        var m3: map<u64, bytes> = new_map()
        var pts: list<Point> = list { Point { x: 1, y: 2 } }
        var mp: map<Point, u64> = map { Point { x: 1, y: 2 }: 9u64 }
        append(l3, 5u64)
        insert(m2, 1u64, "ok")
        return l1[0] + l2[0] + pts[0].x + mp[Point { x: 1, y: 2 }]
    }
}
"#;
    let _ = compile(ok_src).expect("exact container literals compile");

    // Inexact / mismatched literals rejected.
    let bad_cases: &[(&str, &str)] = &[
        (
            "contract C { function f() -> u64 { var l: list<u64> = list { 1, 2 } return 0 } }",
            "requires exact type `u64`, got `u8`",
        ),
        (
            "contract C { function f() -> u64 { var l: list<u64> = [1, 2] return 0 } }",
            "requires exact type `u64`, got `u8`",
        ),
        (
            "contract C { function f() -> u64 { var m: map<u64, bytes> = map { 1: \"a\" } return 0 } }",
            "key #0 requires exact type `u64`, got `u8`",
        ),
        (
            "contract C { function f() -> u64 { var m: map<u64, bytes> = map { 1u64: 2u64 } return 0 } }",
            "value #0 requires exact type `bytes`, got `u64`",
        ),
        (
            "contract C { function f() -> u64 { var l: list<u64> = map { } return 0 } }",
            "got a `map` literal",
        ),
        (
            "contract C { function f() -> u64 { var m: map<u64, u64> = list { } return 0 } }",
            "got a `list` literal",
        ),
        (
            "contract C { struct A { x: u64 } struct B { x: u64 } function f() -> u64 { var l: list<A> = list { B { x: 1 } } return 0 } }",
            "requires exact type `A`, got `B`",
        ),
        (
            "contract C { struct A { x: u64 } function f() -> u64 { var l: list<A> = list { ref A { x: 1 } } return 0 } }",
            "requires exact type `A`, got `ref A`",
        ),
        // No covariance on whole-container assignment.
        (
            "contract C { function f() -> u64 { var a: list<u8> = list { 1 } var b: list<u64> = a return 0 } }",
            "no covariance",
        ),
        // Untyped bare list cannot satisfy typed container without `as`.
        (
            "contract C { function f() -> u64 { var raw = list { 1u64 } var b: list<u64> = raw return 0 } }",
            "exact container match required",
        ),
        // Dynamic element inside typed literal rejected. C2: `d[0]` on a
        // bare-dynamic `list` receiver is a table-unmodeled shape -> `Opaque`
        // (same exact-match error + `as T` hint; desc was "unknown" pre-C2).
        (
            "contract C { function f(d: list) -> u64 { var l: list<u64> = list { d[0] } return 0 } }",
            "requires exact type `u64`, got opaque",
        ),
    ];
    for (src, needle) in bad_cases {
        let err = compile_err(src);
        assert!(
            err.contains(needle),
            "expected '{needle}' in error:\n  err: {err}\n  src: {src}"
        );
    }
}

#[test]
fn container_ops_exact_checks_and_l1_propagation() {
    // All valid operations + L1 read propagation + struct value-item container patch.
    let ok_src = r#"
pragma fitsh 1.0.0
contract OpsOk {
    struct Point { x: u64, y: u64 }

    function inline sum_first(l: list<u64>) -> u64 {
        return l[0]
    }

    function external run(l: list<u64>, m: map<u64, bytes>) -> u64 {
        append(l, 10u64)
        insert(l, 0, 20u64)
        l[0] = 30u64
        l[0] += 5
        var v: u64 = l[0]
        var f = take_first(l)
        var b = take_last(l)
        var l2: list<u64> = clone(l)
        merge(l2, list { 1u64 })
        var s = sum_first(l2)

        insert(m, 1u64, "hello")
        m[1u64] = "world"
        var has: bool = has_key(m, 1u64)
        var mv: bytes = m[1u64]
        var ks: list<bytes> = keys(m)
        var vs: list<bytes> = values(m)
        remove(m, 1u64)
        clear(m)

        // Value-form struct inside typed list: `pts[0]` gets L1 `Struct(Point)`
        // so `.x` reads and `pts[0].x = 9u64` patches via `FieldBaseKind::ItemGet`.
        var pts: list<Point> = list { Point { x: 1, y: 2 } }
        pts[0].x = 9u64
        pts[0].x += 1
        var px = pts[0].x

        return v + f + b + s + px
    }
}
"#;
    let _ = compile(ok_src).expect("all exact container operations compile");

    // Negative operation checks (A6 / CN26).
    let bad_ops: &[(&str, &str)] = &[
        // append element mismatch
        (
            "contract C { function f() -> u64 { var l: list<u64> = list { 1u64 } append(l, 1) return 0 } }",
            "append() on `list<u64>`: element requires exact type `u64`, got `u8`",
        ),
        (
            "contract C { function f() -> u64 { var l: list<u64> = list { 1u64 } append(l, \"a\") return 0 } }",
            "append() on `list<u64>`: element requires exact type `u64`, got `bytes`",
        ),
        // append on map
        (
            "contract C { function f() -> u64 { var m: map<u64, u64> = map { } append(m, 1u64) return 0 } }",
            "`append()` requires a `list`",
        ),
        // insert element / key mismatch
        (
            "contract C { function f() -> u64 { var l: list<u64> = list { } insert(l, 0, 1) return 0 } }",
            "insert() on `list<u64>`: value requires exact type `u64`, got `u8`",
        ),
        (
            "contract C { function f() -> u64 { var l: list<u64> = list { } insert(l, \"k\", 1u64) return 0 } }",
            "expects an unsigned integer index",
        ),
        (
            "contract C { function f() -> u64 { var m: map<u64, bytes> = map { } insert(m, 1, \"a\") return 0 } }",
            "map key requires exact type `u64`, got `u8`",
        ),
        (
            "contract C { function f() -> u64 { var m: map<u64, bytes> = map { } insert(m, 1u64, 2u64) return 0 } }",
            "insert() on `map<u64, bytes>`: value requires exact type `bytes`, got `u64`",
        ),
        // l[i] = e / m[k] = e / m[k] / l[i] += v
        (
            "contract C { function f() -> u64 { var l: list<u64> = list { 1u64 } l[0] = 2 return 0 } }",
            "`list<u64>` item assignment requires exact type `u64`, got `u8`",
        ),
        (
            "contract C { function f() -> u64 { var l: list<u64> = list { 1u64 } l[0] += 1u128 return 0 } }",
            "widens `u64` with `u128` to `u128`",
        ),
        (
            "contract C { function f() -> u64 { var l: list<bytes> = list { \"a\" } l[0] += 1 return 0 } }",
            "requires a uint element type",
        ),
        (
            "contract C { function f() -> u64 { var m: map<u64, u64> = map { } return m[1] } }",
            "map key requires exact type `u64`, got `u8`",
        ),
        (
            "contract C { function f() -> u64 { var m: map<u64, u64> = map { } m[\"k\"] = 1u64 return 0 } }",
            "map key requires exact type `u64`, got `bytes`",
        ),
        (
            "contract C { function f() -> u64 { var m: map<u64, u64> = map { } m[1u64] = 1 return 0 } }",
            "`map<u64, u64>` item assignment requires exact type `u64`, got `u8`",
        ),
        // has_key / remove exact key
        (
            "contract C { function f() -> bool { var m: map<u64, u64> = map { } return has_key(m, 1) } }",
            "map key requires exact type `u64`, got `u8`",
        ),
        (
            "contract C { function f() -> u64 { var m: map<u64, u64> = map { } remove(m, \"k\") return 0 } }",
            "map key requires exact type `u64`, got `bytes`",
        ),
        // keys / values / take_first wrong kind
        (
            "contract C { function f() -> u64 { var l: list<u64> = list { } var k = keys(l) return 0 } }",
            "`keys()` requires a `map`",
        ),
        (
            "contract C { function f() -> u64 { var m: map<u64, u64> = map { } var x = take_first(m) return 0 } }",
            "`take_first()` requires a `list`",
        ),
        // merge exact match
        (
            "contract C { function f() -> u64 { var a: list<u64> = list { } var b: list<u8> = list { 1 } merge(a, b) return 0 } }",
            "no covariance",
        ),
        // inline parameter and return exact check
        (
            "contract C { function inline h(l: list<u64>) -> u64 { return l[0] } function f() -> u64 { return h(list { 1 }) } }",
            "requires exact type `u64`, got `u8`",
        ),
        (
            "contract C { function inline h() -> list<u64> { return list { 1 } } function f() -> u64 { var l = h() return 0 } }",
            "requires exact type `u64`, got `u8`",
        ),
        // external function return exact check (compile-time only)
        (
            "contract C { function external f() -> list<u64> { return list { 1, 2 } } }",
            "requires exact type `u64`, got `u8`",
        ),
        (
            "contract C { function external f(a: list<u8>) -> list<u64> { return a } }",
            "no covariance",
        ),
        // Struct inside typed list still enforces exact field write
        (
            "contract C { struct Point { x: u64, y: u64 } function f() -> u64 { var pts: list<Point> = list { Point { x: 1, y: 2 } } pts[0].x = 9 return 0 } }",
            "field write must match the field's type exactly",
        ),
    ];
    for (src, needle) in bad_ops {
        let err = compile_err(src);
        assert!(
            err.contains(needle),
            "expected '{needle}' in error:\n  err: {err}\n  src: {src}"
        );
    }
}

#[test]
fn container_annotations_emit_zero_bytes() {
    // A10 / D2 / D9 byte-identity pair 1: external signature + local typed
    // containers + inline typed container helper vs all `<...>` annotations
    // removed must compile to byte-identical bytecode (zero runtime loop,
    // zero casts, zero guards).
    let annotated = r#"
pragma fitsh 1.0.0
contract ZeroByte {
    function inline push_and_read(xs: list<u64>, v: u64) -> u64 {
        append(xs, v)
        return xs[0]
    }

    function external run(l: list<u64>, m: map<u64, bytes>) -> list<u64> {
        var local_l: list<u64> = list { 1u64, 2u64 }
        var empty_l: list<u64> = list { }
        var local_m: map<u64, bytes> = map { 1u64: "hi" }
        append(empty_l, 3u64)
        insert(local_l, 0, 4u64)
        local_l[1] = 5u64
        local_l[1] += 1
        insert(local_m, 2u64, "ok")
        local_m[2u64] = "yes"
        var has = has_key(local_m, 1u64)
        remove(local_m, 2u64)
        var head = push_and_read(l, 9u64)
        var mv = m[1u64]
        return l
    }
}
"#;
    let unannotated = r#"
pragma fitsh 1.0.0
contract ZeroByte {
    function inline push_and_read(xs: list, v: u64) -> u64 {
        append(xs, v)
        return xs[0]
    }

    function external run(l: list, m: map) -> list {
        var local_l = list { 1u64, 2u64 }
        var empty_l = list { }
        var local_m = map { 1u64: "hi" }
        append(empty_l, 3u64)
        insert(local_l, 0, 4u64)
        local_l[1] = 5u64
        local_l[1] += 1
        insert(local_m, 2u64, "ok")
        local_m[2u64] = "yes"
        var has = has_key(local_m, 1u64)
        remove(local_m, 2u64)
        var head = push_and_read(l, 9u64)
        var mv = m[1u64]
        return l
    }
}
"#;
    // A10, revised wording (C5 impact scope 2026-12-04): the parity is level-related —
    // L0/L1 (no boundary guards armed) keep the zero-byte law verbatim; L2+
    // external signatures carry the C5-2 boundary walks, so annotation
    // removal changes the bytes ("annotation erasure waxes and wanes with the guards").
    for level in [
        crate::lang::syntax::GuardLevel::L0,
        crate::lang::syntax::GuardLevel::L1,
    ] {
        let a = function_code_at_level(annotated, "run", level);
        let b = function_code_at_level(unannotated, "run", level);
        assert_eq!(
            a, b,
            "flat container annotations must emit ZERO extra bytes at {level:?} (plan D2/D9/A10)"
        );
    }
    let a2 = function_code(annotated, "run"); // default = L2
    let b2 = function_code(unannotated, "run");
    assert_ne!(
        a2, b2,
        "at L2 the annotated external signature carries the boundary walks;          annotation removal must drop them"
    );
    assert!(
        a2.len() > b2.len(),
        "the walk bytes are additive on the annotated side"
    );
}

#[test]
fn as_container_retyping_and_impossible_casts() {
    // Dynamic/Compo source cast via `as list<u64>` / `as map<u64, bytes>` emits zero bytes.
    let annotated = r#"
pragma fitsh 1.0.0
contract AsCast {
    function external run(raw_l: list, raw_m: map) -> u64 {
        var l: list<u64> = raw_l as list<u64>
        var m: map<u64, bytes> = raw_m as map<u64, bytes>
        append(l, 7u64)
        insert(m, 1u64, "a")
        return l[0]
    }
}
"#;
    let bare = r#"
pragma fitsh 1.0.0
contract AsCast {
    function external run(raw_l: list, raw_m: map) -> u64 {
        var l = raw_l
        var m = raw_m
        append(l, 7u64)
        insert(m, 1u64, "a")
        return l[0]
    }
}
"#;
    assert_eq!(
        function_code(annotated, "run"),
        function_code(bare, "run"),
        "`as list<T>` / `as map<K, V>` must emit zero instructions"
    );

    // Impossible casts rejected.
    let bad: &[(&str, &str)] = &[
        (
            "contract C { function f(x: u64) -> u64 { var l = x as list<u64> return 0 } }",
            "cannot cast `u64` to `list<u64>`",
        ),
        (
            "contract C { struct P { x: u64 } function f(p: P) -> u64 { var l = p as list<u64> return 0 } }",
            "cannot cast `P` to `list<u64>`",
        ),
        (
            "contract C { function f(l: list<u64>) -> u64 { var m = l as map<u64, u64> return 0 } }",
            "cannot cast `list<u64>` to `map<u64, u64>`",
        ),
        (
            "contract C { function f(x: list) -> u64 { var t = x as tuple<u64> return 0 } }",
            "tuple<T...>",
        ),
    ];
    for (src, needle) in bad {
        let err = compile_err(src);
        assert!(err.contains(needle), "expected '{needle}', got: {err}");
    }
}

#[test]
fn runtime_typed_containers_and_struct_item_patch_execute() {
    use crate::machine::test_ctx::TestCtx;
    use crate::machine::{NativeVm, VmRequest};
    use crate::rt::{Bytecode, CodeType};
    use crate::state::VMState;
    use crate::value::{ContractAddress, Value};
    use base::{Vm, VmEntry};
    use std::sync::Arc;

    let src = r#"
pragma fitsh 1.0.0
contract RuntimeContainers {
    struct Point { x: u64, y: u64 }

    function external run() -> u64 {
        var xs: list<u64> = list { 10u64, 20u64 }
        append(xs, 30u64)
        xs[1] += 5
        var m: map<Point, u64> = map { Point { x: 1, y: 2 }: 100u64 }
        var pts: list<Point> = list { Point { x: 1, y: 2 } }
        pts[0].x = 7u64
        pts[0].y += 3
        return xs[0] + xs[1] + xs[2] + m[Point { x: 1, y: 2 }] + pts[0].x + pts[0].y
    }
}
"#;
    let (contract, ..) = compile(src).expect("compile");
    let sto = contract.into_sto();
    let mut raw = [0x22u8; field::Address::SIZE];
    raw[0] = field::Address::VERSION_CONTRACT;
    let caddr = ContractAddress::from_addr(field::Address::from(raw)).unwrap();
    let mut ctx = TestCtx::new();
    ctx.env.tx.addrs = vec![caddr.to_addr()];
    {
        let mut st = VMState::wrap(&mut ctx.layer);
        st.contract_set(&caddr, &sto);
        st.contract_edition_set(&caddr, &sto.calc_edition());
    }
    let mut codes = vec![Bytecode::PNIL as u8, Bytecode::CALLEXT as u8, 0];
    codes.extend_from_slice(&calc_func_sign("run"));
    codes.push(Bytecode::RET as u8);
    let mut vm = NativeVm::new(1, ctx.vm_params);
    let (_, any) = vm
        .call(
            &mut ctx,
            VmEntry::Raw(Box::new(VmRequest::SandboxMain {
                code_type: CodeType::Bytecode,
                codes: Arc::from(codes),
            })),
        )
        .expect("runtime execution succeeds");
    // 10 + 25 + 30 + 100 + 7 + 5 = 177
    assert_eq!(*any.downcast::<Value>().unwrap(), Value::U64(177));
}

#[test]
fn m3_integ_pin_track_container_composition() {
    // Positive composition:
    // - pinned `var`/`let` containers with exact literals + re-assignment + empty literal
    // - inline splice with BOTH typed container param AND exact scalar param + typed return
    // - `container_ret` generic return precedence over static builtin table (`keys`/`values`/`take_first`)
    // - control-flow join keeping pinned container type across `if` / `while`
    let ok_src = r#"
pragma fitsh 1.0.0
contract IntegComposition {
    function inline push_and_return(l: list<u64>, v: u64) -> list<u64> {
        append(l, v)
        return l
    }

    function external run(flag: bool, n: u64) -> u64 {
        var l: list<u64> = list { 1u64, 2u64 }
        l = list { 3u64 }
        l = list { }
        var m: map<u64, bytes> = map { 1u64: "a" }
        m = map { }
        m[2u64] = "b"
        if flag {
            l = list { 9u64 }
        }
        var l2: list<u64> = push_and_return(l, n)
        var ks: list<bytes> = keys(m)
        var vs: list<bytes> = values(m)
        var first: u64 = take_first(l2)
        return first
    }
}
"#;
    let _ = compile(ok_src).expect("pin × track × container positive composition compiles");

    // Negative composition checks:
    let bad_cases: &[(&str, &str)] = &[
        // 1. pin × container init: bare integer literal in list<u64>
        (
            "contract C { function f() -> u64 { var l: list<u64> = list { 1, 2 } return 0 } }",
            "requires exact type `u64`, got `u8`",
        ),
        // 2. pin × container map literal: bad key width & bad key/val types
        (
            "contract C { function f() -> u64 { var m: map<u64, bytes> = map { 1: \"a\" } return 0 } }",
            "key #0 requires exact type `u64`, got `u8`",
        ),
        (
            "contract C { function f() -> u64 { var m: map<u64, bytes> = map { \"k\": 1 } return 0 } }",
            "key #0 requires exact type `u64`, got `bytes`",
        ),
        // 3. pin × container: Dynamic bare list source into pinned list<u64>
        (
            "contract C { function f(l2: list) -> u64 { var l: list<u64> = l2 return 0 } }",
            "exact container match required",
        ),
        (
            "contract C { function f() -> u64 { var l2: list = list { 1u64 } var l: list<u64> = l2 return 0 } }",
            "exact container match required",
        ),
        // 4. pin × container re-assignment lock on pinned `var l: list<u64>`
        (
            "contract C { function f() -> u64 { var l: list<u64> = list { 1u64 } l = list { 1, 2 } return 0 } }",
            "requires exact type `u64`, got `u8`",
        ),
        (
            "contract C { function f(raw: list) -> u64 { var l: list<u64> = list { 1u64 } l = raw return 0 } }",
            "exact container match required",
        ),
        (
            "contract C { function f() -> u64 { var a: list<u8> = list { 1 } var l: list<u64> = list { 1u64 } l = a return 0 } }",
            "no covariance",
        ),
        // 5. pin `let` immutability on typed container
        (
            "contract C { function f() -> u64 { let l: list<u64> = list { 1u64 } l = list { 2u64 } return 0 } }",
            "cannot assign to immutable symbol",
        ),
        // 6. pin control-flow join degrades unannotated container to Dynamic
        (
            "contract C { function f(flag: bool) -> u64 { var x = list { 1u64 } as list<u64> if flag { x = \"hi\" } var l: list<u64> = x return 0 } }",
            "exact container match required",
        ),
        // 7. splice container param + scalar param coexistence: both enforced independently
        (
            "contract C { function inline h(l: list<u64>, v: u64) -> u64 { append(l, v) return l[0] } function f() -> u64 { return h(list { 1 }, 2u64) } }",
            "requires exact type `u64`, got `u8`",
        ),
        (
            "contract C { function inline h(l: list<u64>, v: u64) -> u64 { append(l, v) return l[0] } function f() -> u64 { return h(list { 1u64 }, 2) } }",
            "parameter 'v' expects 'u64', got 'u8'",
        ),
        (
            "contract C { function inline h(l: list<u64>, v: u64) -> u64 { append(l, v) return l[0] } function f(raw: list) -> u64 { return h(raw, 2u64) } }",
            "exact container match required",
        ),
    ];
    for (src, needle) in bad_cases {
        let err = compile_err(src);
        assert!(
            err.contains(needle),
            "expected '{needle}' in error:\n  err: {err}\n  src: {src}"
        );
    }
}

#[test]
fn m3_integ_framed_container_call_checks_and_zero_byte() {
    // Junction ④: framed `self.f(lst)` container parameter exact checks +
    // container return L1 propagation + zero-byte parity.
    let annotated = r#"
pragma fitsh 1.0.0
contract FramedContainers {
    function take_list(l: list<u64>) -> list<u64> {
        return l
    }

    function external run(l: list<u64>) -> u64 {
        var r1: list<u64> = self.take_list(l)
        var r2: list<u64> = self.take_list(list { 1u64, 2u64 })
        var r3: list<u64> = self.take_list(list { })
        return r1[0] + r2[0] + r3[0]
    }
}
"#;
    let unannotated = r#"
pragma fitsh 1.0.0
contract FramedContainers {
    function take_list(l: list) -> list {
        return l
    }

    function external run(l: list) -> u64 {
        var r1 = self.take_list(l)
        var r2 = self.take_list(list { 1u64, 2u64 })
        var r3 = self.take_list(list { })
        return r1[0] + r2[0] + r3[0]
    }
}
"#;
    // A10 revised wording (CHANGES C4/C5): L0/L1 keep the zero-byte parity;
    // at L2 the `external run(l: list<u64>)` boundary walks its parameter —
    // the annotated side carries the walk bytes, the bare side does not
    // (take_list itself is instance-internal and stays zero-guard at L2).
    for level in [
        crate::lang::syntax::GuardLevel::L0,
        crate::lang::syntax::GuardLevel::L1,
    ] {
        assert_eq!(
            function_code_at_level(annotated, "run", level),
            function_code_at_level(unannotated, "run", level),
            "framed container call checks and return L1 propagation must emit ZERO              extra bytes at {level:?}"
        );
    }
    assert_ne!(
        function_code(annotated, "run"),
        function_code(unannotated, "run"),
        "at L2 the external boundary walk arms on the annotated parameter only"
    );
    let take_annotated = function_code(annotated, "take_list");
    let take_unannotated = function_code(unannotated, "take_list");
    assert_eq!(
        take_annotated, take_unannotated,
        "instance-internal take_list stays zero-guard at L2 (state isolation, ruling Two-2)"
    );
    assert_eq!(
        take_annotated,
        function_code_at_level(annotated, "take_list", crate::lang::syntax::GuardLevel::L2)
    );

    let bad_framed: &[(&str, &str)] = &[
        // Literal element mismatch on framed self-call
        (
            "contract C { function f(l: list<u64>) -> u64 { return 0 } function external run() -> u64 { return self.f(list { 1, 2 }) } }",
            "requires exact type `u64`, got `u8`",
        ),
        // No covariance on framed self-call
        (
            "contract C { function f(l: list<u64>) -> u64 { return 0 } function external run(a: list<u8>) -> u64 { return self.f(a) } }",
            "no covariance",
        ),
        // Dynamic bare list rejected on framed self-call to typed list<u64>
        (
            "contract C { function f(l: list<u64>) -> u64 { return 0 } function external run(raw: list) -> u64 { return self.f(raw) } }",
            "exact container match required",
        ),
        // Wrong container kind (map literal into list<u64> param)
        (
            "contract C { function f(l: list<u64>) -> u64 { return 0 } function external run() -> u64 { return self.f(map { }) } }",
            "expects `list<u64>`, got a `map` literal",
        ),
        // Scalar into list<u64> param
        (
            "contract C { function f(l: list<u64>) -> u64 { return 0 } function external run() -> u64 { return self.f(1u64) } }",
            "expects `list<u64>`, got `u64`",
        ),
        // Framed return L1 mismatch into pinned local
        (
            "contract C { function make() -> list<u8> { return list { 1 } } function external run() -> u64 { var l: list<u64> = self.make() return 0 } }",
            "no covariance",
        ),
    ];
    for (src, needle) in bad_framed {
        let err = compile_err(src);
        assert!(
            err.contains(needle),
            "expected '{needle}' in error:\n  err: {err}\n  src: {src}"
        );
    }
}
