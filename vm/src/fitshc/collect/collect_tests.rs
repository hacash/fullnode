use super::*;

fn names(src: &str) -> Vec<(String, bool)> {
    collect_calc_requests(src)
        .unwrap()
        .into_iter()
        .map(|r| (r.name, r.has_input))
        .collect()
}

#[allow(dead_code)]
fn bodies(src: &str) -> Vec<(String, bool, bool)> {
    collect_calc_requests(src)
        .unwrap()
        .into_iter()
        .map(|r| (r.name, r.body.is_some(), r.arg_name.is_some()))
        .collect()
}

#[test]
fn collects_plain_and_zero_arg_requests() {
    let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function rv64im hash(data: bytes) -> bytes
    function rv64im tick()
    function external run(x: bytes) -> bytes { return self::hash(x) }
}
"#;
    assert_eq!(
        names(src),
        vec![("hash".to_string(), true), ("tick".to_string(), false)]
    );
}

#[test]
fn inline_payload_and_const_are_not_requests() {
    let src = r#"
pragma fitsh 1.0.0
contract Demo {
    const IMG = 0x484346310100000000000004000010000000000100000000
    function rv64im small(data: bytes) -> bytes = 0x4843463101000000000000040000100000000001000000
    function rv64im viaconst() = IMG
    function rv64im big(data: bytes) -> bytes
}
"#;
    assert_eq!(names(src), vec![("big".to_string(), true)]);
}

#[test]
fn ordinary_functions_are_ignored() {
    let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function rv64im_not(data: bytes) -> bytes { return data }
    function rv64 real(data: bytes) -> bytes { return real(data) }
}
"#;
    assert_eq!(names(src), Vec::<(String, bool)>::new());
}

#[test]
fn body_form_is_collected_as_a_native_request() {
    let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function rv64im kern(data: bytes) -> bytes {
        var n = size(data)
        return n as bytes
    }
    function external run(x: bytes) -> bytes { return self::kern(x) }
}
"#;
    let reqs = collect_calc_requests(src).unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].name, "kern");
    assert!(reqs[0].has_input);
    assert_eq!(reqs[0].arg_name.as_deref(), Some("data"));
    let body = reqs[0].body.as_ref().unwrap();
    // balanced-brace capture: the body's own braces stay inside
    assert!(
        !body
            .iter()
            .any(|t| matches!(t, crate::rt::Token::Partition('}'))),
        "closing contract brace leaked into the body"
    );
}

#[test]
fn body_brace_mismatch_is_an_error() {
    let src = "function rv64im kern() -> bytes { var x = 1";
    let err = collect_calc_requests(src).unwrap_err().to_string();
    assert!(err.contains("braces not closed"), "{err}");
}

#[test]
fn parenthesized_return_type_is_skipped() {
    let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function rv64im hash(data: bytes) -> (bytes)
}
"#;
    assert_eq!(names(src), vec![("hash".to_string(), true)]);
}

#[test]
fn matches_the_full_parser_on_declared_and_missing_payloads() {
    // The scanner and `compile_with_rv64im` must agree on which
    // declarations need external bytes.
    let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function rv64im a(data: bytes) -> bytes
    function rv64im b()
}
"#;
    let reqs = collect_calc_requests(src).unwrap();
    let missing: Vec<String> = crate::fitshc::compile_with_rv64im(src, &[])
        .err()
        .map(|e| e.to_string())
        .into_iter()
        .collect();
    assert_eq!(reqs.len(), 2);
    assert!(!missing.is_empty(), "full parser must reject missing bytes");
}

// ------------------- T2: bodyless declarations -------------------

fn bodyless(src: &str) -> Vec<(String, bool)> {
    collect_bodyless_functions(src)
        .unwrap()
        .into_iter()
        .map(|r| (r.name, r.is_abstract))
        .collect()
}

#[test]
fn scan_finds_bodyless_function_and_abstract() {
    let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function external ping(a: u64) -> u64
    abstract PermitHACD(to: address, count: u32, names: bytes)
}
"#;
    assert_eq!(
        bodyless(src),
        vec![
            ("ping".to_string(), false),
            ("PermitHACD".to_string(), true),
        ]
    );
}

#[test]
fn scan_skips_inline_bodies_and_rv64im() {
    let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function rv64im hash(data: bytes) -> bytes
    function external inline_fn(a: u64) -> u64 { return a }
    abstract PermitHACD(to: address, count: u32, names: bytes) { require 1001, true }
    function rv64im kern(data: bytes) -> bytes { var n = size(data) return n as bytes }
    const ONE = 1
}
"#;
    assert_eq!(bodyless(src), Vec::<(String, bool)>::new());
}

#[test]
fn scan_reports_mixed_inline_and_split() {
    let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function a(x: u32) -> u32 { return x }
    function b(x: u32) -> u32
    function c()
}
"#;
    assert_eq!(
        bodyless(src),
        vec![("b".to_string(), false), ("c".to_string(), false)]
    );
}

/// Signatures render back to the declaration the body file must carry
/// (modifiers included).
#[test]
fn scan_renders_signatures_with_modifiers() {
    let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function external ircode pick(x: bool, names: bytes) -> u8
    abstract ircode PermitHACD(to: address, count: u32, names: bytes) -> u32
    function bytecode raw()
}
"#;
    let decls = collect_bodyless_functions(src).unwrap();
    let texts: Vec<String> = decls
        .iter()
        .map(|d| render_sig_tokens(&d.sig_tokens))
        .collect();
    assert_eq!(
        texts,
        vec![
            "function external ircode pick(x: bool, names: bytes) -> u8".to_string(),
            "abstract ircode PermitHACD(to: address, count: u32, names: bytes) -> u32".to_string(),
            "function bytecode raw()".to_string(),
        ]
    );
}

#[test]
fn scan_spans_point_at_the_declaration() {
    let src = "pragma fitsh 1.0.0\ncontract Demo {\n    function ping(a: u64) -> u64\n}\n";
    let decls = collect_bodyless_functions(src).unwrap();
    assert_eq!(decls.len(), 1);
    // `function` starts at line 3 col 5
    assert_eq!(
        decls[0].sig_spans.first().copied(),
        Some(TokenSpan {
            line: 3,
            col: 5,
            file: 0,
        })
    );
}

#[test]
fn scan_unclosed_inline_body_is_an_error() {
    let src = "contract Demo {\n    function ping(a: u64) -> u64 { return a\n";
    let err = collect_bodyless_functions(src).unwrap_err().to_string();
    assert!(err.contains("braces not closed"), "{err}");
}

/// A missing-`{` typo (`function f() return 1 }`) is not a bodyless
/// declaration: the parser keeps its `expected '{' but got …` diagnostic.
#[test]
fn scan_ignores_missing_brace_typos() {
    let src = "contract Demo {\n    function f() return 1 }\n}\n";
    assert_eq!(bodyless(src), Vec::<(String, bool)>::new());
    let src2 = "contract Demo {\n    abstract PermitHACD(to: address) require 1 }\n}\n";
    assert_eq!(bodyless(src2), Vec::<(String, bool)>::new());
}

// ------------------- T3: header signatures -------------------

use super::super::state::ExternalHeader;

fn header(name: &str, text: &str) -> ExternalHeader {
    ExternalHeader {
        name: name.to_string(),
        file: format!("{name}.fitsh"),
        text: text.to_string(),
    }
}

/// The header scan reads function shapes (plain, rv64im, untyped, `()`),
/// records the header's own library references and skips bodies, consts,
/// defines, abstracts and top-level `debug` sections whole.
#[test]
fn header_scan_reads_signatures_and_skips_everything_else() {
    let text = r#"pragma fitsh 1.0.0
contract Demo {
    const BASE = 10
    define double($x, $out) {
        var $out = $x + $x
    }
    library [Kern]
    debug in_or_out {
        account alice = "alice-pass"
        deploy Demo by alice construct 0x01
    }
    function balance(a: u64) -> u64 { return a + BASE }
    function external pick(x) { }
    function rv64im hash(data: bytes) -> bytes { return data }
    function ping() { }
    abstract PermitHACD(to: address, count: u32, names: bytes) {
        require 1001, count > 0
    }
}
"#;
    let table = scan_header_signatures(text, "Demo", "Demo.fitsh").unwrap();
    assert_eq!(table.contract_name, "Demo");
    let shape_of = |n: &str| table.funcs.get(&calc_func_sign(n)).map(|e| e.shape);
    assert_eq!(shape_of("balance"), Some(FnParamShape::Typed(1)));
    assert_eq!(shape_of("pick"), Some(FnParamShape::Untyped(1)));
    assert_eq!(shape_of("hash"), Some(FnParamShape::Typed(1)));
    assert_eq!(shape_of("ping"), Some(FnParamShape::Zero));
    // abstract hooks are not callable from source: not in the table
    assert_eq!(shape_of("PermitHACD"), None);
    // the debug section's `deploy Demo` did not disturb anything
    assert_eq!(table.lib_refs, vec!["Kern".to_string()]);
}

/// A bodyless declaration in a header contributes its signature too
/// (the header's bodies are never compiled, present or not).
#[test]
fn header_scan_reads_bodyless_signatures() {
    let text =
        "pragma fitsh 1.0.0\ncontract Demo {\n    function external ping(a: u64) -> u64\n}\n";
    let table = scan_header_signatures(text, "Demo", "Demo.fitsh").unwrap();
    assert_eq!(
        table.funcs.get(&calc_func_sign("ping")).map(|e| e.shape),
        Some(FnParamShape::Typed(1))
    );
}

#[test]
fn header_scan_rejects_name_mismatch_with_position() {
    let err = scan_header_signatures(
        "pragma fitsh 1.0.0\ncontract Other {\n    function f() { }\n}\n",
        "Demo",
        "Demo.fitsh",
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("Demo.fitsh:2:"), "{err}");
    assert!(err.contains("declares contract 'Other'"), "{err}");
    assert!(err.contains("references it as 'Demo'"), "{err}");
}

#[test]
fn header_scan_rejects_inherit() {
    let err = scan_header_signatures(
        "pragma fitsh 1.0.0\ncontract Demo {\n    inherit [X]\n    function f() { }\n}\n",
        "Demo",
        "Demo.fitsh",
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("must not declare inherit"), "{err}");
    assert!(err.contains("Demo.fitsh:3:"), "{err}");
}

#[test]
fn header_scan_rejects_duplicate_function_names() {
    let err = scan_header_signatures(
            "pragma fitsh 1.0.0\ncontract Demo {\n    function f() { }\n    function f(a: u64) { }\n}\n",
            "Demo",
            "Demo.fitsh",
        )
        .unwrap_err()
        .to_string();
    assert!(err.contains("'f' more than once"), "{err}");
}

#[test]
fn header_scan_without_contract_is_rejected() {
    let err = scan_header_signatures("function f() { }\n", "Demo", "Demo.fitsh")
        .unwrap_err()
        .to_string();
    assert!(err.contains("no contract"), "{err}");
}

/// build_header_tables rejects a two-header cycle and a self-reference.
#[test]
fn header_tables_reject_cycles() {
    let a = header(
        "A",
        "pragma fitsh 1.0.0\ncontract A {\n    library [B]\n    function f() { }\n}\n",
    );
    let b = header(
        "B",
        "pragma fitsh 1.0.0\ncontract B {\n    library [A]\n    function g() { }\n}\n",
    );
    let err = build_header_tables(&[a, b]).unwrap_err().to_string();
    assert!(err.contains("form a cycle"), "{err}");
    assert!(
        err.contains("A -> B -> A") || err.contains("B -> A -> B"),
        "{err}"
    );

    let self_ref = header(
        "S",
        "pragma fitsh 1.0.0\ncontract S {\n    library [S]\n    function f() { }\n}\n",
    );
    let err = build_header_tables(&[self_ref]).unwrap_err().to_string();
    assert!(err.contains("form a cycle"), "{err}");
    assert!(err.contains("S -> S"), "{err}");
}

/// The entry reference scan finds inherit and library names anywhere in
/// the contract body and ignores same-named noise inside bodies.
#[test]
fn contract_refs_scan_finds_inherit_and_library_names() {
    let src = r#"pragma fitsh 1.0.0
contract C {
    inherit [P]
    function external run(x: bytes) -> bytes {
        return super.balance(1) as bytes
    }
    library [L, M]
    function rv64im hash(data: bytes) -> bytes { return data }
}
"#;
    let (inherits, libs) = collect_contract_refs(src).unwrap();
    assert_eq!(inherits, vec!["P".to_string()]);
    assert_eq!(libs, vec!["L".to_string(), "M".to_string()]);
}

/// The own-function table used for call checks includes rv64im kernels.
#[test]
fn own_tables_differ_on_rv64im_inclusion() {
    let src = "pragma fitsh 1.0.0\ncontract D {\n    function rv64im hash(data: bytes) -> bytes { return data }\n    function ping() { }\n}\n";
    let (tokens, _) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
    let own = scan_func_shapes_with_rv64im(&tokens);
    assert!(own.contains_key(&calc_func_sign("hash")));
    assert!(own.contains_key(&calc_func_sign("ping")));
}

// ------------------- T6M: per-block call tables -------------------

/// Every `contract` block of one file gets its own call-check table: a
/// block's own-function surface is its own functions only, so a sibling
/// block's functions never leak into another block's checks.
#[test]
fn per_contract_call_tables_scope_own_functions_per_block() {
    let src = "pragma fitsh 1.0.0\ncontract A {\n    function aaa() { }\n}\ncontract B {\n    function bbb() { }\n}\n";
    let (tokens, _) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
    let ranges = contract_block_ranges(&tokens);
    assert_eq!(ranges.len(), 2);
    assert!(ranges[0].0 < ranges[0].1 && ranges[0].1 <= ranges[1].0);
    let mut warnings = Vec::new();
    let tables = build_contract_call_tables(&tokens, &HashMap::new(), &mut warnings, true);
    assert_eq!(tables.len(), 2);
    assert!(tables[0].own_funcs.contains_key(&calc_func_sign("aaa")));
    assert!(!tables[0].own_funcs.contains_key(&calc_func_sign("bbb")));
    assert!(tables[1].own_funcs.contains_key(&calc_func_sign("bbb")));
    assert!(!tables[1].own_funcs.contains_key(&calc_func_sign("aaa")));
    assert!(warnings.is_empty());
    // Audit A1 IA-BUILD-04: `--no-header-check` marks every table
    // disabled, so the own-function checks stay silent too.
    let disabled = build_contract_call_tables(&tokens, &HashMap::new(), &mut warnings, false);
    assert_eq!(disabled.len(), 2);
    assert!(!disabled[0].enabled && !disabled[1].enabled);
}

/// Inherit/library references are scoped per block too: a second block's
/// parent must not appear in the first block's parent set, and a library
/// referenced only by the second block only lands in that block's table.
#[test]
fn per_contract_call_tables_scope_references_per_block() {
    let src = format!(
        "pragma fitsh 1.0.0\ncontract A {{\n    inherit [P]\n    function aaa() {{ }}\n}}\ncontract B {{\n    inherit [Q]\n    library [M]\n    function bbb() {{ }}\n}}\n"
    );
    let (tokens, _) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
    let headers = vec![
        header(
            "P",
            "pragma fitsh 1.0.0\ncontract P {\n    function pf() { }\n}\n",
        ),
        header(
            "M",
            "pragma fitsh 1.0.0\ncontract M {\n    function mf() { }\n}\n",
        ),
    ];
    let header_tables = build_header_tables(&headers).unwrap();
    let mut warnings = Vec::new();
    let tables = build_contract_call_tables(&tokens, &header_tables, &mut warnings, true);
    assert_eq!(tables.len(), 2);
    // Block A: only its own parent P, no libraries.
    assert_eq!(tables[0].parents, vec!["P".to_string()]);
    assert!(tables[0].parent_tables.contains_key("P"));
    assert!(tables[0].lib_tables.is_empty());
    // Block B: its own parent Q (no header loaded → no table) and its
    // own library M (loaded → table present).
    assert_eq!(tables[1].parents, vec!["Q".to_string()]);
    assert!(!tables[1].parent_tables.contains_key("Q"));
    assert!(!tables[1].parents_complete);
    assert!(tables[1].lib_tables.contains_key("M"));
}

// ---------- R6 / §8.6.2: `ref T` and struct-name type tails ----------

fn splice_units(src: &str) -> Vec<crate::lang::SpliceFn> {
    let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
    scan_unit_functions(&tokens, &spans, None).unwrap()
}

/// The R6 headline shape: `function grow(t: ref Token, w: bytes) ->
/// ref Token` used to be silently skipped — the parameter walk saw a
/// four-token segment it could not classify and the return walk ended
/// its tail at `ref`, stranding `Token`. Now the declaration registers
/// as a full spliceable unit: both parameters typed, the return in its
/// wire form (`ref T` rides `list` = Compo, plan §8.2/D-S1), and the
/// shape walk (`scan_param_list`) agrees on `Typed(2)`.
#[test]
fn ref_struct_params_and_return_register_whole() {
    let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function grow(t: ref Token, w: bytes) -> ref Token {
        return t
    }
    function value(p: Point, n: u64) -> Point {
        return p
    }
}
"#;
    let (tokens, _) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
    let units = splice_units(src);
    assert_eq!(units.len(), 2, "both declarations must register: {units:?}");
    let grow = units.iter().find(|u| u.name == "grow").unwrap();
    assert_eq!(
        grow.params,
        vec![
            ("t".to_string(), Some(crate::value::ValueTy::Compo)),
            ("w".to_string(), Some(crate::value::ValueTy::Bytes)),
        ]
    );
    assert_eq!(grow.ret_ty, Some(crate::value::ValueTy::Compo));
    let value = units.iter().find(|u| u.name == "value").unwrap();
    // A bare struct NAME is a value-form struct (wire `bytes`).
    assert_eq!(
        value.params,
        vec![
            ("p".to_string(), Some(crate::value::ValueTy::Bytes)),
            ("n".to_string(), Some(crate::value::ValueTy::U64)),
        ]
    );
    assert_eq!(value.ret_ty, Some(crate::value::ValueTy::Bytes));
    // The function-shape pre-scan (call table) sees the same shapes.
    let shapes = scan_func_shapes_with_rv64im(&tokens);
    assert_eq!(
        shapes.get(&calc_func_sign("grow")).map(|e| e.shape),
        Some(FnParamShape::Typed(2))
    );
    assert_eq!(
        shapes.get(&calc_func_sign("value")).map(|e| e.shape),
        Some(FnParamShape::Typed(2))
    );
}

/// Parenthesized reference-form returns and raw (escaped) struct names
/// follow the same tail grammar (§7.3.1 identifier positions).
#[test]
fn parenthesized_and_raw_struct_type_tails() {
    let src = "pragma fitsh 1.0.0\ncontract Demo {\n    function mk(n: u64) -> (ref `Point`) { return n }\n    function raw(p: `Point`) -> `Point` { return p }\n}\n";
    let units = splice_units(src);
    assert_eq!(units.len(), 2, "both declarations must register: {units:?}");
    let mk = units.iter().find(|u| u.name == "mk").unwrap();
    assert_eq!(mk.ret_ty, Some(crate::value::ValueTy::Compo));
    let raw = units.iter().find(|u| u.name == "raw").unwrap();
    assert_eq!(
        raw.params,
        vec![("p".to_string(), Some(crate::value::ValueTy::Bytes))]
    );
    assert_eq!(raw.ret_ty, Some(crate::value::ValueTy::Bytes));
}

/// Bodyless declarations with `ref T` tails (T2 external-body form):
/// the signature ends after the whole tail and the declaration
/// registers; before the fix `-> ref Token` stranded `Token` past the
/// signature and the next-item boundary check failed.
#[test]
fn bodyless_ref_tails_register() {
    let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function external grow(t: ref Token, w: bytes) -> ref Token
    function plain() { }
}
"#;
    assert_eq!(bodyless(src), vec![("grow".to_string(), false)]);
    // The rendered signature carries the whole tail (the body file must
    // repeat it verbatim).
    let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
    let decls = collect_bodyless_functions_tokens(&tokens, &spans).unwrap();
    assert_eq!(
        render_sig_tokens(&decls[0].sig_tokens),
        "function external grow(t: ref Token, w: bytes) -> ref Token"
    );
}

/// RawIdentifier audit (R10): a raw-named rv64im kernel, a raw-named
/// function, and a raw call-data parameter register under their name
/// TEXT — the old exact `Identifier(..)` matches silently skipped them.
#[test]
fn raw_identifier_names_register_everywhere() {
    let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function rv64im `hash`(`data`: bytes) -> bytes
    function `release`(x: u64) -> u64 { return x }
    function external `probe`(a: u64) -> u64
}
"#;
    // rv64im request under its text name with the raw parameter bound.
    let reqs = collect_calc_requests(src).unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].name, "hash");
    assert_eq!(reqs[0].arg_name.as_deref(), Some("data"));
    // Unit splice registration under the escaped keyword name.
    let units = splice_units(src);
    assert_eq!(units.len(), 1);
    assert_eq!(units[0].name, "release");
    // Bodyless registration too.
    assert_eq!(bodyless(src), vec![("probe".to_string(), false)]);
    // And the shape table.
    let (tokens, _) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
    let shapes = scan_func_shapes_with_rv64im(&tokens);
    assert!(shapes.contains_key(&calc_func_sign("release")));
    assert!(shapes.contains_key(&calc_func_sign("probe")));
}
