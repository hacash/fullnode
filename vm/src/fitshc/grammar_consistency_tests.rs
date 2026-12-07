//! C11 short-half (CHANGES C11 / ruling D15-a): type-grammar consistency
//! differential tests.
//!
//! The CHANGES C11 situation: the type grammar has ~10 entry points and 4
//! partially independent grammars — the header `HeaderParamTy` grammar
//! (`collect::scan_fn_sig_types` → `parse_header_param_ty`), the full parser
//! `parse_type` (`parse_func`, sideband `SigStructShapes`), the unit/own-table
//! pre-scan `scan_type_tail_full` (`scan_unit_functions` and
//! `build_call_table`'s own table), and the two rv64 authorities
//! (`parse_rv64im_param_type` judging by wire==Bytes; the build-tool pre-scan
//! `validate_rv64im_param_types` judging by name text==bytes). The sideband
//! priority law (struct → container → scalar) is hand-written in three places:
//! `splice.rs`, `state.rs::struct_env_for_sig`, `call.rs`.
//!
//! This file PINS the current behavior, it does not fix it: over one corpus of
//! signatures, each entry's actual output under the current implementation is
//! asserted. Texts whose two sides agree in shape go into "consistency"
//! assertions; known divergences pin the current actual behavior one by one,
//! each tagged with its finding number (F1.., see the findings list in
//! docs.loc/half-type/journal-N6-c11.md), for the C11 mid-term refactor batch
//! (`parse_type_core` unification + `param_l1_for(sig)` functionization) to
//! consume. Once the mid-term refactor lands, the divergence exemptions should
//! be deleted and the whole table becomes "same text, same shape".

use crate::fitshc::collect::{build_call_table, scan_header_signatures, scan_unit_functions};
use crate::fitshc::parse_func::{parse_func_sig, parse_rv64im_function};
use crate::fitshc::parse_top::parse_top_level;
use crate::fitshc::state::{ExternalHeader, ParseState};
use crate::ir::{ContainerElemShape, ContainerTypeShape, L1Ty, StructRefShape};
use crate::lang::Tokenizer;
use crate::rt::{HeaderParamTy, calc_func_sign};
use crate::value::ValueTy;

// ---------------------------------------------------------------------------
// corpus
// ---------------------------------------------------------------------------

/// Shared struct declarations of the differential corpus (Point fixed-width,
/// Token with a bytes field).
const CORPUS_STRUCTS: &str =
    "struct Point { x: u64, y: u64 }\nstruct Token { id: u64, name: bytes }\n";

/// Full-parser-side prelude: pragma + file-level corpus structs + a minimal
/// contract; the production `parse_top_level` registers the schemas into
/// state (the struct-declaration grammar itself is not part of this
/// differential).
const STRUCT_PRELUDE: &str = "pragma fitsh 1.0.0\nstruct Point { x: u64, y: u64 }\nstruct Token { id: u64, name: bytes }\ncontract C {\n    function external f() -> u64 { return 1 }\n}\n";

/// The full scalar type grammar (differential group A).
const SCALARS: [&str; 8] = [
    "u8", "u16", "u32", "u64", "u128", "bool", "address", "bytes",
];

/// Full corpus: the list of type texts. Each entry has its measured
/// expectation in the differential tables.
const CORPUS: &[&str] = &[
    // A. all scalars
    "u8",
    "u16",
    "u32",
    "u64",
    "u128",
    "bool",
    "address",
    "bytes",
    // B. bare special keywords
    "nil",
    "tuple",
    "list",
    "map",
    // C. struct / ref (declared and undeclared, bare and escaped)
    "Point",
    "Token",
    "ref Point",
    "ref Token",
    "Ghost",
    "ref Ghost",
    "ref u64",
    "`Point`",
    "`nil`",
    // D. legal container forms
    "list<u8>",
    "list<bool>",
    "list<bytes>",
    "list<address>",
    "list<Point>",
    "list<Token>",
    "map<u8, u64>",
    "map<bytes, Point>",
    "map<Point, Token>",
    "map<u8, list_not_a_container>",
    // D'. illegal/out-of-scope container forms (full parser rejects; header
    // side downgrades or leniently accepts)
    "list<nil>",
    "list<tuple>",
    "list<list<u64>>",
    "list<map<u8, u8>>",
    "list<ref Point>",
    "map<bool, u8>",
    "map<nil, u8>",
    "list<Point, Token>",
    "list< >",
    "list<u256>",
    "tuple<u8>",
    "list<`u8`>",
];

// ---------------------------------------------------------------------------
// normalized shapes
// ---------------------------------------------------------------------------

/// The normalized shape each entry produces (the unit of the differential
/// comparison).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Shape {
    /// Bare scalar (including the dynamic form of bare `list`/`map` →
    /// `Compo`).
    Scalar(ValueTy),
    /// Value-form struct name (wire `Bytes`).
    StructValue(String),
    /// `ref <Name>` reference form (wire `Compo`).
    StructRef(String),
    /// Flat container annotation.
    Container(ContainerTypeShape),
    /// Unrecognized by the entry (header `HeaderParamTy::Dynamic`).
    Dynamic,
}

impl Shape {
    fn from_header(ty: &HeaderParamTy) -> Shape {
        match ty {
            HeaderParamTy::Scalar(vt) => Shape::Scalar(*vt),
            HeaderParamTy::Struct { name, .. } => Shape::StructValue(name.clone()),
            HeaderParamTy::RefStruct { name, .. } => Shape::StructRef(name.clone()),
            HeaderParamTy::Container(c) => Shape::Container(c.clone()),
            HeaderParamTy::Dynamic => Shape::Dynamic,
        }
    }

    /// Full-parser-side (wire, struct sideband, container sideband) →
    /// normalized shape.
    fn from_full(
        wire: ValueTy,
        s: Option<&StructRefShape>,
        c: Option<&ContainerTypeShape>,
    ) -> Shape {
        if let Some(s) = s {
            return match s {
                StructRefShape::Value(n) => Shape::StructValue(n.clone()),
                StructRefShape::Ref(n) => Shape::StructRef(n.clone()),
            };
        }
        if let Some(c) = c {
            return Shape::Container(c.clone());
        }
        Shape::Scalar(wire)
    }

    fn desc(&self) -> String {
        match self {
            Shape::Scalar(vt) => format!("scalar:{}", vt.name()),
            Shape::StructValue(n) => format!("struct:{n}"),
            Shape::StructRef(n) => format!("ref:{n}"),
            Shape::Container(c) => format!("container:{}", c.desc()),
            Shape::Dynamic => "dynamic".to_string(),
        }
    }
}

/// Outcome of one corpus text on the full-parser side.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Full {
    /// Accepted, normalized shape as given.
    Accepted(Shape),
    /// Rejected (directed compile error).
    Rejected,
}

/// Outcome of one corpus text on the rv64 side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rv {
    Accept,
    Reject,
}

// ---------------------------------------------------------------------------
// entry drivers (all go through production entries; no grammar is replicated
// inside the tests)
// ---------------------------------------------------------------------------

/// Header file-scan path (`scan_header_signatures`, the production header
/// entry). `ret=false`: `function probe(a: <text>) -> u64`; `ret=true`:
/// `function probe(a: u64) -> <text>`. Returns the normalized shape at the
/// corresponding position.
fn header_shape(text: &str, ret: bool) -> Shape {
    let decl = if ret {
        format!("function probe(a: u64) -> {text} {{ }}")
    } else {
        format!("function probe(a: {text}) -> u64 {{ }}")
    };
    let src = format!("pragma fitsh 1.0.0\ncontract H {{\n{CORPUS_STRUCTS}    {decl}\n}}\n");
    let table = scan_header_signatures(&src, "H", "H.fitsh")
        .unwrap_or_else(|e| panic!("header scan failed for `{text}`: {e}"));
    let entry = table
        .funcs
        .get(&calc_func_sign("probe"))
        .unwrap_or_else(|| panic!("header scan lost `probe` for `{text}`"));
    let ty = if ret {
        entry.ret_ty.as_ref()
    } else {
        entry.param_tys.first()
    };
    ty.map(Shape::from_header).unwrap_or(Shape::Dynamic)
}

/// Own-function-table path (`build_call_table` → own_funcs/own_param_structs/
/// own_param_containers, the actual consumer of call.rs's self-call check).
/// Returns (HeaderParamTy normalized shape, struct sideband, container
/// sideband).
fn own_table_param(text: &str) -> (Shape, Option<StructRefShape>, Option<ContainerTypeShape>) {
    let src = format!("{CORPUS_STRUCTS}function probe(a: {text}) -> u64 {{ }}\n");
    let (tokens, _) = Tokenizer::new(src.as_bytes())
        .parse_with_spans()
        .unwrap_or_else(|e| panic!("tokenize failed for `{text}`: {e}"));
    let mut warnings = Vec::new();
    let table = build_call_table(
        &tokens,
        &std::collections::HashMap::new(),
        &mut warnings,
        true,
    );
    let sign = calc_func_sign("probe");
    let entry = table
        .own_funcs
        .get(&sign)
        .unwrap_or_else(|| panic!("own table lost `probe` for `{text}`"));
    let shape = entry
        .param_tys
        .first()
        .map(Shape::from_header)
        .unwrap_or(Shape::Dynamic);
    let s = table
        .own_param_structs
        .get(&sign)
        .and_then(|v| v.first().cloned().flatten());
    let c = table
        .own_param_containers
        .get(&sign)
        .and_then(|v| v.first().cloned().flatten());
    (shape, s, c)
}

/// Full-parse path: after the production `parse_top_level` builds the struct
/// prelude, drives `parse_func_sig` directly. `ret=false`:
/// `function probe(a: <text>) -> u64`; `ret=true`:
/// `function probe(a: u64) -> <text>`. Returns (normalized shape, wire,
/// struct sideband, container sideband, param_l1); Err = rejected.
#[allow(clippy::type_complexity)]
fn full_parse(
    text: &str,
    ret: bool,
) -> Result<
    (
        Shape,
        ValueTy,
        Option<StructRefShape>,
        Option<ContainerTypeShape>,
        L1Ty,
    ),
    String,
> {
    let sig = if ret {
        format!("function probe(a: u64) -> {text}")
    } else {
        format!("function probe(a: {text}) -> u64")
    };
    let mut state = struct_state();
    // `parse_func_sig` starts reading at the name: skips the `function` keyword.
    swap_tokens(&mut state, &sig, 1);
    let (_name, args, ret_ty) = parse_func_sig(&mut state).map_err(|e| e.to_string())?;
    let wire = if ret {
        ret_ty.unwrap_or(ValueTy::Nil)
    } else {
        args.first()
            .and_then(|(_, t)| *t)
            .unwrap_or_else(|| panic!("`{text}` parsed but param missing"))
    };
    let (s, c) = if ret {
        (
            state.sig_structs.ret.clone(),
            state.sig_structs.ret_container.clone(),
        )
    } else {
        (
            state.sig_structs.params.first().cloned().flatten(),
            state
                .sig_structs
                .params_container
                .first()
                .cloned()
                .flatten(),
        )
    };
    let env = state.struct_env_for_sig(args.len());
    let l1 = env.param_l1.first().cloned().unwrap_or(L1Ty::Unknown);
    Ok((
        Shape::from_full(wire, s.as_ref(), c.as_ref()),
        wire,
        s,
        c,
        l1,
    ))
}

/// Unit pre-scan path (the source of the splice priority law's input triple):
/// `scan_unit_functions` → `SpliceFn`. Only declarations with a `{ }` body
/// are collected; Err = the pre-scan did not collect the declaration (the
/// corpus form is outside its lenient grammar).
#[allow(clippy::type_complexity)]
fn unit_scan_param(
    text: &str,
) -> Result<
    (
        Option<ValueTy>,
        Option<StructRefShape>,
        Option<ContainerTypeShape>,
    ),
    String,
> {
    let src = format!("{CORPUS_STRUCTS}function probe(a: {text}) -> u64 {{ }}\n");
    let (tokens, spans) = Tokenizer::new(src.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())?;
    let units = scan_unit_functions(&tokens, &spans, None).map_err(|e| e.to_string())?;
    let unit = units
        .iter()
        .find(|u| u.name == "probe")
        .ok_or_else(|| "unit scan skipped the declaration".to_string())?;
    Ok((
        unit.params.first().and_then(|(_, t)| *t),
        unit.param_structs.first().cloned().flatten(),
        unit.param_containers.first().cloned().flatten(),
    ))
}

/// rv64 full-parse path: `parse_rv64im_function` (external_rv64im injects
/// legal container bytes, bypassing payload compilation; the type law is
/// decided before the payload). Ok = accepted.
fn rv64_parse_param(text: &str) -> Result<(), String> {
    let src = format!("function rv64im probe(a: {text}) ");
    let mut state = struct_state();
    // `parse_rv64im_function` starts reading at the name: skips `function`
    // and `rv64im`.
    swap_tokens(&mut state, &src, 2);
    state
        .external_rv64im
        .insert("probe".to_string(), rv64_container_bytes());
    let (_func, _name) = parse_rv64im_function(&mut state).map_err(|e| e.to_string())?;
    Ok(())
}

/// rv64 build-tool pre-scan path (`collect_calc_requests` →
/// `validate_rv64im_param_types`, judging by name text==bytes). Ok = accepted.
fn rv64_prescan_param(text: &str) -> Result<(), String> {
    let src = format!(
        "pragma fitsh 1.0.0\ncontract C {{\n{CORPUS_STRUCTS}    function rv64im probe(a: {text})\n}}\n"
    );
    crate::fitshc::collect::collect_calc_requests(&src)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// driver helpers
// ---------------------------------------------------------------------------

/// Builds state through the production path and registers the corpus structs
/// (file-level table), then [`swap_tokens`] swaps in the tested signature's
/// token stream.
fn struct_state() -> ParseState {
    let (tokens, spans) = Tokenizer::new(STRUCT_PRELUDE.as_bytes())
        .parse_with_spans()
        .expect("struct prelude tokenizes");
    let mut state = ParseState::with_spans(tokens, spans, None);
    parse_top_level(&mut state).expect("struct prelude parses");
    state
}

/// Swaps the registered-struct state onto the tested signature's token stream
/// (all `ParseState` fields are pub; production entries like
/// `compile_only_fn_at` manipulate these fields directly too). `skip` =
/// starting cursor (`parse_func_sig` skips `function`; the rv64 form
/// additionally skips `rv64im`).
fn swap_tokens(state: &mut ParseState, src: &str, skip: usize) {
    let (tokens, spans) = Tokenizer::new(src.as_bytes())
        .parse_with_spans()
        .expect("signature tokenizes");
    state.tokens = tokens;
    state.spans = spans;
    state.idx = skip;
    state.max = state.tokens.len();
}

/// Minimal legal RV64IM container bytes (the same echo8 construction as the
/// compiler.rs tests), for `parse_rv64im_function`'s external path.
fn rv64_container_bytes() -> Vec<u8> {
    use crate::calc::container::CalcContainer;
    let addi = |rd: u8, imm: i32| -> [u8; 4] {
        (0x13u32 | ((rd as u32) << 7) | (((imm as u32) & 0xFFF) << 20)).to_le_bytes()
    };
    let mut code = vec![0x83, 0x42, 0x05, 0x00, 0x23, 0x30, 0x56, 0x00];
    code.extend_from_slice(&addi(10, 0));
    code.extend_from_slice(&addi(11, 8));
    code.extend_from_slice(&addi(17, 0));
    code.extend_from_slice(&0x0000_0073u32.to_le_bytes());
    CalcContainer::from_code(
        crate::calc::CALC_PROFILE_RV64IM,
        8,
        crate::calc::CALC_CODE_BASE as u32,
        code,
        128,
        128,
    )
    .encode()
    .expect("container encodes")
}

/// L1 sideband shape description (test-local; `expr::l1_desc` is private).
fn l1_desc(l1: &L1Ty) -> String {
    fn elem(e: &crate::ir::ContainerElemTy) -> String {
        match e {
            crate::ir::ContainerElemTy::Scalar(vt) => vt.name().to_string(),
            crate::ir::ContainerElemTy::Struct(s) => s.name.clone(),
        }
    }
    match l1 {
        L1Ty::Unknown => "unknown".to_string(),
        // C2: table-unmodeled shapes; Dynamic treatment, distinct desc.
        L1Ty::Opaque => "opaque".to_string(),
        L1Ty::Dynamic => "dynamic".to_string(),
        L1Ty::Scalar(vt) => format!("scalar:{}", vt.name()),
        L1Ty::Struct(s) => format!("struct:{}", s.name),
        L1Ty::RefStruct(s) => format!("ref:{}", s.name),
        L1Ty::List(e) => format!("list:{}", elem(e)),
        L1Ty::Map(k, v) => format!("map:{}:{}", elem(k), elem(v)),
    }
}

fn scalar(vt: ValueTy) -> Shape {
    Shape::Scalar(vt)
}

// ---------------------------------------------------------------------------
// differential 1: "same text, same shape" over both sides' shared accepted set
// ---------------------------------------------------------------------------

/// On the shared accepted set (full parser accepts ⇒ header / own table /
/// unit pre-scan all accept), the four entries must give the same shape and
/// the same sideband triple for the same text. If any side drifts on these
/// texts, this test alerts immediately — that is exactly the invariant the
/// C11 mid-term "`parse_type_core` unification" must hold.
#[test]
fn param_position_all_entries_agree_on_shared_accepted_set() {
    // (text, expected full-parse shape, expected struct_env_for_sig param_l1 desc)
    let shared: &[(&str, Shape, &str)] = &[
        // Group A: all scalars. Note the state.rs law maps pure scalars to
        // Unknown (scalars do not enter struct_env's sideband; a scalar's L1
        // is pinned on the splice.rs slot path — see the priority_law test).
        ("u8", scalar(ValueTy::U8), "unknown"),
        ("u16", scalar(ValueTy::U16), "unknown"),
        ("u32", scalar(ValueTy::U32), "unknown"),
        ("u64", scalar(ValueTy::U64), "unknown"),
        ("u128", scalar(ValueTy::U128), "unknown"),
        ("bool", scalar(ValueTy::Bool), "unknown"),
        ("address", scalar(ValueTy::Address), "unknown"),
        ("bytes", scalar(ValueTy::Bytes), "unknown"),
        // Group B legal subset: bare list/map are Scalar(Compo) dynamic on
        // both sides.
        ("list", scalar(ValueTy::Compo), "unknown"),
        ("map", scalar(ValueTy::Compo), "unknown"),
        // Group C declared structs: value form wire=Bytes + Struct sideband.
        ("Point", Shape::StructValue("Point".into()), "struct:Point"),
        ("Token", Shape::StructValue("Token".into()), "struct:Token"),
        // Reference form wire=Compo + Ref sideband.
        ("ref Point", Shape::StructRef("Point".into()), "ref:Point"),
        ("ref Token", Shape::StructRef("Token".into()), "ref:Token"),
        // §7.3.1: an escaped name has the same shape as the bare name.
        (
            "`Point`",
            Shape::StructValue("Point".into()),
            "struct:Point",
        ),
        // Group D legal containers.
        (
            "list<u8>",
            Shape::Container(ContainerTypeShape::List(ContainerElemShape::Scalar(
                ValueTy::U8,
            ))),
            "list:u8",
        ),
        (
            "list<bool>",
            Shape::Container(ContainerTypeShape::List(ContainerElemShape::Scalar(
                ValueTy::Bool,
            ))),
            "list:bool",
        ),
        (
            "list<bytes>",
            Shape::Container(ContainerTypeShape::List(ContainerElemShape::Scalar(
                ValueTy::Bytes,
            ))),
            "list:bytes",
        ),
        (
            "list<address>",
            Shape::Container(ContainerTypeShape::List(ContainerElemShape::Scalar(
                ValueTy::Address,
            ))),
            "list:address",
        ),
        (
            "list<Point>",
            Shape::Container(ContainerTypeShape::List(ContainerElemShape::Struct(
                "Point".into(),
            ))),
            "list:Point",
        ),
        (
            "list<Token>",
            Shape::Container(ContainerTypeShape::List(ContainerElemShape::Struct(
                "Token".into(),
            ))),
            "list:Token",
        ),
        (
            "map<u8, u64>",
            Shape::Container(ContainerTypeShape::Map(
                ContainerElemShape::Scalar(ValueTy::U8),
                ContainerElemShape::Scalar(ValueTy::U64),
            )),
            "map:u8:u64",
        ),
        (
            "map<bytes, Point>",
            Shape::Container(ContainerTypeShape::Map(
                ContainerElemShape::Scalar(ValueTy::Bytes),
                ContainerElemShape::Struct("Point".into()),
            )),
            "map:bytes:Point",
        ),
        (
            "map<Point, Token>",
            Shape::Container(ContainerTypeShape::Map(
                ContainerElemShape::Struct("Point".into()),
                ContainerElemShape::Struct("Token".into()),
            )),
            "map:Point:Token",
        ),
    ];
    for (text, want, want_l1) in shared {
        // ① header scanner
        let h = header_shape(text, false);
        assert_eq!(&h, want, "header shape drift: `{text}`");
        // ② full parser + sideband
        let (f, wire, s, c, l1) = full_parse(text, false)
            .unwrap_or_else(|e| panic!("full parse unexpectedly rejected `{text}`: {e}"));
        assert_eq!(&f, want, "full-parse shape drift: `{text}`");
        assert_eq!(
            Shape::from_full(wire, s.as_ref(), c.as_ref()),
            f,
            "wire and sideband disagree: `{text}`"
        );
        // ③ state.rs priority law production output (struct_env_for_sig)
        assert_eq!(
            l1_desc(&l1),
            *want_l1,
            "struct_env_for_sig param_l1 drift: `{text}`"
        );
        // ④ own function table (call.rs self-call check consumer)
        let (o, os, oc) = own_table_param(text);
        assert_eq!(o, h, "own table shape drift: `{text}`");
        assert_eq!(
            os.as_ref(),
            s.as_ref(),
            "own struct sideband drift: `{text}`"
        );
        assert_eq!(
            oc.as_ref(),
            c.as_ref(),
            "own container sideband drift: `{text}`"
        );
        // ⑤ unit pre-scan (splice priority law input triple)
        let (uw, us, uc) = unit_scan_param(text)
            .unwrap_or_else(|e| panic!("unit pre-scan unexpectedly skipped `{text}`: {e}"));
        assert_eq!(uw, Some(wire), "unit pre-scan wire drift: `{text}`");
        assert_eq!(
            us.as_ref(),
            s.as_ref(),
            "unit pre-scan struct sideband drift: `{text}`"
        );
        assert_eq!(
            uc.as_ref(),
            c.as_ref(),
            "unit pre-scan container sideband drift: `{text}`"
        );
    }
}

/// Every text in `CORPUS` appears either in the shared accepted set or in
/// some divergence pinning table — so the corpus cannot silently grow without
/// being pinned.
#[test]
fn every_corpus_text_is_pinned_by_some_table() {
    let shared_accepted: [&str; 25] = [
        "u8",
        "u16",
        "u32",
        "u64",
        "u128",
        "bool",
        "address",
        "bytes",
        "list",
        "map",
        "Point",
        "Token",
        "ref Point",
        "ref Token",
        "`Point`",
        "list<u8>",
        "list<bool>",
        "list<bytes>",
        "list<address>",
        "list<Point>",
        "list<Token>",
        "map<u8, u64>",
        "map<bytes, Point>",
        "map<Point, Token>",
        "map<u8, list_not_a_container>",
    ];
    let divergent: [&str; 11] = [
        "nil",
        "tuple",
        "Ghost",
        "ref Ghost",
        "ref u64",
        "`nil`",
        "list<nil>",
        "list<tuple>",
        "list<list<u64>>",
        "list<map<u8, u8>>",
        "list<ref Point>",
    ];
    let downgraded: [&str; 7] = [
        "map<bool, u8>",
        "map<nil, u8>",
        "list<Point, Token>",
        "list< >",
        "list<u256>",
        "tuple<u8>",
        "list<`u8`>",
    ];
    let mut pinned: Vec<&str> = Vec::new();
    pinned.extend_from_slice(&shared_accepted);
    pinned.extend_from_slice(&divergent);
    pinned.extend_from_slice(&downgraded);
    assert_eq!(
        pinned.len(),
        CORPUS.len(),
        "pinning tables and corpus counts disagree"
    );
    for text in CORPUS {
        assert!(
            pinned.contains(&text),
            "corpus text `{text}` is not pinned by any differential table"
        );
    }
}

// ---------------------------------------------------------------------------
// differential 2: divergence pinning (assert current actual behavior = the
// as-is record, not desired behavior)
// ---------------------------------------------------------------------------

/// Divergence class one (F1/F2): bare special keywords' shape and
/// accepted-set divergences.
#[test]
fn diver_bare_special_keywords_pinned() {
    // F1 · `nil`: header maps Scalar(Nil) (parse_header_param_ty's keyword
    // table contains Nil); the full parser's parse_type/type_token_to_ty do
    // not recognize it → rejected in both param and ret positions.
    // Accepted-set divergence: the header side silently accepts an annotation
    // the full parser must reject.
    assert_eq!(header_shape("nil", false), scalar(ValueTy::Nil));
    assert_eq!(
        full_parse("nil", false)
            .unwrap_err()
            .contains("unknown type"),
        true
    );
    assert_eq!(header_shape("nil", true), scalar(ValueTy::Nil));
    assert!(
        full_parse("nil", true).is_err(),
        "`-> nil` ret position as-is: rejected"
    );

    // F2 · bare `tuple`: header side Dynamic (parse_header_param_ty's keyword
    // table has no Tuple; scan_type_tail_full's wire output is discarded);
    // the full parser rejects the param position via check_func_argv_type and
    // accepts the ret position with wire=Tuple. Same text, two shapes (ret
    // position) + param-position accepted-set divergence.
    assert_eq!(header_shape("tuple", false), Shape::Dynamic);
    assert_eq!(header_shape("tuple", true), Shape::Dynamic);
    let fp = full_parse("tuple", false);
    assert!(
        fp.is_err(),
        "param position `a: tuple` as-is: rejected by check_func_argv_type"
    );
    let fr = full_parse("tuple", true)
        .expect("ret position `-> tuple` as-is: accepted by parse_func_sig");
    assert_eq!(fr.0, scalar(ValueTy::Tuple));
}

/// Divergence class two (F3): the header pre-scan's lenient acceptance ("the
/// pre-scan never errors" is by design, but the two sides' behavioral
/// difference is pinned here for case-by-case adjudication at the mid-term
/// unification).
#[test]
fn diver_header_lenient_accepts_rejected_texts_pinned() {
    // Undeclared struct name: header records the name (fp=None lenient),
    // full parser rejects.
    assert_eq!(
        header_shape("Ghost", false),
        Shape::StructValue("Ghost".into())
    );
    assert!(full_parse("Ghost", false).is_err());
    assert_eq!(
        header_shape("ref Ghost", false),
        Shape::StructRef("Ghost".into())
    );
    assert!(full_parse("ref Ghost", false).is_err());
    // Escaped scalar spelling `` `nil` ``: header treats it as a struct name
    // (nominal confusion form), full parser rejects.
    assert_eq!(
        header_shape("`nil`", false),
        Shape::StructValue("nil".into())
    );
    assert!(full_parse("`nil`", false).is_err());
    // `ref` followed by a scalar keyword: header Dynamic, full parser
    // directed reject.
    assert_eq!(header_shape("ref u64", false), Shape::Dynamic);
    assert!(full_parse("ref u64", false).is_err());
    // Undeclared name inside a container: header folds it into the container
    // shape (full parser rejects). Three measured samples:
    assert_eq!(
        header_shape("list<u256>", false),
        Shape::Container(ContainerTypeShape::List(ContainerElemShape::Struct(
            "u256".into()
        )))
    );
    assert!(full_parse("list<u256>", false).is_err());
    assert_eq!(
        header_shape("map<u8, list_not_a_container>", false),
        Shape::Container(ContainerTypeShape::Map(
            ContainerElemShape::Scalar(ValueTy::U8),
            ContainerElemShape::Struct("list_not_a_container".into()),
        ))
    );
    assert!(full_parse("map<u8, list_not_a_container>", false).is_err());
    // Escaped scalar inside a container: header classifies `` `u8` `` as
    // Struct("u8") (not Scalar(U8)) — a different shape from the legal
    // `list<u8>` (Scalar(U8)).
    assert_eq!(
        header_shape("list<`u8`>", false),
        Shape::Container(ContainerTypeShape::List(ContainerElemShape::Struct(
            "u8".into()
        )))
    );
    assert!(full_parse("list<`u8`>", false).is_err());
}

/// Divergence class three (F4/F5): illegal container annotations silently
/// downgrade on the header side — when `scan_type_tail_full`'s container
/// branch fails it falls back to the bare `list`/`map` keyword →
/// `Scalar(Compo)` (a `tuple` head falls to `Dynamic`); the full parser gives
/// a directed rejection. This is the grammar-structural root of the R10-class
/// "silent skip" defect (the reason CHANGES C11 was chartered); pinned here
/// until the mid-term unification.
#[test]
fn diver_illegal_container_annotations_downgrade_pinned() {
    let downgraded = [
        "list<nil>",
        "list<tuple>",
        "list<list<u64>>",
        "list<map<u8, u8>>",
        "list<ref Point>",
        "map<bool, u8>",
        "map<nil, u8>",
        "list<Point, Token>",
        "list< >",
    ];
    for text in downgraded {
        assert_eq!(
            header_shape(text, false),
            scalar(ValueTy::Compo),
            "illegal container `{text}` as-is: header silently downgrades to Scalar(Compo)"
        );
        let err = full_parse(text, false).unwrap_err();
        assert!(
            err.contains("plan §3.6 D9") || err.contains("takes exactly one element type"),
            "illegal container `{text}` as-is: full parser directed reject, actual: {err}"
        );
    }
    // F5 · the `tuple<T...>` generic form: header falls to Dynamic (tuple is
    // not in the keyword table), full parser directed reject.
    assert_eq!(header_shape("tuple<u8>", false), Shape::Dynamic);
    assert!(
        full_parse("tuple<u8>", false)
            .unwrap_err()
            .contains("generic annotation is not supported")
    );
}

/// Ret-position divergence pinning: nil/tuple as in the param position
/// (F1/F2), illegal containers as in F4; legal forms still agree in shape.
#[test]
fn ret_position_divergences_pinned() {
    // Legal forms: same shape on both sides.
    assert_eq!(header_shape("u64", true), scalar(ValueTy::U64));
    let (f, _, _, _, _) = full_parse("u64", true).expect("u64 ret");
    assert_eq!(f, scalar(ValueTy::U64));
    assert_eq!(
        header_shape("list<u8>", true),
        Shape::Container(ContainerTypeShape::List(ContainerElemShape::Scalar(
            ValueTy::U8
        )))
    );
    let (f, _, _, _, _) = full_parse("list<u8>", true).expect("list<u8> ret");
    assert_eq!(f, header_shape("list<u8>", true));
    let (f, _, _, _, _) = full_parse("Point", true).expect("Point ret");
    assert_eq!(f, Shape::StructValue("Point".into()));
    assert_eq!(
        header_shape("Point", true),
        Shape::StructValue("Point".into())
    );
    let (f, _, _, _, _) = full_parse("ref Point", true).expect("ref Point ret");
    assert_eq!(f, Shape::StructRef("Point".into()));
    assert_eq!(
        header_shape("ref Point", true),
        Shape::StructRef("Point".into())
    );
    // F1/F2/F4 ret positions as-is.
    assert_eq!(header_shape("nil", true), scalar(ValueTy::Nil));
    assert!(full_parse("nil", true).is_err());
    assert_eq!(header_shape("tuple", true), Shape::Dynamic);
    assert_eq!(
        full_parse("tuple", true).expect("tuple ret accepted").0,
        scalar(ValueTy::Tuple)
    );
    assert_eq!(
        header_shape("list<list<u64>>", true),
        scalar(ValueTy::Compo)
    );
    assert!(full_parse("list<list<u64>>", true).is_err());
}

// ---------------------------------------------------------------------------
// differential 3: rv64 param grammar — the legal-set difference between the
// two authorities
// ---------------------------------------------------------------------------

/// The two rv64 param-type authorities (named in CHANGES C11; consumed by the
/// C6/C7 rv64-struct fascicle) — **the converged state after C3-B3 R5**:
/// - `parse_rv64im_param_type` (full-parse authority): goes through
///   `parse_type` then judges by **wire==Bytes** ⇒ accepted set = {bytes} ∪
///   {declared value-form struct names} (a struct name's wire is Bytes,
///   §7.3.1 escaped names same form; unknown name None ⇒ reject).
/// - `validate_rv64im_param_types` (build-tool pre-scan, relaxed by R5):
///   accepts {bytes} ∪ {identifier-shaped type names} — declared-or-not is
///   left to the kernel env sideband (apply_kernel_param_sideband: an
///   undeclared name errors with the same grammar authority).
/// Set relation: pre-scan ⊇ full parser; the overflow (undeclared names) is
/// closed by the sideband.
/// `ref <Name>` is rejected by both sides (C3 N3 grammar sealed).
#[test]
fn rv64_param_gate_superset_diff_pinned() {
    // Shared accept: bytes (rv64's only scalar param type).
    assert_eq!(rv64_parse_param("bytes"), Ok(()));
    assert_eq!(rv64_prescan_param("bytes"), Ok(()));

    // R5 convergence: declared value-form struct names — both sides accept
    // (the wire is Bytes).
    assert_eq!(
        rv64_parse_param("Point"),
        Ok(()),
        "R5: the wire==Bytes judgment admits declared struct names"
    );
    assert_eq!(
        rv64_prescan_param("Point"),
        Ok(()),
        "R5: the pre-scan admits identifier-shaped type names (parsing authority sits in the sideband)"
    );
    assert_eq!(rv64_prescan_param("Token"), Ok(()));
    assert_eq!(
        rv64_parse_param("`Point`"),
        Ok(()),
        "§7.3.1: an escaped name's wire is Bytes too"
    );
    assert_eq!(rv64_prescan_param("`Point`"), Ok(()));

    // Shared reject: every form whose wire is not Bytes (ref Point = C3 N3
    // grammar sealed).
    for text in [
        "u64",
        "bool",
        "address",
        "nil",
        "tuple",
        "list",
        "map",
        "ref Point",
        "list<u8>",
        "map<u8, u64>",
    ] {
        assert!(
            rv64_parse_param(text).is_err(),
            "rv64 full-parse authority drift: `{text}` should be rejected as-is"
        );
        assert!(
            rv64_prescan_param(text).is_err(),
            "rv64 pre-scan authority drift: `{text}` should be rejected as-is"
        );
    }
    // R5 overflow: undeclared name — the pre-scan admits it (pure shape
    // judgment), the full parser rejects; on the build track the unknown name
    // is closed by the kernel env sideband with the same grammar authority
    // (apply_kernel_param_sideband's declared-struct error).
    assert!(
        rv64_parse_param("Ghost").is_err(),
        "full parse: undeclared name rejected"
    );
    assert_eq!(
        rv64_prescan_param("Ghost"),
        Ok(()),
        "pre-scan: admitted by shape, parsing authority sits in the sideband"
    );
}

// ---------------------------------------------------------------------------
// differential 4: the sideband priority law (struct → container → scalar) —
// consistency of the three hand-written sites
// ---------------------------------------------------------------------------

/// The production output of state.rs's `struct_env_for_sig` law is already
/// pinned per text in
/// [`param_position_all_entries_agree_on_shared_accepted_set`]
/// (struct → `struct:name` / ref → `ref:name` / container → `list:`·
/// `map:` / scalar → unknown). This test completes the consistency of the
/// three hand-written sites' behavior on **the same input shape**:
/// - splice.rs (function-body local exact check): struct → exact nominal
///   match; container → exact container match; scalar → exact width match
///   (bare Compo/Tuple dynamic).
/// - call.rs (framed call check): header `HeaderParamTy` vs the argument L1
///   in the same table.
/// Both sites must present the same accept/reject line for the same
/// declaration text.
#[test]
fn priority_law_splice_site_struct_container_scalar() {
    // scalar: exact width match (A5).
    let ok = r#"
pragma fitsh 1.0.0
contract M {
    function inline d2(x: u64) -> u64 { return x * 2 }
    function entry(a: u64) -> u64 { return d2(a) }
}
"#;
    let ok_ret = compile(ok);
    assert!(
        ok_ret.is_ok(),
        "scalar exact match should be accepted as-is: {:?}",
        ok_ret.err()
    );
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    function inline d2(x: u64) -> u64 { return x * 2 }
    function entry(a: u64) -> u64 { return d2(1u32) }
}
"#,
    );
    assert!(
        err.contains("u64"),
        "scalar exact-match rejection message drift: {err}"
    );

    // container: exact container match, zero covariance (§3.6 D9).
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    function inline take(l: list<u64>) -> u64 { return 1 }
    function entry(a: u64) -> u64 {
        var bad: list<u8> = list { }
        return take(bad)
    }
}
"#,
    );
    assert!(
        err.contains("list<u64>"),
        "container exact-match rejection message drift (should name list<u64>): {err}"
    );

    // struct: exact nominal + form match (§3.4/§8.5).
    let err = compile_err(
        r#"
pragma fitsh 1.0.0
contract M {
    struct Point { x: u64, y: u64 }
    struct Token { id: u64, name: bytes }
    function inline px(p: Point) -> u64 { return p.x }
    function entry(a: u64) -> u64 {
        var t = Token { id: 1u64, name: 0x }
        return px(t)
    }
}
"#,
    );
    assert!(
        err.contains("exact nominal and form match") || err.contains("Point"),
        "struct exact nominal-match rejection message drift: {err}"
    );
}

/// call.rs's framed call check (header `HeaderParamTy` vs argument L1)
/// presents the same accept/reject line as splice.rs for the same class of
/// input shapes: containers exact, structs nominal+fingerprint.
#[test]
fn priority_law_call_site_container_and_struct_shapes() {
    let addr =
        field::Address::from_readable("Qo9NqVzymnbkpEw2SwxEtmXbwrMYhbis9").expect("readable addr");
    let mk_header = |structs: &str, decl: &str| ExternalHeader {
        name: "L".to_string(),
        file: "L.fitsh".to_string(),
        text: format!("pragma fitsh 1.0.0\ncontract L {{\n{structs}    {decl}\n}}\n"),
    };
    let compile_entry = |headers: &[ExternalHeader], call_body: &str, local_structs: &str| {
        let entry = format!(
            "pragma fitsh 1.0.0\ncontract C {{\n    library [L]\n{local_structs}    function external run(x: bytes) -> bytes {{\n        {call_body}\n        return x\n    }}\n}}\n"
        );
        crate::fitshc::compile_with_rv64im_flavor_at_opts(
            Some("c.fitsh"),
            &entry,
            &[],
            &[],
            headers,
            false,
            &[("L".to_string(), addr)],
            false,
            crate::lang::syntax::GuardLevel::L2,
            false,
            &[],
        )
        .map(|fc| fc.release)
        .map_err(|e| e.to_string())
    };

    // Container param: same-shape argument accepted; different-shape rejected
    // (the same exact-match line as splice.rs).
    let header = mk_header("", "function take(l: list<u64>) { }");
    let good = r#"var good: list<u64> = list { } L.take(good)"#;
    compile_entry(&[header.clone()], good, "")
        .unwrap_or_else(|e| panic!("framed container same-shape should be accepted as-is: {e}"));
    let bad = r#"var bad: list<u8> = list { } L.take(bad)"#;
    let err = match compile_entry(&[header.clone()], bad, "") {
        Ok(_) => panic!("framed container different-shape should be rejected as-is"),
        Err(e) => e,
    };
    assert!(
        err.contains("exact match"),
        "framed container exact-match rejection message drift: {err}"
    );

    // Struct param: same name list + same layout (fingerprint) accepted;
    // same name list + different layout rejected (G8/A9).
    let header = mk_header(
        "struct Point { x: u64, y: u64 }\n",
        "function mk(p: Point) { }",
    );
    let local_same = "struct Point { x: u64, y: u64 }\n";
    let call = "var p = Point { x: 1u64, y: 2u64 } L.mk(p)";
    compile_entry(&[header.clone()], call, local_same)
        .unwrap_or_else(|e| panic!("framed struct same-layout should be accepted as-is: {e}"));
    let local_diff = "struct Point { x: u64 }\n";
    // The literal is constructed with the local layout (passes the local
    // schema check first, then enters the framed fingerprint comparison).
    let call_diff = "var p = Point { x: 1u64 } L.mk(p)";
    let err = match compile_entry(&[header], call_diff, local_diff) {
        Ok(_) => panic!("framed struct different-layout should be rejected as-is"),
        Err(e) => e,
    };
    assert!(
        err.contains("fingerprint"),
        "framed struct fingerprint-check rejection message drift: {err}"
    );
}

// ---------------------------------------------------------------------------
// test-local helpers
// ---------------------------------------------------------------------------

fn compile(src: &str) -> Result<crate::contract::Contract, String> {
    crate::fitshc::compile(src)
        .map(|(contract, ..)| contract)
        .map_err(|e| e.to_string())
}

fn compile_err(src: &str) -> String {
    match crate::fitshc::compile(src) {
        Ok(_) => panic!("expected compile error, got success:\n{src}"),
        Err(e) => e.to_string(),
    }
}
