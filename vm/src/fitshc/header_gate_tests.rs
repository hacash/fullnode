//! CHANGES C8 (D8-a) injection-gate tests: the framed call-site checks
//! (same-cluster / nominal / fingerprint / container-exact) must arm
//! whenever the compiled contract block carries ANY lookup table — its own
//! struct/container signatures OR parent/library tables — even while the
//! feature master switch is off (`header_checks_enabled: false`, the fitshc
//! build/test/verify default since golden T7 C2). Before C8 the gate fell
//! back to the caller's own signatures alone, so a signature-free caller
//! invoking typed parent/library functions skipped every framed check
//! silently: coverage depended on the caller itself using type syntax
//! (plan A5/A9).
//!
//! The end-to-end shapes below compile a same-file callee+caller pair
//! through the LOADED entry (`compile_with_rv64im_flavor_loaded`) with the
//! switch explicitly false — the exact configuration `fitshc build` /
//! `fitshc test` produce without `--header-check`. The callee's signatures
//! reach the caller's `HeaderCallTable` through the in-file block merge in
//! `build_contract_call_tables` (no header files involved), so every
//! assertion here is a pure compile-pipeline test: no file system, no
//! rust toolchain.

use std::collections::HashMap;

use crate::fitshc::LoadedCompile;
use crate::fitshc::compile;
use crate::fitshc::compiler::{FlavorCompile, compile_with_rv64im_flavor_loaded};
use crate::lang::Tokenizer;
use crate::rt::{HeaderCallTable, HeaderSigTable, calc_func_sign};

/// A readable CONTRACT-type address (the same shape header_check corpus
/// fixtures use); only the address TYPE matters for placeholder resolution.
const CADDR: &str = "Qo9NqVzymnbkpEw2SwxEtmXbwrMYhbis9";

/// Compile `src` through the loaded entry with the feature master switch at
/// `enabled` — the shape `fitshc build` (default: false) and
/// `fitshc build --header-check` (true) produce. `library [CalleeLib]` /
/// `inherit [CalleeLib]` placeholders resolve through the addr override
/// (tests mode), like the test frontend's pass-2 backfill.
fn compile_switched(enabled: bool, src: &str) -> Result<FlavorCompile, String> {
    let (tokens, spans) = Tokenizer::new(src.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())?;
    compile_with_rv64im_flavor_loaded(
        Some("c8_gate.fitsh"),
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
        &[(
            "CalleeLib".to_string(),
            field::Address::from_readable(CADDR).unwrap(),
        )],
        false,
        crate::lang::syntax::GuardLevel::L2,
        false,
        &[],
    )
    .map_err(|e| e.to_string())
}

fn compile_err(enabled: bool, src: &str) -> String {
    match compile_switched(enabled, src) {
        Ok(_) => panic!("expected compile failure, but succeeded for:\n{src}"),
        Err(e) => e,
    }
}

// ---------------------------------------------------------------------------
// CHANGES C8 (D8-a): the gate predicate itself.
// ---------------------------------------------------------------------------

#[test]
fn has_lookup_tables_truth_table() {
    // The default table (every non-contract path) arms nothing.
    assert!(!HeaderCallTable::default().has_lookup_tables());

    // Parent tables alone arm the gate (CHANGES C8: the fix).
    let t = HeaderCallTable {
        parents: vec!["P".to_string()],
        parent_tables: HashMap::from([("P".to_string(), HeaderSigTable::default())]),
        ..HeaderCallTable::default()
    };
    assert!(t.has_lookup_tables());

    // Library tables alone arm the gate (CHANGES C8: the fix).
    let t = HeaderCallTable {
        lib_tables: HashMap::from([("L".to_string(), HeaderSigTable::default())]),
        ..HeaderCallTable::default()
    };
    assert!(t.has_lookup_tables());

    // Own struct signatures alone arm the gate (the pre-C8 arm, kept).
    let t = HeaderCallTable {
        own_ret_structs: HashMap::from([(
            [0u8; 4],
            crate::ir::StructRefShape::Value("Point".to_string()),
        )]),
        ..HeaderCallTable::default()
    };
    assert!(t.has_lookup_tables());

    // Own container signatures alone arm the gate (the pre-C8 arm, kept).
    let t = HeaderCallTable {
        own_param_containers: HashMap::from([([0u8; 4], Vec::new())]),
        ..HeaderCallTable::default()
    };
    assert!(t.has_lookup_tables());

    // `enabled` alone arms the gate (the master switch, kept).
    let t = HeaderCallTable {
        enabled: true,
        ..HeaderCallTable::default()
    };
    assert!(t.has_lookup_tables() == false && t.enabled);
}

// ---------------------------------------------------------------------------
// CHANGES C8 (D8-a) end-to-end: signature-free caller × typed same-file
// callee, master switch OFF (the fitshc default path). Every negative below
// compiled CLEANLY before C8 — the framed checks never ran.
// ---------------------------------------------------------------------------

/// A9 cross-nominal: the callee's `Point` and the caller's `Vec2` are
/// same-layout but differently-named structs; the framed boundary must
/// reject the mismatch even though the caller declares no struct
/// signatures of its own.
#[test]
fn nominal_check_fires_for_signature_free_caller() {
    let src = r#"
pragma fitsh 1.0.0
contract CalleeLib {
    struct Point { x: u64, y: u64 }
    function external scale(p: Point) -> u64 {
        return p.x + p.y
    }
}
contract Caller {
    library [CalleeLib]
    struct Vec2 { x: u64, y: u64 }
    function external probe() -> u64 {
        var v = Vec2 { x: 3u64, y: 4u64 }
        return CalleeLib::scale(v)
    }
}
"#;
    let err = compile_err(false, src);
    assert!(
        err.contains("cross-nominal struct mismatch"),
        "expected the A9 nominal interception, got: {err}"
    );
    assert!(err.contains("expects 'Point'"), "{err}");
    assert!(err.contains("got 'Vec2'"), "{err}");
}

/// The matching-name twin: a correct same-named same-layout struct passes
/// the same boundary with the switch off (zero false positives).
#[test]
fn matching_nominal_call_from_signature_free_caller_compiles() {
    let src = r#"
pragma fitsh 1.0.0
contract CalleeLib {
    struct Point { x: u64, y: u64 }
    function external scale(p: Point) -> u64 {
        return p.x + p.y
    }
}
contract Caller {
    library [CalleeLib]
    struct Point { x: u64, y: u64 }
    function external probe() -> u64 {
        var p = Point { x: 3u64, y: 4u64 }
        return CalleeLib::scale(p)
    }
}
"#;
    compile_switched(false, src).unwrap_or_else(|e| panic!("correct caller must compile: {e}"));
}

/// G8/A9 layout fingerprint: same struct NAME, different layout — the
/// nominal check passes, the fingerprint check must reject.
#[test]
fn fingerprint_check_fires_for_signature_free_caller() {
    let src = r#"
pragma fitsh 1.0.0
contract CalleeLib {
    struct Point { x: u64, y: u64 }
    function external scale(p: Point) -> u64 {
        return p.x + p.y
    }
}
contract Caller {
    library [CalleeLib]
    struct Point { x: u64, y: u64, z: u64 }
    function external probe() -> u64 {
        var p = Point { x: 1u64, y: 2u64, z: 3u64 }
        return CalleeLib::scale(p)
    }
}
"#;
    let err = compile_err(false, src);
    assert!(
        err.contains("layout fingerprint"),
        "expected the G8/A9 fingerprint rejection, got: {err}"
    );
}

/// M3 × C8 container-exact: the callee declares `list<u64>`, the caller
/// passes a known `list<u8>` — the exact-match check must reject the
/// covariant widening with the switch off.
#[test]
fn container_exact_check_fires_for_signature_free_caller() {
    let src = r#"
pragma fitsh 1.0.0
contract CalleeLib {
    function external total(l: list<u64>) -> u64 {
        return length(l)
    }
}
contract Caller {
    library [CalleeLib]
    function external probe() -> u64 {
        var l: list<u8> = list { 1u8 }
        return CalleeLib::total(l)
    }
}
"#;
    let err = compile_err(false, src);
    assert!(
        err.contains("require exact match with no covariance"),
        "expected the container exact-match rejection, got: {err}"
    );
    assert!(err.contains("list<u64>"), "{err}");
    assert!(err.contains("list<u8>"), "{err}");
}

/// The container twin: an exact `list<u64>` argument satisfies `list<u64>`
/// and compiles with the switch off (zero false positives). The untyped
/// literal (`var l = list { 1u64 }`) does NOT — an unknown-typed source at
/// a known container boundary is rejected by the pre-C8 engine law
/// uniformly (hint: `as list<u64>`); only the exact annotation passes.
#[test]
fn matching_container_call_from_signature_free_caller_compiles() {
    let src = r#"
pragma fitsh 1.0.0
contract CalleeLib {
    function external total(l: list<u64>) -> u64 {
        return length(l)
    }
}
contract Caller {
    library [CalleeLib]
    function external probe() -> u64 {
        var l: list<u64> = list { 1u64 }
        return CalleeLib::total(l)
    }
}
"#;
    compile_switched(false, src).unwrap_or_else(|e| panic!("correct caller must compile: {e}"));
}

/// Parent tables arm the gate too (inherit path): a signature-free caller
/// passing a cross-nominal struct to `super.f` must be rejected with the
/// switch off.
#[test]
fn parent_table_check_fires_for_signature_free_caller() {
    let src = r#"
pragma fitsh 1.0.0
contract Base {
    struct Point { x: u64, y: u64 }
    function external scale(p: Point) -> u64 {
        return p.x + p.y
    }
}
contract Caller {
    inherit [Base]
    struct Vec2 { x: u64, y: u64 }
    function external probe() -> u64 {
        var v = Vec2 { x: 3u64, y: 4u64 }
        return super.scale(v)
    }
}
"#;
    let err = compile_err(false, src);
    assert!(
        err.contains("cross-nominal struct mismatch"),
        "expected the A9 nominal interception on the inherit path, got: {err}"
    );
}

/// Zero-byte injection law (CHANGES C8): arming the gate through the new
/// parent/library predicate changes NOTHING in the emitted bytecode of a
/// correct program — the caller's function bytes are identical with the
/// master switch off (tables injected, framed checks armed) and on (the
/// pre-C8 arm). Same law as the fitshc-side golden byte identity.
#[test]
fn gate_injection_is_zero_byte_for_correct_callers() {
    let src = r#"
pragma fitsh 1.0.0
contract CalleeLib {
    struct Point { x: u64, y: u64 }
    function external scale(p: Point) -> u64 {
        return p.x + p.y
    }
    function external total(l: list<u64>) -> u64 {
        return length(l)
    }
}
contract Caller {
    library [CalleeLib]
    struct Point { x: u64, y: u64 }
    function external probe(p: u64) -> u64 {
        var pt = Point { x: p, y: 4u64 }
        var l: list<u64> = list { 1u64, 2u64 }
        var a = CalleeLib::scale(pt)
        var b = CalleeLib::total(l)
        return a + b
    }
}
"#;
    let off = compile_switched(false, src).unwrap_or_else(|e| panic!("off must compile: {e}"));
    let on = compile_switched(true, src).unwrap_or_else(|e| panic!("on must compile: {e}"));
    let bytes = |fc: &FlavorCompile| -> Vec<u8> {
        let sto = fc.release.0.clone().into_sto();
        sto.userfuncs
            .iter()
            .find(|f| f.sign.0 == calc_func_sign("probe"))
            .unwrap_or_else(|| panic!("probe function missing"))
            .code_stuff
            .data
            .to_vec()
    };
    assert_eq!(bytes(&off), bytes(&on), "gate injection must be zero-byte");
}

/// The engine's `enabled` short-circuit keeps the NAME checks on their
/// master switch (C2/G3 narrowed its reach to exactly these): with tables
/// injected (C8) but the switch off, an unknown parent/library function
/// still compiles (its failure stays at runtime dispatch — golden T7 C2
/// law), while a framed TYPE violation is a compile error. The ARGUMENT
/// checks (types + arity) follow the tables (C2/G3), not the switch.
#[test]
fn name_check_stays_switch_gated_while_framed_checks_arm() {
    let src = r#"
pragma fitsh 1.0.0
contract CalleeLib {
    struct Point { x: u64, y: u64 }
    function external scale(p: Point) -> u64 {
        return p.x + p.y
    }
}
contract Caller {
    library [CalleeLib]
    struct Vec2 { x: u64, y: u64 }
    function external probe() -> u64 {
        var v = Vec2 { x: 3u64, y: 4u64 }
        var a = CalleeLib::nosuch(v)
        var b = CalleeLib::scale(v)
        return a + b
    }
}
"#;
    // Switch off: tables injected (C8) but the name check is silent; the
    // framed nominal violation on `scale(v)` still fails the compile —
    // precisely the C8 + G3 contract: argument checks arm on table data,
    // header-derived name checks stay on the switch.
    let err = compile_err(false, src);
    assert!(err.contains("cross-nominal struct mismatch"), "{err}");
    assert!(
        !err.contains("not found in library"),
        "name check must stay switch-gated: {err}"
    );
    // Switch on: the name check fires first (parse order hits `nosuch`
    // before the nominal check on the later line's arg check... both run;
    // assert the directed name error is present).
    let err_on = compile_err(true, src);
    assert!(
        err_on.contains("not found in library 'CalleeLib'"),
        "{err_on}"
    );
}

/// The plain (non-loaded) compile entries imply `enabled: true` — every
/// pre-C8 program that compiled through them still compiles (no new
/// diagnostics on headerless dynamic code, plan A11).
#[test]
fn plain_entry_compiles_unchanged_for_dynamic_code() {
    let src = r#"
pragma fitsh 1.0.0
contract Legacy {
    function external run(x: bytes) -> bytes {
        var n = 1
        var b = x
        return b
    }
}
"#;
    let _ = compile(src).unwrap_or_else(|e| panic!("plain entry must stay green: {e}"));
}
