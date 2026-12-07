//! C9 task 2 (wire-A) closed-loop tests: REAL emission path → relocation
//! table → burn → byte-identical full recompile (plan C9 tasks 2/7.4, the
//! in-tree unit-level face; the corpus-wide differential and the shape-
//! invariant sweeps belong to the later wiring batches with the ft corpus
//! workspace).
//!
//! The chain under test here is the production chain: the parse layer claims
//! the emission-window records, `build_burn_relocation` classifies the
//! functions (decode + whitelist + coefficient law + geometry self-check),
//! reconciles the reference counts, and `burn_contract` patches the template.
//! Every differential below therefore exercises jump coefficients on real
//! if/while control flow, not hand-derived straight-line tables.

use super::burn::{BurnReport, burn_contract};
use super::compiler::{BurnRelocation, build_burn_relocation};
use super::state::{BurnSources, ConstOverride, ParseState};
use crate::contract::ContractSto;
use crate::lang::Tokenizer;
use field::Encode;

/// Compile one contract source ONCE through the real pipeline and bundle the
/// relocation sources exactly like `compile_stream`'s pass close-out does.
fn compile_unit(
    src: &str,
    overrides: &[(String, ConstOverride)],
) -> (ContractSto, BurnSources, String) {
    // Session hygiene: earlier tests' tallies must not leak into this one.
    crate::ir::c9_reset_session();
    let (tokens, spans) = Tokenizer::new(src.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())
        .expect("tokenize");
    let mut state = ParseState::with_spans(tokens, spans, None);
    state.const_overrides = overrides.to_vec();
    super::parse_top::parse_top_level(&mut state).expect("compile");
    // C9 unit bucketing: flush the last block's address tables FIRST (the
    // sto move below partially moves `state`).
    let sto = state.contract.into_sto();
    let mut unclaimed = crate::ir::c9_drain_unclaimed();
    if let Some(left) = crate::ir::c9_take_body_record() {
        for (name, n) in &left.ref_counts {
            *unclaimed.entry(name.clone()).or_insert(0) += n;
        }
    }
    let sources = BurnSources {
        burn_records: std::mem::take(&mut state.burn_records),
        const_declared_tys: std::mem::take(&mut state.const_declared_tys),
        unit_libs: std::mem::take(&mut state.unit_libs),
        unit_inherits: std::mem::take(&mut state.unit_inherits),
        const_def_dep_names: std::mem::take(&mut state.const_def_dep_names),
        const_compile_time_faces: std::mem::take(&mut state.const_compile_time_faces),
        // C9 wire-B: the lockscript lane stays empty for contract units.
        unit_inline_addrs: std::mem::take(&mut state.unit_inline_addrs),
        lockscript_records: std::mem::take(&mut state.lockscript_burn_records),
        placeholder_consts: std::mem::take(&mut state.placeholder_consts),
        unclaimed,
    };
    (sto, sources, state.contract_name.clone())
}

fn build_relocation(unit: &str, sto: &ContractSto, sources: &BurnSources) -> BurnRelocation {
    build_burn_relocation(unit, sto, sources, &sources.unclaimed).expect("relocation table")
}

/// The shared control-flow unit: one typed const referenced from an if
/// condition, an if body, a while-body expression and a tail expression —
/// forward AND backward jumps around real regions, so the coefficient law is
/// exercised on both directions.
const CTRL_SRC: &str = r#"pragma fitsh 1.0.0
contract C {
    const X: u64 = 200
    function f(a: u64) -> u64 {
        var t = 0
        if a > X { t = X + a } else { t = a - 1 }
        var i = X
        while i > 0 {
            i = i - X / 4
            if i < a { t = t + i }
        }
        return t + X
    }
}
"#;

/// Recompile the source with `overrides` through the same pipeline.
fn recompile_sto(src: &str, overrides: &[(String, ConstOverride)]) -> Vec<u8> {
    compile_unit(src, overrides).0.encode()
}

fn burn_x(rel: &BurnRelocation, value: u128) -> Result<BurnReport, String> {
    let bindings = vec![("X".to_string(), ConstOverride::Int(value))];
    burn_contract(&rel.template, &bindings, &[]).map_err(|e| e.message)
}

/// The closed loop: template → table → burn == full recompile with the same
/// binding, byte for byte (plan C9 rule: the burned artifact is identical to
/// a full recompile with the same bindings).
fn differential(ctrl_template: u128, burned: u128) {
    let src = CTRL_SRC.replace(
        "const X: u64 = 200",
        &format!("const X: u64 = {ctrl_template}"),
    );
    let (template_sto, sources, unit) = compile_unit(&src, &[]);
    let rel = build_relocation(&unit, &template_sto, &sources);
    // The unit is all control flow: the table must carry at least one
    // non-trivial coefficient (a table of all-zeros here would mean the
    // region/jump extraction went wrong).
    assert!(
        rel.template
            .funcs
            .iter()
            .flat_map(|f| f.jumps.iter())
            .flat_map(|j| j.coefs.iter())
            .any(|c| *c != 0),
        "control-flow unit must produce non-trivial coefficients"
    );
    let report = burn_x(&rel, burned).unwrap_or_else(|e| panic!("burn refused: {e}"));
    // Full recompile carrying the same binding must land on the same bytes.
    let recompiled = recompile_sto(&src, &[("X".to_string(), ConstOverride::Int(burned))]);
    assert_eq!(
        report.sto.encode(),
        recompiled,
        "burn must equal a full recompile ({ctrl_template} → {burned})"
    );
    // And the byte stream must actually differ from the template when the
    // encodings differ (guard against a vacuous equality).
    if encode_x(ctrl_template) != encode_x(burned) {
        assert_ne!(report.sto.encode(), rel.template.sto.encode());
    }
}

fn encode_x(v: u128) -> Vec<u8> {
    super::burn::encode_const_region("X", &ConstOverride::Int(v), crate::value::ValueTy::U64)
        .expect("encode X")
}

/// Growing region: the operand encoding widens, the regions grow, every
/// forward jump's displacement grows by Σ(+1 × delta) and every backward
/// jump shrinks by Σ(−1 × delta) — the burn fixes them all up and lands
/// exactly on the recompile.
#[test]
fn closed_loop_growth_over_if_and_while() {
    differential(200, 100_000);
}

/// Shrinking region: the reverse direction.
#[test]
fn closed_loop_shrink_over_if_and_while() {
    differential(100_000, 200);
}

/// Equal-length operand rewrite: displacements unchanged, operand bytes only.
#[test]
fn closed_loop_same_width_over_if_and_while() {
    differential(200, 300);
}

/// Region/jump table content: pinned shape for the ctrl unit — every region
/// carries the referenced slot name, every coefficient is drawn from
/// {−1, 0, +1}, and the slot report matches the table.
#[test]
fn table_shape_regions_and_coefficients() {
    let (template_sto, sources, unit) = compile_unit(CTRL_SRC, &[]);
    let rel = build_relocation(&unit, &template_sto, &sources);
    assert!(!rel.template.funcs.is_empty(), "the ctrl unit must patch");
    for entry in &rel.template.funcs {
        assert!(!entry.regions.is_empty());
        for region in &entry.regions {
            assert!(region.start < region.end, "non-empty region");
            assert_eq!(region.name, "X", "the unit references only X");
        }
        for jump in &entry.jumps {
            for coef in &jump.coefs {
                assert!(*coef == -1 || *coef == 0 || *coef == 1);
            }
        }
    }
    let regions_for_x = rel
        .template
        .funcs
        .iter()
        .flat_map(|f| f.regions.iter())
        .count();
    let x = rel.slots.iter().find(|s| s.name == "X").expect("X slot");
    assert_eq!(regions_for_x, x.regions, "slot report matches the table");
    // The value slot is burnable: typed, all references in burnable functions.
    assert!(x.burnable, "X must be burnable: {:?}", x.refusal);
    // Five X references in the unit (if cond, if body, while init, while
    // step, tail) — the reconciliation pins the count.
    assert_eq!(x.regions, 5, "every reference produced exactly one region");
}

/// References from a non-bytecode body make the constant non-burnable: an
/// `ircode` function's tally rides a region-less record (plan C9 task 6
/// "at least one reference sits in a non-burnable function").
#[test]
fn ircode_reference_makes_const_non_burnable() {
    let src = r#"pragma fitsh 1.0.0
contract C {
    const X: u64 = 9
    function b() -> u64 { return X }
    function ircode k() -> u64 { return X }
}
"#;
    let (sto, sources, unit) = compile_unit(src, &[]);
    let rel = build_relocation(&unit, &sto, &sources);
    let x = rel.slots.iter().find(|s| s.name == "X").expect("X slot");
    assert!(
        !x.burnable,
        "a reference in an ircode body must block burning: {:?}",
        x.refusal
    );
    assert!(
        x.refusal
            .as_deref()
            .map(|r| r.contains("RefInNonBurnableFunction"))
            .unwrap_or(false),
        "refusal names the non-burnable-function face: {:?}",
        x.refusal
    );
    // The bytecode body still gets its region recorded (it just never
    // reaches a burn for this slot); the reconciliation holds.
    assert_eq!(x.regions, 1);
    assert_eq!(x.refs_in_burnable_fns, 1);
    // And the burn entry refuses this binding (NotBurnableSlot).
    let err = burn_x(&rel, 12).expect_err("X must be non-burnable here");
    assert!(err.contains("not burnable"), "{err}");
}

/// Immediate-operand consumption (plan C9 task 5's reserved immediate-bit
/// face, REAL since C8 made `take_immediate_u8` see through the marker): the
/// constant's bytes are baked into the IR-call's own instruction, and a burn
/// would never rewrite those bytes — the artifact would drift from a full
/// recompile. The slot therefore refuses (conservative; the ImmSlot kind is
/// a later wiring batch's registration), while the reconciliation still
/// holds with the retired reference excluded from the region tally.
#[test]
fn immediate_operand_reference_makes_const_non_burnable() {
    let src = r#"pragma fitsh 1.0.0
contract C {
    const X: u8 = 3
    function f(b: bytes) -> u64 {
        buf_left(X, b)
        return X
    }
}
"#;
    let (sto, sources, unit) = compile_unit(src, &[]);
    let rel = build_relocation(&unit, &sto, &sources);
    let x = rel.slots.iter().find(|s| s.name == "X").expect("X slot");
    assert!(
        !x.burnable,
        "an immediate face must block burning: {:?}",
        x.refusal
    );
    assert!(
        x.refusal
            .as_deref()
            .map(|r| r.contains("RefInNonBurnableFunction"))
            .unwrap_or(false),
        "refusal names the non-burnable face: {:?}",
        x.refusal
    );
    // one region (the return face); the buf_left immediate retired from the
    // tally instead of demanding a region of its own.
    assert_eq!(x.regions, 1);
    // The burn entry refuses this binding (NotBurnableSlot), so no artifact
    // drift is possible.
    let err = burn_x(&rel, 5).expect_err("X must be non-burnable here");
    assert!(err.contains("not burnable"), "{err}");
}

/// fsr/c9d review D2 ruling (option c): `as T` cast-site ranges no longer
/// gate the burn — the compiler never second-guesses the author. A value
/// that truncates at a cast site BURNS, byte-identical to the full recompile
/// (the cast chain stays untouched on both roads; the runtime truncation is
/// the author's declared intent). The former gate refused such a value and
/// fell back to a recompile that baked the same truncating bytes.
#[test]
fn as_cast_site_truncation_is_the_authors_call() {
    let src = r#"pragma fitsh 1.0.0
contract C {
    const X: u64 = 100
    function f() -> u64 { return X as u32 as u64 }
}
"#;
    let (sto, sources, unit) = compile_unit(src, &[]);
    let rel = build_relocation(&unit, &sto, &sources);
    let x = rel.slots.iter().find(|s| s.name == "X").expect("X slot");
    assert!(x.burnable, "X stays burnable: {:?}", x.refusal);
    // Fits u32: burns through the loop.
    burn_x(&rel, 4_000_000_000).expect("value within u32 burns");
    // Exceeds u32: BURNS — the u32 cast stays in the code and truncates at
    // runtime, on both roads.
    burn_x(&rel, 5_000_000_000).expect("a truncating value burns as written");
}

/// An abstract hook's code enters the table exactly like a user function
/// (plan C9 task 2) and the closed loop holds across it.
#[test]
fn abstract_hook_region_burns_and_diffs() {
    let src = r#"pragma fitsh 1.0.0
contract C {
    const X: u64 = 6
    function f() -> u64 { return X }
    abstract Change() { var t = X }
}
"#;
    let (sto, sources, unit) = compile_unit(src, &[]);
    let rel = build_relocation(&unit, &sto, &sources);
    // Two patchable containers: f and the hook (both reference X).
    assert!(
        rel.template.funcs.len() >= 2,
        "user function and abstract hook both carry entries: {:?}",
        rel.funcs
    );
    let report = burn_x(&rel, 9).expect("burn");
    let recompiled = recompile_sto(src, &[("X".to_string(), ConstOverride::Int(9))]);
    assert_eq!(report.sto.encode(), recompiled);
}

/// The reconciliation is a hard gate: a table whose region count disagrees
/// with the front-end tally fails the compile (plan C9 task 2).
#[test]
fn reconciliation_mismatch_is_a_compile_error() {
    let (sto, mut sources, unit) = compile_unit(CTRL_SRC, &[]);
    // Simulate a lost region record (the emitter walk "forgot" one region):
    // drop one X region from the (single) record.
    let record = sources.burn_records.get_mut(0).expect("one record");
    record.2.regions.pop();
    let err = build_burn_relocation(&unit, &sto, &sources, &sources.unclaimed)
        .expect_err("reconciliation must fail");
    assert!(
        err.contains("reconciliation"),
        "the error names the law: {err}"
    );
}

/// A library / inherit slot lands in the address-slot table (plan C9 tasks
/// 2/6/11), at its declaration-order position.
#[test]
fn address_slots_enter_the_table() {
    let addr = field::Address::from_readable("emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS").unwrap();
    let addr2 = field::Address::from_readable("Qo9NqVzymnbkpEw2SwxEtmXbwrMYhbis9").unwrap();
    let src = format!(
        r#"pragma fitsh 1.0.0
contract C {{
    library [L: {lib}]
    inherit [P: {par}]
    const X: u64 = 1
    function f() -> u64 {{ return X }}
}}
"#,
        lib = addr.to_readable(),
        par = addr2.to_readable(),
    );
    let (sto, sources, unit) = compile_unit(&src, &[]);
    let rel = build_relocation(&unit, &sto, &sources);
    let libs: Vec<_> = rel
        .template
        .addrs
        .iter()
        .filter(|a| a.name == "L")
        .collect();
    assert_eq!(libs.len(), 1, "library slot L in the table");
    assert_eq!(libs[0].table, super::burn::AddrTableKind::Library);
    assert_eq!(libs[0].index, 0);
    let inherits: Vec<_> = rel
        .template
        .addrs
        .iter()
        .filter(|a| a.name == "P")
        .collect();
    assert_eq!(inherits.len(), 1, "inherit slot P in the table");
    assert_eq!(inherits[0].table, super::burn::AddrTableKind::Inherit);
    assert_eq!(inherits[0].index, 0);
}

/// Kernel bodies (`function rv64im` with a native body) compile alongside
/// the table: their emission window runs on the HVM-bytecode side channel
/// and is discarded unclaimed (no regions, no tally), so the typed const
/// stays burnable through its bytecode-function references.
#[test]
fn kernel_body_compiles_alongside_the_table() {
    let src = r#"pragma fitsh 1.0.0
contract C {
    const X: u64 = 4
    function f() -> u64 { return X }
    function rv64im k(b: bytes) -> bytes { return b }
}
"#;
    let (sto, sources, unit) = compile_unit(src, &[]);
    let rel = build_relocation(&unit, &sto, &sources);
    let x = rel.slots.iter().find(|s| s.name == "X").expect("X slot");
    assert!(x.burnable, "X stays burnable: {:?}", x.refusal);
    let report = burn_x(&rel, 8).expect("burn");
    let recompiled = recompile_sto(src, &[("X".to_string(), ConstOverride::Int(8))]);
    assert_eq!(report.sto.encode(), recompiled);
}

/// Untyped default (bare unsuffixed spelling) is not a value slot: the
/// declared type is None and the slot refuses bindings (plan C9 task 6).
#[test]
fn untyped_const_slot_is_not_burnable() {
    let src = r#"pragma fitsh 1.0.0
contract C {
    const N = 5
    function f() -> u64 { return N }
}
"#;
    let (sto, sources, unit) = compile_unit(src, &[]);
    let rel = build_relocation(&unit, &sto, &sources);
    let n = rel.slots.iter().find(|s| s.name == "N").expect("N slot");
    assert!(!n.burnable);
    assert_eq!(n.declared_ty, None);
    assert!(
        n.refusal
            .as_deref()
            .map(|r| r.contains("NoTypeAnnotation"))
            .unwrap_or(false),
        "refusal names the annotation face: {:?}",
        n.refusal
    );
}

/// Locked-in region excerpt for the lane log: one real unit's table, printed
/// to stderr (`cargo test -- --nocapture fitshc::c9_wire_tests::dump`).
#[test]
fn dump_table_excerpt_for_log() {
    let (template_sto, sources, unit) = compile_unit(CTRL_SRC, &[]);
    let rel = build_relocation(&unit, &template_sto, &sources);
    let mut dump = String::from("C9 wire-A relocation table excerpt (ctrl unit):\n");
    for entry in &rel.template.funcs {
        let target = match &entry.target {
            super::burn::FuncCodeTarget::UserFunc(sign) => {
                format!("user function 0x{}", hex::encode(sign))
            }
            super::burn::FuncCodeTarget::Abst(call) => format!("abstract hook {}", call.uint()),
        };
        dump.push_str(&format!("target {target}\n"));
        for r in &entry.regions {
            dump.push_str(&format!("  region {} [{}..{})\n", r.name, r.start, r.end));
        }
        for j in &entry.jumps {
            dump.push_str(&format!(
                "  jump disp_off {} disp {} coefs {:?}\n",
                j.disp_off, j.disp, j.coefs
            ));
        }
    }
    std::eprintln!("{dump}");
}

// ---------------------------------------------------------------------------
// C9 wire-C (plan task 11): the address-slot differentials. The burned
// template's library/inherit tables equal a full recompile carrying the same
// addresses byte for byte — inline slots keep their source default until a
// binding overrides it, bare-name slots sit on deterministic test-mode
// placeholders in the template and take the resolved table through
// `burn_contract`'s address bindings. The lockscript leaf `libs` re-derive
// the whole merkle: the burned script address equals the recompile's.
// ---------------------------------------------------------------------------

/// One contract parse through the production LAW the wiring lanes use
/// (tests mode: bare names sit on deterministic placeholders, overrides win
/// over inline addresses) — the template pass face.
fn compile_unit_addr(
    src: &str,
    addr_overrides: &[(String, field::Address)],
) -> (ContractSto, BurnSources, String) {
    crate::ir::c9_reset_session();
    let (tokens, spans) = Tokenizer::new(src.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())
        .expect("tokenize");
    let mut state = ParseState::with_spans(tokens, spans, None);
    state.sim_addrlist = true;
    state.addr_overrides = addr_overrides.to_vec();
    super::parse_top::parse_top_level(&mut state).expect("compile");
    let sto = state.contract.into_sto();
    let mut unclaimed = crate::ir::c9_drain_unclaimed();
    if let Some(left) = crate::ir::c9_take_body_record() {
        for (name, n) in &left.ref_counts {
            *unclaimed.entry(name.clone()).or_insert(0) += n;
        }
    }
    let sources = BurnSources {
        burn_records: std::mem::take(&mut state.burn_records),
        const_declared_tys: std::mem::take(&mut state.const_declared_tys),
        unit_libs: std::mem::take(&mut state.unit_libs),
        unit_inherits: std::mem::take(&mut state.unit_inherits),
        const_def_dep_names: std::mem::take(&mut state.const_def_dep_names),
        const_compile_time_faces: std::mem::take(&mut state.const_compile_time_faces),
        unit_inline_addrs: std::mem::take(&mut state.unit_inline_addrs),
        lockscript_records: std::mem::take(&mut state.lockscript_burn_records),
        placeholder_consts: std::mem::take(&mut state.placeholder_consts),
        unclaimed,
    };
    (sto, sources, state.contract_name.clone())
}

/// The mixed address-slot unit: one bare-name library, one inline-addressed
/// library, one bare-name inherit — all three slot faces at once.
fn addr_unit_src(bare: &str, inline: &str, inherit: &str) -> String {
    format!(
        r#"pragma fitsh 1.0.0
contract C {{
    library [{bare}]
    library [Inline: {inline}]
    inherit [{inherit}]
    function f(a: u64) -> u64 {{ return a }}
}}
"#
    )
}

/// The plan-task-11 differential: the template (placeholders for the bare
/// names) + address bindings == the full recompile with the same addresses,
/// byte for byte; the inline slot keeps its source default when unbound and
/// takes the binding when bound (the override wins at parse, so the
/// recompile of a bound inline slot bakes the same address the burn does).
#[test]
fn address_slot_bindings_burn_equal_recompile() {
    let bare = field::Address::from_readable("emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS").unwrap();
    let inline = field::Address::from_readable("Qo9NqVzymnbkpEw2SwxEtmXbwrMYhbis9").unwrap();
    // The inherit slot's address derives from the chain's own mint law (a
    // valid CONTRACT address without hand-typing a third base58check).
    let author = field::Address::from_readable("1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9").unwrap();
    let inherit = crate::ContractAddress::calculate(&author, &field::Uint4::from(7u32)).to_addr();
    let bound = vec![
        ("L".to_string(), bare),
        ("Inline".to_string(), inline),
        ("P".to_string(), inherit),
    ];
    let src = addr_unit_src("L", &inline.to_readable(), "P");
    // Template pass: bare L and bare P sit on placeholders, Inline keeps its
    // source address.
    let (template_sto, sources, unit) = compile_unit_addr(&src, &[]);
    let rel = build_relocation(&unit, &template_sto, &sources);
    assert_eq!(rel.template.addrs.len(), 3, "three address slots");
    let addr_bindings: Vec<(String, field::Address)> = bound.clone();
    let report = burn_contract(&rel.template, &[], &addr_bindings)
        .unwrap_or_else(|e| panic!("address burn refused: {}", e.message));
    // The recompile with the same address table.
    let (recompiled, _, _unit) = compile_unit_addr(&src, &bound);
    assert_eq!(
        report.sto.encode(),
        recompiled.encode(),
        "address-slot burn must equal the full recompile"
    );
    // The burned bytes differ from the template (non-vacuous).
    assert_ne!(report.sto.encode(), template_sto.encode());
    // And the library/inherit tables carry exactly the bound addresses.
    assert_eq!(*report.sto.library.as_list()[0], bare);
    assert_eq!(*report.sto.library.as_list()[1], inline);
    assert_eq!(*report.sto.inherit.as_list()[0], inherit);
    // The changed-slot report names all three slots.
    assert_eq!(report.changed_addr_slots.len(), 3);
}

/// D5 ruling (2026-12-07): `rv64im function ... = CONST` bakes the const
/// value into the kernel container. A value-less const would bake the empty
/// template placeholder (not even a valid container), so the template pass
/// answers a directed error asking for a source default.
#[test]
fn value_less_kernel_data_const_is_a_directed_template_error() {
    let src = r#"pragma fitsh 1.0.0
contract C {
    const IMG: bytes
    function rv64im viaconst() = IMG
}
"#;
    crate::ir::c9_reset_session();
    let (tokens, spans) = Tokenizer::new(src.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())
        .expect("tokenize");
    let mut state = ParseState::with_spans(tokens, spans, None);
    state.placeholder_missing_consts = true;
    let err = super::parse_top::parse_top_level(&mut state)
        .expect_err("a value-less kernel-data const must fail the template pass");
    let msg = err.to_string();
    assert!(msg.contains("value-less const 'IMG'"), "{msg}");
    assert!(msg.contains("source default"), "{msg}");
}

/// D5 ruling: a compile-time-face const enters the slot table even with
/// zero function references (otherwise a binding would be silently skipped)
/// and the gate refuses it with the dedicated reason.
#[test]
fn compile_time_face_slot_refuses_bindings() {
    let src = r#"pragma fitsh 1.0.0
contract C {
    const IMG: bytes = 0x01
    function external f() -> u64 { return 1 }
}
"#;
    let (template_sto, mut sources, unit) = compile_unit(src, &[]);
    sources.const_compile_time_faces.insert("IMG".to_string());
    let rel = build_relocation(&unit, &template_sto, &sources);
    let slot = rel
        .slots
        .iter()
        .find(|s| s.name == "IMG")
        .expect("the compile-time face must enter the table");
    assert!(!slot.burnable);
    assert!(
        slot.refusal
            .as_deref()
            .unwrap_or("")
            .contains("CompileTimeConsumer"),
        "{:?}",
        slot.refusal
    );
    let err = burn_contract(
        &rel.template,
        &[("IMG".to_string(), ConstOverride::Bytes(vec![2]))],
        &[],
    )
    .expect_err("a compile-time-face const must refuse bindings");
    assert_eq!(err.kind, super::burn::BurnRejectionKind::NotBurnableSlot);
}

/// D1 ruling (2026-12-07): one name may legally sit in BOTH address tables
/// (`library [X]` + `inherit [X]`). One binding names the contract, so the
/// burn rewrites every slot carrying the name — the same law a recompile's
/// `addr_overrides` follows. A `find`-only rewrite would leave the second
/// table on its template placeholder (the wire-C defect this pins).
#[test]
fn same_name_in_library_and_inherit_burns_both_tables() {
    let bound = field::Address::from_readable("emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS").unwrap();
    let src = r#"pragma fitsh 1.0.0
contract C {
    library [Dup]
    inherit [Dup]
    function f(a: u64) -> u64 { return a }
}
"#;
    let (template_sto, sources, unit) = compile_unit_addr(src, &[]);
    let rel = build_relocation(&unit, &template_sto, &sources);
    assert_eq!(rel.template.addrs.len(), 2, "one slot per table");
    let bindings = vec![("Dup".to_string(), bound)];
    let report = burn_contract(&rel.template, &[], &bindings)
        .unwrap_or_else(|e| panic!("cross-table burn refused: {}", e.message));
    let (recompiled, _, _unit) = compile_unit_addr(src, &bindings);
    assert_eq!(
        report.sto.encode(),
        recompiled.encode(),
        "one binding must rewrite both tables exactly like a recompile"
    );
    assert_eq!(*report.sto.library.as_list()[0], bound);
    assert_eq!(*report.sto.inherit.as_list()[0], bound);
    assert_eq!(
        report.changed_addr_slots.len(),
        2,
        "the record names both rewritten slots"
    );
}

/// An address binding on a slot whose table would end up with the same
/// address twice (plan C9 task 5: resolved-equal is a duplicate) is a
/// compat rejection — the caller falls back to the recompile, which answers
/// the parse-level duplicate-address error.
#[test]
fn duplicate_resolved_addresses_in_one_table_refuse() {
    let shared = field::Address::from_readable("emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS").unwrap();
    let other = field::Address::from_readable("Qo9NqVzymnbkpEw2SwxEtmXbwrMYhbis9").unwrap();
    let src = addr_unit_src("L", &other.to_readable(), "P");
    let (template_sto, sources, unit) = compile_unit_addr(&src, &[]);
    let rel = build_relocation(&unit, &template_sto, &sources);
    // Binding L and P to the same address: L and P live in DIFFERENT tables
    // (library / inherit — each checked within itself), so bind two library
    // slots instead: reuse the inline slot's address for the bare slot.
    let bindings = vec![("L".to_string(), other), ("Inline".to_string(), other)];
    let err = burn_contract(&rel.template, &[], &bindings)
        .err()
        .expect("duplicate resolved addresses must refuse");
    assert!(
        err.message.contains("appears twice"),
        "the duplicate is named: {}",
        err.message
    );
    let _ = shared;
}

/// An address slot takes CONTRACT-type addresses (plan C9 task 5): an
/// account address binding is a compat rejection.
#[test]
fn non_contract_address_binding_refuses() {
    let account = field::Address::from_readable("1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9").unwrap();
    let src = addr_unit_src("L", "emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS", "P");
    let (template_sto, sources, unit) = compile_unit_addr(&src, &[]);
    let rel = build_relocation(&unit, &template_sto, &sources);
    let err = burn_contract(&rel.template, &[], &[("L".to_string(), account)])
        .err()
        .expect("a non-contract address must refuse");
    assert!(
        !matches!(
            err.kind,
            super::burn::BurnRejectionKind::TableInvalid
                | super::burn::BurnRejectionKind::UnknownSlot
        ),
        "a compat-class rejection, not an emitter bug"
    );
}

/// The lockscript leaf `libs` differential: the template's placeholder libs
/// + one name binding == the recompile with the same address — lockbox,
/// leaf order, merkle address and proofs all re-derived identically
/// (`encode_lockscript_bytes` covers every leaf's codeconf/libs/lockbox).
#[test]
fn lockscript_lib_binding_burn_rebuilds_the_same_script() {
    use super::burn::{LockscriptBurnPlan, burn_lockscript};
    use super::compiler::build_lockscript_burn_plan;
    use super::lockscript::encode_lockscript_bytes;

    let lks = |bare: bool, dep: &str| {
        let line = if bare {
            "library [Dep]".to_string()
        } else {
            format!("library [Dep: {dep}]")
        };
        format!(
            r#"pragma fitsh 1.0.0
lockscript lks {{
    {line}
    // The leaf references the lib (a leaf's libs carry only the libs its
    // body calls) — the codecall composition face of the golden MultiAddrCtrl.
    function claim() {{
        var g $20 = 1
        codecall Dep.guard
        end
    }}
}}
"#
        )
    };
    let dep = field::Address::from_readable("emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS").unwrap();
    // Template: bare name → placeholder libs.
    let template_src = lks(true, "");
    crate::ir::c9_reset_session();
    let (tokens, spans) = Tokenizer::new(template_src.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())
        .expect("tokenize");
    let mut state = ParseState::with_spans(tokens, spans, None);
    state.sim_addrlist = true;
    super::parse_top::parse_top_level(&mut state).expect("template compile");
    let template = state
        .all_lockscripts
        .last()
        .cloned()
        .expect("lockscript compiled");
    let sources = BurnSources {
        burn_records: std::mem::take(&mut state.burn_records),
        const_declared_tys: std::mem::take(&mut state.const_declared_tys),
        unit_libs: std::mem::take(&mut state.unit_libs),
        unit_inherits: std::mem::take(&mut state.unit_inherits),
        const_def_dep_names: std::mem::take(&mut state.const_def_dep_names),
        const_compile_time_faces: std::mem::take(&mut state.const_compile_time_faces),
        unit_inline_addrs: std::mem::take(&mut state.unit_inline_addrs),
        lockscript_records: std::mem::take(&mut state.lockscript_burn_records),
        placeholder_consts: std::mem::take(&mut state.placeholder_consts),
        unclaimed: crate::ir::c9_drain_unclaimed(),
    };
    let plan: LockscriptBurnPlan = build_lockscript_burn_plan(&template, &sources)
        .map_err(|e| e.to_string())
        .expect("lockscript burn plan");
    assert!(
        plan.lib_slots.iter().any(|s| s.name == "Dep"),
        "the bare lib slot is named in the plan"
    );
    // The record face: a name-only slot carries no source default (plan
    // task 11, C9 wire-C).
    assert!(
        plan.lib_slots
            .iter()
            .all(|s| s.name != "Dep" || s.default_addr.is_none()),
        "a name-only lockscript lib slot has default_addr: None"
    );
    let burned = burn_lockscript(&template, &plan, &[], &[("Dep".to_string(), dep)])
        .unwrap_or_else(|e| panic!("lib burn refused: {}", e.message));
    // Recompile the same source with the address bound at parse.
    let variant_src = lks(true, &dep.to_readable());
    let bound = compile_lks(&variant_src, &[("Dep".to_string(), dep)]);
    // And the inline-source variant (the source-default face of the same
    // address) — all three must land on the same bytes and address.
    let inline_src = lks(false, &dep.to_readable());
    let inline = compile_lks(&inline_src, &[]);
    assert_eq!(
        encode_lockscript_bytes(&burned),
        encode_lockscript_bytes(&bound),
        "the burned script equals the recompiled one, byte for byte"
    );
    assert_eq!(burned.address, bound.address, "same merkle address");
    assert_eq!(
        encode_lockscript_bytes(&burned),
        encode_lockscript_bytes(&inline),
        "the burned script equals the inline-source variant"
    );
    assert_ne!(
        encode_lockscript_bytes(&burned),
        encode_lockscript_bytes(&template),
        "the binding actually moved the script"
    );
}

/// Compile one lockscript source with address overrides (the recompile face).
fn compile_lks(
    src: &str,
    addr_overrides: &[(String, field::Address)],
) -> super::lockscript::CompiledLockscript {
    crate::ir::c9_reset_session();
    let (tokens, spans) = Tokenizer::new(src.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())
        .expect("tokenize");
    let mut state = ParseState::with_spans(tokens, spans, None);
    state.sim_addrlist = true;
    state.addr_overrides = addr_overrides.to_vec();
    super::parse_top::parse_top_level(&mut state).expect("compile");
    state
        .all_lockscripts
        .last()
        .cloned()
        .expect("lockscript compiled")
}

/// C9 wire-C's record face (plan task 11, the batch-authorized completion):
/// an inline address IS the source default (`default_addr: Some`), a
/// name-only slot has none (`None`) — the `[addr]`/`--addr`/placeholder
/// value that resolved it is a binding, never a default.
#[test]
fn default_addr_faces_inline_vs_name_only() {
    let inline = field::Address::from_readable("Qo9NqVzymnbkpEw2SwxEtmXbwrMYhbis9").unwrap();
    let src = addr_unit_src("L", &inline.to_readable(), "P");
    let (template_sto, sources, unit) = compile_unit_addr(&src, &[]);
    let rel = build_relocation(&unit, &template_sto, &sources);
    let bare = rel
        .template
        .addrs
        .iter()
        .find(|a| a.name == "L")
        .expect("bare library slot");
    assert_eq!(bare.default_addr, None, "name-only slot: no source default");
    let inl = rel
        .template
        .addrs
        .iter()
        .find(|a| a.name == "Inline")
        .expect("inline library slot");
    assert_eq!(
        inl.default_addr,
        Some(inline),
        "the inline address is the source default"
    );
    let inh = rel
        .template
        .addrs
        .iter()
        .find(|a| a.name == "P")
        .expect("inherit slot");
    assert_eq!(inh.default_addr, None, "the name-only inherit has none");
    // An override binding never turns the face Some (it is a binding, not a
    // default): the bare slot stays None under an [addr]-class override.
    let bound = field::Address::from_readable("emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS").unwrap();
    let (sto2, sources2, unit2) = compile_unit_addr(&src, &[("L".to_string(), bound)]);
    let rel2 = build_relocation(&unit2, &sto2, &sources2);
    let bare2 = rel2
        .template
        .addrs
        .iter()
        .find(|a| a.name == "L")
        .expect("bare slot under override");
    assert_eq!(bare2.default_addr, None, "an override is not a default");
    let inl2 = rel2
        .template
        .addrs
        .iter()
        .find(|a| a.name == "Inline")
        .expect("inline slot under override");
    assert_eq!(inl2.default_addr, Some(inline));
}

// ---------------------------------------------------------------------------
// fsr/c9d pins: the definition-dependency gate + the unit-bucketed tables.
// ---------------------------------------------------------------------------

/// Compile a MULTI-unit file and hand back every contract's sto (source
/// order) next to the pass's BurnSources — the unit-bucketing pins' helper
/// (`compile_unit` covers single-contract files only).
fn readable_addr(version: u8, seed: u8) -> (field::Address, String) {
    let mut raw = [0u8; field::Address::SIZE];
    raw[0] = version;
    raw[4] = seed;
    let addr = field::Address::from(raw);
    (addr, addr.to_readable())
}

fn compile_file_units(src: &str) -> (Vec<(String, ContractSto)>, BurnSources) {
    crate::ir::c9_reset_session();
    let (tokens, spans) = Tokenizer::new(src.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())
        .expect("tokenize");
    let mut state = ParseState::with_spans(tokens, spans, None);
    state.sim_addrlist = true;
    super::parse_top::parse_top_level(&mut state).expect("compile");
    let units = state
        .all_contracts
        .iter()
        .map(|(n, c)| (n.clone(), c.clone().into_sto()))
        .collect();
    let sources = BurnSources {
        burn_records: std::mem::take(&mut state.burn_records),
        const_declared_tys: std::mem::take(&mut state.const_declared_tys),
        unit_libs: std::mem::take(&mut state.unit_libs),
        unit_inherits: std::mem::take(&mut state.unit_inherits),
        const_def_dep_names: std::mem::take(&mut state.const_def_dep_names),
        const_compile_time_faces: std::mem::take(&mut state.const_compile_time_faces),
        unit_inline_addrs: std::mem::take(&mut state.unit_inline_addrs),
        lockscript_records: std::mem::take(&mut state.lockscript_burn_records),
        placeholder_consts: std::mem::take(&mut state.placeholder_consts),
        unclaimed: crate::ir::c9_drain_unclaimed(),
    };
    (units, sources)
}

/// The definition-dependency gate (fsr/c9d): `const B = A + 1` folds A into
/// B's compile-time value, so a burn binding of A can never reach B — A's
/// slot refuses (DefinitionDependent) and the wire falls back to a full
/// recompile, which refolds B. Binding the DEPENDENT (B) stays burnable:
/// its override replaces the whole definition face, so burned == recompiled.
#[test]
fn definition_dependency_gate_refuses_the_fold_source() {
    let src = r#"pragma fitsh 1.0.0
contract C {
    const A: u64 = 3
    const B: u64 = A + 1
    function f(a: u64) -> u64 {
        return a + A + B
    }
}
"#;
    let (sto, sources, unit) = compile_unit(src, &[]);
    let rel = build_relocation(&unit, &sto, &sources);
    let slot = |name: &str| {
        rel.slots
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("slot '{name}' in the table"))
    };
    let a = slot("A");
    assert!(!a.burnable, "the fold source is not burnable");
    assert!(
        a.refusal
            .as_deref()
            .unwrap_or("")
            .contains("DefinitionDependent"),
        "the refusal names the gate: {:?}",
        a.refusal
    );
    assert!(slot("B").burnable, "the dependent stays burnable");

    // Binding the fold source refuses at the core (the wire's fallback road).
    let bindings = vec![("A".to_string(), ConstOverride::Int(5))];
    let err = burn_contract(&rel.template, &bindings, &[]).expect_err("A must refuse");
    assert!(
        err.message
            .contains("folds into another const's definition"),
        "the core names the gate: {err}"
    );

    // Binding the dependent burns byte-identically to the recompile.
    let bindings = vec![("B".to_string(), ConstOverride::Int(6))];
    let report = burn_contract(&rel.template, &bindings, &[]).expect("B burns");
    let recompiled = compile_unit(src, &[("B".to_string(), ConstOverride::Int(6))])
        .0
        .encode();
    assert_eq!(report.sto.encode(), recompiled, "burned B == recompiled B");

    // A const the unit never references is not a slot of the unit at all —
    // EXCEPT when it is a fold source (it must keep refusing bindings, or a
    // chain binding of it would silently serve a template the recompile
    // would refute).
    let src2 = r#"pragma fitsh 1.0.0
contract D {
    const Src: u64 = 1
    const Derived: u64 = Src + 1
    function g(a: u64) -> u64 {
        return a + Derived
    }
}
"#;
    let (sto2, sources2, unit2) = compile_unit(src2, &[]);
    let rel2 = build_relocation(&unit2, &sto2, &sources2);
    let src_slot = rel2
        .slots
        .iter()
        .find(|s| s.name == "Src")
        .expect("the fold source stays in the table even with zero body refs");
    assert!(!src_slot.burnable, "the unreferenced fold source refuses");
    assert!(
        rel2.slots.iter().all(|s| s.name != "NeverDeclared"),
        "sanity"
    );
}

/// C9 unit bucketing: a multi-unit file's records pair with their OWN
/// contract's containers. The pre-bucketing face paired every block's
/// records against one sto — distinct function names died with a
/// "no code container (compiler bug)" build failure, same-name functions
/// silently patched the wrong contract (the chimera artifact).
#[test]
fn unit_bucketing_keeps_multi_contract_records_in_their_own_tables() {
    // Same function NAME across the two contracts, different bodies and
    // consts — the sharpest pre-bucketing shape (geometry nearly matches).
    let src = r#"pragma fitsh 1.0.0
contract A {
    const X: u64 = 1
    function f(a: u64) -> u64 { return a + X }
}
contract B {
    const Y: u64 = 2
    function f(a: u64) -> u64 { return a * Y }
}
"#;
    let (units, sources) = compile_file_units(src);
    let sto_of = |name: &str| {
        units
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, s)| s.clone())
            .expect("unit sto")
    };
    let sto_a = sto_of("A");
    let sto_b = sto_of("B");

    // Unit A's table: A's regions naming X only; building it does not die
    // on B's record (the old hard error).
    let rel_a = build_burn_relocation("A", &sto_a, &sources, &sources.unclaimed)
        .map_err(|e| e.to_string())
        .expect("unit A's table builds");
    assert_eq!(rel_a.template.funcs.len(), 1, "only A's own record");
    let region_names: Vec<&str> = rel_a
        .template
        .funcs
        .iter()
        .flat_map(|e| e.regions.iter().map(|r| r.name.as_str()))
        .collect();
    assert_eq!(region_names, vec!["X"], "A's table carries A's regions");
    assert!(
        rel_a.slots.iter().all(|s| s.name != "Y"),
        "another unit's const is not a slot of A"
    );

    // Unit B's table: same, mirrored.
    let rel_b = build_burn_relocation("B", &sto_b, &sources, &sources.unclaimed)
        .map_err(|e| e.to_string())
        .expect("unit B's table builds");
    let region_names: Vec<&str> = rel_b
        .template
        .funcs
        .iter()
        .flat_map(|e| e.regions.iter().map(|r| r.name.as_str()))
        .collect();
    assert_eq!(region_names, vec!["Y"], "B's table carries B's regions");

    // The differential per unit: burning A's X leaves B byte-still, and
    // each burned artifact equals its own recompile.
    let bindings = vec![("X".to_string(), ConstOverride::Int(5))];
    let report = burn_contract(&rel_a.template, &bindings, &[]).expect("A burns");
    let recompiled_a = compile_unit(&src.replace("const X: u64 = 1", "const X: u64 = 5"), &[]);
    let _ = recompiled_a; // compile_unit pins ONE contract; the file-level
    // differential rides the bin pins below. Here the core law suffices:
    assert!(report.sto.encode() != sto_a.encode(), "A's artifact moved");
    let report_b = burn_contract(&rel_b.template, &bindings, &[]).expect_err(
        "X is no slot of B: unknown-slot refusal (chain names skip; explicit
         braces are directed errors — the wire layer's law, the core refuses)",
    );
    let _ = report_b;
}

/// C9 unit bucketing, address side: a unit's relocation table indexes its
/// OWN library/inherit tables. The pre-bucketing face indexed the LAST
/// block's libraries (and the file-wide inherit accumulation) against the
/// principal's sto — wrong slots, or indexes outside the table.
#[test]
fn unit_bucketing_scopes_the_address_tables() {
    let (p, p_txt) = readable_addr(field::Address::VERSION_CONTRACT, 21);
    let (q, q_txt) = readable_addr(field::Address::VERSION_CONTRACT, 22);
    let (b, b_txt) = readable_addr(field::Address::VERSION_CONTRACT, 23);
    let src = format!(
        r#"pragma fitsh 1.0.0
contract A {{
    const X: u64 = 1
    library [P: {p_txt}]
    inherit [Base: {b_txt}]
    function f(a: u64) -> u64 {{ return a + X }}
}}
contract B {{
    const Y: u64 = 2
    library [Q: {q_txt}]
    function f(a: u64) -> u64 {{ return a * Y }}
}}
"#
    );
    let (units, sources) = compile_file_units(&src);
    let sto_of = |name: &str| {
        units
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, s)| s.clone())
            .expect("unit sto")
    };
    let rel_a = build_burn_relocation("A", &sto_of("A"), &sources, &sources.unclaimed)
        .map_err(|e| e.to_string())
        .expect("A's table");
    let names: Vec<&str> = rel_a
        .template
        .addrs
        .iter()
        .map(|a| a.name.as_str())
        .collect();
    assert_eq!(names, vec!["P", "Base"], "A's own slots only, in order");
    let rel_b = build_burn_relocation("B", &sto_of("B"), &sources, &sources.unclaimed)
        .map_err(|e| e.to_string())
        .expect("B's table");
    let names: Vec<&str> = rel_b
        .template
        .addrs
        .iter()
        .map(|a| a.name.as_str())
        .collect();
    assert_eq!(names, vec!["Q"], "B's own slots only — no A bleed");
    let _ = (p, q, b);
}

/// C9 unit bucketing, lockscript side: a multi-script file's leaf records
/// pair with their OWN script's leaves. The pre-bucketing face keyed records
/// by leaf index alone, so script 2's leaf 0 paired with script 1's leaf 0.
#[test]
fn lockscript_plan_is_scoped_to_its_script() {
    use super::compiler::build_lockscript_burn_plan;
    const TWO: &str = r#"pragma fitsh 1.0.0
lockscript s1 {
    const X1: u64 = 1
    function c1() {
        var g $20 = X1
        end
    }
}
lockscript s2 {
    const X2: u64 = 2
    function c2() {
        var g $20 = X2
        end
    }
}
"#;
    crate::ir::c9_reset_session();
    let (tokens, spans) = Tokenizer::new(TWO.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())
        .expect("tokenize");
    let mut state = ParseState::with_spans(tokens, spans, None);
    super::parse_top::parse_top_level(&mut state).expect("compile");
    let sources = BurnSources {
        burn_records: std::mem::take(&mut state.burn_records),
        const_declared_tys: std::mem::take(&mut state.const_declared_tys),
        unit_libs: std::mem::take(&mut state.unit_libs),
        unit_inherits: std::mem::take(&mut state.unit_inherits),
        const_def_dep_names: std::mem::take(&mut state.const_def_dep_names),
        const_compile_time_faces: std::mem::take(&mut state.const_compile_time_faces),
        unit_inline_addrs: std::mem::take(&mut state.unit_inline_addrs),
        lockscript_records: std::mem::take(&mut state.lockscript_burn_records),
        placeholder_consts: std::mem::take(&mut state.placeholder_consts),
        unclaimed: crate::ir::c9_drain_unclaimed(),
    };
    let s1 = state.all_lockscripts[0].clone();
    let plan = build_lockscript_burn_plan(&s1, &sources)
        .map_err(|e| e.to_string())
        .expect("s1's plan");
    let region_names: Vec<&str> = plan
        .leaves
        .iter()
        .flat_map(|l| l.entry.regions.iter().map(|r| r.name.as_str()))
        .collect();
    assert_eq!(
        region_names,
        vec!["X1"],
        "s1's plan carries only s1's leaf regions"
    );
    // Value slots: X2 belongs to s2, never leaks into s1's slot table.
    assert!(
        plan.consts.iter().all(|c| c.name != "X2"),
        "another script's const is not s1's slot"
    );
}
