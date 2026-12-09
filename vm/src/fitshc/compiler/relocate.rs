//! C9 task 2 (wire-A): burn relocation table construction — the C9 phase of
//! the compile pipeline (see the phase map on the parent `compiler` module).
//!
//! The template compiles once; THIS is where the plan C9 task 2 relocation
//! table materializes: the emission-time region records (`crate::ir`'s
//! C9BodyRecords, claimed by the parse layer) are classified per function
//! (decode + whitelist + geometry), jump entries ride the coefficient law,
//! the front-end reference counts reconcile against the table, and the whole
//! table is self-checked with `burn::validate_template` before it leaves.
//!
//! Two lanes share the per-body entry builder ([`build_record_entry`]) and
//! the value-slot derivation ([`const_slot_face`]): the contract lane
//! ([`build_burn_relocation`]) and the lockscript lane
//! ([`build_lockscript_burn_plan`]). Both classify a body by the same
//! whitelist / coefficient law / geometry self-check; they differ only in
//! where the entry lands and in the lane-specific diagnostic wording.
//!
//! The `pub use` in the parent keeps the historical `fitshc::compiler::*`
//! paths for the burn wiring and the wire tests.

use sys::*;

// The burn relocation vocabulary (one hoisted import — every builder in this
// module classifies a body by the same whitelist / coefficient law /
// geometry self-check against `vm::fitshc::burn`).
use super::super::burn::{
    AddrSlotInfo, AddrTableKind, BurnJump, BurnRegion, BurnTemplate, ConstSlotInfo,
    EntryGeometryError, FuncBurnEntry, FuncCodeTarget, LockscriptBurnPlan, LockscriptLeafBurnEntry,
    LockscriptLibSlot, const_slot_burnability, region_count_for, resolve_func_codes,
    validate_func_entry, validate_template,
};

// ---------------------------------------------------------------------------
// C9 task 2 (wire-A): burn relocation table construction
// ---------------------------------------------------------------------------
//
// The template compiles once; THIS is where the plan C9 task 2 relocation
// table materializes: the emission-time region records (`crate::ir`'s
// C9BodyRecords, claimed by the parse layer) are classified per function
// (decode + whitelist + geometry), jump entries ride the coefficient law,
// the front-end reference counts reconcile against the table, and the whole
// table is self-checked with `burn::validate_template` before it leaves.

/// Per-value-slot burnability report for the build manifest (the plan C9
/// task 6 binary verdict plus the numbers behind it).
#[derive(Debug, Clone)]
pub struct SlotBurnReport {
    pub name: String,
    pub declared_ty: Option<crate::value::ValueTy>,
    pub burnable: bool,
    /// Diagnostic only — the verdict is always binary (burnable / recompile).
    pub refusal: Option<String>,
    pub refs_in_burnable_fns: usize,
    pub regions: usize,
    /// The definition-dependency gate face (fsr/c9d): the constant folds
    /// into another const's definition, so bindings fall back to recompile.
    pub has_definition_dependents: bool,
    /// D5 ruling (2026-12-07): a compile-time consumer bakes the value
    /// outside the patchable regions (`rv64im ... = CONST` kernel data).
    pub has_compile_time_face: bool,
}

/// Per-function relocation verdict for the build manifest.
#[derive(Debug, Clone)]
pub struct FuncBurnReport {
    /// `FuncCodeTarget::describe()` form (user function 0x… / abstract hook N).
    pub target: String,
    pub patchable: bool,
    /// Diagnostic only.
    pub refusal: Option<String>,
    pub regions: usize,
    pub jumps: usize,
}

/// The relocation table + burnability reports of one template compile
/// (plan C9 task 2: the table and the burnable list written into build.json).
#[derive(Debug, Clone)]
pub struct BurnRelocation {
    pub template: BurnTemplate,
    pub slots: Vec<SlotBurnReport>,
    pub funcs: Vec<FuncBurnReport>,
}

/// Names a body record references (tally keys ∪ region names).
fn record_ref_names(record: &crate::ir::C9BodyRecord) -> Vec<String> {
    let mut names: std::collections::BTreeSet<String> = record.ref_counts.keys().cloned().collect();
    for r in &record.regions {
        names.insert(r.name.to_string());
    }
    names.into_iter().collect()
}

/// Outcome of building one body record's relocation entry — the ONE
/// entry builder behind the contract table (`build_burn_relocation`) and the
/// lockscript plan (`build_lockscript_burn_plan`), so both lanes classify a
/// body by the same whitelist / coefficient law / geometry self-check.
enum RecordEntry {
    /// The record carries no region (nothing to patch, nothing to decode).
    NoRegions,
    /// Passes the whitelist + the geometry laws: `regions` / `jumps` form the
    /// function's relocation entry.
    Patchable {
        regions: Vec<BurnRegion>,
        jumps: Vec<BurnJump>,
    },
    /// A legitimate non-burnable face (plan C9 task 2): its body never enters
    /// the table; the reason is diagnostic only.
    Refused {
        reason: String,
        regions: usize,
        jumps: usize,
    },
}

/// Build one body record's regions + jump entries against its template code
/// (`codes` / `conf` of the record's code container). Geometry bugs of the
/// emitter (undecodable stream, short jump slot, bounds/coefficient/boundary
/// mismatches) are hard errors (`compiler bug`), exactly as before the
/// extraction — the two callers only differ in where the entry lands.
fn build_record_entry(
    codes: &[u8],
    conf: Option<crate::rt::CodeConf>,
    record: &crate::ir::C9BodyRecord,
    target_desc: &str,
) -> Ret<RecordEntry> {
    use crate::rt::{CodeType, decode_bytecode, is_burnable_jump, jump_disp_width};

    if record.regions.is_empty() {
        return Ok(RecordEntry::NoRegions);
    }
    let code_type = conf.map(|c| c.code_type());
    if code_type != Some(CodeType::Bytecode) {
        return Ok(RecordEntry::Refused {
            reason: "function is not bytecode-encoded (IR/kernel)".to_string(),
            regions: record.regions.len(),
            jumps: 0,
        });
    }
    let insts = match decode_bytecode(codes) {
        Ok(v) => v,
        Err(e) => {
            // The compiler produced an undecodable stream — emitter bug.
            return errf!(
                "C9 relocation: {} bytecode does not decode: {} (compiler bug)",
                target_desc,
                e.msg
            );
        }
    };
    // Whitelist (plan C9 task 2): absolute and short jump forms make the
    // function non-burnable.
    let forbidden = insts
        .iter()
        .find(|i| !is_burnable_jump(i.op) && jump_disp_width(i.op).is_some())
        .map(|i| i.op);
    if let Some(op) = forbidden {
        return Ok(RecordEntry::Refused {
            reason: format!(
                "contains the forbidden jump form {:?} (absolute or short displacement)",
                op
            ),
            regions: record.regions.len(),
            jumps: 0,
        });
    }
    // Jump entries with the coefficient law (same law
    // `validate_func_entry` recomputes; D-C9-3).
    let regions: Vec<BurnRegion> = record
        .regions
        .iter()
        .map(|r| BurnRegion {
            name: r.name.to_string(),
            start: r.start as u16,
            end: r.end as u16,
        })
        .collect();
    let mut jumps: Vec<BurnJump> = Vec::new();
    for inst in &insts {
        if !is_burnable_jump(inst.op) {
            continue;
        }
        let disp_off = inst.offset + 1; // i16 high byte slot
        if inst.imm.len() < 2 {
            return errf!(
                "C9 relocation: {} jump at {} has no 2-byte displacement (compiler bug)",
                target_desc,
                inst.offset
            );
        }
        let disp = i16::from_be_bytes([inst.imm[0], inst.imm[1]]);
        let pc_after = disp_off as i64 + 2;
        let jump_target = pc_after + disp as i64;
        let coefs = regions
            .iter()
            .map(|r| {
                let b = r.end as i64;
                if b <= jump_target && b > pc_after {
                    1i8
                } else if b <= pc_after && b > jump_target {
                    -1i8
                } else {
                    0i8
                }
            })
            .collect();
        jumps.push(BurnJump {
            disp_off: disp_off as u16,
            disp,
            coefs,
        });
    }
    // Geometry gate: the inside-region refusal is a legitimate
    // non-burnable face (plan C9 task 2); bounds/coefficient/boundary
    // mismatches are emitter bugs and fail the compile (D-C9-3).
    let probe = FuncBurnEntry {
        target: FuncCodeTarget::UserFunc([0; 4]),
        regions,
        jumps,
    };
    match validate_func_entry(codes, &insts, &probe) {
        Ok(()) => Ok(RecordEntry::Patchable {
            regions: probe.regions,
            jumps: probe.jumps,
        }),
        Err(EntryGeometryError::JumpTargetInsideRegion { .. }) => Ok(RecordEntry::Refused {
            reason: "a jump target falls strictly inside a region".to_string(),
            regions: probe.regions.len(),
            jumps: probe.jumps.len(),
        }),
        Err(e) => errf!(
            "C9 relocation: {} table geometry invalid: {:?} (compiler bug)",
            target_desc,
            e
        ),
    }
}

/// The value-slot face one const name rides in a burn table (plan C9 tasks
/// 2/5/6) — the ONE derivation behind the contract lane
/// ([`build_burn_relocation`]) and the lockscript lane
/// ([`build_lockscript_burn_plan`]).
///
/// `records` pairs the unit's body records (C9 unit bucketing: only the
/// owning unit's records enter) with whether that record's entry actually
/// made the patchable table. `unclaimed_refs` is the name's tally in the
/// non-patchable-face bucket, `refs_in_burnable` the table's region count
/// for the name, `has_non_burnable_ref` whether a non-patchable face
/// references it. Returns `None` when the name is not a slot of this unit
/// at all; `Some` carries the [`ConstSlotInfo`] plus the expected
/// reconciliation tally — a mismatch means a reference never produced the
/// region its marker owes, and each lane reports it under its own
/// diagnostic wording.
///
/// Immediate-operand faces (plan C9 task 5's reserved slot kind) are NOT
/// modeled in the table yet: a burn would rewrite the const's regions but
/// never the bytes baked into an IR-call immediate, so the artifact would
/// drift from a full recompile. Conservative and correct: such a constant
/// is not burnable until the wiring batch registers `ImmSlot` entries
/// (D-C9-10's premise predates C8's immediate-operand transparency; this is
/// the safe reading).
///
/// The definition-dependency gate (fsr/c9d): a constant folded into another
/// const's definition never reaches that dependent through a burn — the
/// slot refuses bindings and the wire falls back to a full recompile, which
/// refolds the dependent. An unreferenced fold source must still refuse
/// bindings (dropping it would let a binding silently serve a template the
/// recompile would refute), and a compile-time consumer bakes the value
/// outside the patchable regions (`rv64im ... = CONST` kernel data).
fn const_slot_face(
    name: &str,
    declared: Option<crate::value::ValueTy>,
    sources: &super::super::state::BurnSources,
    records: &[(&crate::ir::C9BodyRecord, bool)],
    unclaimed_refs: usize,
    refs_in_burnable: usize,
    has_non_burnable_ref: bool,
) -> Option<(ConstSlotInfo, i64)> {
    let total_refs: usize = records
        .iter()
        .map(|(r, _)| r.ref_counts.get(name).copied().unwrap_or(0))
        .sum::<usize>()
        + unclaimed_refs;
    // C9 unit bucketing: a const this unit never references — and that is
    // neither a definition-dependency source nor a compile-time face — is
    // not a slot OF this unit at all (a chain name for another unit skips
    // here instead of disguising as a non-burnable slot).
    if total_refs == 0
        && !sources.const_def_dep_names.contains(name)
        && !sources.const_compile_time_faces.contains(name)
    {
        return None;
    }
    let has_immediate_face = records
        .iter()
        .any(|(r, _)| r.imm_retires.contains_key(name));
    let info = ConstSlotInfo {
        name: name.to_string(),
        declared_ty: declared,
        referenced: total_refs > 0,
        refs_in_burnable_fns: refs_in_burnable,
        has_ref_in_non_burnable_fn: has_non_burnable_ref || has_immediate_face,
        has_definition_dependents: sources.const_def_dep_names.contains(name),
        has_compile_time_face: sources.const_compile_time_faces.contains(name),
    };
    // Reference-count reconciliation (plan C9 task 2): the burnable-side
    // tally minus immediate retires must equal the table's region count
    // for this name.
    let expected: i64 = records
        .iter()
        .filter(|(_, patchable)| *patchable)
        .map(|(r, _)| {
            r.ref_counts.get(name).copied().unwrap_or(0) as i64
                - r.imm_retires.get(name).copied().unwrap_or(0) as i64
        })
        .sum();
    Some((info, expected))
}

/// Build the burn relocation tables from one compile pass (plan C9 task 2).
///
/// Per body record with regions: decode the function's template bytes, run
/// the jump whitelist (`JMPSL`/`BRSL`/`BRSLN` only), fill the jump entries
/// with the coefficient law, and let `validate_func_entry` self-check the
/// geometry. A function that fails the whitelist or carries a jump target
/// inside a region is NOT burnable — its references make every constant they
/// name non-burnable. The three geometry-error kinds are emitter bugs and
/// fail the compile outright. Records without regions (IR-encoded bodies)
/// contribute their reference tally to the non-burnable bucket without being
/// decoded (plan C9 task 2: functions without regions are not decoded).
///
/// The reference-count reconciliation (plan C9 task 2) is a compile error:
/// per constant, the tally of its burnable-function references minus the
/// immediate retires must equal the number of table regions carrying the
/// name.
///
/// C9 unit bucketing: `unit` selects whose records enter the table. The file
/// compiles in one pass and `BurnSources` carries every block's records, so
/// a multi-unit file NEEDS this key — without it, another contract's
/// functions (same bare-name sign or not present at all) either fail the
/// container lookup or pair their regions with this unit's code.
pub fn build_burn_relocation(
    unit: &str,
    sto: &crate::contract::ContractSto,
    sources: &super::super::state::BurnSources,
    unclaimed: &std::collections::BTreeMap<String, usize>,
) -> Ret<BurnRelocation> {
    // fsr/c9d review P7 ruling: the compiler layer carries NO chain caps —
    // chains (and sidechains) relax them at will, and judging the target
    // cap is the contract author's job. The post-burn capacity law is the
    // CONTAINER FORMAT ceiling (`CodeStuff.data` is a `BytesW2`: u16 length
    // prefix); the chain's own `SpaceCap::function_size` answers at its
    // deploy/load admission (`vm/src/contract/mod.rs::verify_code_stuff`).
    let function_size = u16::MAX as usize;

    // C9 unit bucketing: only the named unit's records enter this table.
    let unit_records: Vec<&(String, FuncCodeTarget, crate::ir::C9BodyRecord)> = sources
        .burn_records
        .iter()
        .filter(|(u, _, _)| u.as_str() == unit)
        .collect();

    // Names referenced from a face that cannot be patched (non-bytecode
    // body, forbidden jump form, jump target inside a region, kernel/call
    // body without a relocation target, lockscript leaf). Any such
    // reference makes the named constant non-burnable (plan C9 task 6).
    let mut non_burnable_refs: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    for name in unclaimed.keys() {
        non_burnable_refs.insert(name.clone());
    }

    let mut entries: Vec<FuncBurnEntry> = Vec::new();
    let mut func_reports: Vec<FuncBurnReport> = Vec::new();

    for (record_unit, target, record) in unit_records.iter().map(|r| &**r) {
        debug_assert_eq!(record_unit.as_str(), unit);
        let target_desc = target_describe(target);
        if record.regions.is_empty() {
            // Nothing emitted to patch (IR-serialized body, or no reference
            // at all). Not decoded (plan C9 task 2); references here are
            // non-burnable faces.
            if !record.ref_counts.is_empty() {
                for name in record.ref_counts.keys() {
                    non_burnable_refs.insert(name.clone());
                }
                func_reports.push(FuncBurnReport {
                    target: target_desc,
                    patchable: false,
                    refusal: Some("body is not bytecode-encoded (IR payload)".to_string()),
                    regions: 0,
                    jumps: 0,
                });
            }
            continue;
        }
        let Some((codes, conf)) = resolve_func_codes(sto, target) else {
            // The parse layer claimed a record for a function the sto does
            // not carry — an emitter bookkeeping bug, not a user-facing
            // refusal.
            return errf!(
                "C9 relocation: record for {} has no code container in the template (compiler bug)",
                target_desc
            );
        };
        match build_record_entry(codes, conf, record, &target_desc)? {
            RecordEntry::NoRegions => unreachable!("guard above"),
            RecordEntry::Patchable { regions, jumps } => {
                func_reports.push(FuncBurnReport {
                    target: target_desc,
                    patchable: true,
                    refusal: None,
                    regions: regions.len(),
                    jumps: jumps.len(),
                });
                entries.push(FuncBurnEntry {
                    target: target.clone(),
                    regions,
                    jumps,
                });
            }
            RecordEntry::Refused {
                reason,
                regions,
                jumps,
            } => {
                for name in record_ref_names(record) {
                    non_burnable_refs.insert(name);
                }
                func_reports.push(FuncBurnReport {
                    target: target_desc,
                    patchable: false,
                    refusal: Some(reason),
                    regions,
                    jumps,
                });
            }
        }
    }

    // Second pass over the non-empty-region records with the FINAL patchable
    // set: a record whose entry was refused contributes its tally to the
    // non-burnable bucket (its regions never enter the table).
    for (record_unit, target, record) in unit_records.iter().map(|r| &**r) {
        debug_assert_eq!(record_unit.as_str(), unit);
        if record.regions.is_empty() || entries.iter().any(|e| &e.target == target) {
            continue;
        }
        for name in record.ref_counts.keys() {
            non_burnable_refs.insert(name.clone());
        }
        for r in &record.regions {
            non_burnable_refs.insert(r.name.to_string());
        }
    }

    // Value slots (plan C9 tasks 2/5/6). Tallies ride the UNIT's records
    // (C9 unit bucketing): another block's references never make this
    // unit's slot faces. The slot derivation itself is the shared
    // [`const_slot_face`]; this lane adds the build-manifest verdict face.
    let record_faces: Vec<(&crate::ir::C9BodyRecord, bool)> = unit_records
        .iter()
        .map(|(_, t, r)| (r, entries.iter().any(|e| &e.target == t)))
        .collect();
    let mut slot_infos: Vec<ConstSlotInfo> = Vec::new();
    let mut slot_reports: Vec<SlotBurnReport> = Vec::new();
    for (name, declared) in &sources.const_declared_tys {
        let refs_in_burnable = region_count_for(&entries, name);
        let Some((info, expected)) = const_slot_face(
            name,
            *declared,
            sources,
            &record_faces,
            unclaimed.get(name).copied().unwrap_or(0),
            refs_in_burnable,
            non_burnable_refs.contains(name),
        ) else {
            continue;
        };
        if expected != refs_in_burnable as i64 {
            return errf!(
                "C9 relocation: const '{}' reference-count reconciliation failed: {} \
                 burnable-function references (minus immediate retires) but {} table regions \
                 (plan C9 task 2)",
                name,
                expected,
                refs_in_burnable
            );
        }
        let has_definition_dependents = info.has_definition_dependents;
        let has_compile_time_face = info.has_compile_time_face;
        let burnable = const_slot_burnability(&info).is_ok();
        slot_reports.push(SlotBurnReport {
            name: name.clone(),
            declared_ty: *declared,
            burnable,
            refusal: const_slot_burnability(&info)
                .err()
                .map(|r| format!("{r:?}")),
            refs_in_burnable_fns: refs_in_burnable,
            regions: refs_in_burnable,
            has_definition_dependents,
            has_compile_time_face,
        });
        slot_infos.push(info);
    }

    // Address slots (plan C9 tasks 2/6/11): every library / inherit item of
    // THIS unit in declaration order (C9 unit bucketing — a multi-unit file
    // indexes its own tables, never another block's). C9 wire-C's record
    // face (plan task 11): an INLINE address is the source default
    // (`default_addr: Some`); a name-only slot has none (`None`) — the
    // `[addr]` / `--addr` / placeholder value that resolved it is a
    // binding, never a default.
    let mut addrs: Vec<AddrSlotInfo> = Vec::new();
    for (i, (name, addr)) in sources.unit_libs(unit).iter().enumerate() {
        addrs.push(AddrSlotInfo {
            name: name.clone(),
            table: AddrTableKind::Library,
            index: i as u16,
            // fsr/c9d review D6: the face reads THIS unit's spelling
            // (per-unit flush), never another block's last-wins entry.
            default_addr: sources.slot_is_inline(unit, name).then_some(*addr),
        });
    }
    for (i, (name, addr)) in sources.unit_inherits(unit).iter().enumerate() {
        addrs.push(AddrSlotInfo {
            name: name.clone(),
            table: AddrTableKind::Inherit,
            index: i as u16,
            default_addr: sources.slot_is_inline(unit, name).then_some(*addr),
        });
    }

    let template = BurnTemplate {
        sto: sto.clone(),
        funcs: entries,
        consts: slot_infos,
        addrs,
        function_size,
    };
    // Final self-check of the whole table (geometry + reconciliation +
    // namespace laws) before it leaves the compiler (D-C9-3 gate).
    if let Err(e) = validate_template(&template) {
        return errf!(
            "C9 relocation: template table invalid: {} (compiler bug)",
            e.message
        );
    }
    let funcs = func_reports;
    Ok(BurnRelocation {
        template,
        slots: slot_reports,
        funcs,
    })
}

/// Burn plan of one compiled `lockscript` unit (plan C9 tasks 2/4/8 — the
/// lockscript half of the relocation table, built from the SAME per-body
/// entry builder as the contract table).
///
/// Each leaf body's record pairs with its leaf's lockbox (`leaf_index` is the
/// source-order index the parse layer claimed under); a refused or
/// region-less leaf makes the constants it references non-burnable, the
/// same conservative law the contract lane applies. Value-slot metadata
/// (`consts`) is derived from the lockscript lane ONLY — a same-named const
/// referenced from a contract block of the file never leaks in — and the
/// reference-count reconciliation (plan C9 task 2) runs over the patchable
/// leaves. `lib_slots` lists every leaf's library entries by name (the
/// address-slot face `burn_lockscript` rewrites).
pub fn build_lockscript_burn_plan(
    script: &super::super::lockscript::CompiledLockscript,
    sources: &super::super::state::BurnSources,
) -> Ret<LockscriptBurnPlan> {
    // C9 unit bucketing: only THIS script's leaf records enter the plan —
    // a multi-script file keeps its leaves from pairing across scripts.
    let script_records: Vec<&(String, usize, crate::ir::C9BodyRecord)> = sources
        .lockscript_records
        .iter()
        .filter(|(s, _, _)| s.as_str() == script.name.as_str())
        .collect();
    let mut non_burnable_refs: std::collections::BTreeSet<String> =
        sources.unclaimed.keys().cloned().collect();
    let mut leaves: Vec<LockscriptLeafBurnEntry> = Vec::new();
    for (record_script, leaf_index, record) in script_records.iter().map(|r| &**r) {
        debug_assert_eq!(record_script.as_str(), script.name.as_str());
        let Some(leaf) = script.leaves.get(*leaf_index) else {
            return errf!(
                "C9 relocation: lockscript leaf record {leaf_index} has no leaf in '{}'",
                script.name
            );
        };
        let desc = format!("lockscript '{}' leaf '{}'", script.name, leaf.name);
        if record.regions.is_empty() {
            for name in record.ref_counts.keys() {
                non_burnable_refs.insert(name.clone());
            }
            continue;
        }
        match build_record_entry(&leaf.lockbox, Some(leaf.codeconf), record, &desc)? {
            RecordEntry::NoRegions => {}
            RecordEntry::Patchable { regions, jumps } => {
                leaves.push(LockscriptLeafBurnEntry {
                    leaf_index: *leaf_index,
                    entry: FuncBurnEntry {
                        // Lockbox entries carry no code-container target
                        // (`burn_lockscript` patches `leaf.lockbox`
                        // directly); the placeholder is never resolved.
                        target: FuncCodeTarget::UserFunc([0; 4]),
                        regions,
                        jumps,
                    },
                });
            }
            RecordEntry::Refused { .. } => {
                for name in record_ref_names(record) {
                    non_burnable_refs.insert(name);
                }
            }
        }
    }

    // Value slots over the lockscript lane (plan C9 tasks 2/5/6) — the same
    // shared [`const_slot_face`] derivation as the contract lane; a const
    // this script never references is not a slot of this script.
    let record_faces: Vec<(&crate::ir::C9BodyRecord, bool)> = script_records
        .iter()
        .map(|(_, idx, r)| (r, leaves.iter().any(|e| &e.leaf_index == idx)))
        .collect();
    let mut consts: Vec<ConstSlotInfo> = Vec::new();
    for (name, declared) in &sources.const_declared_tys {
        let refs_in_burnable = region_count_for(
            &leaves
                .iter()
                .map(|e| e.entry.clone())
                .collect::<Vec<FuncBurnEntry>>(),
            name,
        );
        let Some((info, expected)) = const_slot_face(
            name,
            *declared,
            sources,
            &record_faces,
            sources.unclaimed.get(name).copied().unwrap_or(0),
            refs_in_burnable,
            non_burnable_refs.contains(name),
        ) else {
            continue;
        };
        if expected != refs_in_burnable as i64 {
            return errf!(
                "C9 relocation: lockscript '{}' const '{}' reference-count reconciliation \
                 failed: {} burnable-leaf references (minus immediate retires) but {} table \
                 regions (plan C9 task 2)",
                script.name,
                name,
                expected,
                refs_in_burnable
            );
        }
        consts.push(info);
    }

    // Library slots: every leaf's lib list, named through THIS script's
    // ordered `library [..]` table (C9 unit bucketing — a multi-unit file
    // never names one script's libs through another block's table;
    // addresses are unique per block). C9 wire-C's record face (plan task
    // 11): the default_addr is `Some` only for a source-inline address; a
    // name-only slot resolves to `None`.
    let mut lib_slots: Vec<LockscriptLibSlot> = Vec::new();
    for leaf in &script.leaves {
        for (lib_index, addr) in leaf.libs.iter().enumerate() {
            let name = sources
                .unit_libs(&script.name)
                .iter()
                .find(|(_, a)| a == addr)
                .map(|(n, _)| n.clone())
                .unwrap_or_default();
            // fsr/c9d review D6: THIS script's spelling decides the face.
            let default_addr = sources.slot_is_inline(&script.name, &name).then_some(*addr);
            lib_slots.push(LockscriptLibSlot {
                leaf_index: leaf.index,
                lib_index: lib_index as u16,
                name,
                default_addr,
            });
        }
    }

    Ok(LockscriptBurnPlan {
        leaves,
        lib_slots,
        consts,
        // The CONTAINER FORMAT ceiling (`finish_lockscript` re-wraps each
        // lockbox in a `BytesW2`) — NOT a chain cap. fsr/c9d review P7
        // ruling: chains and sidechains relax their caps at will, and
        // judging the target cap is the contract author's job; the chain's
        // own `SpaceCap::p2sh_lockbox_size_max` answers at its deploy
        // admission (`vm/src/action/p2sh.rs`).
        lockbox_size_cap: u16::MAX as usize,
    })
}

fn target_describe(target: &FuncCodeTarget) -> String {
    match target {
        FuncCodeTarget::UserFunc(sign) => {
            format!("user function 0x{}", hex::encode(sign))
        }
        FuncCodeTarget::Abst(call) => format!("abstract hook {}", call.uint()),
    }
}
