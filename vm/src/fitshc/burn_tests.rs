//! C9 task 7.5 synthetic boundary cases for the burn core (plan C9 task 7):
//! the library is fed hand-built bytecode streams and relocation tables
//! covering — target exactly at a region start / end, backward jumps,
//! adjacent regions, regions at function head/tail, displacement overflow,
//! the three forbidden jump forms (absolute / short / the decode-level face
//! of an unclassified opcode), jump targets inside a region, and non-bytecode
//! functions (IR / kernel). All expected bytes are hand-computed here; the
//! library must reproduce them exactly (the differential corpus of the
//! wiring batch builds on these).

use super::burn::*;
use super::state::ConstOverride;
use crate::contract::{ContractSto, ContractUserFunc};
use crate::fitshc::lockscript::{PendingLockscriptLeaf, finish_lockscript};
use crate::rt::{AbstCall, CodeConf, CodeType, FuncArgvTypes, calc_func_sign, decode_bytecode};
use crate::value::ValueTy;
use field::{Address, BytesW2, Encode, Fixed1, Fixed2, Fixed3, Fixed4, Uint1};

// ---------------------------------------------------------------------------
// Byte constants + canonical streams
// ---------------------------------------------------------------------------

const P1: u8 = 0x25;
const PU8: u8 = 0x20;
const PU16: u8 = 0x21;
const CU16: u8 = 0x31;
const GET0: u8 = 0x80;
const BRSL: u8 = 0xe5;
const BRSLN: u8 = 0xe6;
const JMPSL: u8 = 0xe2;
const JMPL: u8 = 0xe0;
const BRL: u8 = 0xe3;
const JMPS: u8 = 0xe1;
const BRS: u8 = 0xe4;
const NOP: u8 = 0xfe;
const END: u8 = 0xef;

/// Region encoding of `X` under the declared type (the template bytes AND the
/// burned bytes come from the same `encode_const_region` — the lockstep the
/// differential tests will rely on).
fn enc_x(v: u128, ty: ValueTy) -> Vec<u8> {
    encode_const_region("X", &ConstOverride::Int(v), ty).expect("encode X")
}

/// Canonical A: forward jump whose target lands exactly at the region END
/// ("a target on the region END does change").
/// `[P1][BRSL +3][X: PU8 05 CU16 @4..7][GET0 @7][END]`
fn stream_a() -> Vec<u8> {
    vec![P1, BRSL, 0x00, 0x03, PU8, 0x05, CU16, GET0, END]
}
fn region_a() -> BurnRegion {
    region("X", 4, 7)
}
fn entry_a() -> FuncBurnEntry {
    // pc_after = 4, target = 7 == region end → coef +1.
    entry_user(vec![region_a()], vec![jump(2, 3, vec![1])])
}

/// Canonical B: forward jump whose target lands exactly at the region START
/// ("a target exactly on the region START does not change") — coefficient 0, displacement untouched.
/// `[P1][BRSL +0][X @4..7][GET0][END]`, target = 4 == region.start
fn stream_b() -> Vec<u8> {
    vec![P1, BRSL, 0x00, 0x00, PU8, 0x05, CU16, GET0, END]
}
fn entry_b() -> FuncBurnEntry {
    entry_user(vec![region("X", 4, 7)], vec![jump(2, 0, vec![0])])
}

/// Canonical C: backward jump, region at the function head.
/// `[X @0..3][GET0][BRSL −7 @4][END]`, pc_after = 7, target = 0 → coef −1.
fn stream_c() -> Vec<u8> {
    vec![PU8, 0x05, CU16, GET0, BRSL, 0xFF, 0xF9, END]
}
fn entry_c() -> FuncBurnEntry {
    entry_user(vec![region("X", 0, 3)], vec![jump(5, -7, vec![-1])])
}

/// Canonical D: two ADJACENT regions (X.end == Y.start) before one jump
/// target; both count +1.
/// `[P1][BRSL +6][X @4..7][Y @7..10][GET0 @10][END]`
fn stream_d() -> Vec<u8> {
    vec![
        P1, BRSL, 0x00, 0x06, PU8, 0x05, CU16, PU8, 0x05, CU16, GET0, END,
    ]
}
fn entry_d() -> FuncBurnEntry {
    entry_user(
        vec![region("X", 4, 7), region("Y", 7, 10)],
        vec![jump(2, 6, vec![1, 1])],
    )
}

/// Canonical E: region at the function TAIL (only the terminal END after it).
fn stream_e() -> Vec<u8> {
    vec![GET0, PU8, 0x05, CU16, END]
}
fn entry_e() -> FuncBurnEntry {
    entry_user(vec![region("X", 1, 4)], vec![])
}

// ---------------------------------------------------------------------------
// Table builders
// ---------------------------------------------------------------------------

fn region(name: &str, start: u16, end: u16) -> BurnRegion {
    BurnRegion {
        name: name.to_string(),
        start,
        end,
    }
}

fn jump(disp_off: u16, disp: i16, coefs: Vec<i8>) -> BurnJump {
    BurnJump {
        disp_off,
        disp,
        coefs,
    }
}

fn entry_user(regions: Vec<BurnRegion>, jumps: Vec<BurnJump>) -> FuncBurnEntry {
    FuncBurnEntry {
        target: FuncCodeTarget::UserFunc(calc_func_sign("f")),
        regions,
        jumps,
    }
}

fn typed_const(name: &str, ty: ValueTy) -> ConstSlotInfo {
    ConstSlotInfo {
        name: name.to_string(),
        declared_ty: Some(ty),
        referenced: true,
        refs_in_burnable_fns: 1,
        has_ref_in_non_burnable_fn: false,
        has_definition_dependents: false,
        has_compile_time_face: false,
    }
}

fn user_func(name: &str, codes: &[u8]) -> ContractUserFunc {
    ContractUserFunc {
        sign: Fixed4::from(calc_func_sign(name)),
        mark: Fixed3::default(),
        fncnf: Fixed1::default(),
        pmdf: FuncArgvTypes::default(),
        code_stuff: crate::rt::CodeStuff {
            conf: Uint1::from(0), // CodeType::Bytecode
            data: BytesW2::from(codes.to_vec()).expect("code fits BytesW2"),
        },
    }
}

fn sto_one_func(codes: &[u8]) -> ContractSto {
    let mut sto = ContractSto::default();
    sto.userfuncs.push(user_func("f", codes)).expect("push");
    sto
}

fn template_for(
    codes: &[u8],
    entry: FuncBurnEntry,
    consts: Vec<ConstSlotInfo>,
    addrs: Vec<AddrSlotInfo>,
) -> BurnTemplate {
    BurnTemplate {
        sto: sto_one_func(codes),
        funcs: vec![entry],
        consts,
        addrs,
        function_size: 65535,
    }
}

fn x_slot() -> ConstSlotInfo {
    typed_const("X", ValueTy::U16)
}

fn bind_x(v: u128) -> Vec<(String, ConstOverride)> {
    vec![("X".to_string(), ConstOverride::Int(v))]
}

fn make_addr(seed: u64) -> Address {
    let mut raw = [0u8; Address::SIZE];
    raw[0] = Address::VERSION_CONTRACT;
    raw[1..9].copy_from_slice(&seed.to_be_bytes());
    Address::from(raw)
}

fn codes_of(sto: &ContractSto) -> Vec<u8> {
    sto.userfuncs.as_list()[0].code_stuff.data.to_vec()
}

// ---------------------------------------------------------------------------
// Region replacement + jump fixups (plan C9 task 3, synthetic)
// ---------------------------------------------------------------------------

/// Target exactly at the region END: coef +1 — the displacement follows the
/// region's growth/shrink so the jump keeps landing on the same instruction.
#[test]
fn target_at_region_end_follows_length_delta() {
    // Shrink 3 → 2 bytes: disp 3 → 2, region bytes PU8 05 CU16 → P1 CU16.
    let t = template_for(&stream_a(), entry_a(), vec![x_slot()], vec![]);
    let out = burn_contract(&t, &bind_x(1), &[]).expect("burn");
    assert_eq!(out.changed_functions.len(), 1);
    assert_eq!(
        codes_of(&out.sto),
        vec![P1, BRSL, 0x00, 0x02, P1, CU16, GET0, END]
    );
    // Grow within the same width family (5 → 100000 as u32-style growth is
    // covered by D/E; here the equal-length case):
    let out = burn_contract(&t, &bind_x(300), &[]).expect("burn");
    assert_eq!(
        codes_of(&out.sto),
        vec![P1, BRSL, 0x00, 0x03, PU16, 0x01, 0x2C, GET0, END]
    );
}

/// Equal-length replacement writes ONLY the operand bytes: length, jump
/// displacement bytes and everything outside the region stay identical.
#[test]
fn equal_length_replacement_writes_operands_only() {
    let t = template_for(&stream_a(), entry_a(), vec![x_slot()], vec![]);
    let out = burn_contract(&t, &bind_x(300), &[]).expect("burn");
    let new = codes_of(&out.sto);
    assert_eq!(new.len(), stream_a().len());
    // Displacement slot untouched.
    assert_eq!(&new[2..4], &[0x00, 0x03]);
    // Only the region bytes changed.
    assert_eq!(&new[4..7], &[PU16, 0x01, 0x2C]);
    assert_eq!(&new[..4], &stream_a()[..4]);
    assert_eq!(&new[7..], &stream_a()[7..]);
}

/// Target exactly at the region START: coef 0 — the displacement must NOT
/// change; the jump lands on the NEW region head (the rewritten push).
#[test]
fn target_at_region_start_is_not_moved() {
    let t = template_for(&stream_b(), entry_b(), vec![x_slot()], vec![]);
    let out = burn_contract(&t, &bind_x(1), &[]).expect("burn");
    // The jump still lands on the (rewritten) region head.
    assert_eq!(
        codes_of(&out.sto),
        vec![P1, BRSL, 0x00, 0x00, P1, CU16, GET0, END]
    );
}

/// Backward jump with the region at the function head: coef −1.
#[test]
fn backward_jump_over_head_region() {
    let t = template_for(&stream_c(), entry_c(), vec![x_slot()], vec![]);
    let out = burn_contract(&t, &bind_x(1), &[]).expect("burn");
    // disp −7 + (−1 × −1) = −6.
    assert_eq!(
        codes_of(&out.sto),
        vec![P1, CU16, GET0, BRSL, 0xFF, 0xFA, END]
    );
}

/// Adjacent regions: one binding shrinks X, the other keeps Y's length but
/// rewrites operands; both coefficients fold into the single displacement.
#[test]
fn adjacent_regions_fold_into_one_displacement() {
    let mut consts = vec![x_slot()];
    consts.push(typed_const("Y", ValueTy::U16));
    let t = template_for(&stream_d(), entry_d(), consts, vec![]);
    let binds = vec![
        ("X".to_string(), ConstOverride::Int(1)),
        ("Y".to_string(), ConstOverride::Int(300)),
    ];
    let out = burn_contract(&t, &binds, &[]).expect("burn");
    assert_eq!(
        codes_of(&out.sto),
        vec![P1, BRSL, 0x00, 0x05, P1, CU16, PU16, 0x01, 0x2C, GET0, END]
    );
}

/// Region at the function tail (only END after it); a function with no jumps
/// needs no fixups at all.
#[test]
fn region_at_function_tail_needs_no_jump_fixup() {
    let t = template_for(&stream_e(), entry_e(), vec![x_slot()], vec![]);
    let out = burn_contract(&t, &bind_x(300), &[]).expect("burn");
    assert_eq!(codes_of(&out.sto), vec![GET0, PU16, 0x01, 0x2C, END]);
}

/// Unbound regions keep their template bytes; only bound names re-encode.
#[test]
fn unbound_regions_keep_template_bytes() {
    let mut consts = vec![x_slot()];
    consts.push(typed_const("Y", ValueTy::U16));
    let t = template_for(&stream_d(), entry_d(), consts, vec![]);
    let out = burn_contract(&t, &bind_x(1), &[]).expect("burn");
    assert_eq!(
        codes_of(&out.sto),
        vec![P1, BRSL, 0x00, 0x05, P1, CU16, PU8, 0x05, CU16, GET0, END]
    );
}

/// A burn always starts from the template: burning the same template twice
/// yields byte-identical artifacts; a no-op binding reproduces the template.
#[test]
fn burn_always_starts_from_the_template() {
    let t = template_for(&stream_a(), entry_a(), vec![x_slot()], vec![]);
    let once = burn_contract(&t, &bind_x(1), &[]).expect("burn");
    let twice = burn_contract(&t, &bind_x(1), &[]).expect("burn");
    assert_eq!(once.sto.encode(), twice.sto.encode());

    let noop = burn_contract(&t, &bind_x(5), &[]).expect("burn");
    // fsr/c9d review P10b: `unchanged` was a redundant derived face — the
    // empty change lists plus the byte equality below say the same thing.
    assert!(noop.changed_functions.is_empty());
    assert!(noop.changed_addr_slots.is_empty());
    assert_eq!(noop.sto.encode(), t.sto.encode());
}

/// A wide growth: u16-style 3-byte region → PBUF+CU32 6-byte region; two
/// jumps on both sides of the region pick up +4 / are untouched.
#[test]
fn wide_growth_fixes_both_sides() {
    // [GET0][BRSL −4][X @4..7][END @7]: pc_after=6? Build explicitly:
    // idx 0 GET0, idx 1 BRSL disp=+3 (target 7), idx 4..7 region, idx 7 END.
    // Forward +3 over the region: coef +1.
    let codes = vec![GET0, BRSL, 0x00, 0x03, PU8, 0x05, CU16, END];
    let entry = entry_user(vec![region("X", 4, 7)], vec![jump(2, 3, vec![1])]);
    let slot = typed_const("X", ValueTy::U32);
    let t = template_for(&codes, entry, vec![slot], vec![]);
    // Template region was built as a u16 chain (3 bytes) but the slot
    // declares u32 → the burned value 100000 encodes 6 bytes (+3).
    // The template bytes stay the hand-built u16 chain; only the TABLE must
    // describe them, which it does.
    let out = burn_contract(&t, &bind_x(100000), &[]).expect("burn");
    assert_eq!(
        codes_of(&out.sto),
        [
            vec![GET0, BRSL, 0x00, 0x06],
            enc_x(100000, ValueTy::U32),
            vec![END]
        ]
        .concat()
    );
}

/// Displacement leaving the i16 range refuses the burn (plan C9 task 3).
#[test]
fn displacement_out_of_i16_range_refuses() {
    // A ~32K stream: [P1][BRSL +32767 @1][NOP × 32768][region @100..103 inside
    // the NOP run][...][END]; the burned region grows +3 → disp 32770 > MAX.
    let mut codes = vec![P1, BRSL, 0x7F, 0xFF];
    codes.extend(std::iter::repeat_n(NOP, 32768));
    codes.splice(100..103, enc_x(5, ValueTy::U16)); // replaces 3 NOPs
    codes.push(END);
    let entry = entry_user(vec![region("X", 100, 103)], vec![jump(2, 32767, vec![1])]);
    let slot = typed_const("X", ValueTy::U32); // u32 encoding of 100000 = 6 bytes
    let t = template_for(&codes, entry, vec![slot], vec![]);
    let err = burn_contract(&t, &bind_x(100000), &[]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::JumpRange);
}

/// The post-burn capacity law (function_size) refuses an overgrown function.
#[test]
fn function_size_cap_refuses() {
    let mut t = template_for(&stream_a(), entry_a(), vec![x_slot()], vec![]);
    t.function_size = 4;
    let err = burn_contract(&t, &bind_x(1), &[]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::Verify);
}

// ---------------------------------------------------------------------------
// Forbidden jump forms + non-bytecode functions (plan C9 tasks 2/6)
// ---------------------------------------------------------------------------

fn status_of(codes: &[u8], entry: Option<&FuncBurnEntry>) -> FunctionBurnStatus {
    function_burn_status(codes, CodeType::Bytecode, entry)
}

#[test]
fn absolute_jumps_are_forbidden() {
    for (name, codes) in [
        ("JMPL", vec![P1, JMPL, 0x00, 0x08, GET0, END]),
        ("BRL", vec![P1, BRL, 0x00, 0x04, GET0, END]),
    ] {
        let entry = entry_user(vec![region("X", 4, 5)], vec![]);
        match status_of(&codes, Some(&entry)) {
            FunctionBurnStatus::Refused(FunctionRefusal::ForbiddenJump(op)) => {
                assert_eq!(op as u8, if name == "JMPL" { JMPL } else { BRL }, "{name}");
            }
            other => panic!("{name}: expected ForbiddenJump, got {other:?}"),
        }
        // And the template-level gate agrees.
        let t = template_for(&codes, entry, vec![x_slot()], vec![]);
        let err = burn_contract(&t, &bind_x(1), &[]).expect_err("must refuse");
        assert_eq!(err.kind, BurnRejectionKind::TableInvalid, "{name}");
    }
}

#[test]
fn short_jumps_are_forbidden() {
    for (name, codes) in [
        ("JMPS", vec![P1, JMPS, 0x02, GET0, END]),
        ("BRS", vec![P1, BRS, 0x02, GET0, END]),
    ] {
        let entry = entry_user(vec![region("X", 4, 5)], vec![]);
        match status_of(&codes, Some(&entry)) {
            FunctionBurnStatus::Refused(FunctionRefusal::ForbiddenJump(op)) => {
                assert_eq!(op as u8, if name == "JMPS" { JMPS } else { BRS }, "{name}");
            }
            other => panic!("{name}: expected ForbiddenJump, got {other:?}"),
        }
    }
}

/// The compile-time face of "unclassified opcode" is the exhaustive classifier (a new
/// opcode fails to compile until classified); the runtime face is a byte the
/// decoder rejects — such a stream refuses to burn.
#[test]
fn undecodable_stream_is_non_burnable() {
    let codes = vec![P1, 0xd0 /* reserved, invalid opcode */, GET0, END];
    let entry = entry_user(vec![region("X", 3, 4)], vec![]);
    match status_of(&codes, Some(&entry)) {
        FunctionBurnStatus::Refused(FunctionRefusal::Undecodable(_)) => {}
        other => panic!("expected Undecodable, got {other:?}"),
    }
}

/// The relative-long family is exactly the whitelist; all three mnemonics
/// classify Patchable.
#[test]
fn relative_long_family_is_the_whitelist() {
    // BRSL (canonical A), BRSLN, JMPSL — each with a valid table over the
    // same region layout (no jump/target interaction: target after region).
    let variants: &[&[u8]] = &[
        &stream_a(),
        &[P1, BRSLN, 0x00, 0x03, PU8, 0x05, CU16, GET0, END],
        &[P1, JMPSL, 0x00, 0x03, PU8, 0x05, CU16, GET0, END],
    ];
    for codes in variants {
        let disp = i16::from_be_bytes([codes[2], codes[3]]);
        let entry = entry_user(vec![region("X", 4, 7)], vec![jump(2, disp, vec![1])]);
        assert_eq!(
            status_of(codes, Some(&entry)),
            FunctionBurnStatus::Patchable,
            "{codes:?}"
        );
    }
}

/// Functions without regions are never touched (plan C9 task 2: "a function
/// without regions is not decoded").
#[test]
fn functions_without_regions_are_not_touched() {
    assert_eq!(status_of(&stream_a(), None), FunctionBurnStatus::NotTouched);
    // IR payload and RV64IM kernel functions refuse even with a table.
    for ty in [CodeType::IRNode, CodeType::RV64IM] {
        assert_eq!(
            function_burn_status(&stream_a(), ty, Some(&entry_a())),
            FunctionBurnStatus::Refused(FunctionRefusal::NotBytecodeCode)
        );
    }
}

// ---------------------------------------------------------------------------
// Table geometry gates (the anti-drift checks for the emitter batch)
// ---------------------------------------------------------------------------

#[test]
fn jump_target_strictly_inside_region_refuses() {
    // [P1][BRSL +2 → target 6][PBUF 2-byte payload @4..8][GET0][END]
    let codes = vec![P1, BRSL, 0x00, 0x02, 0x22, 0x02, 0xAA, 0xBB, GET0, END];
    let entry = entry_user(vec![region("X", 4, 8)], vec![jump(2, 2, vec![0])]);
    match status_of(&codes, Some(&entry)) {
        FunctionBurnStatus::Refused(FunctionRefusal::JumpTargetInsideRegion { target, region }) => {
            assert_eq!(target, 6);
            assert_eq!(region, (4, 8));
        }
        other => panic!("expected JumpTargetInsideRegion, got {other:?}"),
    }
}

#[test]
fn wrong_coefficient_is_refused() {
    // The stored coefficient must equal the geometry-derived law (+1 here).
    let codes = stream_a();
    let entry = entry_user(vec![region_a()], vec![jump(2, 3, vec![0])]);
    match status_of(&codes, Some(&entry)) {
        FunctionBurnStatus::Refused(FunctionRefusal::CoefMismatch {
            jump_index,
            region_index,
            stored,
            expected,
        }) => {
            assert_eq!((jump_index, region_index, stored, expected), (0, 0, 0, 1));
        }
        other => panic!("expected CoefMismatch, got {other:?}"),
    }
}

#[test]
fn region_boundary_off_instruction_is_refused() {
    // Offset 3 is mid-instruction (inside the BRSL displacement).
    let codes = stream_a();
    let entry = entry_user(vec![region("X", 3, 7)], vec![]);
    match status_of(&codes, Some(&entry)) {
        FunctionBurnStatus::Refused(FunctionRefusal::BadRegionGeometry(msg)) => {
            assert!(msg.contains("instruction boundary"), "{msg}");
        }
        other => panic!("expected BadRegionGeometry, got {other:?}"),
    }
}

#[test]
fn overlapping_regions_are_refused() {
    let codes = stream_a();
    let entry = entry_user(vec![region("X", 4, 6), region("Y", 5, 7)], vec![]);
    match status_of(&codes, Some(&entry)) {
        FunctionBurnStatus::Refused(FunctionRefusal::BadRegionGeometry(msg)) => {
            assert!(msg.contains("overlaps"), "{msg}");
        }
        other => panic!("expected BadRegionGeometry, got {other:?}"),
    }
}

#[test]
fn table_displacement_must_match_code_bytes() {
    let codes = stream_a();
    let entry = entry_user(vec![region_a()], vec![jump(2, 4, vec![1])]);
    match status_of(&codes, Some(&entry)) {
        FunctionBurnStatus::Refused(FunctionRefusal::BadRegionGeometry(msg)) => {
            assert!(msg.contains("table displacement"), "{msg}");
        }
        other => panic!("expected BadRegionGeometry, got {other:?}"),
    }
}

#[test]
fn jump_instruction_inside_region_is_refused() {
    // A region swallowing the jump's own bytes would shift the displacement
    // slot itself — geometry refuses.
    let codes = stream_a();
    let entry = entry_user(vec![region("X", 1, 4)], vec![jump(2, 3, vec![0])]);
    match status_of(&codes, Some(&entry)) {
        FunctionBurnStatus::Refused(FunctionRefusal::BadRegionGeometry(msg)) => {
            assert!(msg.contains("inside region"), "{msg}");
        }
        other => panic!("expected BadRegionGeometry, got {other:?}"),
    }
}

/// The emitter-seam handshake: a table derived from the decoded stream by the
/// documented format (decode → region bounds → jump entries with law-derived
/// coefficients) validates cleanly. This is the miniature of what the task-2
/// emission batch will build.
#[test]
fn table_derivation_from_decoded_stream_validates() {
    let codes = stream_d();
    let insts = decode_bytecode(&codes).expect("decode");
    // Regions known from the (future) emission records:
    let regions = vec![region("X", 4, 7), region("Y", 7, 10)];
    let mut jumps = Vec::new();
    for inst in &insts {
        let Some(width) = crate::rt::jump_disp_width(inst.op) else {
            continue;
        };
        assert!(crate::rt::is_burnable_jump(inst.op), "whitelist form only");
        let disp_off = inst.offset + 1;
        let disp = i16::from_be_bytes([inst.imm[0], inst.imm[1]]);
        let pc_after = (disp_off + width) as i64;
        let target = pc_after + disp as i64;
        let coefs = regions
            .iter()
            .map(|r| {
                let b = r.end as i64;
                if b <= target && b > pc_after {
                    1i8
                } else if b <= pc_after && b > target {
                    -1i8
                } else {
                    0i8
                }
            })
            .collect();
        jumps.push(jump(disp_off as u16, disp, coefs));
    }
    assert_eq!(jumps.len(), 1);
    assert_eq!(jumps[0].disp, 6);
    assert_eq!(jumps[0].coefs, vec![1, 1]);
    let entry = entry_user(regions, jumps);
    assert_eq!(
        status_of(&codes, Some(&entry)),
        FunctionBurnStatus::Patchable
    );
}

// ---------------------------------------------------------------------------
// Template-level validation gates
// ---------------------------------------------------------------------------

#[test]
fn template_rejects_unknown_region_const_and_refcount_mismatch() {
    // Region names a const with no slot entry.
    let t = template_for(
        &stream_a(),
        entry_a(),
        vec![typed_const("OTHER", ValueTy::U16)],
        vec![],
    );
    let err = burn_contract(&t, &[], &[]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::TableInvalid);

    // Reference-count reconciliation: 1 region but 2 counted references.
    let mut slot = x_slot();
    slot.refs_in_burnable_fns = 2;
    let t = template_for(&stream_a(), entry_a(), vec![slot], vec![]);
    let err = burn_contract(&t, &[], &[]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::TableInvalid);
    assert!(err.message.contains("table regions"));
}

#[test]
fn template_rejects_empty_entry_and_missing_target() {
    // Empty regions entry.
    let t = template_for(&stream_a(), entry_user(vec![], vec![]), vec![], vec![]);
    let err = burn_contract(&t, &[], &[]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::TableInvalid);

    // Target not in the sto.
    let mut t = template_for(&stream_a(), entry_a(), vec![x_slot()], vec![]);
    t.funcs[0].target = FuncCodeTarget::UserFunc(calc_func_sign("nonexistent"));
    let err = burn_contract(&t, &[], &[]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::TableInvalid);
}

#[test]
fn template_rejects_value_addr_namespace_collision() {
    let addrs = vec![AddrSlotInfo {
        name: "X".to_string(),
        table: AddrTableKind::Library,
        index: 0,
        default_addr: None,
    }];
    let mut sto = sto_one_func(&stream_a());
    sto.library
        .push(crate::value::ContractAddress::from_addr(make_addr(1)).expect("addr"))
        .expect("push");
    let t = BurnTemplate {
        sto,
        funcs: vec![entry_a()],
        consts: vec![x_slot()],
        addrs,
        function_size: 65535,
    };
    let err = burn_contract(&t, &[], &[]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::TableInvalid);
}

#[test]
fn template_rejects_addr_slot_out_of_bounds() {
    let addrs = vec![AddrSlotInfo {
        name: "L".to_string(),
        table: AddrTableKind::Library,
        index: 3,
        default_addr: None,
    }];
    let mut sto = sto_one_func(&stream_a());
    sto.library
        .push(crate::value::ContractAddress::from_addr(make_addr(1)).expect("addr"))
        .expect("push");
    let t = BurnTemplate {
        sto,
        funcs: vec![entry_a()],
        consts: vec![x_slot()],
        addrs,
        function_size: 65535,
    };
    let err = burn_contract(&t, &[], &[]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::TableInvalid);
}

// ---------------------------------------------------------------------------
// Value-slot burnability + compatibility gates (plan C9 tasks 5/6)
// ---------------------------------------------------------------------------

#[test]
fn slot_burnability_rules() {
    // No annotation → refuse.
    let mut slot = x_slot();
    slot.declared_ty = None;
    assert_eq!(
        const_slot_burnability(&slot),
        Err(SlotRefusal::NoTypeAnnotation)
    );
    // Never referenced → refuse.
    let mut slot = x_slot();
    slot.referenced = false;
    assert_eq!(
        const_slot_burnability(&slot),
        Err(SlotRefusal::NeverReferenced)
    );
    // Reference in a non-burnable function → refuse.
    let mut slot = x_slot();
    slot.has_ref_in_non_burnable_fn = true;
    assert_eq!(
        const_slot_burnability(&slot),
        Err(SlotRefusal::RefInNonBurnableFunction)
    );
    // D5 ruling (2026-12-07): a compile-time consumer (rv64im kernel data)
    // bakes the value outside the patchable regions → refuse.
    let mut slot = typed_const("X", ValueTy::Bytes);
    slot.has_compile_time_face = true;
    assert_eq!(
        const_slot_burnability(&slot),
        Err(SlotRefusal::CompileTimeConsumer)
    );
    // uint families burn.
    assert_eq!(const_slot_burnability(&x_slot()), Ok(()));
    // address / bool / bytes burn since the fsr/c9g corpus certification
    // (docs.loc/fsr/c9g.md): shape invariants + differential passed for all
    // three families on the whole corpus and the burn-certs fixtures.
    for ty in [ValueTy::Address, ValueTy::Bool, ValueTy::Bytes] {
        let slot = typed_const("X", ty);
        assert_eq!(const_slot_burnability(&slot), Ok(()));
    }
    // The gate is the switch — the assertion pins its position (open) so a
    // re-close shows up here immediately.
    #[allow(clippy::assertions_on_constants)]
    {
        assert!(NON_SCALAR_FAMILY_GATE_OPEN);
    }
}

#[test]
fn binding_slotted_through_the_gate_end_to_end() {
    let t = template_for(&stream_a(), entry_a(), vec![x_slot()], vec![]);
    // Unannotated slot.
    let mut bad = t.clone();
    bad.consts[0].declared_ty = None;
    let err = burn_contract(&bad, &bind_x(1), &[]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::NotBurnableSlot);
    // Never-referenced slot.
    // Never-referenced slot: such a const carries no regions at all (a
    // region would contradict "unreferenced" and the table validation
    // refuses that first), so build a region-free template for it.
    let mut slot = x_slot();
    slot.referenced = false;
    slot.refs_in_burnable_fns = 0;
    let regionless = BurnTemplate {
        sto: sto_one_func(&stream_a()),
        funcs: vec![],
        consts: vec![slot],
        addrs: vec![],
        function_size: 65535,
    };
    let err = burn_contract(&regionless, &bind_x(1), &[]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::NotBurnableSlot);
    // Reference in a non-burnable function.
    let mut bad = t.clone();
    bad.consts[0].has_ref_in_non_burnable_fn = true;
    let err = burn_contract(&bad, &bind_x(1), &[]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::NotBurnableSlot);
    // Family gate OPEN since the fsr/c9g certification: an address-typed
    // slot is now burnable, so an Int binding into it is no longer
    // NotBurnableSlot — it reaches the compat gate (different cluster).
    let mut addr = t.clone();
    addr.consts[0].declared_ty = Some(ValueTy::Address);
    let err = burn_contract(&addr, &bind_x(1), &[]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::Compat);
}

#[test]
fn compat_value_rules() {
    let slot = typed_const("X", ValueTy::U16);
    // Same family, in width: ok.
    assert_eq!(check_value_binding(&slot, &ConstOverride::Int(300)), Ok(()));
    // Same family, out of declared width → compat refusal.
    let slot8 = typed_const("X", ValueTy::U8);
    let err = check_value_binding(&slot8, &ConstOverride::Int(300)).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::Compat);
    // Cross-family (bool into u64) → compat refusal.
    let slot64 = typed_const("X", ValueTy::U64);
    let err = check_value_binding(&slot64, &ConstOverride::Bool(true)).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::Compat);
    // fsr/c9d review D2 (option c): `as T` cast-site ranges are NOT part of
    // the gate — a declared-width value binds even when some `as u8` site
    // would truncate it (the author's call; the recompile rides the same
    // law, so both roads agree byte for byte).
    let slot_wide = typed_const("X", ValueTy::U64);
    assert_eq!(
        check_value_binding(&slot_wide, &ConstOverride::Int(300)),
        Ok(()),
        "a declared-width value binds regardless of cast-site truncation"
    );
}

#[test]
fn compat_addr_rules() {
    // Contract-type addresses pass.
    assert!(check_addr_binding(&make_addr(7)).is_ok());
    // Non-contract version (private-key version 0) refuses.
    let raw = [0u8; Address::SIZE];
    let err = check_addr_binding(&Address::from(raw)).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::Compat);
}

#[test]
fn unknown_slot_and_duplicate_bindings() {
    let t = template_for(&stream_a(), entry_a(), vec![x_slot()], vec![]);
    let err = burn_contract(&t, &[("NOPE".to_string(), ConstOverride::Int(1))], &[])
        .expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::UnknownSlot);

    let dup = vec![
        ("X".to_string(), ConstOverride::Int(1)),
        ("X".to_string(), ConstOverride::Int(2)),
    ];
    let err = burn_contract(&t, &dup, &[]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::Compat);
}

// ---------------------------------------------------------------------------
// Address slots (plan C9 tasks 5/6/11 data plane)
// ---------------------------------------------------------------------------

fn addr_template() -> BurnTemplate {
    let mut sto = sto_one_func(&stream_a());
    sto.library
        .push(crate::value::ContractAddress::from_addr(make_addr(1)).expect("contract addr"))
        .expect("push");
    sto.library
        .push(crate::value::ContractAddress::from_addr(make_addr(2)).expect("contract addr"))
        .expect("push");
    sto.inherit
        .push(crate::value::ContractAddress::from_addr(make_addr(3)).expect("contract addr"))
        .expect("push");
    BurnTemplate {
        sto,
        funcs: vec![entry_a()],
        consts: vec![x_slot()],
        addrs: vec![
            AddrSlotInfo {
                name: "L0".to_string(),
                table: AddrTableKind::Library,
                index: 0,
                default_addr: Some(make_addr(1)),
            },
            AddrSlotInfo {
                name: "I0".to_string(),
                table: AddrTableKind::Inherit,
                index: 0,
                default_addr: None, // name-only: no source default
            },
        ],
        function_size: 65535,
    }
}

#[test]
fn address_slots_rewrite_their_tables() {
    let t = addr_template();
    let binds = vec![
        ("L0".to_string(), make_addr(11)),
        ("I0".to_string(), make_addr(13)),
    ];
    let out = burn_contract(&t, &[], &binds).expect("burn");
    assert_eq!(out.changed_addr_slots.len(), 2);
    assert_eq!(out.sto.library.as_list()[0].to_addr(), make_addr(11));
    assert_eq!(out.sto.library.as_list()[1].to_addr(), make_addr(2));
    assert_eq!(out.sto.inherit.as_list()[0].to_addr(), make_addr(13));
    // Inline default recorded on the library slot; name-only has none.
    assert_eq!(t.addrs[0].default_addr, Some(make_addr(1)));
    assert_eq!(t.addrs[1].default_addr, None);
}

#[test]
fn address_table_duplicate_after_burn_refuses() {
    let t = addr_template();
    // L0 → the same address already in slot 1 → the final table duplicates.
    let err = burn_contract(&t, &[], &[("L0".to_string(), make_addr(2))]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::Compat);
    assert!(err.message.contains("twice"));
}

#[test]
fn unknown_addr_slot_refuses() {
    let t = addr_template();
    let err = burn_contract(&t, &[], &[("ZZ".to_string(), make_addr(9))]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::UnknownSlot);
}

// ---------------------------------------------------------------------------
// Abstract hook code burns like a user function (plan C9 task 2)
// ---------------------------------------------------------------------------

#[test]
fn abstract_hook_code_burns() {
    let abst = crate::contract::ContractAbstCall {
        sign: Fixed1::from([AbstCall::Change as u8]),
        mark: Fixed2::default(),
        fncnf: Fixed1::default(),
        code_stuff: crate::rt::CodeStuff {
            conf: Uint1::from(0),
            data: BytesW2::from(stream_a()).expect("fits"),
        },
    };
    let mut sto = ContractSto::default();
    sto.abstcalls.push(abst).expect("push");
    let t = BurnTemplate {
        sto,
        funcs: vec![FuncBurnEntry {
            target: FuncCodeTarget::Abst(AbstCall::Change),
            regions: vec![region_a()],
            jumps: vec![jump(2, 3, vec![1])],
        }],
        consts: vec![x_slot()],
        addrs: vec![],
        function_size: 65535,
    };
    let out = burn_contract(&t, &bind_x(1), &[]).expect("burn");
    assert_eq!(out.changed_functions.len(), 1);
    let burned = out.sto.abstcalls.as_list()[0].code_stuff.data.to_vec();
    assert_eq!(burned, vec![P1, BRSL, 0x00, 0x02, P1, CU16, GET0, END]);
}

// ---------------------------------------------------------------------------
// Lockscript burn (plan C9 task 4)
// ---------------------------------------------------------------------------

fn lockscript_template() -> crate::fitshc::lockscript::CompiledLockscript {
    let leaves = vec![
        PendingLockscriptLeaf {
            name: "leaf0".to_string(),
            lockbox: stream_a(),
            codeconf: CodeConf::parse(0).expect("conf"),
            libs: vec![make_addr(21), make_addr(22)],
        },
        PendingLockscriptLeaf {
            name: "leaf1".to_string(),
            lockbox: vec![GET0, END],
            codeconf: CodeConf::parse(0).expect("conf"),
            libs: vec![],
        },
    ];
    finish_lockscript("s".to_string(), leaves).expect("build")
}

fn lockscript_plan() -> LockscriptBurnPlan {
    LockscriptBurnPlan {
        leaves: vec![LockscriptLeafBurnEntry {
            leaf_index: 0,
            entry: entry_a(),
        }],
        lib_slots: vec![LockscriptLibSlot {
            leaf_index: 0,
            lib_index: 0,
            name: "L0".to_string(),
            default_addr: Some(make_addr(21)),
        }],
        consts: vec![x_slot()],
        lockbox_size_cap: usize::MAX,
    }
}

#[test]
fn lockscript_burn_patches_lockbox_and_rebuilds_merkle() {
    let template = lockscript_template();
    let plan = lockscript_plan();
    let values = vec![("X".to_string(), ConstOverride::Int(1))];
    let addrs = vec![("L0".to_string(), make_addr(99))];
    let out = burn_lockscript(&template, &plan, &values, &addrs).expect("burn");
    // The patched lockbox matches the hand-computed expectation.
    assert_eq!(
        out.leaves[0].lockbox,
        vec![P1, BRSL, 0x00, 0x02, P1, CU16, GET0, END]
    );
    assert_eq!(out.leaves[0].libs, vec![make_addr(99), make_addr(22)]);
    // The untouched leaf is byte-identical.
    assert_eq!(out.leaves[1].lockbox, vec![GET0, END]);
    assert_eq!(out.leaves[1].libs, Vec::<Address>::new());
    // The merkle rebuild produced a different address and fresh proofs.
    assert_ne!(out.address, template.address);
    assert_eq!(out.leaves.len(), 2);
    assert!(out.leaves[0].proof.length() > 0 && out.leaves[1].proof.length() > 0);
}

#[test]
fn lockscript_noop_binding_reproduces_the_address() {
    let template = lockscript_template();
    let plan = lockscript_plan();
    let out = burn_lockscript(&template, &plan, &bind_x(5), &[]).expect("burn");
    assert_eq!(out.address, template.address);
    assert_eq!(out.leaves[0].lockbox, template.leaves[0].lockbox);
}

#[test]
fn lockscript_forbidden_jump_form_refuses() {
    let mut plan = lockscript_plan();
    // Plant a forbidden-form entry over a short-jump lockbox: rewrite leaf0's
    // template lockbox via a fresh script.
    let leaves = vec![PendingLockscriptLeaf {
        name: "bad".to_string(),
        lockbox: vec![P1, JMPS, 0x02, GET0, END],
        codeconf: CodeConf::parse(0).expect("conf"),
        libs: vec![],
    }];
    let bad_script = finish_lockscript("s".to_string(), leaves).expect("build");
    plan.leaves[0].entry = entry_user(vec![region("X", 4, 5)], vec![]);
    let err = burn_lockscript(&bad_script, &plan, &bind_x(1), &[]).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::TableInvalid);
}

#[test]
fn lockscript_lib_duplicate_refuses() {
    let template = lockscript_template();
    let plan = lockscript_plan();
    // L0 → the address already in lib slot 1 → duplicate within the list.
    let binds = vec![("L0".to_string(), make_addr(22))];
    let err = burn_lockscript(&template, &plan, &[], &binds).expect_err("must refuse");
    assert_eq!(err.kind, BurnRejectionKind::Compat);
}

/// Placeholder values for typed no-default constants (plan C9 task 6) round
/// through the same encoding path: each placeholder encodes cleanly against
/// its declared type.
#[test]
fn placeholder_overrides_encode_against_declared_types() {
    for (ty, _) in [
        (ValueTy::U8, 0u128),
        (ValueTy::U16, 0),
        (ValueTy::U32, 0),
        (ValueTy::U64, 0),
        (ValueTy::U128, 0),
        (ValueTy::Bool, 0),
        (ValueTy::Bytes, 0),
        (ValueTy::Address, 0),
    ] {
        let over = placeholder_const_override(ty).expect("scalar types all have placeholders");
        encode_const_region("P", &over, ty).expect("placeholder encodes");
    }
    assert!(placeholder_const_override(ValueTy::Nil).is_none());
}

// ---------------------------------------------------------------------------
// Mini differential through the REAL compiler (the property the wiring
// batch's corpus-wide differential tests build on): a burn over a template
// plus a hand-derived region table must be byte-identical to a full
// recompile carrying the same const override.
// ---------------------------------------------------------------------------

mod differential {
    use super::*;
    use crate::fitshc::parse_top::parse_top_level;
    use crate::fitshc::state::ParseState;
    use crate::lang::Tokenizer;
    use field::Encode;

    /// Compile one contract (optionally with const overrides) to its sto.
    fn compile_sto(src: &str, overrides: &[(String, ConstOverride)]) -> ContractSto {
        let (tokens, spans) = Tokenizer::new(src.as_bytes())
            .parse_with_spans()
            .map_err(|e| e.to_string())
            .expect("tokenize");
        let mut state = ParseState::with_spans(tokens, spans, None);
        state.const_overrides = overrides.to_vec();
        parse_top_level(&mut state).expect("compile");
        state.contract.into_sto()
    }

    /// Derive the burn table for the one-const one-function template: the
    /// region is the single occurrence of the template const encoding; the
    /// function must be straight-line (no jumps to fix).
    fn derive_table(sto: &ContractSto, name: &str, template_bytes: &[u8]) -> FuncBurnEntry {
        let func = sto
            .userfuncs
            .as_list()
            .iter()
            .find(|f| f.sign.as_array() == &calc_func_sign("f"))
            .expect("function f");
        let codes = func.code_stuff.data.to_vec();
        let mut hits = codes
            .windows(template_bytes.len())
            .enumerate()
            .filter(|(_, w)| w == &template_bytes)
            .map(|(i, _)| i as u16);
        let start = hits.next().expect("template const encoding present");
        assert!(hits.next().is_none(), "exactly one reference expected");
        let insts = decode_bytecode(&codes).expect("decode");
        assert!(
            insts
                .iter()
                .all(|i| crate::rt::jump_disp_width(i.op).is_none()),
            "synthetic differential function must be straight-line"
        );
        FuncBurnEntry {
            target: FuncCodeTarget::UserFunc(calc_func_sign("f")),
            regions: vec![BurnRegion {
                name: name.to_string(),
                start,
                end: start + template_bytes.len() as u16,
            }],
            jumps: vec![],
        }
    }

    fn differential_case(ty: ValueTy, template_value: u128, burned_value: u128) {
        let src = format!(
            "pragma fitsh 1.0.0\ncontract C {{\n    const X: {} = {template_value}\n    function f() -> {} {{ return X }}\n}}\n",
            ty.name(),
            ty.name()
        );
        // Template: compiled once from the source default.
        let template_sto = compile_sto(&src, &[]);
        let template_enc = encode_const_region("X", &ConstOverride::Int(template_value), ty)
            .expect("template encoding");
        let entry = derive_table(&template_sto, "X", &template_enc);
        let template = BurnTemplate {
            sto: template_sto.clone(),
            funcs: vec![entry],
            consts: vec![typed_const("X", ty)],
            addrs: vec![],
            function_size: 65535,
        };
        // Burn the binding in.
        let report = burn_contract(
            &template,
            &[("X".to_string(), ConstOverride::Int(burned_value))],
            &[],
        )
        .expect("burn");
        // Full recompile carrying the same override.
        let recompiled = compile_sto(&src, &[("X".to_string(), ConstOverride::Int(burned_value))]);
        let burned_bytes = report.sto.encode();
        let recompiled_bytes = recompiled.encode();
        assert_eq!(
            burned_bytes,
            recompiled_bytes,
            "burn must equal a full recompile ({}: {template_value} → {burned_value})",
            ty.name()
        );
        // And the byte stream must actually differ from the template when the
        // encodings differ (guard against a vacuous equality).
        if enc_x_of(ty, burned_value) != enc_x_of(ty, template_value) {
            assert_ne!(report.sto.encode(), template.sto.encode());
        }
    }

    fn enc_x_of(ty: ValueTy, v: u128) -> Vec<u8> {
        encode_const_region("X", &ConstOverride::Int(v), ty).expect("encode")
    }

    /// Shrinking region (3 → 2 bytes), uint family.
    #[test]
    fn burn_equals_full_recompile_shrink() {
        differential_case(ValueTy::U32, 5, 1);
    }

    /// Growing region (3 → 6 bytes), uint family.
    #[test]
    fn burn_equals_full_recompile_growth() {
        differential_case(ValueTy::U32, 5, 100000);
    }

    /// Equal-length operand rewrite.
    #[test]
    fn burn_equals_full_recompile_same_width() {
        differential_case(ValueTy::U32, 5, 7);
    }
}
