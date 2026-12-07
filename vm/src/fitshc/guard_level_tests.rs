//! CHANGES C4/C5 guard-level matrix (plan §2.4 registration table; levels
//! are policy, compiler default L2). One contrast row per (guard bit ×
//! level) cell, in two faces:
//!
//! - **byte face**: same source at different levels compiles to different
//!   artifacts; the per-cell instruction mix pins exactly which guard
//!   bytes appear/vanish (B1 `CU8` stays at EVERY level — layout
//!   machinery; B2 arms at L2+ only; A family is retype/skeleton/full;
//!   boundary bits arm L2 external / L3 whole framed table).
//! - **runtime face**: the compiled external entry runs through a real VM
//!   entry (`main_call` sandbox — identical trap texts) with raw pushed
//!   wire args; good sources pass, hostile sources fail as `Error::fault`
//!   receipts exactly at the levels the registration table arms.
//!
//! The corpus-level (.test.fitsh) L0–L3 matrix belongs to the C7 sweep
//! batch (fullnodetest); this file is the unit-test-layer deployment.

#![cfg(test)]

use std::sync::Arc;

use crate::lang::syntax::GuardLevel;
use crate::machine::test_ctx::TestCtx;
use crate::rt::{Bytecode, CodeType, decode_bytecode};
use crate::value::Value;

fn contract_at_level(src: &str, level: GuardLevel) -> crate::contract::Contract {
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
    .unwrap_or_else(|e| panic!("expected compile ok at {level:?}: {e}"));
    let (contract, ..) = fc.release;
    contract
}

fn function_code_at(src: &str, name: &str, level: GuardLevel) -> Vec<u8> {
    let mut contract = contract_at_level(src, level);
    let sto = contract.into_sto();
    let func = sto
        .userfuncs
        .iter()
        .find(|f| f.sign.0 == crate::rt::calc_func_sign(name))
        .unwrap_or_else(|| panic!("compiled function {name} at {level:?}"));
    func.code_stuff.data.to_vec()
}

/// Same-source byte matrix: returns the four levels' compiled bytes.
fn four_levels(src: &str, name: &str) -> [Vec<u8>; 4] {
    [
        function_code_at(src, name, GuardLevel::L0),
        function_code_at(src, name, GuardLevel::L1),
        function_code_at(src, name, GuardLevel::L2),
        function_code_at(src, name, GuardLevel::L3),
    ]
}

fn ops_of(codes: &[u8]) -> Vec<(Bytecode, Vec<u8>)> {
    decode_bytecode(codes)
        .expect("decodable")
        .into_iter()
        .map(|inst| (inst.op, inst.imm))
        .collect()
}

fn op_count(codes: &[u8], op: Bytecode) -> usize {
    ops_of(codes).iter().filter(|(o, _)| *o == op).count()
}

fn has_op(codes: &[u8], op: Bytecode) -> bool {
    op_count(codes, op) > 0
}

/// Push a wire `bytes` argument (PBUF: u8 length prefix + payload; PBUFL
/// with a u16 BE length beyond 255).
fn push_bytes_arg(data: &[u8]) -> Vec<u8> {
    assert!(
        data.len() <= u16::MAX as usize,
        "test blobs stay PBUFL-sized"
    );
    let mut out = if data.len() > u8::MAX as usize {
        vec![Bytecode::PBUFL as u8]
    } else {
        vec![Bytecode::PBUF as u8, data.len() as u8]
    };
    if data.len() > u8::MAX as usize {
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(data);
    out
}

/// Push a wire `list` argument: items already encoded, then `PU8 n;
/// PACKLIST`.
fn push_list_arg(mut items: Vec<u8>, n: usize) -> Vec<u8> {
    let mut out = items.split_off(0);
    out.push(Bytecode::PU8 as u8);
    out.push(n as u8);
    out.push(Bytecode::PACKLIST as u8);
    out
}

/// Push a wire `map` argument: k/v pairs already encoded, then `PU8 n;
/// PACKMAP` — the count is TOTAL ITEMS (keys + values, `pack_map` asserts
/// n % 2 == 0), so `pairs_total` = 2 × pair count.
fn push_map_arg(mut pairs: Vec<u8>, pairs_total: usize) -> Vec<u8> {
    assert!(pairs_total % 2 == 0, "pack_map counts k+v items");
    let mut out = pairs.split_off(0);
    out.push(Bytecode::PU8 as u8);
    out.push(pairs_total as u8);
    out.push(Bytecode::PACKMAP as u8);
    out
}

/// Run one compiled external entry through the real VM entry with the raw
/// pushed wire args (the caller face: the VM puts the cast params on the
/// operand stack). Ok = passing receipt; Err = failed receipt (fault).
fn run_entry_at(
    src: &str,
    name: &str,
    level: GuardLevel,
    arg_push: &[u8],
) -> Result<Value, sys::Error> {
    let mut codes = arg_push.to_vec();
    codes.extend_from_slice(&function_code_at(src, name, level));
    let mut ctx = TestCtx::new();
    ctx.install_native_vm();
    crate::main_call(&mut ctx, CodeType::Bytecode, Arc::from(codes)).map(|(_, v)| v)
}

fn assert_receipt_ok(src: &str, name: &str, level: GuardLevel, arg: &[u8]) {
    let r = run_entry_at(src, name, level, arg);
    assert!(
        r.is_ok(),
        "expected passing receipt at {level:?}, got {:?}",
        r.err()
    );
}

fn assert_receipt_fails(src: &str, name: &str, level: GuardLevel, arg: &[u8]) {
    let r = run_entry_at(src, name, level, arg);
    assert!(
        r.is_err(),
        "expected failing receipt at {level:?}, got Ok({:?})",
        r.ok()
    );
}

// ---------------------------------------------------------------------------
// Shared sources
// ---------------------------------------------------------------------------

/// Fixed 16-byte Point (x: u64, y: u64) — the C① entry-decode workhorse.
const POINT_EXTERNAL: &str = r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    function external run(p: Point) -> u64 { return p.x }
}
"#;

/// The same signature on a PLAIN (instance-internal) function.
const POINT_PLAIN: &str = r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    function helper(p: Point) -> u64 { return p.x }
}
"#;

/// Bool-bearing fixed struct for C5-4 (on: bool, tag: u8 — 2 bytes).
const FLAG_AS_DECODE: &str = r#"
pragma fitsh 1.0.0
contract T {
    struct Flag { on: bool, tag: u8 }
    function external run(b: bytes) -> u64 {
        var f = b as Flag
        return f.tag
    }
}
"#;

/// Varlen construction — B2 assembly assert. Two `bytes` fields so each
/// stays under its own len8 cap while the TOTAL crosses 255 (the per-field
/// `CU8` cap would otherwise fail the oversized row at every level — B1
/// layout machinery, not the B2 assert under test).
const TOKEN_B2: &str = r#"
pragma fitsh 1.0.0
contract T {
    struct Token { id: u64, name: bytes, meta: bytes }
    function external run(name: bytes, meta: bytes) -> bytes {
        var t = Token { id: 1u64, name: name, meta: meta }
        return t
    }
}
"#;

/// External struct exit — C② (unconditional at L2+ armed boundaries).
const POINT_EXIT: &str = r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    function external run(b: bytes) -> Point { return b }
}
"#;

/// External container parameter — C③ entry walk.
const LIST_ENTRY: &str = r#"
pragma fitsh 1.0.0
contract T {
    function external run(l: list<u64>) -> u64 { return l[0] }
}
"#;

/// External map parameter — C④ entry walk (keys + values, D5-a).
const MAP_ENTRY: &str = r#"
pragma fitsh 1.0.0
contract T {
    function external run(m: map<u64, bytes>) -> u64 { return 0 }
}
"#;

/// External container return — C④ exit walk (D4-a).
const LIST_EXIT: &str = r#"
pragma fitsh 1.0.0
contract T {
    function external run(raw: list) -> list<u64> { return raw }
}
"#;

/// L3 instance-internal boundary via a self-call (C⑦): the external entry
/// passes raw bytes into an internal struct-parameter function.
const SELF_CALL_INTERNAL: &str = r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    function helper(p: Point) -> u64 { return p.x }
    function external run(b: bytes) -> u64 { return self.helper(b as Point) }
}
"#;

// ---------------------------------------------------------------------------
// C① external entry decode (and the framed-entry arming law)
// ---------------------------------------------------------------------------

#[test]
fn c1_entry_decode_arms_l2_external_and_l3_only() {
    let [l0, l1, l2, l3] = four_levels(POINT_EXTERNAL, "run");
    // Entry guards: none at L0/L1 (no boundary armed); full decode at L2
    // (external) and L3 (whole framed table). The guard shape: GET slot,
    // DUP, SIZE, PU8 16, EQ, AST — count the ASTs.
    assert!(!has_op(&l0, Bytecode::AST), "L0 arms nothing");
    assert!(!has_op(&l1, Bytecode::AST), "L1 arms no boundary");
    assert!(has_op(&l2, Bytecode::AST), "L2 arms external entry");
    assert!(has_op(&l3, Bytecode::AST), "L3 arms the framed table");
    assert_eq!(l2, l3, "L3 external entry = L2 shape (same guard)");
    assert_ne!(l0, l2, "same source, different level = different artifact");

    // Plain (instance-internal) function: unguarded at L2 (state isolation,
    // ruling II-2), guarded only by the L3 insurance tier.
    let [p0, p1, p2, p3] = four_levels(POINT_PLAIN, "helper");
    assert!(!has_op(&p0, Bytecode::AST));
    assert!(!has_op(&p1, Bytecode::AST));
    assert!(!has_op(&p2, Bytecode::AST), "L2 plain = zero entry guard");
    assert!(has_op(&p3, Bytecode::AST), "L3 arms instance-internal too");
}

#[test]
fn c1_entry_runtime_good_passes_bad_fails_per_level() {
    let good = push_bytes_arg(&[0x00; 16]);
    let bad_17b = push_bytes_arg(&{
        let mut v = vec![0u8; 17];
        v[15] = 0x2a; // trailing extra byte: strict SIZE == 16 fails
        v
    });
    // Good blob passes everywhere.
    for level in [
        GuardLevel::L0,
        GuardLevel::L1,
        GuardLevel::L2,
        GuardLevel::L3,
    ] {
        assert_receipt_ok(POINT_EXTERNAL, "run", level, &good);
    }
    // 17-byte blob: the L2 external entry decode fails loudly; L0/L1 have
    // no entry guard and read the first 16 bytes fine.
    assert_receipt_fails(POINT_EXTERNAL, "run", GuardLevel::L2, &bad_17b);
    assert_receipt_fails(POINT_EXTERNAL, "run", GuardLevel::L3, &bad_17b);
    assert_receipt_ok(POINT_EXTERNAL, "run", GuardLevel::L0, &bad_17b);
    assert_receipt_ok(POINT_EXTERNAL, "run", GuardLevel::L1, &bad_17b);
}

// ---------------------------------------------------------------------------
// A family: `as Struct` decode strength ladder
// ---------------------------------------------------------------------------

#[test]
fn a_family_ladder_retype_skeleton_full() {
    let [l0, l1, l2, l3] = four_levels(FLAG_AS_DECODE, "run");
    // L0: zero guard instructions — no AST at all in the decode (the field
    // read below has none either for `tag`).
    assert!(!has_op(&l0, Bytecode::AST), "L0 = 0-instruction retype");
    // L1: structural skeleton — the source-TIS prefix (b: bytes is
    // bytes-known so no TIS) + SIZE == 2 + AST; NO address CTO (none in
    // Flag) and NO bool normalization (no BYTE/LE norm pair).
    assert!(has_op(&l1, Bytecode::AST), "L1 skeleton frame checks");
    assert_eq!(op_count(&l1, Bytecode::LE), 0, "L1 has no bool norm (LE)");
    // L2/L3: full strength — adds the bool normalization tail
    // (DUP; CUT; P0; BYTE; P1; LE; AST) per bool leaf.
    assert!(has_op(&l2, Bytecode::BYTE), "L2 normalizes bool leaves");
    assert!(has_op(&l3, Bytecode::BYTE), "L3 = L2 strength");
    assert_eq!(l2, l3, "as-bit strength constant within L2+ (ruling III-5)");
    assert_ne!(l1, l2, "skeleton != full");
}

#[test]
fn a_family_runtime_bool_normalization_only_l2_plus() {
    // Good canonical blob [on=1, tag=2].
    let good = push_bytes_arg(&[0x01, 0x02]);
    for level in [
        GuardLevel::L0,
        GuardLevel::L1,
        GuardLevel::L2,
        GuardLevel::L3,
    ] {
        assert_receipt_ok(FLAG_AS_DECODE, "run", level, &good);
    }
    // Non-canonical bool byte 0x05: fails loudly at L2+ (C5-4/D1-a);
    // L1 reads it as non-zero-is-true; L0 never checks.
    let bad_bool = push_bytes_arg(&[0x05, 0x02]);
    assert_receipt_fails(FLAG_AS_DECODE, "run", GuardLevel::L2, &bad_bool);
    assert_receipt_fails(FLAG_AS_DECODE, "run", GuardLevel::L3, &bad_bool);
    assert_receipt_ok(FLAG_AS_DECODE, "run", GuardLevel::L0, &bad_bool);
    assert_receipt_ok(FLAG_AS_DECODE, "run", GuardLevel::L1, &bad_bool);
}

// ---------------------------------------------------------------------------
// B1/B2: assembly protocol — CU8 always, SIZE<=255 at L2+ only
// ---------------------------------------------------------------------------

#[test]
fn b1_cu8_frame_is_level_invariant_b2_arms_l2_plus() {
    let [l0, l1, l2, l3] = four_levels(TOKEN_B2, "run");
    // B1: the len8 `CU8` frame guard stays at EVERY level (layout
    // machinery, never level-gated).
    for (name, codes) in [("L0", &l0), ("L1", &l1), ("L2", &l2), ("L3", &l3)] {
        assert!(has_op(codes, Bytecode::CU8), "{name} keeps the CU8 frame");
    }
    // B2: the `SIZE <= 255` assembly assert — L2+ only (three-round
    // registration table; ruling recorded 2026-12-04 supersedes the
    // one-round D3-a "always" wording). Shape: DUP; SIZE; PU8 255; LE; AST.
    let b2_tail = |codes: &[u8]| {
        ops_of(codes).windows(5).any(|w| {
            w[0].0 == Bytecode::DUP
                && w[1].0 == Bytecode::SIZE
                && w[2].0 == Bytecode::PU8
                && w[2].1 == [255]
                && w[3].0 == Bytecode::LE
                && w[4].0 == Bytecode::AST
        })
    };
    assert!(!b2_tail(&l0), "L0 skips B2");
    assert!(!b2_tail(&l1), "L1 skips B2");
    assert!(b2_tail(&l2), "L2 inserts B2");
    assert!(b2_tail(&l3), "L3 inserts B2");
}

#[test]
fn b2_runtime_oversized_construction_fails_l2_only() {
    // Totals: 8 + (1+150) + (1+150) = 310 > 255 — each field stays under
    // its own len8 cap, so ONLY the B2 assert fails it, at L2/L3; L0/L1
    // keep it constructible (fails later at the first decode).
    // A 2-param entry receives an argv CONTAINER (the prelude UNPACKs it),
    // so the wire push packs both params into one list.
    let argv = |name: Vec<u8>, meta: Vec<u8>| {
        let mut args = push_bytes_arg(&name);
        args.extend_from_slice(&push_bytes_arg(&meta));
        args.push(Bytecode::PU8 as u8);
        args.push(2);
        args.push(Bytecode::PACKLIST as u8);
        args
    };
    let big_args = argv(vec![b'n'; 150], vec![b'm'; 150]);
    assert_receipt_fails(TOKEN_B2, "run", GuardLevel::L2, &big_args);
    assert_receipt_fails(TOKEN_B2, "run", GuardLevel::L3, &big_args);
    assert_receipt_ok(TOKEN_B2, "run", GuardLevel::L0, &big_args);
    assert_receipt_ok(TOKEN_B2, "run", GuardLevel::L1, &big_args);
    // 255-total stays green everywhere: 8 + (1+120) + (1+125) = 255.
    let fit_args = argv(vec![b'n'; 120], vec![b'm'; 125]);
    for level in [
        GuardLevel::L0,
        GuardLevel::L1,
        GuardLevel::L2,
        GuardLevel::L3,
    ] {
        assert_receipt_ok(TOKEN_B2, "run", level, &fit_args);
    }
}

// ---------------------------------------------------------------------------
// C② external exit decode (unconditional on armed boundaries)
// ---------------------------------------------------------------------------

#[test]
fn c2_exit_decode_unconditional_l2_armed_raw_l1() {
    let [l0, l1, l2, l3] = four_levels(POINT_EXIT, "run");
    // Armed exit: the decode guard runs even for the byte-typed source
    // (C5-5: "provable source = zero instructions" does not apply at the
    // boundary).
    assert!(has_op(&l2, Bytecode::AST), "L2 external exit guards");
    assert!(has_op(&l3, Bytecode::AST));
    assert!(!has_op(&l0, Bytecode::AST), "L0 no exit guard");
    assert!(!has_op(&l1, Bytecode::AST), "L1 no exit guard");

    // Good blob returns everywhere.
    let good = push_bytes_arg(&[0x00; 16]);
    for level in [
        GuardLevel::L0,
        GuardLevel::L1,
        GuardLevel::L2,
        GuardLevel::L3,
    ] {
        assert_receipt_ok(POINT_EXIT, "run", level, &good);
    }
    // 17-byte blob: fails at the L2 exit decode; L0/L1 return it raw.
    let bad = push_bytes_arg(&vec![0u8, 16]);
    assert_receipt_fails(POINT_EXIT, "run", GuardLevel::L2, &bad);
    assert_receipt_fails(POINT_EXIT, "run", GuardLevel::L3, &bad);
    assert_receipt_ok(POINT_EXIT, "run", GuardLevel::L0, &bad);
    assert_receipt_ok(POINT_EXIT, "run", GuardLevel::L1, &bad);
}

// ---------------------------------------------------------------------------
// C③/C④ container element walks (entry + exit, map keys + values)
// ---------------------------------------------------------------------------

#[test]
fn c34_entry_walk_arms_l2_plus_bare_list_stays_zero() {
    let annotated = four_levels(LIST_ENTRY, "run");
    // L2/L3: TLIST shape assert + the IRWHILE-lowered index loop (IRWHILE
    // never serializes — its runtime face is the BRSLN loop branch).
    assert!(has_op(&annotated[2], Bytecode::TLIST));
    assert!(has_op(&annotated[2], Bytecode::BRSLN), "O(N) loop emitted");
    assert!(has_op(&annotated[3], Bytecode::BRSLN));
    // L0/L1: annotation carries zero bytes — parity with the bare form.
    let bare = r#"
pragma fitsh 1.0.0
contract T {
    function external run(l: list) -> u64 { return l[0] }
}
"#;
    assert_eq!(
        annotated[0],
        function_code_at(bare, "run", GuardLevel::L0),
        "L0 annotated == bare (zero-byte law)"
    );
    assert_eq!(
        annotated[1],
        function_code_at(bare, "run", GuardLevel::L1),
        "L1 annotated == bare (zero-byte law)"
    );
    assert_ne!(
        annotated[2],
        function_code_at(bare, "run", GuardLevel::L2),
        "L2 annotated carries the walk (annotation erasure tracks the guard)"
    );
}

#[test]
fn c3_entry_walk_runtime_bad_element_fails_l2_only() {
    // Wire list carrying U8 elements where list<u64> was declared.
    let bad = push_list_arg(vec![Bytecode::P1 as u8, Bytecode::P1 as u8], 2);
    assert_receipt_fails(LIST_ENTRY, "run", GuardLevel::L2, &bad);
    assert_receipt_fails(LIST_ENTRY, "run", GuardLevel::L3, &bad);
    // L0/L1: no walk — l[0] reads the raw element.
    assert_receipt_ok(LIST_ENTRY, "run", GuardLevel::L0, &bad);
    assert_receipt_ok(LIST_ENTRY, "run", GuardLevel::L1, &bad);
    // Good list passes everywhere.
    let good_elem = vec![Bytecode::PU8 as u8, 7, Bytecode::CU64 as u8];
    let good = push_list_arg(good_elem, 1);
    for level in [
        GuardLevel::L0,
        GuardLevel::L1,
        GuardLevel::L2,
        GuardLevel::L3,
    ] {
        assert_receipt_ok(LIST_ENTRY, "run", level, &good);
    }
}

#[test]
fn c4_map_walk_checks_keys_and_values_both_d5a() {
    // Key walk (canonical key-bytes shape): a 16-byte key blob in
    // `map<u64, _>` packs fine (Bytes keys extract verbatim) but exceeds
    // the declared u64 width bound — the shape walk fails it at L2+. NOTE
    // the registered D5-a reachability limit: a width-mangled uint key
    // INSIDE the bound (U8(5) vs U64(5) — same minimal-BE bytes) is
    // unobservable through the KEYS projection.
    let wide_key = push_map_arg(
        {
            let mut kv = push_bytes_arg(&vec![0xa5u8; 16]);
            kv.extend_from_slice(&[Bytecode::PNBUF as u8]);
            kv
        },
        2,
    );
    assert_receipt_fails(MAP_ENTRY, "run", GuardLevel::L2, &wide_key);
    assert_receipt_ok(MAP_ENTRY, "run", GuardLevel::L1, &wide_key);

    // Value walk: a U8 value where bytes was declared fails at L2+.
    let bad_value = push_map_arg(
        vec![
            Bytecode::PU8 as u8,
            5,
            Bytecode::CU64 as u8, // key: u64 5
            Bytecode::P1 as u8,   // value: U8 — bytes declared
        ],
        2,
    );
    assert_receipt_fails(MAP_ENTRY, "run", GuardLevel::L2, &bad_value);
    assert_receipt_fails(MAP_ENTRY, "run", GuardLevel::L3, &bad_value);
    assert_receipt_ok(MAP_ENTRY, "run", GuardLevel::L1, &bad_value);

    // Good k/v pair passes everywhere.
    let good = push_map_arg(
        vec![
            Bytecode::PU8 as u8,
            5,
            Bytecode::CU64 as u8,
            Bytecode::PBUF as u8,
            2,
            b'o',
            b'k',
        ],
        2,
    );
    for level in [
        GuardLevel::L0,
        GuardLevel::L1,
        GuardLevel::L2,
        GuardLevel::L3,
    ] {
        assert_receipt_ok(MAP_ENTRY, "run", level, &good);
    }
}

#[test]
fn c4_exit_walk_runtime_bad_return_fails_l2_only() {
    // `-> list<u64>` returning a raw wire list: the exit walk checks every
    // element before RET (D4-a: exit side armed too).
    let bad = push_list_arg(vec![Bytecode::P1 as u8, Bytecode::P1 as u8], 2);
    assert_receipt_fails(LIST_EXIT, "run", GuardLevel::L2, &bad);
    assert_receipt_fails(LIST_EXIT, "run", GuardLevel::L3, &bad);
    assert_receipt_ok(LIST_EXIT, "run", GuardLevel::L0, &bad);
    assert_receipt_ok(LIST_EXIT, "run", GuardLevel::L1, &bad);
    let good = push_list_arg(vec![Bytecode::PU8 as u8, 7, Bytecode::CU64 as u8], 1);
    for level in [
        GuardLevel::L0,
        GuardLevel::L1,
        GuardLevel::L2,
        GuardLevel::L3,
    ] {
        assert_receipt_ok(LIST_EXIT, "run", level, &good);
    }
}

// ---------------------------------------------------------------------------
// C⑦ L3 instance-internal boundary (self-call insurance tier)
// ---------------------------------------------------------------------------

#[test]
fn c7_l3_instance_internal_boundary_byte_pin() {
    // C⑦ byte face: the instance-internal `helper(p: Point)` entry guard
    // arms at L3 ONLY (same shape as the external L2 guard). The runtime
    // receipt face of the internal boundary needs a deployed contract
    // (CALLSELF does not resolve in the sandbox entry) — the corpus-level
    // L3 rows belong to the C7 sweep batch.
    let [_, _, l2, l3] = four_levels(SELF_CALL_INTERNAL, "helper");
    assert!(
        !has_op(&l2, Bytecode::AST),
        "L2 internal boundary unguarded"
    );
    assert!(has_op(&l3, Bytecode::AST), "L3 arms the internal boundary");
    assert_ne!(l2, l3);
    // The external `run` at L2 carries the A-family decode on its own
    // `b as Point` (runtime-hostile bytes fail there even before the
    // internal call).
    let run_l0 = function_code_at(SELF_CALL_INTERNAL, "run", GuardLevel::L0);
    let run_l2 = function_code_at(SELF_CALL_INTERNAL, "run", GuardLevel::L2);
    assert!(has_op(&run_l2, Bytecode::AST), "A-family full at L2");
    assert!(!has_op(&run_l0, Bytecode::AST), "A-family retype at L0");
}

// ---------------------------------------------------------------------------
// C⑦ L3 ref-param internal boundary (the T4d anti-false-positive leg, N18)
// ---------------------------------------------------------------------------

/// The same boundary with a `ref Point` parameter — the ref-entry decode
/// guard family (TLIST + LENGTH + field TIS).
const REFPARAM_PLAIN: &str = r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    function helper(q: ref Point) -> u64 { return q.x }
}
"#;

#[test]
fn c7_l3_refparam_entry_guard_tlist_family() {
    // The L3 ref-param entry guard arms the ref family (TLIST + LENGTH +
    // field TIS) into the helper body — and a LEGITIMATE Rc (the canonical
    // frozen ref shape) must pass it: the guard's shape dispatch must not
    // reject well-formed ref calls (the anti-false-positive law; the
    // runtime receipt face is the guard-matrix instance_refparam_l3
    // corpus cell).
    let [_, _, l2, l3] = four_levels(REFPARAM_PLAIN, "helper");
    assert!(
        !has_op(&l2, Bytecode::TLIST),
        "L2: internal ref boundary unguarded (no TLIST family)"
    );
    assert!(
        has_op(&l3, Bytecode::TLIST),
        "L3: the ref-entry guard arms (TLIST family present)"
    );
    assert_ne!(l2, l3);
}

// ---------------------------------------------------------------------------
// splice golden rule: spliced returns never carry an exit guard, at any level
// ---------------------------------------------------------------------------

#[test]
fn splice_returns_are_guard_free_at_every_level() {
    // The unit function `mk` compiles into the table too — its OWN exit
    // guard arms at L3 (framed); but the bare-name SPLICE call site inside
    // `run` must stay byte-identical across levels (the spliced body's
    // return never routes through the exit boundary).
    let run_levels: Vec<Vec<u8>> = [
        GuardLevel::L0,
        GuardLevel::L1,
        GuardLevel::L2,
        GuardLevel::L3,
    ]
    .iter()
    .map(|level| {
        function_code_at(
            r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    function mk() -> Point { return Point { x: 1u64, y: 2u64 } }
    function external run() -> bytes { return mk() }
}
"#,
            "run",
            *level,
        )
    })
    .collect();
    assert_eq!(run_levels[0], run_levels[1]);
    assert_eq!(run_levels[2], run_levels[3]);
    assert_eq!(
        run_levels[0], run_levels[2],
        "the splice call site is boundary-less at every level (splice golden rule)"
    );
    // And the table-compiled `mk` itself arms its exit at L3 only.
    let mk_l2 = function_code_at(
        r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    function mk() -> Point { return Point { x: 1u64, y: 2u64 } }
    function external run() -> bytes { return mk() }
}
"#,
        "mk",
        GuardLevel::L2,
    );
    let mk_l3 = function_code_at(
        r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    function mk() -> Point { return Point { x: 1u64, y: 2u64 } }
    function external run() -> bytes { return mk() }
}
"#,
        "mk",
        GuardLevel::L3,
    );
    assert!(
        !has_op(&mk_l2, Bytecode::AST),
        "L2: instance-internal mk has no exit guard"
    );
    assert!(
        has_op(&mk_l3, Bytecode::AST),
        "L3: the framed table exit arms (C⑦ insurance)"
    );
    // C5-5 unconditional face: at L3 even the provable construction source
    // crosses the guard (no same-name identity at the boundary).
    assert_ne!(mk_l2, mk_l3);
}

#[test]
fn tmp_debug_dump_map_ops() {
    let codes = function_code_at(MAP_ENTRY, "run", GuardLevel::L2);
    for (op, imm) in ops_of(&codes) {
        println!("{op:?} {imm:?}");
    }
}
