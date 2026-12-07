//! MIN absolute law contrast pins (CHANGES C12 / absolute design law MIN). Every
//! elimination position gets BOTH faces:
//!   provable source   → 0-instruction (byte-equal twin, byte-for-byte assert);
//!   unprovable source → full cast/guard bytes retained.
//! Scope: R1 same-type auto-cast sites (value/ref construction fields) and
//! R3 head==0 tautology GE (as-decode walk, framed entry guard). The
//! behavioral face of the decode-guard family at large lives in
//! `struct_value_tests::decode_guard_runtime_tests` and the golden struct
//! pair (all negative roots still fail post-C12 — zero guard relaxation).

use crate::fitshc::compile;
use crate::rt::Bytecode;

fn function_code(src: &str, name: &str) -> Vec<u8> {
    let (contract, ..) = compile(src).unwrap();
    let sto = contract.into_sto();
    let func = sto
        .userfuncs
        .iter()
        .find(|f| f.sign.0 == crate::rt::calc_func_sign(name))
        .unwrap_or_else(|| panic!("compiled function {name}"));
    func.code_stuff.data.to_vec()
}

fn count_window(code: &[u8], window: &[u8]) -> usize {
    code.windows(window.len())
        .filter(|w| **w == *window)
        .count()
}

// ---------------------------------------------------------------------------
// Behavioral face of the R3 walk (the head==0 removal must not relax any
// guard): the per-frame asserts (len8 readable / data fits / strict total
// consumption) still reject every malformed input and accept well-formed
// frames, at both the `as` decode and the framed entry boundary.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod r3_walk_runtime {
    use std::sync::Arc;

    use base::{Vm, VmEntry};
    use field::Address;
    use sys::Ret;

    use super::compile;
    use crate::machine::test_ctx::TestCtx;
    use crate::machine::{NativeVm, VmRequest};
    use crate::rt::{Bytecode, CodeType, calc_func_sign};
    use crate::state::VMState;
    use crate::value::{ContractAddress, Value};

    fn test_contract_addr() -> ContractAddress {
        let mut raw = [0u8; Address::SIZE];
        raw[0] = Address::VERSION_CONTRACT;
        raw[20] = 0x77;
        ContractAddress::must(raw)
    }

    fn call_contract(src: &str, func: &str, args: &[Vec<u8>]) -> Ret<Value> {
        let (contract, ..) = compile(src).expect("compile contract");
        let sto = contract.into_sto();
        let caddr = test_contract_addr();
        let mut ctx = TestCtx::new();
        ctx.env.tx.addrs = vec![caddr.to_addr()];
        {
            let mut st = VMState::wrap(&mut ctx.layer);
            st.contract_set(&caddr, &sto);
            st.contract_edition_set(&caddr, &sto.calc_edition());
        }
        let mut codes = Vec::new();
        match args.len() {
            0 => codes.push(Bytecode::PNIL as u8),
            1 => {
                let b = &args[0];
                if b.is_empty() {
                    codes.push(Bytecode::PNBUF as u8);
                } else {
                    codes.push(Bytecode::PBUF as u8);
                    codes.push(b.len() as u8);
                    codes.extend_from_slice(b);
                }
            }
            n => {
                for a in args {
                    codes.push(Bytecode::PBUF as u8);
                    codes.push(a.len() as u8);
                    codes.extend_from_slice(a);
                }
                codes.push(Bytecode::PU8 as u8);
                codes.push(n as u8);
                codes.push(Bytecode::PACKTUPLE as u8);
            }
        }
        codes.push(Bytecode::CALLEXT as u8);
        codes.push(0);
        codes.extend_from_slice(&calc_func_sign(func));
        codes.push(Bytecode::RET as u8);

        let mut vm = NativeVm::new(1, ctx.vm_params);
        vm.call(
            &mut ctx,
            VmEntry::Raw(Box::new(VmRequest::SandboxMain {
                code_type: CodeType::Bytecode,
                codes: Arc::from(codes),
            })),
        )
        .map(|(_, any)| *any.downcast::<Value>().expect("sandbox returns Value"))
    }

    const PURE_VARLEN: &str = r#"
pragma fitsh 1.0.0
contract NoteGuard {
    struct Note { text: bytes }
    function external decode(b: bytes) -> bytes {
        var n = b as Note
        return n.text
    }
    function external framed(n: Note) -> u64 {
        return size(n.text)
    }
}
"#;

    #[test]
    fn head_zero_walk_still_rejects_bad_frames_and_accepts_good_ones() {
        // Minimal well-formed frame `len8=0 ++ ""` = [0x00]: decodes and
        // passes the framed boundary; empty input (len8 unreadable) and
        // trailing residue fail through the REMAINING asserts.
        let good = vec![0x00u8];
        assert_eq!(
            call_contract(PURE_VARLEN, "decode", &[good.clone()]).unwrap(),
            Value::Bytes(Vec::new())
        );
        assert_eq!(
            call_contract(PURE_VARLEN, "framed", &[good]).unwrap(),
            Value::U64(0)
        );
        for bad in [vec![], vec![0x00, 0xff], vec![0x05, 0x61, 0x62]] {
            // The AST (assert-throw) family surfaces as ThrowAbort(151) at
            // the sandbox boundary; the receipt-failure itself is the pin.
            let e1 = call_contract(PURE_VARLEN, "decode", &[bad.clone()])
                .unwrap_err()
                .to_string();
            assert!(
                e1.contains("151") || e1.contains("assert"),
                "decode bad frame {bad:?} must fail on the remaining asserts: {e1}"
            );
            let e2 = call_contract(PURE_VARLEN, "framed", &[bad.clone()])
                .unwrap_err()
                .to_string();
            assert!(
                e2.contains("151") || e2.contains("assert"),
                "framed bad input {bad:?} must fail at the boundary: {e2}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// R1 site (a): value-form construction per-field cast.
// ---------------------------------------------------------------------------

#[test]
fn same_type_construction_fields_emit_zero_cast_bytes() {
    // Provable source (framed-entry param typing → L1 u64 ≡ field u64):
    // the auto per-field cast is a proven identity → ZERO CU64 bytes, and
    // the construction is byte-identical to the hand-assembled list.
    let struct_form = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Point { x: u64, y: u64 }
    function external f(x: u64, y: u64) -> bytes {
        return Point { x: x, y: y }
    }
}
"#,
        "f",
    );
    let hand_form = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f(x: u64, y: u64) -> bytes {
        return item_concat(list { x, y })
    }
}
"#,
        "f",
    );
    assert_eq!(
        struct_form, hand_form,
        "same-type construction must equal the cast-free hand twin byte for byte"
    );
    assert!(
        !struct_form.contains(&(Bytecode::CU64 as u8)),
        "0-instruction law: no CU64 anywhere in the same-type construction"
    );
}

#[test]
fn cross_width_construction_fields_keep_the_full_cast() {
    // Unprovable source (bare literals are u8-natural ≠ u64 field): the
    // auto cast is load-bearing (real width conversion) → full CU64 bytes,
    // byte-identical to the hand twin that casts explicitly.
    let struct_form = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Point { x: u64, y: u64 }
    function external f() -> bytes {
        return Point { x: 1, y: 2 }
    }
}
"#,
        "f",
    );
    let hand_form = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> bytes {
        return item_concat(list { 1 as u64, 2 as u64 })
    }
}
"#,
        "f",
    );
    assert_eq!(count_window(&struct_form, &[Bytecode::CU64 as u8]), 2);
    assert_eq!(
        struct_form, hand_form,
        "cross-width construction must equal the explicit-cast hand twin byte for byte"
    );
}

#[test]
fn cross_cluster_construction_fields_keep_their_conversion() {
    // Unprovable sources across the scalar family boundary: bytes→address
    // keeps the eager CTO(Address), address→bytes keeps CBYTES — neither is
    // a same-type identity, so R1 never fires.
    let cto_form = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Seal { who: address }
    function external f(b: bytes) -> bytes {
        return Seal { who: b }
    }
}
"#,
        "f",
    );
    let cto_twin = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f(b: bytes) -> bytes {
        return (b as address) as bytes
    }
}
"#,
        "f",
    );
    let cto_pair = [Bytecode::CTO as u8, crate::value::ValueTy::Address as u8];
    assert_eq!(
        count_window(&cto_form, &cto_pair),
        1,
        "bytes→address keeps CTO Address"
    );
    assert_eq!(cto_form, cto_twin);

    let cbytes_form = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Doc { data: bytes }
    function external f(a: address) -> bytes {
        var d = ref Doc { data: a }
        return d.data
    }
}
"#,
        "f",
    );
    let cbytes_twin = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f(a: address) -> bytes {
        var d = list { a as bytes }
        return d[0]
    }
}
"#,
        "f",
    );
    assert!(
        cbytes_form.contains(&(Bytecode::CBYTES as u8)),
        "address→bytes keeps CBYTES (ref-construction bytes field, not same-type)"
    );
    assert_eq!(cbytes_form, cbytes_twin);
}

// ---------------------------------------------------------------------------
// R1 site (b): reference-form construction per-field cast.
// ---------------------------------------------------------------------------

#[test]
fn ref_construction_same_type_fields_emit_zero_cast_bytes() {
    // Provable sources: u64 param ≡ u64 field, bytes param ≡ bytes field,
    // empty bytes literal ≡ bytes field (all strict-chain L1). The ref
    // construction emits zero cast instructions, byte-identical to the
    // cast-free hand twin.
    let struct_form = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Token { id: u64, name: bytes, meta: bytes }
    function external f(id: u64, name: bytes) -> bytes {
        var q = ref Token { id: id, name: name, meta: "" }
        return q.name
    }
}
"#,
        "f",
    );
    let hand_form = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f(id: u64, name: bytes) -> bytes {
        var q = list { id, name, "" }
        return q[1]
    }
}
"#,
        "f",
    );
    assert!(
        !struct_form.contains(&(Bytecode::CU64 as u8)),
        "same-type ref construction: zero CU64"
    );
    assert!(
        !struct_form.contains(&(Bytecode::CBYTES as u8)),
        "same-type ref construction: zero CBYTES"
    );
    assert_eq!(
        struct_form, hand_form,
        "ref construction must equal the cast-free hand twin byte for byte"
    );
}

#[test]
fn ref_construction_cross_width_field_keeps_the_cast() {
    // Unprovable source: the literal `2` (u8-natural) into the u64 field —
    // the cast is load-bearing and stays; the same-type `x` field loses
    // its (formerly duplicated) cast. Exactly ONE CU64 remains.
    let code = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Point { x: u64, y: u64 }
    function external f(x: u64) -> u64 {
        var p = ref Point { x: x, y: 2 }
        return p.y
    }
}
"#,
        "f",
    );
    assert_eq!(
        count_window(&code, &[Bytecode::CU64 as u8]),
        1,
        "exactly the cross-width cast survives in the ref construction"
    );
}

// ---------------------------------------------------------------------------
// three nevers: user-written `as` cast nodes always survive — build_cast_node_auto
// must NEVER be reachable from the user `as` lowering.
// ---------------------------------------------------------------------------

#[test]
fn user_written_same_type_casts_survive_verbatim() {
    let u8_code = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u8 {
        return 1 as u8
    }
}
"#,
        "f",
    );
    assert!(
        u8_code.contains(&(Bytecode::CU8 as u8)),
        "`1 as u8` keeps its CU8 (serialization identity + decompile round-trip)"
    );

    let u64_code = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f(x: u64) -> u64 {
        return x as u64
    }
}
"#,
        "f",
    );
    assert!(
        u64_code.contains(&(Bytecode::CU64 as u8)),
        "user `x as u64` on a u64-typed source keeps the cast node"
    );

    let bool_code = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> bool {
        return true as bool
    }
}
"#,
        "f",
    );
    let cto_bool = [Bytecode::CTO as u8, crate::value::ValueTy::Bool as u8];
    assert!(
        count_window(&bool_code, &cto_bool) >= 1,
        "user `true as bool` keeps the CTO node"
    );
}

// ---------------------------------------------------------------------------
// R3: head==0 tautology GE (SIZE >= 0) never emitted; head > 0 keeps it.
// Windows: head assert = [SIZE, push_num(head), GE] — with head == 0 that is
// [SIZE, P0, GE]; no other walk assert can produce that shape (since C1 the
// per-var asserts are LT-shaped — `cur < SIZE` and `flen < SIZE - cur` — the
// strict-total assert pairs with EQ, and the C1 total assert pairs with LE).
// ---------------------------------------------------------------------------

const HEAD_GE_WINDOW_ZERO: &[u8] = &[Bytecode::SIZE as u8, Bytecode::P0 as u8, Bytecode::GE as u8];

#[test]
fn r3_as_decode_head_zero_omits_the_tautology_ge() {
    // `Note` is pure-varlen (no fixed-width prefix fields → head == 0):
    // the head-presence assert is a compile-time proven tautology (SIZE is
    // unsigned) and must not be emitted. The two per-frame asserts
    // (len8 readable, data fits — LT-shaped since the C1 walk restructure)
    // and the strict-total EQ remain, plus the C1 total <=255 LE assert
    // (a semantic necessity, not a C12 object).
    let code = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Note { text: bytes }
    function external f(b: bytes) -> bytes {
        var n = b as Note
        return n.text
    }
}
"#,
        "f",
    );
    assert_eq!(
        count_window(&code, HEAD_GE_WINDOW_ZERO),
        0,
        "head==0: no SIZE >= 0 tautology assert"
    );
    assert_eq!(
        count_window(&code, &[Bytecode::GE as u8]),
        0,
        "head==0: no GE at all remains (per-frame asserts are LT-shaped since C1)"
    );
    assert_eq!(
        count_window(&code, &[Bytecode::LT as u8]),
        2,
        "exactly the two semantic per-frame asserts remain (C1 LT shape)"
    );
    assert_eq!(
        count_window(&code, &[Bytecode::LE as u8]),
        1,
        "the C1 total<=255 assert (semantically required, MIN criterion-2)"
    );
}

#[test]
fn r3_as_decode_head_positive_keeps_the_semantic_ge() {
    // `Token` has a fixed u64 prefix (head == 8): SIZE >= 8 is load-bearing
    // (rejects 7-byte prefixes) and must be byte-identical to pre-C12.
    let code = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Token { id: u64, name: bytes, meta: bytes }
    function external f(b: bytes) -> bytes {
        var t = b as Token
        return t.name
    }
}
"#,
        "f",
    );
    let head_ge = [
        Bytecode::SIZE as u8,
        Bytecode::PU8 as u8,
        8,
        Bytecode::GE as u8,
    ];
    assert_eq!(
        count_window(&code, &head_ge),
        1,
        "head==8: the semantic head assert stays (guard bytes unchanged)"
    );
    assert_eq!(
        count_window(&code, HEAD_GE_WINDOW_ZERO),
        0,
        "no tautology shape anywhere"
    );
}

#[test]
fn r3_entry_guard_head_zero_omits_the_tautology_ge() {
    // Framed entry guard over a pure-varlen parameter: same law as the
    // `as` decode walk — no SIZE >= 0, per-frame asserts intact.
    let code = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Note { text: bytes }
    function external f(n: Note) -> u64 {
        return size(n.text)
    }
}
"#,
        "f",
    );
    assert_eq!(
        count_window(&code, HEAD_GE_WINDOW_ZERO),
        0,
        "entry guard head==0: no tautology assert"
    );
    assert_eq!(
        count_window(&code, &[Bytecode::GE as u8]),
        0,
        "head==0: no GE at all remains (per-frame asserts are LT-shaped since C1)"
    );
    assert_eq!(
        count_window(&code, &[Bytecode::LT as u8]),
        2,
        "the two semantic per-frame asserts remain (C1 LT shape)"
    );
    assert_eq!(
        count_window(&code, &[Bytecode::LE as u8]),
        1,
        "the C1 total<=255 assert (semantically required, MIN criterion-2)"
    );
}

#[test]
fn r3_entry_guard_head_positive_keeps_the_semantic_ge() {
    let code = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Token { id: u64, name: bytes, meta: bytes }
    function external f(t: Token) -> u64 {
        return t.id
    }
}
"#,
        "f",
    );
    let head_ge = [
        Bytecode::SIZE as u8,
        Bytecode::PU8 as u8,
        8,
        Bytecode::GE as u8,
    ];
    assert_eq!(
        count_window(&code, &head_ge),
        1,
        "entry guard head==8: semantic head assert byte-identical to pre-C12"
    );
}

// ---------------------------------------------------------------------------
// G-09 (CHANGES C12/MIN, ledger §VII.1 verified) under the C3 fold law: the
// uint literal fold sites (`combine_uint_literals` — the BSHL/BSHR shift
// fold and the arithmetic branch) route through the shared `cast_literal_up`
// short-circuit, the same face `emit_uint_literal` already had. The folded
// value is a compile-time u128 whose `push_num` encoding IS its natural
// width, so a fold target equal to that width wraps no redundant same-type
// cast (`1 << 3` is a plain PU8 8; a fitting suffix-floor fold is a plain
// PU8). Same width → ZERO cast instructions (byte-equal to the bare literal
// twin); a wider fold target (suffix floor, arithmetic promotion) still
// pays the full cast. User-written `as` lowering never passes here — the
// explicit-cast pin above stays authoritative.
//
// C3 re-pins: the typed fold now CAPS at the joined operand width, so the
// old G-09 witness `255u8 + 1u8` no longer widens to a CU16 — it is a
// compile error ("does not fit 'u8'; write a wider type"), pinned from the
// error face in `c3_fold_tests`. The untyped face keeps the operand floor
// and shifts fold in unbounded uint arithmetic (`1 << 10` folds now; it
// used to be a runtime fault), also pinned in `c3_fold_tests`. The cases
// below stay byte-stable under the new law.
// ---------------------------------------------------------------------------

#[test]
fn g9_shift_fold_same_width_emits_zero_cast_bytes() {
    // `1 << 3` folds to the compile-time u128 value 8 with target width u8:
    // `push_num(8)` is already a natural PU8, so the old CU8 wrap was a
    // proven identity paying one dead instruction. Byte-equal to the bare
    // literal twin.
    let folded = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u8 {
        return 1 << 3
    }
}
"#,
        "f",
    );
    let twin = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u8 {
        return 8
    }
}
"#,
        "f",
    );
    assert_eq!(
        folded, twin,
        "same-width shift fold must equal the bare literal twin byte for byte"
    );
    assert!(
        !folded.contains(&(Bytecode::CU8 as u8)),
        "0-instruction law: no CU8 wrap on the same-width shift fold"
    );
}

#[test]
fn g9_shift_right_fold_same_width_emits_zero_cast_bytes() {
    // BSHR shares the BSHL fold branch: `8 >> 2` → 2, natural P2 leaf, no wrap.
    let folded = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u8 {
        return 8 >> 2
    }
}
"#,
        "f",
    );
    let twin = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u8 {
        return 2
    }
}
"#,
        "f",
    );
    assert_eq!(
        folded, twin,
        "same-width shift-right fold must equal the bare literal twin"
    );
}

#[test]
fn g9_suffix_floor_fold_natural_width_emits_zero_cast_bytes() {
    // C3 re-pin (was `255u8 + 1u8` → CU16, now a compile error): a
    // FITTING suffix-floor fold rides the typed cap at the joined u8 —
    // `100u8 + 27u8` → 127, whose `push_num` encoding is already a
    // natural PU8, so the old same-type wrap was a no-op and stays
    // unemitted. Byte-equal to the bare literal twin.
    let folded = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u8 {
        return 100u8 + 27u8
    }
}
"#,
        "f",
    );
    let twin = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u8 {
        return 127
    }
}
"#,
        "f",
    );
    assert_eq!(
        folded, twin,
        "suffix-floor fold at natural width must equal the bare literal twin"
    );
    assert!(
        !folded.contains(&(Bytecode::CU8 as u8)),
        "0-instruction law: no CU8 wrap when the folded value is already u8-natural"
    );
}

#[test]
fn g9_fold_cross_width_keeps_the_full_cast() {
    // Unprovable same-width: the u64 suffix floor (and the arithmetic
    // promotion it drives) makes the fold target wider than `push_num`'s
    // natural encoding — the cast is load-bearing and must stay, byte
    // equal to the explicit-cast hand twin.
    let shift_fold = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u64 {
        return 1u64 << 3
    }
}
"#,
        "f",
    );
    let shift_twin = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u64 {
        return 8 as u64
    }
}
"#,
        "f",
    );
    assert_eq!(count_window(&shift_fold, &[Bytecode::CU64 as u8]), 1);
    assert_eq!(
        shift_fold, shift_twin,
        "cross-width shift fold must equal the explicit-cast hand twin byte for byte"
    );
    let add_fold = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u64 {
        return 100u64 + 200
    }
}
"#,
        "f",
    );
    let add_twin = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u64 {
        return 300 as u64
    }
}
"#,
        "f",
    );
    assert_eq!(count_window(&add_fold, &[Bytecode::CU64 as u8]), 1);
    assert_eq!(
        add_fold, add_twin,
        "cross-width suffix-floor fold must equal the explicit-cast hand twin"
    );
}

#[test]
fn g9_non_suffix_fold_path_stays_byte_stable() {
    // The non-suffix ADD/MUL/… branch routes through `emit_uint_literal`,
    // which was already short-circuited before G-09: `300000 * 2` folds to
    // 600000 whose natural encoding is CU32(PBUF) (the number's OWN
    // representation, not a cast on top) — no wrap, no drift.
    let folded = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u32 {
        return 300000 * 2
    }
}
"#,
        "f",
    );
    let twin = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u32 {
        return 600000
    }
}
"#,
        "f",
    );
    assert_eq!(
        folded, twin,
        "non-suffix fold (emit_uint_literal path) must equal the bare literal twin"
    );
    assert_eq!(count_window(&folded, &[Bytecode::CU32 as u8]), 1);
}
