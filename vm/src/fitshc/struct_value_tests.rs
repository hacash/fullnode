//! M2-core value-form struct byte laws (plan §8.10, D-S13): every lowering
//! is pinned against its HAND-WRITTEN equivalent — the compiled bytecode of
//! the struct form and the hand-written fitsh form must be byte-identical.

use crate::fitshc::compile;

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

fn assert_twins(struct_form: &str, hand_form: &str, name: &str) {
    let a = function_code(struct_form, name);
    let b = function_code(hand_form, name);
    assert_eq!(a, b, "struct form and hand-written equivalent diverge");
}

const CTX: &str = r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    struct Flag { on: bool, tag: u8 }
    struct W1 { v: u64 }
    struct Token { id: u64, name: bytes, meta: bytes }
    struct Rect { a: Point, b: Point }
"#;

#[test]
fn fixed_construction_two_fields_is_item_concat_of_list() {
    // §8.10 value-form fixed-width construction N≥2: `PU8 N; PACKLIST; ITEMCAT` over the
    // per-field values == hand-written `item_concat(list { .. })`.
    // MIN R1 (CHANGES C12): same-type construction fields emit ZERO cast
    // instructions, so the honest hand twin carries no `as` either; the
    // cross-width twin below pins that non-provable sources still pay it.
    assert_twins(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Point { x: u64, y: u64 }
    function external f(x: u64, y: u64) -> bytes {
        return Point { x: x, y: y }
    }
}
"#,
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
}

#[test]
fn fixed_construction_single_field_is_cbytes() {
    // §8.10 N=1: `*e*; CBYTES` == hand-written single cast. MIN R1 (C12):
    // the per-field same-type cast on the u64 param is a proven identity
    // (0 instructions); the trailing `x as bytes` is the assembly cast that
    // builds the N=1 wire form and stays.
    assert_twins(
        r#"
pragma fitsh 1.0.0
contract A {
    struct W1 { v: u64 }
    function external f(x: u64) -> bytes {
        return W1 { v: x }
    }
}
"#,
        r#"
pragma fitsh 1.0.0
contract A {
    function external f(x: u64) -> bytes {
        return x as bytes
    }
}
"#,
        "f",
    );
}

#[test]
fn bool_field_construction_writes_the_one_byte_wire_form() {
    // Bool fields are constructible from the canonical spelling: `true`
    // lowers to PTRUE and carries Scalar(Bool) in the L1 sideband (no cast
    // insertion, no "unknown type" rejection). Wire law: the bool field
    // contributes exactly its one wire byte. MIN R1 (C12): the auto
    // bool→bool CTO is a proven identity and is not emitted — the twin's
    // bare `true` lowers to the same PTRUE; `2u64` (the user width-spelled
    // literal) keeps its CU64, matching the cross-width auto cast on `2`.
    assert_twins(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Flag { on: bool, n: u64 }
    function external f() -> bytes {
        return Flag { on: true, n: 2 }
    }
}
"#,
        r#"
pragma fitsh 1.0.0
contract A {
    struct Flag { on: bool, n: u64 }
    function external f() -> bytes {
        return item_concat(list { true, 2u64 })
    }
}
"#,
        "f",
    );
}

#[test]
fn varlen_construction_frames_each_variable_field() {
    // §8.10 value-form varlen construction: per-field `cast(bytes)` + D-S18 frame segment
    // (`DUP; SIZE; CU8; SWAP; CAT`) == hand-written
    // `len8(v) ++ v` frames in a packed list.
    // The hand twin `size(v) as u8 ++ (v as bytes)` re-evaluates `v`, so the
    // byte streams differ in stack shape (DUP vs re-GET); the D-S18 frame
    // law is pinned structurally: per variable field the exact segment
    // `CBYTES; DUP; SIZE; CU8; SWAP; CAT` must appear, and the whole form
    // shares the construction tail with the fixed path — followed by the
    // C1/D3-a assembly-protocol total assert (`DUP; SIZE; PU8 255; LE; AST`,
    // always inserted: the hand twin carries its semantic equivalent).
    let code = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Token { id: u64, name: bytes, meta: bytes }
    function external f(id: u64, name: bytes, meta: bytes) -> bytes {
        return Token { id: id, name: name, meta: meta }
    }
}
"#,
        "f",
    );
    let frame: Vec<u8> = vec![
        crate::rt::Bytecode::DUP as u8,
        crate::rt::Bytecode::SIZE as u8,
        crate::rt::Bytecode::CU8 as u8,
        crate::rt::Bytecode::SWAP as u8,
        crate::rt::Bytecode::CAT as u8,
    ];
    let frame_count = code
        .windows(frame.len())
        .filter(|w| w == &&frame[..])
        .count();
    assert_eq!(
        frame_count, 2,
        "exactly two D-S18 frame segments (name, meta)"
    );
    assert!(
        code.windows(7).any(|w| {
            w == [
                crate::rt::Bytecode::ITEMCAT as u8,
                crate::rt::Bytecode::DUP as u8,
                crate::rt::Bytecode::SIZE as u8,
                crate::rt::Bytecode::PU8 as u8,
                255,
                crate::rt::Bytecode::LE as u8,
                crate::rt::Bytecode::AST as u8,
            ]
        }),
        "construction tail is PACKLIST; ITEMCAT + the C1/D3-a total assert (DUP; SIZE; PU8 255; LE; AST)"
    );
    // And the semantic twin compiles to a budget the compiler form stays
    // within (D-S13 minimum; the twin pays slot round-trips for the guard).
    let hand = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    function external f(id: u64, name: bytes, meta: bytes) -> bytes {
        var t = item_concat(list {
            id as u64,
            (size(name) as u8) ++ (name as bytes),
            (size(meta) as u8) ++ (meta as bytes),
        })
        assert size(t) <= 255
        return t
    }
}
"#,
        "f",
    );
    assert!(
        code.len() <= hand.len(),
        "frame budget within the hand twin (D-S13 minimum); got {} vs {}",
        code.len(),
        hand.len()
    );
}

#[test]
fn nested_construction_is_flattened_concat_without_inner_cast() {
    // S8/§8.10 nested value-form construction: the inner construction lowers to bytes and
    // the outer assembles cast-free == hand-written flat concat. MIN R1 (C12):
    // all four same-type u64 fields emit zero cast instructions — the twin
    // drops the mirrored `as` too.
    assert_twins(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Point { x: u64, y: u64 }
    struct Rect { a: Point, b: Point }
    function external f(ax: u64, ay: u64, bx: u64, by: u64) -> bytes {
        return Rect { a: Point { x: ax, y: ay }, b: Point { x: bx, y: by } }
    }
}
"#,
        r#"
pragma fitsh 1.0.0
contract A {
    function external f(ax: u64, ay: u64, bx: u64, by: u64) -> bytes {
        return item_concat(list {
            item_concat(list { ax, ay }),
            item_concat(list { bx, by }),
        })
    }
}
"#,
        "f",
    );
}

#[test]
fn fixed_field_reads_are_offset_slices_with_the_ds17_shapes() {
    // D-S17: u8 → `byte(p, off)`; u64 → `buf_cut(p, off, 8) as u64`.
    assert_twins(
        &format!(
            r#"{CTX}
    function external fx(p: bytes) -> u64 {{
        var q = p as Point
        return q.x
    }}
}}
"#
        ),
        r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    function external fx(p: bytes) -> u64 {
        var q = p as Point
        return buf_cut(q as bytes, 0, 8) as u64
    }
}
"#,
        "fx",
    );
}

#[test]
fn u8_and_bool_field_reads_use_the_short_forms() {
    assert_twins(
        &format!(
            r#"{CTX}
    function external ft(p: bytes) -> u64 {{
        var q = p as Flag
        return q.tag
    }}
}}
"#
        ),
        r#"
pragma fitsh 1.0.0
contract T {
    struct Flag { on: bool, tag: u8 }
    function external ft(p: bytes) -> u64 {
        var q = p as Flag
        return byte(q as bytes, 1)
    }
}
"#,
        "ft",
    );
    assert_twins(
        &format!(
            r#"{CTX}
    function external fb(p: bytes) -> bool {{
        var q = p as Flag
        return q.on
    }}
}}
"#
        ),
        r#"
pragma fitsh 1.0.0
contract T {
    struct Flag { on: bool, tag: u8 }
    function external fb(p: bytes) -> bool {
        var q = p as Flag
        return byte(q as bytes, 0) as bool
    }
}
"#,
        "fb",
    );
}

#[test]
fn nested_field_reads_flatten_to_one_slice() {
    // S8: `r.b.y` is ONE slice at the flattened offset (24, 8) — not a
    // chain of sub-struct slices.
    assert_twins(
        &format!(
            r#"{CTX}
    function external fy(p: bytes) -> u64 {{
        var r = p as Rect
        return r.b.y
    }}
}}
"#
        ),
        r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    struct Rect { a: Point, b: Point }
    function external fy(p: bytes) -> u64 {
        var q = p as Rect
        return buf_cut(q as bytes, 24, 8) as u64
    }
}
"#,
        "fy",
    );
}

#[test]
fn fixed_field_write_is_bufset_patch() {
    // §8.10 fixed-width field write: `GET; PU8 ost; *v*; BUFSET; PUT` == hand-written
    // `p = buf_set(p, off, v)`.
    assert_twins(
        &format!(
            r#"{CTX}
    function external wx(p: bytes, v: u64) -> u64 {{
        var q = p as Point
        q.x = v
        return q.x
    }}
}}
"#
        ),
        r#"
pragma fitsh 1.0.0
contract T {
    struct Point { x: u64, y: u64 }
    function external wx(p: bytes, v: u64) -> u64 {
        var q = p as Point
        q = buf_set(q as bytes, 0, v)
        return buf_cut(q, 0, 8) as u64
    }
}
"#,
        "wx",
    );
}

#[test]
fn compound_field_write_is_read_patch_writeback() {
    // D-S16/C1: `p.x += v` lowers RHS-first, reads the old field, applies
    // the op and patches — == hand-written
    // `q = buf_set(q, off, buf_cut(q, off, 8) as u64 + v)`.
    // The §8.10 shape (`*RHS*; GET; PU8 ost; DUPN 2; <read>; ROLL 3; op;
    // BUFSET; PUT`) cannot be spelled in source (no `DUPN` expression), so
    // the lowering is pinned structurally against the plan's form; runtime
    // behavior rides the golden (`compound(1) == 12`).
    let code = function_code(
        &format!(
            r#"{CTX}
    function external cx(p: bytes, v: u64) -> bytes {{
        var q = p as Point
        q.x += v
        return q as bytes
    }}
}}
"#
        ),
        "cx",
    );
    let shape: Vec<u8> = vec![
        crate::rt::Bytecode::P0 as u8,
        crate::rt::Bytecode::DUPN as u8,
        2,
        crate::rt::Bytecode::PU8 as u8,
        8,
        crate::rt::Bytecode::CUT as u8,
        crate::rt::Bytecode::CU64 as u8,
        crate::rt::Bytecode::ROLL as u8,
        3,
        crate::rt::Bytecode::ADD as u8,
        crate::rt::Bytecode::BUFSET as u8,
    ];
    assert!(
        code.windows(shape.len()).any(|w| w == &shape[..]),
        "compound field write must lower to the §8.10 D-S16 shape"
    );
}

#[test]
fn fixed_decode_emits_the_ds15_shape() {
    // §8.4/D-S15: a KNOWN bytes source skips the TIS guard — exactly
    // `DUP; SIZE; <W>; EQ; AST` (5 instructions). A source the sideband
    // does not know as bytes pays the `DUP; TIS Bytes; AST` prefix (+3).
    let known = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Point { x: u64, y: u64 }
    function external d(p: bytes) -> bytes {
        var q = p as Point
        return q as bytes
    }
}
"#,
        "d",
    );
    let stats = crate::fitshc::compile_body::runtime_bytecode_stats(&known).unwrap();
    // param prelude (2: roll_0 + local_put) + var PUT + 5 guard + local_get.
    let has_len_assert = known.windows(6).any(|w| {
        w[0] == crate::rt::Bytecode::DUP as u8
            && w[1] == crate::rt::Bytecode::SIZE as u8
            && (w[2] == crate::rt::Bytecode::PU8 as u8 || w[2] == crate::rt::Bytecode::PU16 as u8)
            && w[4] == crate::rt::Bytecode::EQ as u8
            && w[5] == crate::rt::Bytecode::AST as u8
    });
    assert!(
        has_len_assert,
        "fixed decode must contain the DUP;SIZE;W;EQ;AST shape"
    );
    let unknown = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Point { x: u64, y: u64 }
    function external d(v: u128) -> bytes {
        var q = v as Point
        return q as bytes
    }
}
"#,
        "d",
    );
    let tis_shape = [
        crate::rt::Bytecode::DUP as u8,
        crate::rt::Bytecode::TIS as u8,
        crate::value::ValueTy::Bytes as u8,
        crate::rt::Bytecode::AST as u8,
    ];
    assert!(
        unknown.windows(4).any(|w| w == tis_shape),
        "unknown source must pay the DUP;TIS Bytes;AST prefix (D-S15)"
    );
    assert!(
        !known.windows(4).any(|w| w == tis_shape),
        "known bytes source must skip the TIS prefix"
    );
}

#[test]
fn p_as_bytes_is_zero_instructions() {
    // D-S2: `q as bytes` on an already-struct value is the identity
    // erasure — the two forms compile byte-identically.
    assert_twins(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Point { x: u64, y: u64 }
    function external e(p: bytes) -> bytes {
        var q = p as Point
        return q as bytes
    }
}
"#,
        r#"
pragma fitsh 1.0.0
contract A {
    struct Point { x: u64, y: u64 }
    function external e(p: bytes) -> bytes {
        var q = p as Point
        return q
    }
}
"#,
        "e",
    );
}

#[test]
fn varlen_field_write_rebuilds_the_whole_buffer() {
    // §8.10 value-form varlen field write: `t.name = v` on the FIRST variable field
    // (static head cursor) == hand-written
    // `t = buf_cut(t, 0, head) ++ (size(v) as u8 ++ (v as bytes)) ++ buf_cut(t, head + 1 + old, size(t) - head - 1 - old)`.
    // The hand twin needs the OLD length, so it reads it explicitly.
    let struct_form = function_code(
        r#"
pragma fitsh 1.0.0
contract A {
    struct Token { id: u64, name: bytes, meta: bytes }
    function external rn(p: bytes, v: bytes) -> bytes {
        var t = p as Token
        t.name = v
        return t as bytes
    }
}
"#,
        "rn",
    );
    // Behavior pin at the VM level is the golden's job; here we pin the
    // structural facts: the rebuild contains a BUFSET-free CAT assembly and
    // a buf_set-free result (whole-buffer rebuild, not a patch).
    assert!(
        !struct_form.contains(&(crate::rt::Bytecode::BUFSET as u8)),
        "varlen write must not patch in place"
    );
    assert!(
        struct_form.contains(&(crate::rt::Bytecode::CAT as u8)),
        "varlen write must reassemble via CAT"
    );
}

#[test]
fn construction_cluster_errors_are_directed() {
    // §3.5: cross-cluster construction fields are compile errors.
    let src = r#"
pragma fitsh 1.0.0
contract A {
    struct Point { x: u64, y: u64 }
    function external f() -> bytes {
        return Point { x: true, y: 2 }
    }
}
"#;
    let err = match compile(src) {
        Ok(_) => panic!("cross-cluster construction must fail"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("same-cluster"), "{err}");

    let src = r#"
pragma fitsh 1.0.0
contract A {
    struct Point { x: u64, y: u64 }
    struct Vec2 { x: u64, y: u64 }
    function external f() -> bytes {
        return Rect0 { a: Vec2 { x: 1, y: 2 }, b: Vec2 { x: 1, y: 2 } }
    }
    struct Rect0 { a: Point, b: Point }
}
"#;
    let err = match compile(src) {
        Ok(_) => panic!("cross-name nested construction must fail"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("nominal"), "{err}");

    // C3: an undeclared head never falls back to a map.
    let src = r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u64 {
        var m = Unknown { x: 1 }
        return 1
    }
}
"#;
    let err = match compile(src) {
        Ok(_) => panic!("undeclared struct head must fail"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("not a declared struct"), "{err}");
}

#[test]
fn field_write_width_checks_are_exact() {
    // D3/§3.5: `p.x = 9` on a u64 field errors; `p.x = 9u64` passes;
    // `p.x += 1u128` errors; `p.x += 5` passes.
    let base = |body: &str| {
        format!(
            r#"
pragma fitsh 1.0.0
contract A {{
    struct Point {{ x: u64, y: u64 }}
    function external f() -> bytes {{
        var q = Point {{ x: 1u64, y: 2u64 }}
        {body}
        return q as bytes
    }}
}}
"#
        )
    };
    let err = match compile(&base("q.x = 9")) {
        Ok(_) => panic!("p.x = 9 must fail (u8 vs u64)"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("exactly"), "{err}");
    compile(&base("q.x = 9u64")).expect("p.x = 9u64 passes");
    compile(&base("q.x += 5")).expect("p.x += 5 passes (max(8,1)=8)");
    let err = match compile(&base("q.x += 1u128")) {
        Ok(_) => panic!("p.x += 1u128 must fail"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("exact width"), "{err}");
}

mod decode_guard_runtime_tests {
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

    fn push_bytes_arg(codes: &mut Vec<u8>, bytes: &[u8]) {
        if bytes.is_empty() {
            codes.push(Bytecode::PNBUF as u8);
        } else if bytes.len() <= u8::MAX as usize {
            codes.push(Bytecode::PBUF as u8);
            codes.push(bytes.len() as u8);
            codes.extend_from_slice(bytes);
        } else {
            codes.push(Bytecode::PBUFL as u8);
            codes.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            codes.extend_from_slice(bytes);
        }
    }

    /// Compile `src`, deploy into a fresh `TestCtx`, and invoke `func(args..)`
    /// via `CALLEXT 0 <sign>` under `SandboxMain` (no zero-return restriction).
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
            1 => push_bytes_arg(&mut codes, &args[0]),
            n => {
                for a in args {
                    push_bytes_arg(&mut codes, a);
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

    fn addr_bytes(version: u8) -> [u8; Address::SIZE] {
        let mut out = [0x41u8; Address::SIZE];
        out[0] = version;
        out
    }

    #[test]
    fn fixed_struct_address_eager_decode_guard() {
        // Eager check: neither function reads `h.owner`, yet decoding an
        // unsupported address version (not in {0x00, 0x01, 0x05}) must fail
        // immediately at the boundary with CastFail(71) on both `as Holder`
        // and framed parameter entry.
        let src = r#"
pragma fitsh 1.0.0
contract HolderGuard {
    struct Holder { owner: address, amount: u64 }
    function external decode_only_amount(b: bytes) -> u64 {
        var h = b as Holder
        return h.amount
    }
    function external framed_only_amount(h: Holder) -> u64 {
        return h.amount
    }
}
"#;
        let make_blob = |ver: u8| {
            let mut b = addr_bytes(ver).to_vec();
            b.extend_from_slice(&42u64.to_be_bytes());
            b
        };
        for valid_ver in [
            Address::VERSION_PRIVAKEY,
            Address::VERSION_CONTRACT,
            Address::VERSION_SCRIPTMH,
        ] {
            let blob = make_blob(valid_ver);
            assert_eq!(
                call_contract(src, "decode_only_amount", &[blob.clone()]).unwrap(),
                Value::U64(42)
            );
            assert_eq!(
                call_contract(src, "framed_only_amount", &[blob]).unwrap(),
                Value::U64(42)
            );
        }
        for bad_ver in [0x02u8, 0xffu8] {
            let blob = make_blob(bad_ver);
            let e1 = call_contract(src, "decode_only_amount", &[blob.clone()])
                .unwrap_err()
                .to_string();
            assert!(
                e1.contains("CastFail(71)"),
                "as Holder bad ver {bad_ver:#x}: {e1}"
            );
            let e2 = call_contract(src, "framed_only_amount", &[blob])
                .unwrap_err()
                .to_string();
            assert!(
                e2.contains("CastFail(71)"),
                "framed Holder bad ver {bad_ver:#x}: {e2}"
            );
        }
    }

    #[test]
    fn varlen_struct_address_eager_decode_guard() {
        // Varlen frame walk + eager address check: neither function reads
        // `c.issuer`, yet invalid address version fails with CastFail(71) on
        // both `as Cert` and framed parameter entry.
        let src = r#"
pragma fitsh 1.0.0
contract CertGuard {
    struct Cert { serial: u64, issuer: address, note: bytes }
    function external decode_only_serial(b: bytes) -> u64 {
        var c = b as Cert
        return c.serial
    }
    function external framed_only_serial(c: Cert) -> u64 {
        return c.serial
    }
}
"#;
        let make_blob = |ver: u8| {
            let mut b = 7u64.to_be_bytes().to_vec();
            b.extend_from_slice(&addr_bytes(ver));
            b.push(2); // len8("hi")
            b.extend_from_slice(b"hi");
            b
        };
        for valid_ver in [
            Address::VERSION_PRIVAKEY,
            Address::VERSION_CONTRACT,
            Address::VERSION_SCRIPTMH,
        ] {
            let blob = make_blob(valid_ver);
            assert_eq!(
                call_contract(src, "decode_only_serial", &[blob.clone()]).unwrap(),
                Value::U64(7)
            );
            assert_eq!(
                call_contract(src, "framed_only_serial", &[blob]).unwrap(),
                Value::U64(7)
            );
        }
        for bad_ver in [0x02u8, 0xffu8] {
            let blob = make_blob(bad_ver);
            let e1 = call_contract(src, "decode_only_serial", &[blob.clone()])
                .unwrap_err()
                .to_string();
            assert!(
                e1.contains("CastFail(71)"),
                "as Cert bad ver {bad_ver:#x}: {e1}"
            );
            let e2 = call_contract(src, "framed_only_serial", &[blob])
                .unwrap_err()
                .to_string();
            assert!(
                e2.contains("CastFail(71)"),
                "framed Cert bad ver {bad_ver:#x}: {e2}"
            );
        }
    }

    #[test]
    fn nested_struct_inner_address_eager_decode_guard() {
        // Flattened inner address leaves must be covered by eager CTO Address
        // checks in fixed-in-fixed, fixed-in-varlen, and ref-struct-with-nested
        // decode guards even when the inner address field is never read.
        let src = r#"
pragma fitsh 1.0.0
contract NestedAddrGuard {
    struct Holder { owner: address, amount: u64 }
    struct Vault { tag: u64, holder: Holder }
    struct Envelope { holder: Holder, note: bytes }

    function external decode_vault_tag(b: bytes) -> u64 {
        var v = b as Vault
        return v.tag
    }
    function external decode_env_note(b: bytes) -> bytes {
        var e = b as Envelope
        return e.note
    }
    function external decode_ref_vault_tag(holder_blob: bytes) -> u64 {
        var l = list { 99u64, holder_blob }
        var r = l as ref Vault
        return r.tag
    }
}
"#;
        let make_holder = |ver: u8| {
            let mut h = addr_bytes(ver).to_vec();
            h.extend_from_slice(&1u64.to_be_bytes());
            h
        };
        let make_vault = |ver: u8| {
            let mut v = 99u64.to_be_bytes().to_vec();
            v.extend_from_slice(&make_holder(ver));
            v
        };
        let make_env = |ver: u8| {
            let mut e = make_holder(ver);
            e.push(2);
            e.extend_from_slice(b"ok");
            e
        };

        assert_eq!(
            call_contract(
                src,
                "decode_vault_tag",
                &[make_vault(Address::VERSION_PRIVAKEY)]
            )
            .unwrap(),
            Value::U64(99)
        );
        assert_eq!(
            call_contract(
                src,
                "decode_env_note",
                &[make_env(Address::VERSION_CONTRACT)]
            )
            .unwrap(),
            Value::Bytes(b"ok".to_vec())
        );
        assert_eq!(
            call_contract(
                src,
                "decode_ref_vault_tag",
                &[make_holder(Address::VERSION_SCRIPTMH)]
            )
            .unwrap(),
            Value::U64(99)
        );

        let e_fixed = call_contract(src, "decode_vault_tag", &[make_vault(0x02)])
            .unwrap_err()
            .to_string();
        assert!(
            e_fixed.contains("CastFail(71)"),
            "nested fixed bad ver: {e_fixed}"
        );
        let e_varlen = call_contract(src, "decode_env_note", &[make_env(0x02)])
            .unwrap_err()
            .to_string();
        assert!(
            e_varlen.contains("CastFail(71)"),
            "nested varlen bad ver: {e_varlen}"
        );
        let e_ref = call_contract(src, "decode_ref_vault_tag", &[make_holder(0x02)])
            .unwrap_err()
            .to_string();
        assert!(
            e_ref.contains("CastFail(71)"),
            "nested ref bad ver: {e_ref}"
        );
    }

    #[test]
    fn varlen_freeze_total_length_255_ok_and_256_fails() {
        // CHANGES C1/D2-a/D3-a total-length semantics: a value-form struct
        // total is capped at 255. Total 255 (8 + 1 + 235 + 1 + 10) freezes,
        // decodes via `as Token`, reads both varlen fields, rebuilds the
        // second field, and passes the framed entry guard; total 256 fails
        // loudly at the freeze assembly-protocol assert (AST fault family).
        let src = r#"
pragma fitsh 1.0.0
contract FreezeCap {
    struct Token { id: u64, name: bytes, meta: bytes }

    function external framed_meta(t: Token) -> bytes {
        return t.meta
    }

    function external freeze_roundtrip(name: bytes, meta: bytes) -> u64 {
        var q = ref Token { id: 1, name: name, meta: meta }
        var snap = q as bytes
        var back = snap as Token
        assert back.id == 1
        assert back.name == name
        assert back.meta == meta
        back.meta = "ok"
        assert back.meta == "ok"
        assert self.framed_meta(back) == "ok"
        return size(snap) as u64
    }
}
"#;
        let name_235 = vec![0x61u8; 235];
        let meta_10 = vec![0x62u8; 10];
        // 8B id + 1B len8 + 235B name + 1B len8 + 10B meta = 255B exactly.
        let res = call_contract(src, "freeze_roundtrip", &[name_235, meta_10.clone()]).unwrap();
        assert_eq!(res, Value::U64(255));

        let name_236 = vec![0x61u8; 236];
        // 8B id + 1B len8 + 236B name + 1B len8 + 10B meta = 256B: every
        // individual field is within the D-S18 len8 cap, so the failure is
        // the C1 freeze total assert (AST fault), not a CU8 cast error.
        let err = call_contract(src, "freeze_roundtrip", &[name_236, meta_10])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("ThrowAbort(151)"),
            "256B total must fail loudly: {err}"
        );
        assert!(
            !err.contains("Arithmetic"),
            "must not overflow arithmetically: {err}"
        );
        assert!(
            !err.contains("CastFail(71)"),
            "fields are within the len8 cap: {err}"
        );
    }

    #[test]
    fn varlen_construction_total_length_256_faults_at_assembly() {
        // CHANGES C1/D3-a construction assert: the assembled value-form
        // total is asserted right after `PACKLIST; ITEMCAT`. Total 256 with
        // every field inside its own cap faults at the assembly guard
        // (AST fault family); a single field over the D-S18 len8 cap still
        // fails earlier at the frame `CU8` with CastFail(71).
        let src = r#"
pragma fitsh 1.0.0
contract BuildCap {
    struct Token { id: u64, name: bytes, meta: bytes }

    function external build(name: bytes, meta: bytes) -> u64 {
        var t = Token { id: 7, name: name, meta: meta }
        return size(t as bytes) as u64
    }
}
"#;
        // 8 + 1 + 236 + 1 + 10 = 256 total: assembly assert faults.
        let err = call_contract(src, "build", &[vec![0x61u8; 236], vec![0x62u8; 10]])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("ThrowAbort(151)"),
            "256B total must fail at assembly: {err}"
        );
        assert!(
            !err.contains("Arithmetic"),
            "must not overflow arithmetically: {err}"
        );
        assert!(
            !err.contains("CastFail(71)"),
            "fields are within the len8 cap: {err}"
        );

        // 8 + 1 + 235 + 1 + 10 = 255 total: builds and reads back.
        let res = call_contract(src, "build", &[vec![0x61u8; 235], vec![0x62u8; 10]]).unwrap();
        assert_eq!(res, Value::U64(255));

        // A single 256B field exceeds the D-S18 len8 cap first: CU8 fault.
        let err = call_contract(src, "build", &[vec![0x61u8; 256], vec![]])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("CastFail(71)"),
            "256B field must fail at CU8: {err}"
        );
    }

    #[test]
    fn decode_walk_hostile_frames_fail_as_ast_not_arithmetic() {
        // CHANGES C1 point 2 (walk restructure, U8 cursor domain): hostile
        // frames — an oversized len8 or a truncated frame — must fail as
        // AST decode failures (plan §8.4 semantics), never as Arithmetic(90)
        // overflow faults from the guard's own cursor arithmetic. The
        // oversized-len8 blob is the regression pin for dn12b: its
        // `cur + 1 + len8 = 264` would overflow U8 under the pre-C1
        // ADD-shaped comparison.
        let src = r#"
pragma fitsh 1.0.0
contract WalkGuard {
    struct Token { id: u64, name: bytes, meta: bytes }

    function external decode_tag(b: bytes) -> u64 {
        var t = b as Token
        return t.id
    }

    function external framed_tag(t: Token) -> u64 {
        return t.id
    }
}
"#;
        let make = |rest: &[u8]| {
            let mut b = 1u64.to_be_bytes().to_vec();
            b.extend_from_slice(rest);
            b
        };
        // Oversized len8: 8B id + len8(255) + 5B data = 14B total. The fit
        // check must reject it via AST before any arithmetic.
        let oversized = make(&[0xFF, 0x01, 0x02, 0x03, 0x04, 0x05]);
        // Truncated frame: 8B id + len8(5) + 2B data = 11B total.
        let truncated = make(&[0x05, 0x01, 0x02]);
        for blob in [oversized, truncated] {
            let e_as = call_contract(src, "decode_tag", &[blob.clone()])
                .unwrap_err()
                .to_string();
            assert!(
                e_as.contains("ThrowAbort(151)"),
                "`as` decode must fail as AST on {blob:?}: {e_as}"
            );
            assert!(
                !e_as.contains("Arithmetic"),
                "guard arithmetic must not overflow on {blob:?}: {e_as}"
            );
            let e_entry = call_contract(src, "framed_tag", &[blob])
                .unwrap_err()
                .to_string();
            assert!(
                e_entry.contains("ThrowAbort(151)"),
                "entry guard must fail as AST on the same frame: {e_entry}"
            );
            assert!(
                !e_entry.contains("Arithmetic"),
                "entry guard arithmetic must not overflow: {e_entry}"
            );
        }
    }

    #[test]
    fn decode_total_over_255_blob_fails_as_ast() {
        // CHANGES C1 point 3: the decode-side total <=255 check is
        // semantically required — an over-bound blob is rejected by the
        // total assert (AST) before the frame walk starts, in both decode
        // families.
        let src = r#"
pragma fitsh 1.0.0
contract TotalCap {
    struct Token { id: u64, name: bytes, meta: bytes }

    function external decode_tag(b: bytes) -> u64 {
        var t = b as Token
        return t.id
    }

    function external framed_tag(t: Token) -> u64 {
        return t.id
    }
}
"#;
        // 8B id + (1 + 250) + (1 + 250) = 510B total: each frame is
        // individually well-formed, only the total is out of bounds.
        let mut blob = 1u64.to_be_bytes().to_vec();
        for half in 0..2 {
            blob.push(250);
            blob.extend(std::iter::repeat(0x40 + half as u8).take(250));
        }
        assert_eq!(blob.len(), 510);
        let e_as = call_contract(src, "decode_tag", &[blob.clone()])
            .unwrap_err()
            .to_string();
        assert!(
            e_as.contains("ThrowAbort(151)"),
            "510B blob must fail as AST: {e_as}"
        );
        assert!(
            !e_as.contains("Arithmetic"),
            "must not overflow arithmetically: {e_as}"
        );
        let e_entry = call_contract(src, "framed_tag", &[blob])
            .unwrap_err()
            .to_string();
        assert!(
            e_entry.contains("ThrowAbort(151)"),
            "entry guard must reject 510B: {e_entry}"
        );
    }

    #[test]
    fn walk_limit_head254_total255_roundtrip_and_256_fails() {
        // U8 cursor domain limit corner (CHANGES C1): a struct whose fixed
        // head is 254B and whose single varlen frame advances the cursor to
        // exactly 255 exercises every walk arithmetic extreme. Total 255
        // (254 + 1 + 0) constructs, freezes, and decodes cleanly; total 256
        // is rejected by the decode-side total assert and by the assembly
        // guards — as AST faults, not cursor overflows.
        let fixed_fields: String = (0..31)
            .map(|i| format!("f{i}: u64, "))
            .chain((0..6).map(|i| format!("g{i}: u8, ")))
            .collect();
        let fixed_values: String = (0..31)
            .map(|i| format!("f{i}: {}, ", 100 + i))
            .chain((0..6).map(|i| format!("g{i}: {}, ", 10 + i)))
            .collect();
        let src = format!(
            r#"
pragma fitsh 1.0.0
contract EdgeWalk {{
    struct Edge {{ {fixed_fields}name: bytes }}

    function external roundtrip(name: bytes) -> u64 {{
        var q = ref Edge {{ {fixed_values}name: name }}
        var snap = q as bytes
        var back = snap as Edge
        assert back.f0 == 100
        assert back.g5 == 15
        assert back.name == name
        return size(snap) as u64
    }}
}}
"#
        );
        // 254B head + 1B len8 + 0B data = 255B exactly.
        let res = call_contract(&src, "roundtrip", &[vec![]]).unwrap();
        assert_eq!(res, Value::U64(255));
        // 254B head + 1B len8 + 1B data = 256B: assembly total assert.
        let err = call_contract(&src, "roundtrip", &[vec![0x77u8]])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("ThrowAbort(151)"),
            "256B total must fail loudly: {err}"
        );
        assert!(
            !err.contains("Arithmetic"),
            "must not overflow arithmetically: {err}"
        );
    }
}
