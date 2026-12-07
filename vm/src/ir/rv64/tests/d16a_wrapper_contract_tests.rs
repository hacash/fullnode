//! D16-a (CHANGES C3-R1): the IRNode wrapper-transparency contract.
//!
//! For EVERY IRNode node type, the backend's `children()` coverage set must
//! be a superset of the node's `as_any()` downcast set — content coverage:
//! every IRNode-holding field of a concrete node type must appear in the
//! `children()` closure of the same node. The historical failure class this
//! pins: the struct-lowering wrapper set (`IRNodeTyped` / `IRNodeFieldRead`)
//! delegated `bytecode()`/`subs()` to an inner node but was invisible to
//! `as_any()`, so every shape-sensitive downcast in the rv64 backend
//! rejected translatable struct forms with "shape unexpected" — found by
//! the RV64-AUDIT probes (p1–p9), never again by audit.
//!
//! The corpus runs in BOTH backend contexts:
//!   * rv64 — the wrapper-bearing trees plan + emit + execute through the
//!     consensus engine (a missed wrapper or a missed shape arm fails here);
//!   * VM — the same sources compile through the struct-aware parser
//!     (`Syntax::with_structs`), serialize via codegen and run on the
//!     bytecode interpreter; both engines must agree on the result bytes
//!     (the R6 semantic-parity pin at unit granularity).
//!
//! `IRNodeBytecodes` (raw stack fragments) holds no IRNode fields — its
//! downcast set is empty and `children()` correctly walks nothing.

#![cfg(test)]

use super::super::*;
use crate::calc::{CalcFnObj, CalcRunLimits};
use crate::fitshc::compile_body::compile_body_with_structs_for_tests;
use crate::lang::Tokenizer;
use crate::lang::syntax::Syntax;

/* ---------------- corpus ---------------- */

/// The struct corpus source, contract-shaped (the R2 kernel-table path
/// builds the env from exactly this shape).
const S2_CONTRACT: &str = r#"contract C {
  struct Point { x: u64, y: u64 }
  function rv64im k() -> bytes {
    var q = ref Point { x: 1u64, y: 2u64 }
    q.x += 7u64
    q.y = q.x * 2u64
    return q as bytes
  }
}"#;

/// The S2 body proper (no contract wrapper) — the corpus both backends run:
/// creation, compound field assignment, field write, field reads (value +
/// receiver + condition positions), a value-if over field reads, freeze.
const S2_BODY: &str = r#"var q = ref Point { x: 1u64, y: 2u64 }
q.x += 7u64
q.y = q.x * 2u64
var i = 0u64
var s = 0u64
while i < 3 { s += q.x
  i += 1 }
var d = if s > 12 { q.x } else { q.y }
return (q as bytes) ++ (d as bytes)"#;

/// Plain node-type zoo (no structs): while, list + map creation and reads,
/// byte assembly, casts — the rest of the IRNode population.
const PLAIN_BODY: &str = r#"var n = 0u64
var acc = 0u64
var l = [1, 2, 3]
var m = map { 1: 10, 2: 20 }
var buf = 0x0102030405060708090a
while n < 4 {
  acc += l[0] + m[1]
  n += 1
}
var d = if acc > 3 { 7 } else { 9 }
var c = choose(acc > 100, d, 5)
var w = (byte(buf, 0) as u64) * 256 | byte(buf, 1)
var x = buf_cut(buf, 2, 4) ++ buf_right(1, buf)
return (c * 3 + w) as bytes ++ x"#;

fn s2_env() -> crate::lang::syntax::StructEnv {
    let tokens = Tokenizer::new(S2_CONTRACT.as_bytes())
        .parse_with_spans()
        .unwrap();
    crate::fitshc::parse_top::kernel_struct_env_for_kernel(
        &tokens.0,
        "k",
        crate::lang::syntax::GuardLevel::L2,
    )
    .unwrap()
}

fn compile_struct(body: &str) -> IRNodeArray {
    compile_struct_env(body, s2_env())
}

fn compile_struct_env(body: &str, env: crate::lang::syntax::StructEnv) -> IRNodeArray {
    let tokens = Tokenizer::new(body.as_bytes()).parse().unwrap();
    compile_body_with_structs_for_tests(tokens, &env).unwrap().0
}

fn kernel_env(contract: &str, kernel: &str) -> crate::lang::syntax::StructEnv {
    let tokens = Tokenizer::new(contract.as_bytes())
        .parse_with_spans()
        .unwrap();
    crate::fitshc::parse_top::kernel_struct_env_for_kernel(
        &tokens.0,
        kernel,
        crate::lang::syntax::GuardLevel::L2,
    )
    .unwrap()
}

fn compile_plain(body: &str) -> IRNodeArray {
    let tokens = Tokenizer::new(body.as_bytes()).parse().unwrap();
    crate::fitshc::compile_body(tokens, Vec::new(), &[], &[], false)
        .unwrap()
        .0
}

/* ---------------- the contract walk ---------------- */

/// Every IRNode-holding field of every concrete node type — the
/// `as_any()` downcast set. Type-complete: a NEW node type with an IRNode
/// field that forgets this table fails the contract as soon as a corpus
/// tree exercises it — which is exactly the point (a corpus exercise is
/// part of adding the type).
fn direct_ir_fields(node: &dyn IRNode) -> Vec<&dyn IRNode> {
    let a = node.as_any();
    let mut out: Vec<&dyn IRNode> = Vec::new();
    macro_rules! one {
        ($t:ty, $f:ident) => {
            if let Some(n) = a.downcast_ref::<$t>() {
                out.push(&*n.$f);
                return out;
            }
        };
    }
    macro_rules! many {
        ($t:ty, $($f:ident),+) => {
            if let Some(n) = a.downcast_ref::<$t>() {
                $(out.push(&*n.$f);)+
                return out;
            }
        };
    }
    one!(IRNodeWrapOne, node);
    // C3-R1 wrapper set: IRNodeTyped's shape is `node` (the l1 sideband is
    // metadata); IRNodeFieldRead's shape is `read` PLUS `base` — the
    // parser's write-back clone. children() walks `read` only (the read
    // already contains the base's content — walking both would double-count
    // slot events), so this pair asserts CONTENT coverage: the base's
    // print() text must appear in the closure via the read's own subtree.
    one!(IRNodeTyped, node);
    many!(IRNodeFieldRead, read, base);
    one!(IRNodeSpliceRet, node);
    one!(IRNodeSingle, subx);
    many!(IRNodeDouble, subx, suby);
    many!(IRNodeTriple, subx, suby, subz);
    many!(IRNodeQuad, subx, suby, subz, subw);
    many!(IRNodeQuint, suba, subb, subc, subd, sube);
    one!(IRNodeParam1Single, subx);
    many!(IRNodeParam1Double, subx, suby);
    many!(IRNodeParam1Triple, subx, suby, subz);
    many!(IRNodeParam1Quad, subx, suby, subz, subw);
    one!(IRNodeParam2Single, subx);
    one!(IRNodeParamsSingle, subx);
    if let Some(n) = a.downcast_ref::<IRNodeArray>() {
        for s in &n.subs {
            out.push(&**s);
        }
        return out;
    }
    if let Some(n) = a.downcast_ref::<IRNodeSpliceBody>() {
        for s in &n.subs {
            out.push(&**s);
        }
        return out;
    }
    // IRNodeLeaf / IRNodeParam1 / IRNodeParam2 / IRNodeParams /
    // IRNodeBytecodes / IRNodeEmpty / IRNodeText / IRNodeTopStackValue:
    // no IRNode-holding fields.
    out
}

#[test]
fn d16a_children_cover_downcast_set_on_both_corpora() {
    let trees: Vec<IRNodeArray> = vec![compile_struct(S2_BODY), compile_plain(PLAIN_BODY)];
    let mut visited = 0usize;
    let mut typed_seen = false;
    let mut field_read_seen = false;
    for ir in &trees {
        fn go(
            node: &dyn IRNode,
            visited: &mut usize,
            typed_seen: &mut bool,
            field_read_seen: &mut bool,
        ) {
            *visited += 1;
            if node.as_any().downcast_ref::<IRNodeTyped>().is_some() {
                *typed_seen = true;
            }
            if node.as_any().downcast_ref::<IRNodeFieldRead>().is_some() {
                *field_read_seen = true;
            }
            // content coverage: every IRNode-holding field's print() text
            // must appear in the children() closure of this node
            let mut closure: Vec<String> = Vec::new();
            fn collect(n: &dyn IRNode, out: &mut Vec<String>) {
                out.push(n.print());
                for c in children(n) {
                    collect(c, out);
                }
            }
            collect(node, &mut closure);
            for f in direct_ir_fields(node) {
                let text = f.print();
                assert!(
                    closure.contains(&text),
                    "D16-a violation at node [{}] (op {}): downcast field subtree \
                     [{text}] is NOT covered by children()",
                    node.print(),
                    Bytecode::try_from_u8(node.bytecode())
                        .map(|o| format!("{o:?}"))
                        .unwrap_or_else(|_| "?".to_string()),
                );
            }
            for c in children(node) {
                go(c, visited, typed_seen, field_read_seen);
            }
        }
        go(ir, &mut visited, &mut typed_seen, &mut field_read_seen);
    }
    // the corpus must actually exercise the wrapper set (else the walk
    // proves nothing about the shapes this contract exists for)
    assert!(typed_seen, "corpus contains no IRNodeTyped wrapper");
    assert!(
        field_read_seen,
        "corpus contains no IRNodeFieldRead wrapper"
    );
    assert!(visited > 50, "corpus walk visited only {visited} nodes");
}

/* ---------------- both backend contexts ---------------- */

/// The expected S2 result: x = 1+7 = 8, y = x*2 = 16, frozen as the list's
/// element bytes (each u64 big-endian — `extract_bytes`), then `++ (d as
/// bytes)` with d = q.x = 8 (s = 3*8 = 24 > 12 takes the then-arm).
const S2_EXPECTED: &[u8] = &[
    0, 0, 0, 0, 0, 0, 0, 8, // x
    0, 0, 0, 0, 0, 0, 0, 16, // y
    0, 0, 0, 0, 0, 0, 0, 8, // d
];

fn run_rv64(ir: &IRNodeArray) -> Vec<u8> {
    let lo = lower_body_mode(ir, false, Rv64Mode::Im).unwrap();
    let cap = SpaceCap::new(0);
    let container = lo.pack_segments(&cap, 64, 5120, 1280).unwrap();
    let fno = CalcFnObj::build_v1(container).unwrap();
    let exec = fno.run(
        &[],
        CalcRunLimits {
            cycles: 50_000_000,
            resource: -1,
            deadline: None,
        },
    );
    match exec.result {
        Ok(out) => out,
        Err(e) => panic!("rv64 kernel aborted: {e:?} exit={}", exec.exit_code),
    }
}

#[cfg(feature = "execute")]
fn run_vm(body: &str) -> Vec<u8> {
    run_vm_env(body, s2_env())
}

fn run_vm_env(body: &str, env: crate::lang::syntax::StructEnv) -> Vec<u8> {
    use base::Vm;
    // The VM context: the struct-aware parser lowers the same body, the
    // wrappers serialize through codegen (transparent), the bytecode
    // interpreter executes the bytes. The consensus Main entry enforces the
    // zero-return policy — a nonzero bytes return reverts with the exact
    // value in the detail (the same face `characterization_exit_tests`
    // pins: "main call return error bytes 0x…"), so the parity observation
    // reads the value back out of the revert text.
    let tokens = Tokenizer::new(body.as_bytes()).parse().unwrap();
    let ir = Syntax::new(tokens).with_structs(env).parse().unwrap().0;
    let mut buf = Vec::new();
    ir.codegen_into(&mut buf).unwrap();
    let mut vm = crate::machine::NativeVm::new(1, crate::machine::test_ctx::STUB_VM_PARAMS);
    let mut ctx = crate::machine::test_ctx::TestCtx::new();
    let err = vm
        .call(
            &mut ctx,
            base::VmEntry::Raw(Box::new(crate::machine::VmRequest::Main {
                code_type: crate::rt::CodeType::Bytecode,
                codes: buf.into(),
            })),
        )
        .expect_err("nonzero bytes return must revert (zero-return policy)")
        .to_string();
    let marker = "bytes 0x";
    let pos = err
        .rfind(marker)
        .unwrap_or_else(|| panic!("revert text carries no bytes value: {err}"));
    let hex = &err[pos + marker.len()..];
    let hex = hex.trim_end_matches(|c: char| !(c.is_ascii_digit() || c.is_ascii_hexdigit()));
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex byte"))
        .collect()
}

#[test]
fn d16a_s2_semantics_agree_on_both_backends() {
    let ir = compile_struct(S2_BODY);
    let rv = run_rv64(&ir);
    assert_eq!(rv, S2_EXPECTED, "rv64 backend bytes");
    #[cfg(feature = "execute")]
    {
        let vm = run_vm(S2_BODY);
        assert_eq!(vm, S2_EXPECTED, "VM bytecode bytes");
        assert_eq!(rv, vm, "backend parity");
    }
}

#[test]
fn d16a_plain_corpus_still_lowers_and_runs() {
    let ir = compile_plain(PLAIN_BODY);
    // the zoo body lowers + executes (a missed children() arm breaks the
    // plan or the web long before the bytes could matter)
    let out = run_rv64(&ir);
    assert!(!out.is_empty(), "plain corpus produced no output");
}

/// A wrapper parked in every shape-sensitive position the corpus can reach
/// (condition, arms, receiver, index, freeze source) lowers without any
/// "shape unexpected" — the regression face of the audit's p1–p9 class.
#[test]
fn d16a_no_shape_unexpected_anywhere() {
    let ir = compile_struct(S2_BODY);
    if let Err(e) = lower_body_mode(&ir, false, Rv64Mode::Im) {
        let msg = e.to_string();
        assert!(
            !msg.contains("shape unexpected"),
            "wrapper transparency regression: {msg}"
        );
        panic!("struct corpus must lower, got: {msg}");
    }
}

/// Token-shape sanity for the R2 helper the env came from (the contract
/// corpus doubles as its fixture): the kernel's env must resolve Point.
#[test]
fn d16a_env_resolves_declared_struct() {
    let env = s2_env();
    assert!(
        env.schema("Point").is_some(),
        "kernel_struct_env_for_kernel must expose the owning block's Point"
    );
}

/// The R2 library path (parse_func → ParseState::struct_env_for_kernel):
/// compiling the contract with NO injected kernel containers lowers the
/// rv64im body inside the ParseState scope. A pre-C3 compiler dies here
/// with "'Point' is not a declared struct" (the C3 grammar-visibility
/// error); with the wiring the kernel lowers through the rv64 backend and
/// the whole contract compiles.
#[test]
fn d16a_library_path_resolves_struct_table() {
    // success IS the assertion: a pre-C3 compiler rejects the source with
    // "'Point' is not a declared struct" at the kernel body's first struct
    // construct (the C3 grammar-visibility error).
    let (_out, _warnings) = crate::fitshc::compile_with_rv64im_and_warnings(S2_CONTRACT, &[])
        .unwrap_or_else(|e| panic!("library-path struct kernel must compile: {e}"));
}

/* ---------------- C3-B2 S1/S4 twins (D16-a extension) ---------------- *
 * The value-form (S1) and value-container (S4) bodies run in BOTH
 * backends and must produce byte-identical outputs — the R3 fold's
 * assembly, the bytes-slot field chains (R4), and the FrameBytes
 * container rows (the D11-a bytes law at container scale) all face the
 * interpreter here. */

/// S1: value-form construction (fixed + varlen frame segment), field
/// write, compound, freeze (`as bytes`), decode guard (`as Point`, the
/// A-family at the kernel's default L2 — the C1 total<=255 + C4
/// dispatch + bool normalization series), nested field read.
const S1_CONTRACT: &str = r#"contract C1 {
  struct Point { x: u64, y: u64 }
  struct VL { h: u64, t: bytes }
  function rv64im k() -> bytes {
    var p = Point { x: 1u64, y: 2u64 }
    p.x = 9u64
    p.y += p.x
    var d = (p as bytes) as Point
    var v = VL { h: 8u64, t: 0x010203 }
    return (p as bytes) ++ (d.y as bytes) ++ (v as bytes)
  }
}"#;

const S1_BODY: &str = r#"var p = Point { x: 1u64, y: 2u64 }
p.x = 9u64
p.y += p.x
var d = (p as bytes) as Point
var v = VL { h: 8u64, t: 0x010203 }
return (p as bytes) ++ (d.y as bytes) ++ (v as bytes)"#;

/// p after the write+compound = (9, 11); the decode guard reads y = 11
/// back; the varlen wire = BE(8) ++ len8(0x03) ++ 0x010203 (the D-S18
/// frame segment law).
const S1_EXPECTED: &[u8] = &[
    0, 0, 0, 0, 0, 0, 0, 9, // p.x
    0, 0, 0, 0, 0, 0, 0, 11, // p.y
    0, 0, 0, 0, 0, 0, 0, 11, // d.y (decoded)
    0, 0, 0, 0, 0, 0, 0, 8, // v.h
    3, // v.t len8
    1, 2, 3, // v.t
];

/// S4: container creation from inline fold-root elements (the
/// static_bytes_len oracle), element reads, `coll[i].x = v` patch,
/// `coll[i].x += v` compound, whole-element store, looped field reads.
const S4_CONTRACT: &str = r#"contract C4 {
  struct Point { x: u64, y: u64 }
  function rv64im k() -> bytes {
    var coll: list<Point> = [Point { x: 1u64, y: 2u64 }, Point { x: 3u64, y: 4u64 }]
    coll[0].x = 9u64
    coll[1].x += 5u64
    var a = coll[0]
    var b = coll[1]
    coll[0] = Point { x: 7u64, y: 8u64 }
    var i = 0u64
    var s = 0u64
    while i < 2 { s += coll[i].x + coll[i].y
      i += 1 }
    return (a as bytes) ++ (b as bytes) ++ (coll[0] as bytes) ++ (s as bytes)
  }
}"#;

const S4_BODY: &str = r#"var coll: list<Point> = [Point { x: 1u64, y: 2u64 }, Point { x: 3u64, y: 4u64 }]
coll[0].x = 9u64
coll[1].x += 5u64
var a = coll[0]
var b = coll[1]
coll[0] = Point { x: 7u64, y: 8u64 }
var i = 0u64
var s = 0u64
while i < 2 { s += coll[i].x + coll[i].y
  i += 1 }
return (a as bytes) ++ (b as bytes) ++ (coll[0] as bytes) ++ (s as bytes)"#;

/// a = the patched row (9, 2); b = the compounded row (8, 4); the stored
/// row (7, 8); s = (7+8) + (8+4) = 27.
const S4_EXPECTED: &[u8] = &[
    0, 0, 0, 0, 0, 0, 0, 9, // a.x
    0, 0, 0, 0, 0, 0, 0, 2, // a.y
    0, 0, 0, 0, 0, 0, 0, 8, // b.x
    0, 0, 0, 0, 0, 0, 0, 4, // b.y
    0, 0, 0, 0, 0, 0, 0, 7, // stored row x
    0, 0, 0, 0, 0, 0, 0, 8, // stored row y
    0, 0, 0, 0, 0, 0, 0, 27, // s
];

fn compile_s1(body: &str) -> IRNodeArray {
    compile_struct_env(body, kernel_env(S1_CONTRACT, "k"))
}

fn compile_s4(body: &str) -> IRNodeArray {
    compile_struct_env(body, kernel_env(S4_CONTRACT, "k"))
}

fn run_rv64_env(ir: &IRNodeArray) -> Vec<u8> {
    run_rv64(ir)
}

#[test]
fn d16a_s1_value_semantics_agree_on_both_backends() {
    let ir = compile_s1(S1_BODY);
    let rv = run_rv64_env(&ir);
    assert_eq!(rv, S1_EXPECTED, "rv64 backend bytes");
    #[cfg(feature = "execute")]
    {
        let vm = run_vm_env(S1_BODY, kernel_env(S1_CONTRACT, "k"));
        assert_eq!(vm, S1_EXPECTED, "VM bytecode bytes");
        assert_eq!(rv, vm, "backend parity");
    }
}

#[test]
fn d16a_s4_container_semantics_agree_on_both_backends() {
    let ir = compile_s4(S4_BODY);
    let rv = run_rv64_env(&ir);
    assert_eq!(rv, S4_EXPECTED, "rv64 backend bytes");
    #[cfg(feature = "execute")]
    {
        let vm = run_vm_env(S4_BODY, kernel_env(S4_CONTRACT, "k"));
        assert_eq!(vm, S4_EXPECTED, "VM bytecode bytes");
        assert_eq!(rv, vm, "backend parity");
    }
}
