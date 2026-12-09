//! T5: `fitshc fn` inspection mode — only the target function's body is
//! compiled, everything else registers its signature; a contract with
//! errors elsewhere still compiles for the target.
use super::*;

const SRC: &str = "pragma fitsh 1.0.0\n\
contract Probe {\n\
    function good(a: u64) -> u64 { return a + 1 }\n\
    function broken(b: u64) -> u64 { return missing_name }\n\
    abstract PermitHACD(to: address, count: u32, names: bytes) { require 1001, true }\n\
    function external entry(x: bytes) -> bytes { return self.good(1) as bytes }\n\
}\n";

fn sto_of(output: &FitshCompileOutput) -> crate::contract::ContractSto {
    output.0.clone().into_sto()
}

fn code_of(output: &FitshCompileOutput, name: &str) -> Option<Vec<u8>> {
    let sign = crate::rt::calc_func_sign(name);
    sto_of(output)
        .userfuncs
        .iter()
        .find(|f| f.sign.0 == sign)
        .map(|f| f.code_stuff.data.to_vec())
}

/// The full compile fails (broken function), the only_fn compile of
/// `good` succeeds and yields its code — and only the target's code
/// lands in the contract.
#[test]
fn only_fn_compiles_the_target_despite_errors_elsewhere() {
    assert!(compile(SRC).is_err(), "full compile must fail");
    let (out, _warnings, lines) =
        compile_only_fn_at("c.fitsh", SRC, "good", &[], &[], &[]).unwrap();
    let code = code_of(&out, "good").expect("good compiled");
    assert!(!code.is_empty());
    assert_eq!(code_of(&out, "broken"), None, "non-targets are skipped");
    assert_eq!(code_of(&out, "entry"), None);
    assert_eq!(
        sto_of(&out).abstcalls.as_list().len(),
        0,
        "abstracts skipped"
    );
    // line range covers `function good(...) -> u64 { ... }` = lines 3..3
    assert_eq!(lines, Some((3, 3)));
}

/// The target's own body error surfaces with its position; the target
/// function's own compile is still the error authority.
#[test]
fn only_fn_reports_the_target_own_errors() {
    let err = match compile_only_fn_at("c.fitsh", SRC, "broken", &[], &[], &[]) {
        Ok(_) => panic!("target's own error must surface"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("missing_name"), "{err}");
    assert!(err.contains("c.fitsh:4:"), "{err}");
}

/// Line range spans a multi-line body (entry, lines 6..6 in SRC — single
/// line each; build a multi-line one).
#[test]
fn only_fn_line_range_spans_the_body() {
    let src = "pragma fitsh 1.0.0\ncontract P {\n    function f(x: u64) -> u64 {\n        var t = x + 1\n        return t\n    }\n    function g() { return 1 }\n}\n";
    let (out, _, lines) = compile_only_fn_at("p.fitsh", src, "f", &[], &[], &[]).unwrap();
    assert!(code_of(&out, "f").is_some());
    assert_eq!(lines, Some((3, 6)));
}

/// A split (bodyless) target works through external_bodies exactly like
/// the full compile; other bodyless declarations may stay unsupplied.
#[test]
fn only_fn_target_takes_its_external_body() {
    let entry = "pragma fitsh 1.0.0\ncontract S {\n    function ping(a: u64) -> u64\n    function other(b: u64) -> u64\n}\n";
    let ping_body = "function ping(a: u64) -> u64 {\n    return a + 1\n}\n".to_string();
    let bodies = vec![ExternalBody {
        name: "ping".to_string(),
        file: "ping.fi".to_string(),
        text: ping_body,
    }];
    let (out, _, lines) = compile_only_fn_at("s.fitsh", entry, "ping", &[], &bodies, &[]).unwrap();
    assert!(code_of(&out, "ping").is_some());
    assert_eq!(code_of(&out, "other"), None, "other stays uncompiled");
    assert_eq!(lines, Some((3, 3)));
}

/// Unknown target: nothing compiles, but the parse itself succeeds (the
/// CLI reports "not found" against the declaration inventory).
#[test]
fn only_fn_unknown_target_compiles_nothing() {
    let (out, _, lines) = compile_only_fn_at("c.fitsh", SRC, "nosuch", &[], &[], &[]).unwrap();
    assert_eq!(sto_of(&out).userfuncs.as_list().len(), 0);
    assert_eq!(lines, None);
}

/// Body statistics from the decoded runtime stream: instructions counted,
/// slot high-water mark derived (GET0..GET3, GET/PUT/ALLOC, XOP/XLG).
#[test]
fn runtime_bytecode_stats_counts_instructions_and_slots() {
    // hand-built: PUSH_U8 3, ALLOC 0, LOCAL_GET 0, LOCAL_GET 1, XOP ADD,0, RET
    use crate::rt::Bytecode::*;
    let mut codes = vec![PU8 as u8, 3, ALLOC as u8, 0, GET0 as u8, GET1 as u8];
    codes.push(XOP as u8);
    codes.push(crate::rt::encode_local_operand_mark(crate::rt::LxOp::Add, 0).unwrap());
    codes.push(RET as u8);
    let stats = crate::fitshc::runtime_bytecode_stats(&codes).unwrap();
    assert_eq!(stats.instructions, 6);
    assert_eq!(stats.slots, 2, "GET1 touches slot 1 -> slots = 2");
    // no slots at all
    let bare = vec![P0 as u8, RET as u8];
    let stats = crate::fitshc::runtime_bytecode_stats(&bare).unwrap();
    assert_eq!(stats.instructions, 2);
    assert_eq!(stats.slots, 0);
}

/// The declaration inventory used by `fn --all`: source order, rv64im
/// marker, parameter shapes and rendered signature lines.
#[test]
fn collect_func_decls_lists_every_function_in_order() {
    let src = "pragma fitsh 1.0.0\ncontract D {\n    function external ping(a: u64) -> u64 { return a }\n    function pair(a, b) { }\n    function rv64im hash(data: bytes) -> bytes = 0x0102\n    function none() { }\n}\n";
    let decls = crate::fitshc::collect_func_decls(src).unwrap();
    let names: Vec<(&str, bool)> = decls
        .iter()
        .map(|d| (d.name.as_str(), d.is_rv64im))
        .collect();
    assert_eq!(
        names,
        vec![
            ("ping", false),
            ("pair", false),
            ("hash", true),
            ("none", false),
        ]
    );
    assert_eq!(decls[0].shape, crate::rt::FnParamShape::Typed(1));
    assert_eq!(decls[1].shape, crate::rt::FnParamShape::Untyped(2));
    assert_eq!(decls[3].shape, crate::rt::FnParamShape::Zero);
    assert_eq!(
        crate::fitshc::render_sig_tokens(&decls[0].sig_tokens),
        "function external ping(a: u64) -> u64"
    );
    assert_eq!(decls[0].line, 3);
}
