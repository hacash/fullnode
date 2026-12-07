//! WP5 (C-2): the opt-in contract `assert`/`abort` source-line switch.
//!
//! FIX-PLAN WP5 verification matrix at the parser/IR layer:
//!
//! - switch off (default) — the statement branches emit the pre-WP5
//!   `AST`/`ABT` bytecode; this file pins that the wrapper path (assert_lines
//!   plumbed as `false`) is byte-identical to the legacy `compile_body` entry;
//! - switch on — `assert <cond>` emits `REQ <line>, <cond>` and `abort` emits
//!   `REQ <line>, false`; the line is the statement token's source line;
//! - switch on without source spans is a loud error (no fabricated line).
//!
//! The receipt-level end-to-end matrix (contract assert/abort failures, call
//! bodies untouched, include fragments, `--debug` lock-free) lives in the
//! corpus repository: `fullnodetest/fitshc-tests/tests/wp5_assertlines.rs`
//! (CLI driven).

use super::compile_body::{CompiledCode, compile_body, compile_body_with_macros};
use crate::lang::Tokenizer;
use crate::rt::Bytecode;

/// Compile a function body through the shared entry with the switch at
/// `assert_lines`, returning the runtime bytecode.
fn compile_with_switch(src: &str, assert_lines: bool) -> Vec<u8> {
    let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
    let mut warnings = Vec::new();
    let (_, compiled, _) = compile_body_with_macros(
        tokens,
        Vec::new(),
        &[],
        &[],
        false,
        &[],
        &spans,
        None,
        &Default::default(),
        &mut warnings,
        false,
        Vec::new(),
        assert_lines,
        false,
        &Default::default(),
    )
    .expect("body compiles");
    match compiled {
        CompiledCode::Bytecode(bts) => bts,
        CompiledCode::IrCode(_) => panic!("bytecode expected"),
    }
}

fn ops(codes: &[u8]) -> Vec<Bytecode> {
    crate::rt::decode_bytecode(codes)
        .expect("decodable")
        .into_iter()
        .map(|i| i.op)
        .collect()
}

fn decoded(codes: &[u8]) -> Vec<crate::rt::DecodedInst> {
    crate::rt::decode_bytecode(codes).expect("decodable")
}

/// A body whose `assert` sits on source line 7 (the push of `7` is `PU8 7`;
/// lines 0..=3 would use the dedicated `P0..P3` opcodes).
const ASSERT_LINE_7: &str = "\n\n\n\n\n\nassert 1 == 2\nend\n";
/// Same shape, `assert` on source line 5.
const ASSERT_LINE_5: &str = "\n\n\n\nassert 1 == 2\nend\n";
/// `abort` on source line 9.
const ABORT_LINE_9: &str = "\n\n\n\n\n\n\n\nabort\nend\n";

#[test]
fn assert_lines_off_is_byte_identical_to_the_legacy_entry() {
    for src in [
        "assert 1 == 1\nend\n",
        "return 1\n",
        "var x = 1\nassert x > 0\nend\n",
        "abort\n",
        "while 0 > 1 { abort }\nend\n",
    ] {
        let tokens = Tokenizer::new(src.as_bytes()).parse().unwrap();
        let (_, legacy, _) = compile_body(tokens, Vec::new(), &[], &[], false).unwrap();
        let legacy = match legacy {
            CompiledCode::Bytecode(b) => b,
            CompiledCode::IrCode(_) => panic!("bytecode expected"),
        };
        assert_eq!(
            compile_with_switch(src, false),
            legacy,
            "assert-lines off must keep the pre-WP5 bytecode: {src:?}"
        );
    }
}

#[test]
fn assert_lines_on_turns_assert_into_require_with_the_source_line() {
    let off = compile_with_switch(ASSERT_LINE_7, false);
    let on = compile_with_switch(ASSERT_LINE_7, true);
    assert_ne!(off, on, "the switch must change assert compilation");
    assert!(
        ops(&off).contains(&Bytecode::AST),
        "off: assert compiles to AST"
    );
    assert!(
        !ops(&off).contains(&Bytecode::REQ),
        "off: no REQ from assert"
    );
    assert!(
        ops(&on).contains(&Bytecode::REQ),
        "on: assert compiles to REQ"
    );
    assert!(!ops(&on).contains(&Bytecode::AST), "on: no AST from assert");
    // The error value is the assert's own source line (7), pushed as PU8 7.
    let line_push = decoded(&on)
        .into_iter()
        .find(|i| i.op == Bytecode::PU8 && i.imm.first() == Some(&7));
    assert!(
        line_push.is_some(),
        "on: the require error value must be the source line 7, got: {:?}",
        crate::rt::disassemble_bytecode_raw(&on).unwrap_or_default()
    );
}

#[test]
fn assert_lines_on_reports_each_statement_own_line() {
    // Two bodies differing only in where the assert sits must compile to
    // different payloads under the switch (the line is materialized), and to
    // identical payloads with it off (the line is absent).
    let a_off = compile_with_switch(ASSERT_LINE_5, false);
    let b_off = compile_with_switch(ASSERT_LINE_7, false);
    assert_eq!(a_off, b_off, "off: the source line never reaches the code");
    let a_on = compile_with_switch(ASSERT_LINE_5, true);
    let b_on = compile_with_switch(ASSERT_LINE_7, true);
    assert_ne!(a_on, b_on, "on: the source line is materialized");
}

#[test]
fn assert_lines_on_turns_abort_into_require_false_with_the_source_line() {
    let off = compile_with_switch(ABORT_LINE_9, false);
    let on = compile_with_switch(ABORT_LINE_9, true);
    assert!(ops(&off).contains(&Bytecode::ABT), "off: abort is ABT");
    assert!(
        !ops(&off).contains(&Bytecode::REQ),
        "off: no REQ from abort"
    );
    assert!(ops(&on).contains(&Bytecode::REQ), "on: abort is REQ");
    assert!(!ops(&on).contains(&Bytecode::ABT), "on: no ABT");
    assert!(
        ops(&on).contains(&Bytecode::PFALSE),
        "on: abort's require condition is the constant false"
    );
    let line_push = decoded(&on)
        .into_iter()
        .find(|i| i.op == Bytecode::PU8 && i.imm.first() == Some(&9));
    assert!(
        line_push.is_some(),
        "on: the require error value must be the source line 9, got: {:?}",
        crate::rt::disassemble_bytecode_raw(&on).unwrap_or_default()
    );
}

#[test]
fn assert_lines_on_without_source_spans_is_a_loud_error() {
    // The spanless path (Syntax::new) has no line to report: a fabricated
    // value would silently mis-attribute, so compilation must fail.
    let tokens = Tokenizer::new(b"assert 1 == 1\n").parse().unwrap();
    let mut warnings = Vec::new();
    let result = compile_body_with_macros(
        tokens,
        Vec::new(),
        &[],
        &[],
        false,
        &[],
        &[],
        None,
        &Default::default(),
        &mut warnings,
        false,
        Vec::new(),
        true,
        false,
        &Default::default(),
    );
    let err = match result {
        Ok(_) => panic!("assert-lines without spans must fail"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("no source position"),
        "error must explain the missing position, got: {err}"
    );
}
