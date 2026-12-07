//! O0 characterization: the RUNTIME face of the `assert_lines` compile switch
//! (plan §3.1 tail note, §6 O0 deliverable 1). `wp5_assert_lines_tests` pins
//! the compiled instruction mix; this file pins the compiled SEQUENCE end to
//! end through a real VM entry: with the switch on, a source `assert`/`abort`
//! runs as `REQ <line>, ..` and fails with `UserAbort(150): require failed:
//! <line>` — the trap kind is `require` and the trap value is the source
//! line, because kind reflects the executed instruction, not the source
//! statement (plan §3.1). O1's structured `trap.kind` must agree with these
//! texts.

#![cfg(test)]

use std::sync::Arc;

use crate::machine::test_ctx::TestCtx;
use crate::rt::{Bytecode, CodeType};
use crate::value::Value;

use super::compile_body::{CompiledCode, compile_body_with_macros};
use crate::lang::Tokenizer;

/// Compile a function body through the shared entry with the switch at
/// `assert_lines`, returning the runtime bytecode (same shared entry as
/// `wp5_assert_lines_tests`).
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

/// Run the compiled body through a real VM entry (`main_call`, the sandbox
/// face — it only skips the zero-return check; trap texts are identical on
/// the consensus entry). The compiled body opens with its one-slot param
/// prelude (`POP`), so one `PNIL` feeds it, exactly like a caller would.
fn run_body(src: &str, assert_lines: bool) -> Result<Value, sys::Error> {
    let mut codes = vec![Bytecode::PNIL as u8];
    codes.extend_from_slice(&compile_with_switch(src, assert_lines));
    let mut ctx = TestCtx::new();
    ctx.install_native_vm();
    crate::main_call(&mut ctx, CodeType::Bytecode, Arc::from(codes)).map(|(_, value)| value)
}

fn decoded_ops(codes: &[u8]) -> Vec<(Bytecode, Vec<u8>)> {
    crate::rt::decode_bytecode(codes)
        .expect("decodable")
        .into_iter()
        .map(|inst| (inst.op, inst.imm))
        .collect()
}

/// `assert 1 == 2` on source line 7 compiles to
/// `[POP, PU8 7, P1, P2, EQ, REQ, END]` and runs as
/// `require 7, 1 == 2`: the entry fails with
/// `UserAbort(150): require failed: 7u8` — kind `require`, value the line in
/// its natural width (PU8 7 → 7u8), Fault classification (AstSelect never
/// catches it).
#[test]
fn assert_lines_assert_runs_as_require_with_the_line_value() {
    let codes = compile_with_switch("\n\n\n\n\n\nassert 1 == 2\nend\n", true);
    assert_eq!(
        decoded_ops(&codes),
        vec![
            (Bytecode::POP, vec![]),
            (Bytecode::PU8, vec![7]),
            (Bytecode::P1, vec![]),
            (Bytecode::P2, vec![]),
            (Bytecode::EQ, vec![]),
            (Bytecode::REQ, vec![]),
            (Bytecode::END, vec![]),
        ],
        "assert_lines must lower `assert` to `REQ <line>, <cond>`"
    );
    let err = run_body("\n\n\n\n\n\nassert 1 == 2\nend\n", true).unwrap_err();
    assert!(
        err.is_fault() && !err.is_revert() && !err.is_abort(),
        "the rewritten assert is a require trap: {err}"
    );
    assert_eq!(err.as_str(), "UserAbort(150): require failed: 7u8");

    // A passing assert still succeeds end to end (sandbox face returns the
    // body's own value).
    let rv = run_body("assert 1 == 1\nreturn 3\nend\n", true).unwrap();
    assert_eq!(rv, Value::U8(3));
}

/// `abort` on source line 9 compiles to `[POP, PU8 9, PFALSE, REQ, END]`
/// (`require 9, false`) and fails with the SAME `UserAbort(150)` require
/// face (value = the line), not the `ThrowAbort(151)` face the plain ABT
/// opcode produces.
#[test]
fn assert_lines_abort_runs_as_require_false_with_the_line_value() {
    let codes = compile_with_switch("\n\n\n\n\n\n\n\nabort\nend\n", true);
    assert_eq!(
        decoded_ops(&codes),
        vec![
            (Bytecode::POP, vec![]),
            (Bytecode::PU8, vec![9]),
            (Bytecode::PFALSE, vec![]),
            (Bytecode::REQ, vec![]),
            (Bytecode::END, vec![]),
        ],
        "assert_lines must lower `abort` to `REQ <line>, false`"
    );
    let err = run_body("\n\n\n\n\n\n\n\nabort\nend\n", true).unwrap_err();
    assert!(err.is_fault(), "{err}");
    assert_eq!(err.as_str(), "UserAbort(150): require failed: 9u8");
}

/// Switch off (the pre-WP5 default): the same sources compile to AST/ABT and
/// merge to `ThrowAbort(151): VM return failed: nil`. The compile mode, not
/// the source statement, decides which trap face shows — the exact fact the
/// O1 trap.kind capture must preserve.
#[test]
fn assert_lines_off_keeps_the_plain_ast_abort_face() {
    let codes = compile_with_switch("\n\n\n\n\n\nassert 1 == 2\nend\n", false);
    assert_eq!(
        decoded_ops(&codes),
        vec![
            (Bytecode::POP, vec![]),
            (Bytecode::P1, vec![]),
            (Bytecode::P2, vec![]),
            (Bytecode::EQ, vec![]),
            (Bytecode::AST, vec![]),
            (Bytecode::END, vec![]),
        ],
    );
    let err = run_body("\n\n\n\n\n\nassert 1 == 2\nend\n", false).unwrap_err();
    assert!(err.is_fault(), "{err}");
    assert_eq!(err.as_str(), "ThrowAbort(151): VM return failed: nil");
    let err = run_body("\n\n\n\n\n\n\n\nabort\nend\n", false).unwrap_err();
    assert_eq!(err.as_str(), "ThrowAbort(151): VM return failed: nil");
}
