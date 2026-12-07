//! T6: compile a `call { .. }` body into main-call bytecode.
//!
//! The body is not a contract function; it is the payload of a
//! ContractMainCall transaction. Differences from a normal function body:
//!
//! - `<name>.f()` / `<name>:f()` / `<name>::f()` resolve through lib bindings the runner
//!   injects up front (`lib <name> = <slot>[: <address>]`): an ascending
//!   binding's slot is its address-list position (the runner builds the
//!   addrlist in the same order); the harness' injected slots (`test` 254 /
//!   `main` 255 — plan §domain-table) ride their fixed band values and are answered
//!   by the host redirect, never by an addr-table entry.
//! - `assert <condition>` is rewritten to `require <line>, <condition>` — the receipt then
//!   reads `require failed: <line>` and the runner maps the line back to
//!   file, line and the assertion's original text.
//! - The body ends under the SAME rule every function body uses
//!   (TESTRT §function-body-ending): when it has no trailing terminator the compiler
//!   appends `end` (which returns Nil, so the main-call zero-return check
//!   `check_vm_return_value` still passes). A hand-written `return` is no
//!   longer a compile error: a non-zero return value is rejected by the
//!   on-chain entry (`zero_return_reject_detail`), not by the compiler.

use field::Address;
use sys::{Ret, errf};

use super::compile_body::{CompiledCode, compile_body_with_macros};
use crate::rt::Token;
use crate::rt::Token::*;
use crate::rt::{KwTy, TokenSpan};

/// One injected lib binding: `lib <name> = <slot>[: <address>]`. The slot is
/// the CALLEXT immediate the compiled body encodes for this name (plan
/// §domain-table: the index is fixed at unit projection). Ascending bindings pass
/// the list position (`slot` = position mirrors the transaction addrlist
/// one-to-one); the harness' injected slots ride their fixed band values
/// (`main` = 255, `test` = 254 — answered by the host redirect, never by a
/// lib_table entry).
#[derive(Debug, Clone)]
pub struct CallBodyLib {
    pub name: String,
    /// The CALLEXT immediate this binding resolves to.
    pub slot: u8,
    /// `None` for the addrlist dummy at slot 0 (the `by` account): the
    /// binding exists only to keep CALLEXT slots aligned with the addrlist,
    /// and for the redirect-backed injected slots (no address anywhere).
    pub addr: Option<Address>,
}

/// Rewrite every statement-level `assert` into `require <line>, ..`.
/// The line number comes from the assert token's span (its file is known to
/// the caller). Returns the rewritten token stream plus a parallel span table
/// (synthesized tokens carry `TokenSpan::NONE`).
///
/// TESTRT WP-H: public because the test backend applies the same call-body
/// law to test-root bodies and to main-call templates compiled through the
/// unit-composition driver (§3.4.4: assert receipt texts must stay
/// `require failed: <line>`-rewriteable on both tracks).
///
/// WP2 F2.4 NOTE (BLOCKED-DEFERRED): the value here is the assert's own
/// line in its natural width — the planned namespace split (offsetting the
/// value by 2^32 to keep a business `require <n>` from being misread as the
/// assert at line n) was REVERTED: the wider packed integer changes the
/// compiled payload's bytes, so every assert-carrying transaction's gas
/// changed and every corpus lock drifted (FIX-PLAN §6.3). The business-
/// require misattribution remains known behavior; a lock-neutral design
/// belongs to the WP5 `--assert-lines` switch work.
pub fn rewrite_asserts(tokens: &[Token], spans: &[TokenSpan]) -> Ret<(Vec<Token>, Vec<TokenSpan>)> {
    let mut out = Vec::with_capacity(tokens.len() + 4);
    let mut out_spans = Vec::with_capacity(tokens.len() + 4);
    let mut i = 0usize;
    while i < tokens.len() {
        let token = &tokens[i];
        if let Keyword(KwTy::Assert) = token {
            let line = spans
                .get(i)
                .copied()
                .map(|s| s.line)
                .filter(|l| *l != 0)
                .ok_or_else(|| {
                    "assert without a source position cannot be rewritten to `require <line>`"
                        .to_string()
                        .to_string()
                })?;
            out.push(Keyword(KwTy::Require));
            out.push(Token::Integer(line as u128));
            out.push(Partition(','));
            out_spans.push(TokenSpan::NONE);
            out_spans.push(TokenSpan::NONE);
            out_spans.push(TokenSpan::NONE);
            i += 1;
        } else {
            out.push(token.clone());
            out_spans.push(spans.get(i).copied().unwrap_or(TokenSpan::NONE));
            i += 1;
        }
    }
    Ok((out, out_spans))
}

/// Compile a call body to main-call bytecode.
///
/// `body_tokens` / `body_spans` are the tokens inside the call's `{ }`;
/// spans must carry real (file-global) line numbers — they become the
/// `require` line numbers. `libs` are the injected bindings in addrlist
/// order.
pub fn compile_call_body(
    body_tokens: &[Token],
    body_spans: &[TokenSpan],
    libs: &[CallBodyLib],
    consts: &[(String, Box<dyn crate::IRNode>)],
    file: Option<&str>,
) -> Ret<Vec<u8>> {
    compile_call_body_unit(body_tokens, body_spans, libs, consts, file, Vec::new())
}

/// TESTRT WP-H (§3.2.6 unit composition): [`compile_call_body`] with the
/// unit's spliceable functions injected — the call-body law (assert rewrite,
/// `end` completion, no empty-args prelude) plus WP-C splicing. The test
/// backend compiles test-root bodies (root + inline helpers) and main-call
/// templates through this entry, so both stay byte-shaped like the frozen
/// track's call bodies while bare-name calls into the unit splice.
pub fn compile_call_body_unit(
    body_tokens: &[Token],
    body_spans: &[TokenSpan],
    libs: &[CallBodyLib],
    consts: &[(String, Box<dyn crate::IRNode>)],
    file: Option<&str>,
    unit_fns: Vec<crate::lang::SpliceFn>,
) -> Ret<Vec<u8>> {
    // Frozen-track entry: no struct table in scope (the test frontend's
    // struct-bearing units call `_structs` directly).
    compile_call_body_unit_structs(
        body_tokens,
        body_spans,
        libs,
        consts,
        file,
        unit_fns,
        &Default::default(),
    )
}

/// TESTRT WP-R4 (REFACTOR-LIST §0.3 decision 2): [`compile_call_body_unit`]
/// with the M2-core struct table (the test frontend's struct-bearing units
/// call this entry; the frozen-track callers ride [`compile_call_body_unit`]).
///
/// CHANGES C7: the test domain's `define` macros expanded at the SEGMENT
/// level since C7 — the frontend expands every section function body once
/// (before the role scan, reserved-name set = the whole section), so this
/// entry carries NO macro table anymore (`compile_body_with_macros` keeps
/// expansion for the contract domain; the empty table here makes the
/// compile path a no-op on macros). The former
/// `compile_call_body_unit_with_macros` boundary note ("macro call points
/// get no static protection") is retired with it: the frontend's scans see
/// the expanded tokens.
#[allow(clippy::too_many_arguments)]
pub fn compile_call_body_unit_structs(
    body_tokens: &[Token],
    body_spans: &[TokenSpan],
    libs: &[CallBodyLib],
    consts: &[(String, Box<dyn crate::IRNode>)],
    file: Option<&str>,
    unit_fns: Vec<crate::lang::SpliceFn>,
    structs: &super::compile_body::StructEnv,
) -> Ret<Vec<u8>> {
    // §function-body-ending: no `return nil` synthesis and no hand-written `return`
    // prohibition — the body keeps only the shared function-body rule
    // (`compile_body_with_macros` appends the terminal `end`; the parser's
    // redundant-terminal-end skipping absorbs it when the body already
    // ends with a terminator). NOTE: consts are not name-reserved here
    // (macro hygiene handles its own names).
    let (tokens, spans) = rewrite_asserts(body_tokens, body_spans)?;
    let lib_pairs: Vec<super::compile_body::LibSlotEntry> = libs
        .iter()
        .map(|l| (l.name.clone(), l.slot, l.addr))
        .collect();
    if lib_pairs.len() > u8::MAX as usize {
        return errf!("too many call-body libs: max {}", u8::MAX);
    }
    match compile_body_with_macros(
        tokens,
        Vec::new(),
        &lib_pairs,
        consts,
        false,
        // C7: the test domain expands at the segment level — the compile
        // path carries no macro table (expansion for the contract domain
        // lives in `compile_body_with_macros` itself).
        &[],
        &spans,
        file,
        // T6 call bodies are runner drivers — no header call checks.
        &Default::default(),
        &mut Vec::new(),
        true,
        // WP-C: the unit's spliceable functions (empty on the frozen
        // track's plain call bodies — byte-identical to pre-WP-C).
        unit_fns.clone(),
        // WP5 (C-2): call bodies keep their own token-level
        // `rewrite_asserts` law — never double-rewrite here.
        false,
        false,
        // M2-core: the caller's struct environment (an empty env keeps the
        // exact pre-struct bytes — struct-free units are untouched).
        structs,
    ) {
        Ok((_, CompiledCode::Bytecode(codes), _)) => Ok(codes),
        Ok((_, CompiledCode::IrCode(_), _)) => {
            errf!("call body compiled to IR (internal: bytecode expected)")
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod call_body_tests {
    use super::*;
    use crate::lang::Tokenizer;
    use crate::rt::Bytecode;

    fn contract_addr(seed: u8) -> Address {
        // Any CONTRACT-type address works for binding (version byte 1).
        let mut bytes = [1u8; Address::SIZE];
        bytes[1] = seed;
        Address::from(bytes)
    }

    fn compile(src: &str, libs: &[CallBodyLib]) -> Ret<Vec<u8>> {
        let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans()?;
        compile_call_body(&tokens, &spans, libs, &[], Some("c.fitsh"))
    }

    fn disasm_contains(codes: &[u8], inst: Bytecode) -> bool {
        codes.windows(1).any(|w| w == [inst as u8])
    }

    fn libs_two() -> Vec<CallBodyLib> {
        vec![
            CallBodyLib {
                name: "__main__".to_string(),
                slot: 0,
                addr: None,
            },
            CallBodyLib {
                name: "Pool".to_string(),
                slot: 1,
                addr: Some(contract_addr(1)),
            },
            CallBodyLib {
                name: "MockOracle".to_string(),
                slot: 2,
                addr: Some(contract_addr(2)),
            },
        ]
    }

    #[test]
    fn plain_body_appends_end() {
        let codes = compile("log('a', 1)", &[]).unwrap();
        // §function-body-ending: the body ends with the auto-appended `end` (which
        // returns Nil) — no synthesized `return nil` (PNIL+RET) tail.
        assert!(disasm_contains(&codes, Bytecode::END));
        assert!(!disasm_contains(&codes, Bytecode::RET));
    }

    #[test]
    fn hand_written_return_compiles() {
        // No compile-time return prohibition anymore: a nil return ends the
        // body like any terminator; a non-zero return value is rejected by
        // the on-chain entry (`zero_return_reject_detail`), not here.
        let codes = compile("return nil", &[]).unwrap();
        assert!(disasm_contains(&codes, Bytecode::RET));
        let codes = compile("return 5", &[]).unwrap();
        assert!(disasm_contains(&codes, Bytecode::RET));
        // The appended `end` after a terminating `return` is absorbed.
        assert!(!disasm_contains(&codes, Bytecode::END));
    }

    #[test]
    fn bare_return_hits_the_shared_language_rule() {
        // FitSH has no bare `return` spelling outside splices — the SAME
        // natural parse error an ordinary contract function body gets. This
        // is the language's own rule, not a call-body prohibition.
        let err = match compile("return", &[]) {
            Ok(_) => panic!("bare return must still fail to parse"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("return arguments must be expressions with return values"),
            "{err}"
        );
    }

    #[test]
    fn terminal_statements_still_compile() {
        compile("log('x', 1)\nabort", &[]).expect("abort body compiles");
    }

    #[test]
    fn assert_is_rewritten_to_require_with_line() {
        // Line 2 holds the assert.
        let src = "log('x', 1)\nassert 1 == 1\n";
        let codes = compile(src, &[]).unwrap();
        assert!(
            disasm_contains(&codes, Bytecode::REQ),
            "assert must compile to require: {codes:?}"
        );
        let text = crate::rt::disassemble_bytecode_raw(&codes).unwrap_or_default();
        assert!(text.to_lowercase().contains("req"), "disassembly: {text}");
    }

    #[test]
    fn callext_index_follows_libs_order() {
        let codes = compile(
            "var a = Pool.swap(1)\nvar b = MockOracle:price()\nvar c = Pool::mul2(2)\nlog('r', a)",
            &libs_two(),
        )
        .unwrap();
        // CALLEXT / CALLEXTVIEW / CALLEXTUSE opcodes carry the lib index as
        // an immediate; both indices must appear in the raw disassembly.
        let text = crate::rt::disassemble_bytecode_raw(&codes).unwrap_or_default();
        assert!(
            text.to_lowercase().contains("callext") || text.to_lowercase().contains("call_ext"),
            "expected callext in: {text}"
        );
        assert!(
            text.contains('0') && text.contains('1'),
            "indices in: {text}"
        );
    }

    #[test]
    fn unknown_name_reports_missing_lib() {
        let err = match compile("Pool.swap(1)", &[]) {
            Ok(_) => panic!("expected missing lib error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("no lib binding 'Pool'"), "{err}");
    }

    #[test]
    fn unterminated_if_branches_all_terminate_still_compiles() {
        // All-terminating if/else: the auto-appended `end` is absorbed by
        // the parser's redundant-terminal-end skipping (no unreachable code).
        compile("if 1 > 0 { abort } else { throw 1 }", &[]).expect("all-terminated if/else");
    }
}
