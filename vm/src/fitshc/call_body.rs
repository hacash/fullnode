//! T6: compile a `call { .. }` body into main-call bytecode.
//!
//! The body is not a contract function; it is the payload of a
//! ContractMainCall transaction. Differences from a normal function body:
//!
//! - `<name>.f()` / `<name>:f()` / `<name>::f()` resolve through lib bindings the runner
//!   injects up front (`lib <name> = <index>: <address>`): the array index here is the
//!   address-list index of the transaction, so the runner builds the addrlist
//!   in the same order.
//! - `assert <condition>` is rewritten to `require <line>, <condition>` — the receipt then
//!   reads `require failed: <line>` and the runner maps the line back to
//!   file, line and the assertion's original text.
//! - The body cannot return a value; a trailing `return nil` is appended so
//!   the main-call return check (`check_vm_return_value`) always sees Nil.

use field::Address;
use sys::{Ret, errf};

use super::compile_body::{CompiledCode, compile_body_with_macros};
use crate::rt::Token;
use crate::rt::Token::*;
use crate::rt::{KwTy, TokenSpan};

/// One injected lib binding: `lib <name> = <index>: <address>`. The index is the array
/// position in `libs`, which the runner mirrors in the transaction addrlist.
#[derive(Debug, Clone)]
pub struct CallBodyLib {
    pub name: String,
    /// `None` for the addrlist dummy at index 0 (the `by` account): the
    /// binding exists only to keep CALLEXT indices aligned with the addrlist.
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

/// `return` is a hard error in call bodies: the main-call entry only accepts
/// a Nil return (the compiler appends `return nil` itself), and FitSH has no
/// bare `return` spelling — a hand-written `return <value>` could only ever
/// fail the transaction.
///
/// TESTRT WP-H: public for the same reason as [`rewrite_asserts`] — the test
/// backend compiles test roots and main-call templates under this law.
pub fn check_no_returns(tokens: &[Token], spans: &[TokenSpan]) -> Ret<()> {
    for (i, token) in tokens.iter().enumerate() {
        if let Keyword(KwTy::Return) = token {
            let at = spans
                .get(i)
                .copied()
                .filter(|s| s.known())
                .map(|s| format!("{s}: "))
                .unwrap_or_default();
            return errf!(
                "{at}call body cannot `return`; the main-call entry accepts \
                 only nil and the compiler appends `return nil` itself — \
                 restructure the body instead of returning"
            );
        }
    }
    Ok(())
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
/// no `return`, trailing `return nil`, no empty-args prelude) plus WP-C
/// splicing. The test backend compiles test-root bodies (root + inline
/// helpers) and constant-folded main-call payloads (folded body + the
/// main-call unit's functions) through this entry, so both stay byte-shaped
/// like the frozen track's call bodies while bare-name calls into the unit
/// splice.
pub fn compile_call_body_unit(
    body_tokens: &[Token],
    body_spans: &[TokenSpan],
    libs: &[CallBodyLib],
    consts: &[(String, Box<dyn crate::IRNode>)],
    file: Option<&str>,
    unit_fns: Vec<crate::lang::SpliceFn>,
) -> Ret<Vec<u8>> {
    compile_call_body_unit_with_macros(body_tokens, body_spans, libs, consts, file, unit_fns, &[])
}

/// TESTRT WP-R4 (REFACTOR-LIST §0.3 decision 2): [`compile_call_body_unit`] with a
/// macro table — the test domain's `define` declarations ride the SAME
/// expansion pass the contract domain already uses
/// (`compile_body_with_macros` takes the table; the vm front end itself is
/// unchanged). Known boundary, by design: the driver's scans (run refs,
/// roles, contract names) operate on source tokens, so call points coming
/// out of a macro body get no static protection — runtime errors answer.
pub fn compile_call_body_unit_with_macros(
    body_tokens: &[Token],
    body_spans: &[TokenSpan],
    libs: &[CallBodyLib],
    consts: &[(String, Box<dyn crate::IRNode>)],
    file: Option<&str>,
    unit_fns: Vec<crate::lang::SpliceFn>,
    macros: &[super::state::MacroDef],
) -> Ret<Vec<u8>> {
    check_no_returns(body_tokens, body_spans)?;
    let (tokens, spans) = rewrite_asserts(body_tokens, body_spans)?;
    let lib_pairs: Vec<(String, Option<Address>)> =
        libs.iter().map(|l| (l.name.clone(), l.addr)).collect();
    if lib_pairs.len() > u8::MAX as usize {
        return errf!("too many call-body libs: max {}", u8::MAX);
    }

    // The body must end returning Nil (the main-call entry rejects any other
    // return value). If the body already terminates (abort, throw, `end`, or
    // an if/else whose branches all terminate) appending another statement
    // would be unreachable code — retry without it. NOTE: consts are not
    // name-reserved here (macro hygiene handles its own names).
    let attempts: [bool; 2] = [true, false];
    let mut last_err = None;
    for append_nil in attempts.iter() {
        let mut attempt_tokens = tokens.clone();
        let mut attempt_spans = spans.clone();
        if *append_nil {
            attempt_tokens.push(Keyword(KwTy::Return));
            attempt_tokens.push(Keyword(KwTy::Nil));
            attempt_spans.push(TokenSpan::NONE);
            attempt_spans.push(TokenSpan::NONE);
        }
        match compile_body_with_macros(
            attempt_tokens,
            Vec::new(),
            &lib_pairs,
            consts,
            false,
            macros,
            &attempt_spans,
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
        ) {
            Ok((_, CompiledCode::Bytecode(codes), _)) => return Ok(codes),
            Ok((_, CompiledCode::IrCode(_), _)) => {
                return errf!("call body compiled to IR (internal: bytecode expected)");
            }
            Err(e) => {
                let msg = e.to_string();
                if *append_nil && msg.contains("unreachable code") {
                    last_err = Some(msg);
                    continue;
                }
                return Err(e);
            }
        }
    }
    errf!(
        "call body failed to compile: {}",
        last_err.unwrap_or_else(|| "unknown error".to_string())
    )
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
                addr: None,
            },
            CallBodyLib {
                name: "Pool".to_string(),
                addr: Some(contract_addr(1)),
            },
            CallBodyLib {
                name: "MockOracle".to_string(),
                addr: Some(contract_addr(2)),
            },
        ]
    }

    #[test]
    fn plain_body_appends_return_nil() {
        let codes = compile("log('a', 1)", &[]).unwrap();
        // RET present; compiled bytecode always ends with the entry return.
        assert!(disasm_contains(&codes, Bytecode::RET));
    }

    #[test]
    fn return_is_rejected() {
        for src in ["return 5", "return", "if 1 > 0 { return }"] {
            let err = match compile(src, &[]) {
                Ok(_) => panic!("expected return error for {src}"),
                Err(e) => e.to_string(),
            };
            assert!(err.contains("cannot `return`"), "{err} (src={src})");
        }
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
        // All-terminating if/else: appending `return nil` would be
        // unreachable; the retry path must handle it.
        compile("if 1 > 0 { abort } else { throw 1 }", &[]).expect("all-terminated if/else");
    }
}
