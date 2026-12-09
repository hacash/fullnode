//! The shared function-body compile pipeline: every fitsh body (contract
//! functions, abstract hooks, call bodies, test units, kernel payloads)
//! funnels through [`compile_body_with_macros`] — macro expansion
//! ([`super::macro_expand`]), the auto-appended terminal `end`, the
//! hand-written-`param` guard, `Syntax` option wiring (libs, consts,
//! params, header call checks, unit splices, struct environment), the
//! parse, and the C9 emission window that closes into IR or bytecode.
//!
//! Dependency direction: token/AST work below this module is
//! [`crate::lang::Syntax`]; the wrapper family above (`compile_body`,
//! `compile_unit_body`, `compile_body_with_spans`,
//! the call-body entries in [`super::call_body`]) only projects caller
//! shapes onto this one pipeline.

use super::state::MacroDef;
use crate::IRNode;
use crate::ir::{IRNodeArray, convert_ir_to_runtime_bytecode, drop_irblock_wrap};
use crate::lang::Syntax;
use crate::rt::{KwTy, SourceMap, Token, TokenSpan, verify_bytecodes};
use crate::value::ValueTy;
use dyn_clone::clone_box;
use field::Address;
use sys::Ret;

/// Compiled code result - either IR codes or bytecodes
pub enum CompiledCode {
    IrCode(Vec<u8>),
    Bytecode(Vec<u8>),
}

pub use crate::lang::syntax::{GuardLevel, StructEnv};

/// One projected lib binding of a compile unit: `(name, slot, address)`
/// (plan §domain-table: call indexes are fixed when the unit projects its domain
/// table, so the slot rides the binding, not the list position). Ascending
/// projections pass `slot` = list position (the historical law — contract
/// library rows, maincall referenced contracts); injected bindings pass
/// their fixed band slots (`debug` segments' `main` = 255 / `test` = 254).
pub type LibSlotEntry = (String, u8, Option<Address>);

/// Project ascending `(name, address)` lib bindings to the slot-entry form
/// (slot = list position, address always present) — the historical law the
/// contract/abstract-function callers and the pre-slot compile wrappers
/// share.
pub(super) fn libs_to_slot_entries(libs: &[(String, Address)]) -> Vec<LibSlotEntry> {
    libs.iter()
        .enumerate()
        .map(|(i, (n, a))| (n.clone(), i as u8, Some(*a)))
        .collect()
}

/// T5: instruction / local-slot statistics of one compiled body's runtime
/// bytecode — the numbers `fitshc fn --stats` and `fn --all --json` report.
/// Derived purely from the decoded instruction stream, so it works for both
/// encodings (bytecode bodies and converted IR bodies) without touching the
/// compiler's signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyStats {
    /// Number of decoded instructions.
    pub instructions: usize,
    /// Highest local slot index touched + 1 (0 when the body uses no slots).
    pub slots: usize,
}

/// T5: decode `codes` and count instructions plus the local-slot high-water
/// mark (GET0..GET3, GET/PUT/ALLOC immediates, XOP/XLG operand marks).
pub fn runtime_bytecode_stats(codes: &[u8]) -> Ret<BodyStats> {
    use crate::rt::Bytecode::*;
    let insts = crate::rt::decode_bytecode(codes)?;
    let mut slots = 0usize;
    for inst in &insts {
        match inst.op {
            GET0 | GET1 | GET2 | GET3 => {
                slots = slots.max((inst.op as u8 - GET0 as u8) as usize + 1);
            }
            GET | PUT | ALLOC => {
                if let Some(&s) = inst.imm.first() {
                    slots = slots.max(s as usize + 1);
                }
            }
            XOP => {
                if let Some(&m) = inst.imm.first() {
                    let (_, idx) = crate::rt::decode_local_operand_mark(m);
                    slots = slots.max(idx as usize + 1);
                }
            }
            XLG => {
                if let Some(&m) = inst.imm.first() {
                    let (_, idx) = crate::rt::decode_local_logic_mark(m);
                    slots = slots.max(idx as usize + 1);
                }
            }
            _ => {}
        }
    }
    Ok(BodyStats {
        instructions: insts.len(),
        slots,
    })
}

#[cfg(test)]
mod compile_body_tests {
    use super::*;
    use crate::lang::Tokenizer;

    #[test]
    fn parse_const_bytes_keeps_first_byte() {
        let parsed = crate::lang::parse_const_literal(Token::Bytes(vec![0x57, 0x54, 0x59]), None)
            .unwrap()
            .node;
        let expected = crate::ir::push_bytes(&vec![0x57, 0x54, 0x59]).unwrap();
        assert_eq!(parsed.serialize().unwrap(), expected.serialize().unwrap());
    }

    #[test]
    fn rejects_contract_lib_count_overflow() {
        let body_tokens = Tokenizer::new(b"return 1").parse().unwrap();
        let addr = Address::from_readable("emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS").unwrap();
        let libs: Vec<_> = (0..=u8::MAX as usize)
            .map(|idx| (format!("L{}", idx), addr.clone()))
            .collect();
        let err = match compile_body(body_tokens, vec![], &libs, &[], true) {
            Ok(_) => panic!("compile_body should fail for overflowing lib count"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("too many contract libs: max 255"));
    }

    #[test]
    fn manual_param_block_with_empty_signature_compiles() {
        let body_tokens = Tokenizer::new(b"param { a b }\nreturn a + b")
            .parse()
            .unwrap();
        let _ = compile_body(body_tokens, vec![], &[], &[], true).unwrap();
    }

    /// WP2 F2.11-4: a hand-written `param { .. }` block combined with
    /// declared typed parameters is a compile error — the param block IS
    /// the prelude, so both together would bind the names twice (the legal
    /// param-block form is the decompiled body's, which recompiles with an
    /// empty signature, as the test above pins).
    #[test]
    fn manual_param_block_with_typed_signature_is_an_error() {
        let body_tokens = Tokenizer::new(b"param { a b }\nreturn a + b")
            .parse()
            .unwrap();
        let err = match compile_body(
            body_tokens,
            vec![
                ("a".to_string(), ValueTy::U64),
                ("b".to_string(), ValueTy::U64),
            ],
            &[],
            &[],
            true,
        ) {
            Ok(_) => panic!("param block + typed signature must fail"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("hand-written `param { .. }` block"), "{err}");
    }

    fn compile_bytes(src: &[u8]) -> Vec<u8> {
        let tokens = Tokenizer::new(src).parse().unwrap();
        match compile_body(tokens, vec![], &[], &[], false).unwrap() {
            (_, CompiledCode::Bytecode(bts), _) => bts,
            _ => unreachable!(),
        }
    }

    /// A body relying on the auto-appended `end` and the same body with the
    /// terminator hand-written must compile to identical bytecode — the
    /// appended token is absorbed whenever a terminal statement is present.
    #[test]
    fn auto_end_byte_identical_with_hand_written_terminal() {
        let pairs: Vec<(&[u8], &[u8])> = vec![
            (b"return 1", b"return 1 end"),
            (b"self._check()", b"self._check() end"),
            (b"end", b"end end"),
            (b"end", b"end end end"),
            (b"abort", b"abort end"),
            (b"throw 1", b"throw 1 end"),
            (b"require 1001, true", b"require 1001, true end"),
            (b"var z = 1", b"var z = 1 end"),
        ];
        for (auto_body, manual_body) in pairs {
            assert_eq!(
                compile_bytes(auto_body),
                compile_bytes(manual_body),
                "auto-appended end vs hand-written: {:?} vs {:?}",
                String::from_utf8_lossy(auto_body),
                String::from_utf8_lossy(manual_body),
            );
        }
    }

    /// Decompile → recompile must be a stable fixed point for bodies whose
    /// trailing `end` was auto-appended: the decompiler prints it as an
    /// explicit `end` statement, which reparses to the identical IR node.
    #[test]
    fn decompile_recompile_roundtrip_converges_with_auto_end() {
        use crate::lang::format_ircode_to_lang;
        let args = vec![("x".to_string(), ValueTy::U32)];
        let bodies: Vec<&[u8]> = vec![
            b"self._check()",
            b"self._check() end",
            b"return x",
            b"return x end",
            b"var z = x + 1",
            b"while x > 0 { x = x - 1 }",
            b"if x > 0 { return 1 }",
            b"",
            b"end",
        ];
        for body in bodies {
            let label = String::from_utf8_lossy(body).to_string();
            let tokens = Tokenizer::new(body).parse().unwrap();
            let (irnodes, _, mut smap) = compile_body(tokens, args.clone(), &[], &[], true)
                .unwrap_or_else(|e| panic!("body {:?} failed to compile: {}", label, e));
            let mut ircodes = drop_irblock_wrap(
                irnodes
                    .serialize()
                    .unwrap_or_else(|e| panic!("body {:?} failed to serialize: {}", label, e)),
            )
            .unwrap_or_else(|e| panic!("body {:?} failed to serialize: {}", label, e));
            let mut converged = false;
            for _ in 0..3 {
                let text = format_ircode_to_lang(&ircodes, Some(&smap))
                    .unwrap_or_else(|e| panic!("body {:?} failed to decompile: {}", label, e));
                // Decompiled text is self-contained (it carries a `param { .. }`
                // prelude line), so recompilation must not re-inject args.
                let tokens = Tokenizer::new(text.as_bytes()).parse().unwrap();
                let (irnodes, _, next_smap) = compile_body(tokens, vec![], &[], &[], true)
                    .unwrap_or_else(|e| panic!("body {:?} recompile failed: {}", label, e));
                let next = drop_irblock_wrap(
                    irnodes
                        .serialize()
                        .unwrap_or_else(|e| panic!("body {:?} failed to serialize: {}", label, e)),
                )
                .unwrap_or_else(|e| panic!("body {:?} failed to serialize: {}", label, e));
                if next == ircodes {
                    converged = true;
                    break;
                }
                ircodes = next;
                smap = next_smap;
            }
            assert!(
                converged,
                "decompile/recompile did not converge for body {:?}",
                label
            );
        }
    }
}

/// Compile function/abstract body tokens to IR or bytecode
pub fn compile_body(
    body_tokens: Vec<Token>,
    args: Vec<(String, ValueTy)>,
    libs: &[(String, Address)],
    consts: &[(String, Box<dyn IRNode>)],
    is_ircode: bool,
) -> Ret<(IRNodeArray, CompiledCode, SourceMap)> {
    let libs: Vec<LibSlotEntry> = libs_to_slot_entries(libs);
    compile_body_with_macros(
        body_tokens,
        args,
        &libs,
        consts,
        is_ircode,
        &[],
        &[],
        None,
        &Default::default(),
        &mut Vec::new(),
        false,
        Vec::new(),
        // WP5 (C-2): assert-lines off on every pre-WP5 wrapper.
        false,
        false,
        // Struct-free path (no schema table in scope).
        &StructEnv::default(),
    )
}

/// WP-C (TESTRT §3.2.6, unit-composition driver interface): compile one
/// function body with a unit's spliceable functions injected. This is the
/// entry a second backend (the test driver, WP-H) uses to compile arbitrary
/// unit compositions (a test-root body + inline helpers, a main-call
/// template + its callees) — the driver decides the unit by passing the
/// function list; the compiler has a single resolution order (§3.2.3) and no
/// kind-specific branch.
// P1 exception (clippy::too_many_arguments): internal fitshc→vm compile-pipeline channel (tokens/spans/cap/audit bits); a local refactor would ripple across the whole compile chain
#[allow(clippy::too_many_arguments)]
pub fn compile_unit_body(
    body_tokens: Vec<Token>,
    spans: &[TokenSpan],
    args: Vec<(String, ValueTy)>,
    libs: &[LibSlotEntry],
    consts: &[(String, Box<dyn IRNode>)],
    is_ircode: bool,
    macros: &[MacroDef],
    file: Option<&str>,
    call_table: &crate::rt::HeaderCallTable,
    unit_fns: Vec<crate::lang::SpliceFn>,
    structs: &StructEnv,
) -> Ret<(IRNodeArray, CompiledCode, SourceMap)> {
    let mut warnings = Vec::new();
    compile_body_with_macros(
        body_tokens,
        args,
        libs,
        consts,
        is_ircode,
        macros,
        spans,
        file,
        call_table,
        &mut warnings,
        false,
        unit_fns,
        // WP5 (C-2): the unit-composition driver keeps its own call-body
        // assert-rewrite law; the switch only arms contract compilation.
        false,
        false,
        structs,
    )
}

/// P2-D03 T1: same with the tokenizer's parallel span table (positions in
/// error messages only; the token stream and output are identical).
pub fn compile_body_with_spans(
    body_tokens: Vec<Token>,
    spans: &[TokenSpan],
    args: Vec<(String, ValueTy)>,
    libs: &[(String, Address)],
    consts: &[(String, Box<dyn IRNode>)],
    is_ircode: bool,
) -> Ret<(IRNodeArray, CompiledCode, SourceMap)> {
    let libs: Vec<LibSlotEntry> = libs_to_slot_entries(libs);
    let mut warnings = Vec::new();
    compile_body_with_macros(
        body_tokens,
        args,
        &libs,
        consts,
        is_ircode,
        &[],
        spans,
        None,
        &Default::default(),
        &mut warnings,
        false,
        Vec::new(),
        // WP5 (C-2): assert-lines off on every pre-WP5 wrapper.
        false,
        false,
        // Struct-free path (no schema table in scope).
        &StructEnv::default(),
    )
}

// P1 exception (clippy::too_many_arguments): internal fitshc→vm compile-pipeline channel (tokens/spans/cap/audit bits); a local refactor would ripple across the whole compile chain
#[allow(clippy::too_many_arguments)]
pub(super) fn compile_body_with_macros(
    body_tokens: Vec<Token>,
    args: Vec<(String, ValueTy)>,
    libs: &[LibSlotEntry],
    consts: &[(String, Box<dyn IRNode>)],
    is_ircode: bool,
    macros: &[MacroDef],
    spans: &[TokenSpan],
    file: Option<&str>,
    call_table: &crate::rt::HeaderCallTable,
    warnings: &mut Vec<String>,
    // T6: main-call bodies (call body) start with an empty operand stack and
    // no call data, so an empty-args param prelude (which pops the unused
    // call data) must not be injected. Function/abstract bodies keep it.
    skip_empty_param_prelude: bool,
    // WP-C (TESTRT §3.2.6, unit-composition driver interface): the unit's
    // spliceable functions. Empty on every path that has no unit (call
    // bodies, kernel bodies, library payloads) — behavior there is
    // byte-identical to pre-WP-C. The contract backend passes the contract
    // block's functions; the test backend (WP-H) passes its unit sets.
    unit_fns: Vec<crate::lang::SpliceFn>,
    // WP5 (C-2): opt-in `assert`/`abort` source-line receipts. `false` on
    // every pre-WP5 path (byte-identical output); the fitshc test path arms
    // it through `BuildConfig::assert_lines`.
    assert_lines: bool,
    // Size switch: `require <code>, cond` → `assert cond` in the artifact.
    require_as_assert: bool,
    // Struct environment (M2-core): empty on every struct-free path —
    // byte-identical to the pre-struct compiler there.
    structs: &StructEnv,
) -> Ret<(IRNodeArray, CompiledCode, SourceMap)> {
    // Function/abstract bodies may omit the trailing terminator HVM requires
    // (rt::ensure_terminal_instruction): append a virtual `end` statement. The
    // parser's redundant-terminal-end skipping absorbs it whenever the body
    // already ends with `return`/`abort`/`throw`/`end`/`codecall` (or an
    // if/else whose branches all terminate), so hand-written terminators are
    // never duplicated and emitted code stays byte-identical.
    // Macro-private names must also avoid symbols injected outside the body:
    // unused parameters, library aliases, and contract constants.
    let mut reserved_names: Vec<String> = args.iter().map(|(name, _)| name.clone()).collect();
    reserved_names.extend(libs.iter().map(|(name, _, _)| name.clone()));
    reserved_names.extend(consts.iter().map(|(name, _)| name.clone()));
    let mut body_tokens = body_tokens;
    let mut spans = spans.to_vec();
    // P2-D03 T1: keep the span table in lockstep while macros splice tokens;
    // expanded tokens inherit the invocation site's position.
    let (expanded, expanded_spans) = super::macro_expand::expand_macros_with_spans(
        body_tokens,
        &spans,
        macros,
        &reserved_names,
    )?;
    body_tokens = expanded;
    spans = expanded_spans;
    // The auto-appended terminal `end` is synthesized: span NONE (line 0).
    body_tokens.push(Token::Keyword(KwTy::End));
    spans.push(TokenSpan::NONE);
    let has_manual_param_block = body_tokens
        .iter()
        .any(|tk| matches!(tk, Token::Keyword(KwTy::Param)));
    // WP2 F2.11: a hand-written `param { .. }` block IS the parameter
    // prelude (the decompiler emits it for self-contained bodies, which
    // recompile with an empty declared signature) — combining it with
    // typed parameters would bind the names twice.  Compile-time error,
    // not a silent double prelude.
    if has_manual_param_block && !args.is_empty() {
        return Err(
            "hand-written `param { .. }` block combined with declared typed parameters: \
             the param block replaces the generated prelude — recompile decompiled \
             bodies with an empty signature, or drop the param block from a \
             typed signature body"
                .into(),
        );
    }
    let mut syntax = Syntax::new_with_spans_at(body_tokens, spans, file.map(|f| f.to_string()));
    // WP5 (C-2): default off — `AST`/`ABT` bytecode unchanged.
    if assert_lines {
        syntax = syntax.with_assert_lines(true);
    }
    if require_as_assert {
        syntax = syntax.with_require_as_assert(true);
    }

    if !libs.is_empty() {
        if libs.len() > u8::MAX as usize {
            return Err(format!("too many contract libs: max {}", u8::MAX).into());
        }
        let mut lib_entries = Vec::with_capacity(libs.len());
        for (name, slot, addr) in libs {
            lib_entries.push((name.clone(), *slot, *addr));
        }
        syntax = syntax.with_libs(lib_entries);
    }

    if !consts.is_empty() {
        let mut const_nodes = Vec::with_capacity(consts.len());
        for (name, node) in consts {
            const_nodes.push((name.clone(), clone_box(node.as_ref())));
        }
        syntax = syntax.with_consts(const_nodes);
    }

    syntax = syntax.with_params(args, has_manual_param_block || skip_empty_param_prelude);
    // T3: cross-contract call checks (own functions incl. rv64im, direct
    // parents, direct libraries with headers). Empty/disabled on every
    // non-contract path — the kernel-body and library-payload callers below.
    // CHANGES C8 (D8-a): also arm when any lookup table is populated. The
    // old own-signature-only arms made framed checks (same-cluster /
    // nominal / fingerprint / container-exact) silently skip whenever a
    // caller without its own struct/container signatures called typed
    // parent / library functions — coverage depended on the caller using
    // type syntax. Injecting the tables is zero-byte (the checks emit no
    // code).
    // C2/G3: the own-function signature table arms the injection too, so
    // the framed call-argument checks no longer depend on the
    // `--header-check` master switch — check when a signature table exists,
    // skip when it does not. Header
    // LOADING stays switch-gated (`--header-check` / `--header-path`
    // decide whether parent/library tables exist at all); the `enabled`
    // short-circuits inside the engine keep the NAME checks on their
    // master switch.
    if call_table.enabled || call_table.has_lookup_tables() || !call_table.own_funcs.is_empty() {
        syntax = syntax.with_header_checks(call_table.clone());
    }

    // WP-C: the unit's spliceable functions (empty keeps the exact
    // pre-WP-C behavior).
    if !unit_fns.is_empty() {
        syntax = syntax.with_unit_fns(unit_fns);
    }

    // M2-core: the struct environment (schemas + param/ret shapes). Empty
    // keeps the exact pre-struct behavior.
    if !structs.schemas.is_empty() || !structs.param_l1.is_empty() || structs.ret_l1.is_some() {
        syntax = syntax.with_structs(structs.clone());
    }

    let (irnodes, source_map, body_warnings) = syntax.parse_with_warnings()?;
    warnings.extend(body_warnings);

    // C9 wire-A (plan task 2): the emission window brackets the bytecode
    // emission — it freezes this body's parse-time const-reference tally and
    // collects the regions the IRNodeConstRef markers recorded, publishing
    // the C9BodyRecord in the claim slot (parse_func / parse_top claim it
    // right after this returns). The ircode path emits no bytecode (IR
    // serialization), so its record carries the tally with an empty region
    // set — exactly the "references in a non-burnable function" face.
    let compiled = crate::ir::c9_body_window(|| {
        if is_ircode {
            let ircodes = drop_irblock_wrap(irnodes.serialize()?)?;
            // WP-R6: the degraded early-return shape (result slot + placeholder
            // jumps backfilled at codegen) has no serializable IR form — an
            // ircode body cannot use statement-position early returns in spliced
            // (bare-name unit-function call) code.
            if crate::ir::take_active_splice_serialized() {
                return Err(
                    "statement-position early return in a spliced body is not supported for \
                     ircode bodies: the degraded form (result slot + exit jumps) is not \
                     serializable; use the bytecode backend"
                        .into(),
                );
            }
            let codes = convert_ir_to_runtime_bytecode(&ircodes).map_err(|e| e.to_string())?;
            verify_bytecodes(&codes).map_err(|e| e.to_string())?;
            Ok(CompiledCode::IrCode(ircodes))
        } else {
            let bts = irnodes.codegen().map_err(|e| e.to_string())?;
            verify_bytecodes(&bts).map_err(|e| e.to_string())?;
            Ok(CompiledCode::Bytecode(bts))
        }
    })?;

    Ok((irnodes, compiled, source_map))
}

/// D16-a test support (CHANGES C3-R1): the full macro/struct compile for the
/// rv64 backend's wrapper-transparency contract test. `compile_body_with_macros`
/// itself is `pub(super)`; the rv64 test tree sits outside this module, so
/// this forwarding wrapper hands it a caller-supplied struct table (the same
/// entry the kernel path uses since C3-R2).
#[cfg(test)]
pub(crate) fn compile_body_with_structs_for_tests(
    body_tokens: Vec<Token>,
    structs: &StructEnv,
) -> Ret<(IRNodeArray, CompiledCode, SourceMap)> {
    let mut warnings = Vec::new();
    compile_body_with_macros(
        body_tokens,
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
        false,
        false,
        structs,
    )
}
