use super::USER_SLOT_MAX;
use super::compile_body::{CompiledCode, compile_body_with_macros};
use super::parse_func::{
    parse_func_body_tokens_spans, parse_func_sig, parse_function, parse_inline_function,
    parse_optional_code_modifier, parse_rv64im_function,
};
use super::state::{FITSH_CURRENT_VERSION, FitshVersion, MacroDef, ParseState};
use std::collections::HashSet;

use crate::contract::{Abst, Contract};
use crate::rt::Token::*;
use crate::rt::{AbstCall, KwTy, calc_func_sign};
use crate::value::ValueTy;
use sys::*;
use sys::{Ret, errf};

/// WP-C: index of the `}` closing the contract-block body that opens at
/// `open` (which points just past the block's opening `{`). Best-effort
/// balanced walk over the pre-scanned token slice; on imbalance it returns
/// the end of input and the sequential parse reports the real error.
fn block_close_index(tokens: &[crate::rt::Token], open: usize) -> usize {
    let mut depth = 1usize;
    let mut i = open;
    while i < tokens.len() {
        match &tokens[i] {
            crate::rt::Token::Partition('{') => depth += 1,
            crate::rt::Token::Partition('}') => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
        i += 1;
    }
    tokens.len()
}

pub fn parse_top_level(state: &mut ParseState) -> Ret<()> {
    parse_optional_pragma(state)?;
    state.skip_soft_separators();

    // T3/T6M: one cross-contract call-check table per `contract` block,
    // built up front from token slices (forward references inside a block
    // keep working). Each block's check surface is its own functions (rv64im
    // included) plus its own direct parents and libraries with loaded
    // headers — in a multi-contract file a sibling block's functions,
    // parents or libraries never leak into another block's checks.
    // Same-name functions in several direct parents warn per block, in file
    // order. `inherit` / `library` items may appear anywhere in the block,
    // so the reference names come from a token pre-scan, not the sequential
    // parse. `header_checks_enabled` (false = `--no-header-check`) turns the
    // whole feature off — every table comes back with `enabled: false`, so
    // the own-function / parent / library name and shape checks stay silent
    // too (audit A1 IA-BUILD-04).
    let block_tables = super::collect::build_contract_call_tables(
        &state.tokens,
        &state.header_tables,
        &mut state.warnings,
        state.header_checks_enabled,
    );
    let mut parsed_blocks = 0usize;

    // T6: every contract / lockscript block in file order; each contract
    // block reassigns the legacy single-contract `contract`/`contract_name`
    // output, so after a multi-block file those fields keep the **last**
    // contract (last-wins, decision C-9). Lockscripts do not touch that.
    let mut saw_block = false;
    loop {
        state.skip_soft_separators();
        let is_lockscript = matches!(state.current(), Some(Keyword(KwTy::Lockscript)));
        let is_contract = matches!(state.current(), Some(Keyword(KwTy::Contract)));
        if !is_lockscript && !is_contract {
            break;
        }
        state.advance();
        let kind = if is_lockscript {
            "lockscript"
        } else {
            "contract"
        };
        let Some(Identifier(name)) = state.current().cloned() else {
            return errf!("{}expected {kind} name after '{kind}'", state.pos_here());
        };
        if state.all_contracts.iter().any(|(n, _)| *n == name)
            || state.all_lockscripts.iter().any(|s| s.name == name)
        {
            return errf!("{}duplicate {kind} '{name}'", state.pos_here());
        }
        if saw_block {
            // Reset per-block state; consts/macros stay file-level.
            state.contract = Contract::new();
            state.contract_name = String::new();
            state.lockscript_name = String::new();
            state.lockscript_leaves = Vec::new();
            state.lockscript_last_libs = Vec::new();
            state.libs = Vec::new();
            state.library_addrs = HashSet::new();
            state.inherit_addrs = HashSet::new();
            state.abst_signs = HashSet::new();
            state.userfunc_signs = HashSet::new();
            state.unit_fns = Vec::new();
            state.source_maps.clear();
        }
        state.in_lockscript = is_lockscript;
        if is_lockscript {
            state.lockscript_name = name.clone();
        } else {
            state.contract_name = name.clone();
        }
        state.advance();
        state.eat_partition('{')?;
        {
            let body_start = state.idx;
            let block_end = block_close_index(&state.tokens, body_start);
            let block_spans = state.spans.get(body_start..block_end).unwrap_or(&[]);
            state.unit_fns = super::collect::scan_unit_functions(
                &state.tokens[body_start..block_end],
                block_spans,
                state.file.as_deref(),
            )?;
        }
        // Plan §preprocess — macro collection runs AFTER `include` completes (the
        // loader spliced every fragment into this block's token range already)
        // and BEFORE any function body compiles. A block's macros are visible
        // block-wide regardless of textual position: a function declared
        // before a `define` expands it exactly like one declared after. The
        // old sequential law (a body only saw the macros declared above it)
        // is retired; `hygienize_locals` still receives the full avoid-name
        // set because every body compiles with this complete table.
        for (def, at) in collect_block_macros(
            state,
            state.idx,
            block_close_index(&state.tokens, state.idx),
        )? {
            if state.macros.iter().any(|m| m.name == def.name) {
                return Err(state.errf_at(at, format!("duplicate macro '{}'", def.name)));
            }
            // WP-C (§3.2.3): macros share the unit namespace with unit
            // functions and consts.
            if state.unit_fns.iter().any(|f| f.name == def.name) {
                return Err(state.errf_at(
                    at,
                    format!(
                        "redeclaration: macro '{}' is already declared as a function \
                         or inline function of this unit",
                        def.name
                    ),
                ));
            }
            state.macros.push(def);
        }
        state.call_table = block_tables.get(parsed_blocks).cloned().unwrap_or_default();
        parsed_blocks += 1;

        loop {
            state.skip_soft_separators();
            if let Some(Partition('}')) = state.current() {
                state.advance();
                break;
            }
            parse_contract_body_item(state)?;
        }
        if is_lockscript {
            let compiled = super::lockscript::finish_lockscript(
                state.lockscript_name.clone(),
                std::mem::take(&mut state.lockscript_leaves),
            )?;
            state
                .units_order
                .push(super::state::Principal::Lockscript(compiled.name.clone()));
            state.all_lockscripts.push(compiled);
            state.source_maps.clear();
        } else {
            let name = state.contract_name.clone();
            state
                .all_source_maps
                .push((name.clone(), state.source_maps.clone()));
            state
                .all_contracts
                .push((name.clone(), state.contract.clone()));
            state
                .units_order
                .push(super::state::Principal::Contract(name));
        }
        state.in_lockscript = false;
        saw_block = true;
    }
    if !saw_block && !state.allow_tests_only {
        return errf!(
            "{}expected a contract or lockscript declaration",
            state.pos_here()
        );
    }

    // T6: top-level test material after the contract — `debug <name> { .. }`
    // sections and `include "path"` lines. Sections are skipped here (the
    // release artifact stays byte-identical to a source with them removed);
    // the test runner reads them back through
    // `compile_with_rv64im_and_tests_at`.
    loop {
        state.skip_soft_separators();
        match state.current() {
            None => break,
            Some(Identifier(word)) if word == "debug" => parse_debug_section(state)?,
            // `include` is a hard keyword (plan §preprocess). The vm-level entry
            // records the path only — loading is the fitshc loader's job
            // (include.rs splices before the vm sees the stream).
            Some(Keyword(KwTy::Include)) => parse_include(state)?,
            Some(_) => {
                return errf!(
                    "{}unexpected token {} after contract/lockscript end (expected 'debug <name> {{ .. }}' or 'include \"path\"')",
                    state.pos_here(),
                    crate::lang::token_desc_opt(state.current())
                );
            }
        }
    }

    Ok(())
}

/// T6: `debug <name> { .. }` — record the token range and skip the body.
fn parse_debug_section(state: &mut ParseState) -> Ret<()> {
    state.advance(); // `debug`
    let Some(Identifier(name)) = state.current() else {
        return errf!(
            "{}expected debug section name after 'debug'",
            state.pos_here()
        );
    };
    let name = name.clone();
    let header_line = state.span_at(state.idx).map(|s| s.line).unwrap_or(0);
    state.advance();
    state.eat_partition('{')?;
    let body_start = state.idx;
    let mut depth = 1usize;
    while let Some(token) = state.current() {
        match token {
            Partition('{') => depth += 1,
            Partition('}') => {
                depth -= 1;
                if depth == 0 {
                    state.advance();
                    let body_end = state.idx - 1;
                    if state.debug_sections.iter().any(|sec| sec.name == name) {
                        return errf!("{}duplicate debug section '{}'", state.pos_here(), name);
                    }
                    state.debug_sections.push(super::state::DebugSectionRecord {
                        name,
                        body_start,
                        body_end,
                        header_line,
                    });
                    return Ok(());
                }
            }
            _ => {}
        }
        state.advance();
    }
    errf!(
        "{}debug section '{}' not closed (missing '}}')",
        state.pos_here(),
        name
    )
}

/// T6: `include "path"` — record the path; loading is the CLI's job.
fn parse_include(state: &mut ParseState) -> Ret<()> {
    state.advance(); // `include`
    let line = state
        .span_at(state.idx.saturating_sub(1))
        .map(|s| s.line)
        .unwrap_or(0);
    let Some(crate::rt::Token::Bytes(path)) = state.current() else {
        return errf!("{}expected \"path\" after 'include'", state.pos_here());
    };
    let path = String::from_utf8(path.clone())
        .map_err(|_| format!("{}include path must be valid UTF-8", state.pos_here()).to_string())?;
    state.advance();
    state
        .includes
        .push(super::state::IncludeRecord { path, line });
    Ok(())
}

/// Golden T7 C7: `pragma fitsh <version>` is an OPTIONAL comment-grade
/// directive. A missing pragma is no longer an error — every entry kind
/// compiles without it (the recorded `state.version` stays `None`, which no
/// consumer reads). When present it still parses and is version-checked as
/// before (minimal change: the directive's checks were kept, only the
/// mandatory presence rule retired).
fn parse_optional_pragma(state: &mut ParseState) -> Rerr {
    if !matches!(state.current(), Some(Keyword(KwTy::Pragma))) {
        return Ok(());
    }
    state.advance();

    match state.current() {
        Some(Identifier(id)) if id == "fitsh" => state.advance(),
        _ => return errf!("expected 'fitsh' after pragma"),
    }

    let version = parse_semver(state)?;
    check_pragma_version(state, version)?;
    state.version = Some(version);
    Ok(())
}

fn parse_u16_component(state: &mut ParseState, label: &str) -> Ret<u16> {
    let Some(Integer(n)) = state.current() else {
        return errf!("expected {} version number", label);
    };
    let n = u16::try_from(*n).map_err(|_| format!("{} version number overflow", label))?;
    state.advance();
    Ok(n)
}

fn parse_version_dot(state: &mut ParseState) -> Rerr {
    match state.current() {
        Some(Keyword(KwTy::Dot)) => {
            state.advance();
            Ok(())
        }
        _ => errf!("expected '.' in fitsh version"),
    }
}

fn parse_semver(state: &mut ParseState) -> Ret<FitshVersion> {
    let major = parse_u16_component(state, "major")?;
    parse_version_dot(state)?;
    let minor = parse_u16_component(state, "minor")?;
    parse_version_dot(state)?;
    let patch = parse_u16_component(state, "patch")?;
    Ok(FitshVersion::new(major, minor, patch))
}

fn check_pragma_version(state: &mut ParseState, version: FitshVersion) -> Rerr {
    let current = FITSH_CURRENT_VERSION;
    if version.major != current.major {
        return errf!(
            "unsupported fitsh major version {}; compiler supports {}",
            version,
            current
        );
    }
    if version.minor > current.minor {
        return errf!(
            "fitsh source version {} requires newer compatible features; compiler supports {}",
            version,
            current
        );
    }
    if version.patch != current.patch {
        state.warnings.push(format!(
            "fitsh patch version {} differs from compiler {}; only equivalent optimization/formatting changes are expected",
            version,
            current
        ));
    }
    Ok(())
}

fn parse_optional_const_type(state: &mut ParseState) -> Ret<Option<ValueTy>> {
    if !matches!(state.current(), Some(Keyword(KwTy::Colon))) {
        return Ok(None);
    }
    state.advance();
    let token = state
        .current()
        .cloned()
        .ok_or_else(|| "expected const type after ':'".to_string())?;
    let Some(ty) = crate::lang::parse_const_value_ty(&token) else {
        return errf!(
            "{}const type invalid (expected u8/u16/u32/u64/u128/bytes/address/bool)",
            state.pos_here()
        );
    };
    state.advance();
    Ok(Some(ty))
}

/// One item of a `contract`/`lockscript` block's DOMAIN TABLE (plan §domain-table):
/// the rows are the top-level functions (incl. the `inline` / `rv64im`
/// forms), `const` and `library`; `define` macros are collected after
/// `include` completes and occupy no row; `inherit` is stored SEPARATELY as
/// the parent-contract list (`Contract::inh` — never a lib row). The call
/// slot indexes are fixed when a compile unit PROJECTS the table: user
/// slots ascend `0..=USER_SLOT_MAX` in `library` declaration order (the
/// on-chain contract lib table, `ContractSto.library`), 200 slots — the
/// compiler cap (the chain's own `SpaceCap::library = 64` and the tx
/// `AddrOrList` limit stay tighter). `lib <name> = <slot>` declarations are
/// a DEBUG-SEGMENT grammar only — never legal at contract top level: the
/// injected slot band (200..=255) and the harness names main/test do not
/// exist here.
fn parse_contract_body_item(state: &mut ParseState) -> Ret<()> {
    state.skip_soft_separators();
    if matches!(state.current(), Some(Identifier(word)) if word == "define") {
        return parse_macro_definition(state);
    }
    match state.current() {
        Some(Keyword(KwTy::Const)) => {
            // Parse top-level const: const NAME = VALUE
            state.advance(); // consume 'const'
            let name = if let Some(Identifier(n)) = state.current() {
                n.clone()
            } else {
                return errf!("{}expected const name after 'const'", state.pos_here());
            };
            state.advance();
            let explicit_ty = parse_optional_const_type(state)?;

            // PLAN §value: the initial value is OPTIONAL (`const NAME: ty`) — the
            // value comes from the override chain (fitsh.toml [const] <
            // state.json `const`/`addr` < CLI --const); the parse fails only
            // when no source provides one. A written initial value stays the
            // lowest-priority default (an override of the same name replaces
            // it).
            let literal = if let Some(Keyword(KwTy::Assign)) = state.current() {
                state.advance();

                // Parse the const value
                let token = state
                    .current()
                    .cloned()
                    .ok_or_else(|| "expected const value but got EOF".to_string())?;
                state.advance();
                let inferred = inferred_const_ty(&token);
                let mut literal = crate::lang::parse_const_literal(token, explicit_ty)?;
                if let Some((_, over)) = state.const_overrides.iter().find(|(n, _)| n == &name) {
                    literal.node = apply_const_override(explicit_ty.or(inferred), over)?;
                }
                literal
            } else {
                let Some((_, over)) = state.const_overrides.iter().find(|(n, _)| n == &name) else {
                    return errf!(
                        "{}const '{}' has no initial value and no override provides one \
                         (set [const] {name} = … in fitsh.toml, pass --const {name}=…, \
                         or add a state.json const/addr entry)",
                        state.pos_here(),
                        name
                    );
                };
                crate::lang::ConstLiteral {
                    node: apply_const_override(explicit_ty, over)?,
                    display: format!("override({name})"),
                }
            };

            if state.consts.iter().any(|(n, _)| n == &name) {
                return errf!("{}duplicate const '{}'", state.pos_here(), name);
            }
            // WP-C (§3.2.3): consts share the unit namespace with functions
            // and inline helpers — a repeat across kinds is a redeclaration.
            if state.unit_fns.iter().any(|f| f.name == name) {
                return errf!(
                    "{}redeclaration: const '{}' is already declared as a function or \
                     inline function of this unit",
                    state.pos_here(),
                    name
                );
            }
            state.consts.push((name, literal.node));
        }
        Some(Keyword(KwTy::Deploy)) => {
            // `deploy { }` left the language (PLAN T8): deploy options live
            // in the [deploy] section of fitsh.toml instead.
            return errf!(
                "{}'deploy {{ }}' is no longer part of the fitsh language; put deploy options \
                 (fee, nonce, protocol_cost, construct_argv, periods) in the [deploy] section of \
                 a fitsh.toml next to (or above) the contract",
                state.pos_here()
            );
        }
        // plan §domain-table: `lib <name> = <slot>` is a debug-segment declaration
        // (the injected slot band and the harness names live there). A
        // contract block projects its `library` rows to user slots at
        // compile time — the slot numbers are never written in contract
        // source. (Inside function bodies the standalone `lib` statement
        // keeps its own law — `parse_lib_stmt`.)
        Some(Keyword(KwTy::Lib)) => {
            return errf!(
                "{}'lib <name> = <slot>' declarations belong to debug segments only (plan \
                 §domain-table); contract lib rows are 'library [Names]' lines and their call slots \
                 are fixed at projection (0.. ascending), never written in source",
                state.pos_here()
            );
        }
        Some(Keyword(KwTy::Library)) => {
            state.advance();
            let libs = parse_addr_list_kind(state, "library")?;
            // WP-C (§3.2.3): lib bindings share the unit namespace.
            for (name, _) in &libs {
                if state.unit_fns.iter().any(|f| &f.name == name) {
                    return errf!(
                        "{}redeclaration: library '{}' is already declared as a function \
                         or inline function of this unit",
                        state.pos_here(),
                        name
                    );
                }
            }
            for (name, addr) in libs {
                // plan §domain-table: the projected lib table tops at 200 user
                // slots (0..=199) — a compile error beyond the cap.
                if state.libs.len() > usize::from(USER_SLOT_MAX) {
                    return errf!(
                        "{}too many contract libraries: the projected lib table tops at {} \
                         user slots (0..={}; chain caps are tighter still)",
                        state.pos_here(),
                        usize::from(USER_SLOT_MAX) + 1,
                        USER_SLOT_MAX
                    );
                }
                // WP2 F2.11: each library name binds once per contract block —
                // a same-name second binding would leave two entries under one
                // name (the binding lookup silently picking one).
                if state.libs.iter().any(|(n, _)| n == &name) {
                    return errf!(
                        "{}duplicate library '{}': each library name binds once per contract block",
                        state.pos_here(),
                        name
                    );
                }
                if !state.library_addrs.insert(addr) {
                    return errf!("{}duplicate library address", state.pos_here());
                }
                // libidx is 0-based order
                state.libs.push((name, addr));
                if !state.in_lockscript {
                    state.contract = state.contract.clone().lib(addr);
                }
            }
        }
        Some(Keyword(KwTy::Inherit)) => {
            if state.in_lockscript {
                return errf!(
                    "{}'inherit' is not allowed in a lockscript",
                    state.pos_here()
                );
            }
            state.advance();
            let inherit_list = parse_addr_list_kind(state, "inherit")?;
            for (_name, addr) in inherit_list {
                if state.inherit_addrs.len() >= u8::MAX as usize {
                    return errf!(
                        "{}too many inherit contracts: max {}",
                        state.pos_here(),
                        u8::MAX
                    );
                }
                if !state.inherit_addrs.insert(addr) {
                    return errf!("{}duplicate inherit address", state.pos_here());
                }
                state.contract = state.contract.clone().inh(addr);
            }
        }
        Some(Keyword(KwTy::Abstract)) => {
            if state.in_lockscript {
                return errf!(
                    "{}'abstract' is not allowed in a lockscript",
                    state.pos_here()
                );
            }
            // T5: inspection mode skips abstract hooks whole — `fitshc fn`
            // targets functions; the hook stays in the source for the next
            // full compile to check.
            if state.only_fn.is_some() {
                state.idx = super::collect::skip_abstract_decl(&state.tokens, state.idx);
                return Ok(());
            }
            let decl_start = state.idx; // `abstract` keyword (signature anchor)
            state.advance(); // consume abstract

            let is_ircode = parse_optional_code_modifier(state, "abstract")?;
            // WP-C (§3.2.5): 'inline' never combines with 'abstract' — same
            // one-condition rule of the modifier pass.
            if matches!(state.current(), Some(Identifier(w)) if w == "inline")
                && matches!(state.tokens.get(state.idx + 1), Some(Identifier(_)))
            {
                return errf!(
                    "{}modifier conflict: 'inline' cannot combine with 'abstract' \
                     (an abstract hook is never a spliceable unit function)",
                    state.pos_here()
                );
            }

            let (name, args, ret_ty) = parse_func_sig(state)?;
            // Abstract hooks dispatch through the fixed hook table: a
            // parameter type cannot be omitted (T4).
            if let Some((pname, _)) = args.iter().find(|(_, t)| t.is_none()) {
                return errf!(
                    "{}abstract '{}' parameter '{}' cannot omit its type",
                    state.pos_here(),
                    name,
                    pname
                );
            }
            // return type must be integer error code if declared
            if let Some(rty) = ret_ty {
                let ok = matches!(
                    rty,
                    ValueTy::U8 | ValueTy::U16 | ValueTy::U32 | ValueTy::U64 | ValueTy::U128
                );
                if !ok {
                    return errf!(
                        "{}abstract '{}' return type must be integer (error code)",
                        state.pos_here(),
                        name
                    );
                }
            }
            // parse body for abstract code (T2: a declaration without `{` takes
            // its body from an externally supplied text; inline wins, and a
            // signature followed by garbage falls through to the inline parser's
            // `expected '{' but got …` diagnostic)
            let (body_tokens, body_spans, body_file): (Vec<_>, Vec<_>, Option<String>) =
                if matches!(state.current(), Some(Partition('{'))) {
                    let (tokens, spans) = parse_func_body_tokens_spans(state)?;
                    (tokens, spans, state.file.clone())
                } else if super::collect::ends_bodyless_decl(state.current()) {
                    let (tokens, spans, file) =
                        super::parse_func::take_external_body(state, decl_start, &name, true)?;
                    (tokens, spans, Some(file))
                } else {
                    let (tokens, spans) = parse_func_body_tokens_spans(state)?;
                    (tokens, spans, state.file.clone())
                };
            let aid = AbstCall::from_name(&name).map_err(|e| e.to_string())?;
            // validate param types
            let expect = aid.param_types();
            if expect.len() != args.len() {
                return errf!(
                    "{}abstract '{}' params length mismatch: expected {}, got {}",
                    state.pos_here(),
                    name,
                    expect.len(),
                    args.len()
                );
            }
            for (i, (_, ty)) in args.iter().enumerate() {
                let ty = ty.unwrap_or(ValueTy::Nil);
                if ty != expect[i] {
                    return errf!(
                        "{}abstract '{}' param {} type mismatch: expected {:?}, got {:?}",
                        state.pos_here(),
                        name,
                        i,
                        expect[i],
                        ty
                    );
                }
            }

            // compile abstract body using shared compile function
            let typed_args: Vec<(String, ValueTy)> = args
                .iter()
                .map(|(n, t)| (n.clone(), t.expect("abstract parameters are typed")))
                .collect();
            let mut warnings = Vec::new();
            let libs_some: Vec<super::compile_body::LibSlotEntry> = state
                .libs
                .iter()
                .enumerate()
                .map(|(i, (n, a))| (n.clone(), i as u8, Some(*a)))
                .collect();
            let (_irnodes, compiled, source_map) = compile_body_with_macros(
                body_tokens,
                typed_args,
                &libs_some,
                &state.consts,
                is_ircode,
                &state.macros,
                &body_spans,
                body_file.as_deref().or(state.file.as_deref()),
                &state.call_table,
                &mut warnings,
                false,
                state.unit_fns.clone(),
                // WP5 (C-2): contract `assert`/`abort` line receipts follow
                // the compile option; off unless `--assert-lines` armed it.
                state.assert_lines,
                state.require_as_assert,
            )?;
            state.warnings.extend(warnings);

            let abst = match compiled {
                CompiledCode::IrCode(ircodes) => Abst::new(aid).ircode(ircodes)?,
                CompiledCode::Bytecode(bts) => Abst::new(aid).bytecode(bts)?,
            };
            if !state.abst_signs.insert(aid.uint()) {
                return errf!("duplicate abstract '{}'", name);
            }
            state.contract = state.contract.clone().syst(abst);
            state
                .source_maps
                .push((format!("abstract::{}", name), source_map));
        }
        Some(Keyword(KwTy::Function)) => {
            // WP-C: `function inline name(..) { .. }` — the inline helper
            // dispatch (same identifier-convention pair as `function rv64im`
            // below). `inline` only routes here when a name follows it; a
            // function actually named "inline" falls through to the plain
            // parse and is rejected there (reserved modifier shape).
            if super::collect::is_unit_helper_head(&state.tokens, state.idx) {
                return parse_inline_function(state);
            }
            let next_is_rv64im = matches!(
                state.tokens.get(state.idx + 1),
                Some(Identifier(word)) if word == "rv64im"
            );
            if next_is_rv64im {
                if state.in_lockscript {
                    return errf!(
                        "{}'function rv64im' is not allowed in a lockscript",
                        state.pos_here()
                    );
                }
                // T5: a non-target rv64im declaration is skipped whole in
                // inspection mode — no external container bytes are demanded
                // for kernels `fitshc fn` is not looking at.
                if let Some(only) = state.only_fn.as_deref() {
                    let name = super::collect::peek_rv64im_func_name(&state.tokens, state.idx);
                    if name.as_deref() != Some(only) {
                        state.idx = super::collect::skip_rv64im_decl(&state.tokens, state.idx);
                        return Ok(());
                    }
                }
                state.advance();
                take_rv64im_func(state)?;
            } else {
                let fn_kw_idx = state.idx;
                // T5: every function but the only_fn target only registers
                // its signature (the T3 pre-scan tables already carry it) —
                // its body is skipped, so errors in other functions cannot
                // block inspecting the target.
                if let Some(only) = state.only_fn.as_deref() {
                    let name = super::collect::peek_plain_func_name(&state.tokens, state.idx);
                    if name.as_deref() != Some(only) {
                        state.idx = super::collect::skip_plain_func_decl(&state.tokens, state.idx);
                        return Ok(());
                    }
                }
                let (func, smap, name) = parse_function(state, true)?;
                let sign = calc_func_sign(&name);
                if !state.userfunc_signs.insert(sign) {
                    return errf!(
                        "{}duplicate function '{}' signature",
                        state.pos_here(),
                        name
                    );
                }
                if state.in_lockscript {
                    let codeconf = crate::rt::CodeConf::parse(func.codeconf_raw())
                        .map_err(|e| e.to_string())?;
                    state
                        .lockscript_leaves
                        .push(super::lockscript::PendingLockscriptLeaf {
                            name: name.clone(),
                            lockbox: func.lockbox_bytes(),
                            codeconf,
                            libs: std::mem::take(&mut state.lockscript_last_libs),
                        });
                    state.source_maps.push((name, smap));
                } else {
                    state.contract = state.contract.clone().func(func);
                    state.source_maps.push((name, smap));
                }
                // T5: the target's declaration line range (entry-file
                // spans): first token of `function ...` through the token
                // before the current index (the body's closing `}`).
                if state.only_fn.is_some() {
                    let from = state.span_at(fn_kw_idx).map(|s| s.line);
                    let to = state
                        .idx
                        .checked_sub(1)
                        .and_then(|i| state.span_at(i).map(|s| s.line));
                    if let (Some(f), Some(t)) = (from, to) {
                        state.only_fn_lines = Some((f, t));
                    }
                }
            }
        }
        Some(token) => {
            return errf!(
                "{}unexpected token {} in contract body",
                state.pos_here(),
                crate::lang::token_desc(token)
            );
        }
        None => {
            // P2-D03 T7: an EOF here is almost always an unclosed brace
            // (E02: the message used to be the bare, misleading
            // `unexpected EOF while parsing contract body`). Diagnose the
            // imbalance from the whole token stream.
            let (open, close) = super::state::brace_balance(&state.tokens);
            let at = state.pos_here();
            if open > close {
                return errf!(
                    "{}unexpected EOF while parsing contract body; {} '{{' never \
                     closed ({} '{{' vs {} '}}') — a function body or the \
                     contract block is missing its closing '}}'",
                    at,
                    open - close,
                    open,
                    close
                );
            }
            return errf!("{}unexpected EOF while parsing contract body", at);
        }
    }
    Ok(())
}

fn take_rv64im_func(state: &mut ParseState) -> Ret<()> {
    state.advance();
    let (func, name) = parse_rv64im_function(state)?;
    let sign = calc_func_sign(&name);
    if !state.userfunc_signs.insert(sign) {
        return errf!(
            "{}duplicate rv64im function '{}' signature",
            state.pos_here(),
            name
        );
    }
    state.contract = state.contract.clone().func(func);
    Ok(())
}

/// Parse one `define name($params) { body }` from the token stream at
/// absolute index `at`. Returns the definition and the index past its
/// closing brace. Shared by the per-block pre-collection (the sole
/// collector) and the sequential walker (which only re-validates the shape
/// and consumes the tokens).
fn parse_macro_def_tokens(state: &ParseState, at: usize) -> Ret<(MacroDef, usize)> {
    let mut i = at;
    i += 1; // `define`
    let Some(Identifier(name)) = state.tokens.get(i) else {
        return Err(state.errf_at(i, "expected macro name after 'define'"));
    };
    let name = name.clone();
    i += 1;
    match state.tokens.get(i) {
        Some(Partition('(')) => i += 1,
        _ => return Err(state.errf_at(i, "expected '(' in macro definition")),
    }
    let mut params = Vec::new();
    loop {
        // Soft separators are normalized away by the tokenizer; a stray one
        // is tolerated for robustness (same as the old cursor walk).
        while matches!(state.tokens.get(i), Some(Partition(','))) {
            i += 1;
        }
        if matches!(state.tokens.get(i), Some(Partition(')'))) {
            i += 1;
            break;
        }
        let Some(Identifier(param)) = state.tokens.get(i) else {
            return Err(state.errf_at(i, "expected $-prefixed macro parameter"));
        };
        if !param.starts_with('$') || param.len() < 2 {
            return Err(state.errf_at(i, format!("macro parameter '{param}' must start with '$'")));
        }
        if params.contains(param) {
            return Err(state.errf_at(i, format!("duplicate macro parameter '{param}'")));
        }
        params.push(param.clone());
        i += 1;
        match state.tokens.get(i) {
            Some(Partition(',')) => i += 1,
            Some(Partition(')')) => {}
            _ => return Err(state.errf_at(i, "expected ',' or ')' in macro parameter list")),
        }
    }
    match state.tokens.get(i) {
        Some(Partition('{')) => i += 1,
        _ => return Err(state.errf_at(i, "expected '{{' to open the macro body")),
    }
    let mut body = Vec::new();
    let mut depth = 1usize;
    while i < state.max {
        match &state.tokens[i] {
            Partition('{') => depth += 1,
            Partition('}') => {
                depth -= 1;
                if depth == 0 {
                    return Ok((MacroDef { name, params, body }, i + 1));
                }
            }
            _ => {}
        }
        body.push(state.tokens[i].clone());
        i += 1;
    }
    Err(state.errf_at(i, "bracket mismatch in macro definition (missing '}')"))
}

/// Collect every `define` macro of one contract/lockscript block's token
/// range, before any function body of the block compiles (plan §preprocess).
/// Runs AFTER `include` completed — the loader already spliced every
/// fragment into the block's tokens, so an included fragment's macros join
/// the same block-wide table. A definition-shaped token sequence is exactly
/// `define <name> (`; nothing else in the language produces it, so the scan
/// cannot misfire inside function bodies.
fn collect_block_macros(
    state: &ParseState,
    start: usize,
    end: usize,
) -> Ret<Vec<(MacroDef, usize)>> {
    let mut out = Vec::new();
    let mut i = start;
    while i < end {
        if matches!(state.tokens.get(i), Some(Identifier(w)) if w == "define")
            && matches!(state.tokens.get(i + 1), Some(Identifier(_)))
            && matches!(state.tokens.get(i + 2), Some(Partition('(')))
        {
            let (def, next) = parse_macro_def_tokens(state, i)?;
            if out
                .iter()
                .any(|(m, _): &(MacroDef, usize)| m.name == def.name)
            {
                return Err(state.errf_at(i, format!("duplicate macro '{}'", def.name)));
            }
            out.push((def, i));
            i = next;
        } else {
            i += 1;
        }
    }
    Ok(out)
}

fn parse_macro_definition(state: &mut ParseState) -> Ret<()> {
    // Collection happened per block before any body compiled
    // (`collect_block_macros`); this sequential pass only validates the
    // definition's shape and consumes its tokens.
    let (_def, next) = parse_macro_def_tokens(state, state.idx)?;
    state.idx = next;
    Ok(())
}

#[allow(dead_code)]
fn parse_addr_list(state: &mut ParseState) -> Ret<Vec<(String, field::Address)>> {
    parse_addr_list_kind(state, "")
}

fn inferred_const_ty(token: &crate::rt::Token) -> Option<ValueTy> {
    match token {
        Integer(_) => Some(ValueTy::U128),
        IntegerWithSuffix(_, kw) => crate::lang::parse_const_value_ty(&Keyword(*kw)),
        Character(_) => Some(ValueTy::U8),
        Bytes(_) => Some(ValueTy::Bytes),
        Address(_) => Some(ValueTy::Address),
        Keyword(KwTy::True | KwTy::False) => Some(ValueTy::Bool),
        _ => None,
    }
}

/// Golden T7 C4: a const override rides the SAME generic literal law as an
/// ordinary const literal (`vm/src/lang/const_literal.rs`): build the node
/// from the override kind, then `check_literal_as_cast` + `build_cast_node`
/// against the declared type. A mismatch answers the generic cast / overflow
/// error any ill-typed const literal gets (`integer 300 overflows u8 …`,
/// `cannot cast …`) — the override-specific wording is gone, the
/// deterministic compile-time failure stays.
fn apply_const_override(
    declared: Option<ValueTy>,
    over: &super::state::ConstOverride,
) -> Ret<Box<dyn crate::IRNode>> {
    use super::state::ConstOverride::*;
    use crate::ir::{push_addr, push_inst, push_num};
    use crate::rt::Bytecode;
    let (mut node, inferred) = match over {
        Bool(b) => (
            push_inst(if *b {
                Bytecode::PTRUE
            } else {
                Bytecode::PFALSE
            }),
            ValueTy::Bool,
        ),
        Int(n) => (push_num(*n), ValueTy::U128),
        Address(addr) => (push_addr(*addr), ValueTy::Address),
        Bytes(bytes) => (
            crate::ir::push_bytes(bytes)
                .map_err(|e| sys::Error::fault(format!("const override: {e}")))?,
            ValueTy::Bytes,
        ),
    };
    if let Some(ty) = declared {
        crate::lang::Syntax::check_literal_as_cast(node.as_ref(), ty)?;
        if inferred != ty && crate::lang::ir_node_effective_ty(node.as_ref()) != Some(ty) {
            node = crate::lang::Syntax::build_cast_node(node, ty);
        }
    }
    Ok(node)
}

/// `library` / `inherit` name lists. `kind` labels diagnostics.
///
/// Source is names only (`inherit [P, B]`, `library [LibMath]`). Addresses
/// come from `addr_overrides` (fitsh.toml `[addr]`, `--addr`, test Names).
/// Simulation (`sim_addrlist`) may still emit a placeholder and record the
/// name so the runner can deploy/load and recompile. A `: address` in source
/// is always a syntax error.
pub(super) fn parse_addr_list_kind(
    state: &mut ParseState,
    kind: &str,
) -> Ret<Vec<(String, field::Address)>> {
    state.eat_partition('[')?;
    let mut list = vec![];
    loop {
        state.skip_soft_separators();
        if let Some(Partition(']')) = state.current() {
            state.advance();
            break;
        }
        let name = if let Some(Identifier(n)) = state.current() {
            n.clone()
        } else {
            return errf!(
                "{}expected {} name",
                state.pos_here(),
                if kind.is_empty() { "lib/inherit" } else { kind }
            );
        };
        state.advance();
        if matches!(state.current(), Some(Keyword(KwTy::Colon))) {
            return errf!(
                "{}addresses do not belong in fitsh source; put '{}' in fitsh.toml [addr] \
                 or pass --addr {}=<address>",
                state.pos_here(),
                name,
                name
            );
        }

        let addr = if let Some((_, over)) = state.addr_overrides.iter().find(|(n, _)| n == &name) {
            *over
        } else if state.sim_addrlist {
            let seed = state.unresolved_addr_names.len() as u64 + 1;
            let mut bytes = [0u8; field::Address::SIZE];
            bytes[0] = field::Address::VERSION_CONTRACT;
            bytes[1..9].copy_from_slice(&seed.to_be_bytes());
            let ph = field::Address::from(bytes);
            state
                .unresolved_addr_names
                .push((kind.to_string(), name.clone()));
            ph
        } else {
            return errf!(
                "{}no address for {} '{}' (set [addr] {} = \"…\" in fitsh.toml or --addr {}=…)",
                state.pos_here(),
                kind,
                name,
                name,
                name
            );
        };

        list.push((name, addr));
        state.skip_soft_separators();
    }
    Ok(list)
}

#[cfg(test)]
mod parse_top_defensive_tests {
    //! WP2 F2.11 defensive-package checks.

    use super::*;
    use crate::fitshc::state::ConstOverride;
    use crate::lang::Tokenizer;

    /// F2.11-1: the unit-function pre-scan slices the span table through
    /// `.get()` — a span table shorter than the token stream (synthesized
    /// streams) degrades to "no positions" instead of panicking on the
    /// slice index.  Pre-fix this panicked with "range end index out of
    /// range".
    #[test]
    fn truncated_span_table_does_not_panic() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function f() -> u64 { return 1 }\n}\n";
        let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
        assert!(spans.len() > 5);
        let mut state = ParseState::with_spans(tokens, spans[..5].to_vec(), None);
        parse_top_level(&mut state).expect("truncated spans must not break the parse");
    }

    /// F2.11-5: a same-name second `library` binding is a compile error in
    /// pass 1 (the debug pass, which always runs) — pre-fix the two entries
    /// coexisted under one name and the binding lookup silently picked one.
    #[test]
    fn same_name_library_binding_is_an_error() {
        let mut bytes = [0u8; field::Address::SIZE];
        bytes[0] = field::Address::VERSION_CONTRACT;
        bytes[1] = 1;
        let addr = field::Address::from(bytes);
        let src = "pragma fitsh 1.0.0\ncontract C {\n    library [A]\n    library [A]\n    function f() -> u64 { return 1 }\n}\n";
        let err = match crate::fitshc::compile_with_names(src, &[("A".into(), addr)]) {
            Ok(_) => panic!("same-name library binding must fail"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("duplicate library 'A'"), "{err}");
    }

    /// Golden T7 C4 helpers: parse one contract source with a `[const]`
    /// override armed, through the same ParseState path the flavor compile
    /// uses.
    fn parse_with_override(src: &str, over: (&str, ConstOverride)) -> Result<(), String> {
        let (tokens, spans) = crate::lang::Tokenizer::new(src.as_bytes())
            .parse_with_spans()
            .unwrap();
        let mut state = ParseState::with_spans(tokens, spans, None);
        state.const_overrides = vec![(over.0.to_string(), over.1)];
        match parse_top_level(&mut state) {
            Ok(()) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Golden T7 C4 (misuse proof): an integer override wider than the
    /// declared const type answers the GENERIC overflow error of the
    /// ordinary literal law — the override-specific "does not fit" wording
    /// is gone.
    #[test]
    fn t7_c4_int_override_overflow_is_the_generic_overflow_error() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    const X: u8 = 5\n    function f() -> u64 { return X }\n}\n";
        let err = parse_with_override(src, ("X", ConstOverride::Int(300)))
            .expect_err("300 must not fit a u8 const");
        assert!(
            err.contains("integer 300 overflows u8"),
            "generic overflow error expected, got: {err}"
        );
        assert!(
            !err.contains("override"),
            "no override-specific wording may remain: {err}"
        );
    }

    /// Golden T7 C4 (law equivalence): a type-mismatched override follows
    /// the SAME explicit-cast relaxation an ordinary const literal gets —
    /// `const X: u64 = true` compiles to the u64 value 1, so a bool override
    /// on a u64 const compiles identically (no dedicated rejection, no new
    /// silence beyond the language's cast law).
    #[test]
    fn t7_c4_override_rides_the_plain_const_cast_law() {
        // The ordinary literal form compiles.
        let plain = "pragma fitsh 1.0.0\ncontract C {\n    const X: u64 = true\n    function f() -> u64 { return X }\n}\n";
        parse_with_override(plain, ("X", ConstOverride::Int(1)))
            .unwrap_or_else(|e| panic!("plain cast-law const must compile: {e}"));
        // The override form compiles through the same law.
        let over = "pragma fitsh 1.0.0\ncontract C {\n    const X: u64 = 5\n    function f() -> u64 { return X }\n}\n";
        parse_with_override(over, ("X", ConstOverride::Bool(true)))
            .unwrap_or_else(|e| panic!("override must ride the plain cast law: {e}"));
    }

    /// Golden T7 C4 (positive guard): well-typed overrides still apply —
    /// an in-range integer override on a narrower const compiles, and the
    /// cast to the declared width stays in the node.
    #[test]
    fn t7_c4_well_typed_override_still_applies() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    const X: u8 = 5\n    function f() -> u64 { return X }\n}\n";
        parse_with_override(src, ("X", ConstOverride::Int(200)))
            .unwrap_or_else(|e| panic!("in-range override must compile: {e}"));
    }

    /// PLAN §value: the initial value is OPTIONAL — `const NAME: ty` takes its
    /// value from the override chain. With an override armed the value-less
    /// form compiles; without one the parse fails with the directed
    /// "no override provides one" error.
    #[test]
    fn valueless_const_takes_the_override_or_errors() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    const X: u8\n    function f() -> u64 { return X }\n}\n";
        parse_with_override(src, ("X", ConstOverride::Int(200)))
            .unwrap_or_else(|e| panic!("value-less const with override must compile: {e}"));
        let err = parse_with_override(src, ("Y", ConstOverride::Int(1)))
            .expect_err("a value-less const without any override must fail");
        assert!(
            err.contains("no initial value") && err.contains("no override provides one"),
            "{err}"
        );
        assert!(err.contains("'X'"), "{err}");
    }

    /// PLAN §value: the override chain carries `bytes` (`0x`-hex literal text,
    /// bare `0x` = the empty byte string) on top of bool / integer / address.
    #[test]
    fn bytes_override_compiles_including_empty() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    const K: bytes\n    function f() -> bytes { return K }\n}\n";
        parse_with_override(src, ("K", ConstOverride::Bytes(vec![1, 2, 3])))
            .unwrap_or_else(|e| panic!("bytes override must compile: {e}"));
        parse_with_override(src, ("K", ConstOverride::Bytes(Vec::new())))
            .unwrap_or_else(|e| panic!("bare-0x (empty bytes) override must compile: {e}"));
        // A written initial value stays valid as the lowest-priority default.
        let with_value = "pragma fitsh 1.0.0\ncontract C {\n    const K: bytes = 0x09\n    function f() -> bytes { return K }\n}\n";
        parse_with_override(with_value, ("K", ConstOverride::Bytes(vec![7])))
            .unwrap_or_else(|e| panic!("default-value const with override must compile: {e}"));
    }

    /// plan §domain-table: `lib <name> = <slot>` declarations are a debug-segment
    /// grammar — contract top level gets the directed rejection.
    #[test]
    fn lib_slot_declaration_is_rejected_at_contract_top_level() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    lib main = 255\n    function f() -> u64 { return 1 }\n}\n";
        let err = match crate::fitshc::compile_with_names(src, &[]) {
            Ok(_) => panic!("contract-top lib = slot must be rejected"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("belong to debug segments only"), "{err}");
    }

    /// plan §domain-table: the projected contract lib table tops at 200 user slots
    /// (0..=199) — a compile error beyond the cap.
    #[test]
    fn contract_library_cap_is_two_hundred_user_slots() {
        let addrs: Vec<(String, field::Address)> = (0..201)
            .map(|i| {
                let mut bytes = [0u8; field::Address::SIZE];
                bytes[0] = field::Address::VERSION_CONTRACT;
                bytes[1] = (i / 256) as u8;
                bytes[2] = (i % 256) as u8;
                (format!("L{i}"), field::Address::from(bytes))
            })
            .collect();
        let src = format!(
            "pragma fitsh 1.0.0\ncontract C {{\n{}    function f() -> u64 {{ return 1 }}\n}}\n",
            addrs
                .iter()
                .map(|(n, _)| format!("    library [{n}]\n"))
                .collect::<String>()
        );
        let err = match crate::fitshc::compile_with_names(&src, &addrs) {
            Ok(_) => panic!("library #201 must exceed the 200-slot cap"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("tops at 200 user slots"), "{err}");
        // 200 libraries (the full user band) still compile.
        let addrs: Vec<(String, field::Address)> = (0..200)
            .map(|i| {
                let mut bytes = [0u8; field::Address::SIZE];
                bytes[0] = field::Address::VERSION_CONTRACT;
                bytes[1] = (i / 256) as u8;
                bytes[2] = (i % 256) as u8;
                (format!("L{i}"), field::Address::from(bytes))
            })
            .collect();
        let src = format!(
            "pragma fitsh 1.0.0\ncontract C {{\n{}    function f() -> u64 {{ return 1 }}\n}}\n",
            addrs
                .iter()
                .map(|(n, _)| format!("    library [{n}]\n"))
                .collect::<String>()
        );
        crate::fitshc::compile_with_names(&src, &addrs)
            .unwrap_or_else(|e| panic!("200 libraries sit inside the user band: {e}"));
    }

    /// plan §domain-table — function-body `lib` rules: a bare slot 0 (the
    /// main-call signer slot) and the whole injected band 200..=255 are
    /// directed errors (a body-local lib line IS a link line — the band
    /// never goes to link lines; 254/255 are additionally the harness
    /// pair); slot 0 WITH an explicit contract address stays legal — that
    /// is the standalone P2SH lockbox link (its adrlibs table starts at 0
    /// and has no signer); a user-band slot with an explicit address also
    /// still compiles (the standalone path).
    #[test]
    fn body_lib_statement_slot_law() {
        let compile = |body: &str| {
            let src = format!(
                "pragma fitsh 1.0.0\ncontract C {{\n    function f() -> u64 {{\n{body}\n        return 1\n    }}\n}}\n"
            );
            match crate::fitshc::compile_with_names(&src, &[]) {
                Ok(_) => None,
                Err(e) => Some(e.to_string()),
            }
        };
        let err = compile("        lib X = 0").expect("bare slot 0 must be rejected");
        assert!(err.contains("cannot take slot 0"), "{err}");
        // Slot 0 with an explicit contract address is the standalone P2SH
        // lockbox link: no main-call signer exists on that path.
        let mut bytes = [0u8; field::Address::SIZE];
        bytes[0] = field::Address::VERSION_CONTRACT;
        bytes[1] = 0x42;
        let addr_lit = field::Address::from(bytes).to_readable();
        assert!(
            compile(&format!("        lib X = 0: {addr_lit}")).is_none(),
            "a slot-0 link line with an explicit contract address compiles"
        );
        for slot in [200u8, 250, 253, 254, 255] {
            let err = compile(&format!("        lib X = {slot}"))
                .unwrap_or_else(|| panic!("slot {slot} must be rejected"));
            assert!(
                err.contains("injected slot") && err.contains(&slot.to_string()),
                "slot {slot}: {err}"
            );
        }
        assert!(
            compile("        lib X = 1").is_none(),
            "a user-band binding compiles"
        );
        assert!(
            compile("        lib X = 199").is_none(),
            "the top user slot compiles"
        );
    }

    /// Golden T7 C7 (misuse → no error): a source without any `pragma fitsh`
    /// compiles like any other — the directive is optional comment-grade.
    #[test]
    fn t7_c7_missing_pragma_compiles() {
        let src = "contract C {\n    function f() -> u64 { return 1 }\n}\n";
        let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
        let mut state = ParseState::with_spans(tokens, spans, None);
        parse_top_level(&mut state).unwrap_or_else(|e| panic!("missing pragma must compile: {e}"));
        assert_eq!(state.version, None, "no pragma records no version");
    }

    /// Golden T7 C7 (present → unchanged): when the pragma IS present it
    /// still parses and stays version-checked (minimal change: only the
    /// mandatory-presence rule retired, not the directive's checks).
    #[test]
    fn t7_c7_present_pragma_still_checked() {
        let good = "pragma fitsh 1.0.0\ncontract C {\n    function f() -> u64 { return 1 }\n}\n";
        let (tokens, spans) = Tokenizer::new(good.as_bytes()).parse_with_spans().unwrap();
        let mut state = ParseState::with_spans(tokens, spans, None);
        parse_top_level(&mut state).expect("present pragma compiles");
        assert!(state.version.is_some(), "the pragma records its version");

        let bad = "pragma fitsh 9.0.0\ncontract C {\n    function f() -> u64 { return 1 }\n}\n";
        let (tokens, spans) = Tokenizer::new(bad.as_bytes()).parse_with_spans().unwrap();
        let mut state = ParseState::with_spans(tokens, spans, None);
        let err = match parse_top_level(&mut state) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("an unsupported pragma major version must still fail"),
        };
        assert!(err.contains("unsupported fitsh major version"), "{err}");
    }
}
