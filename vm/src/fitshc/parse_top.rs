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

    // D-S20 (plan §8.11): file-level `struct` declarations build their
    // shared table up front, so a block that appears BEFORE the textual
    // declaration still resolves the name (forward references). Block-level
    // tables are built at each block opening below.
    {
        let scan = super::collect::scan_unit_structs(&state.tokens)?;
        build_scope_structs(state, &scan.file_decls)?;
    }

    // T3/T6M: one cross-contract call-check table per `contract` block,
    // built up front from token slices (forward references inside a block
    // keep working). Each block's check surface is its own functions (rv64im
    // included) plus its own direct parents and libraries with loaded
    // headers — in a multi-contract file a sibling block's functions,
    // parents or libraries never leak into another block's checks.
    // Same-name functions in several direct parents warn per block, in file
    // order. `inherit` / `library` items may appear anywhere in the block,
    // so the reference names come from a token pre-scan, not the sequential
    // parse. `header_checks_enabled` (false = `--no-header-check`) gates the
    // header-derived NAME checks (parent/library "not found" fabrications
    // must not happen without loaded headers); the ARGUMENT checks follow
    // the signature table itself (C2/G3 — own signatures are scanned from
    // the source regardless of the switch).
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
        let is_struct = matches!(state.current(), Some(Keyword(KwTy::Struct)));
        if !is_lockscript && !is_contract && !is_struct {
            break;
        }
        // D-S20 (plan §8.11): a file-level `struct` declaration. Its schema
        // was already built up front (see `build_file_structs` above — the
        // file-level table is shared across every block of the file, so
        // declarations after a block resolve too); this arm re-parses the
        // declaration to consume its tokens at the sequential position.
        if is_struct {
            let (_name, _fields) = parse_struct_decl(state)?;
            continue;
        }
        state.advance();
        let kind = if is_lockscript {
            "lockscript"
        } else {
            "contract"
        };
        let name = state
            .take_ident_name()
            .ok_or_else(|| state.expected_ident_error(&format!("{kind} name")))?;
        if state.all_contracts.iter().any(|(n, _)| *n == name)
            || state.all_lockscripts.iter().any(|s| s.name == name)
        {
            return errf!("{}duplicate {kind} '{name}'", state.pos_here());
        }
        if saw_block {
            // Reset per-block state; consts/macros stay file-level. The
            // block-level struct table resets per D-S20 (each contract /
            // lockscript block owns its own table; the file-level table is
            // never reset). The finished block's `library` / `inherit`
            // tables were already flushed into the per-unit sidecars at its
            // completion (C9 unit bucketing) — `libs`/`inherit_slots` are
            // empty here and the per-block reset below stays for clarity.
            state.struct_schemas_block.clear();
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
        // The name token was already consumed by `take_ident_name`.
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
            // D-S20: build this block's struct table up front (macros-style)
            // so function bodies resolve struct names regardless of the
            // declaration's textual position (forward references).
            let mut decls = Vec::new();
            super::collect::scan_block_struct_decls(
                &state.tokens[body_start..block_end],
                body_start,
                &mut decls,
            );
            build_scope_structs(state, &decls)?;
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
        // C9 unit bucketing: flush the finished block's address tables while
        // `is_lockscript` still names the block's kind (the flag resets
        // below, and the name fields alone cannot identify a finished
        // lockscript vs a stale contract name).
        state.flush_unit_addr_tables(is_lockscript);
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
            Some(Keyword(KwTy::Debug)) => parse_debug_section(state)?,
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
    let name = state
        .take_ident_name()
        .ok_or_else(|| state.expected_ident_error("debug section name"))?;
    let header_line = state.span_at(state.idx).map(|s| s.line).unwrap_or(0);
    // The name token was consumed by `take_ident_name`; the cursor sits on `{`.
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
    if matches!(state.current(), Some(Keyword(KwTy::Define))) {
        return parse_macro_definition(state);
    }
    // S1 (plan §8.12): a struct declaration is schema only — zero artifact
    // bytes. The block's table was built up front at the block opening
    // (duplicate/redeclaration checks included); this arm re-parses the
    // declaration to consume its tokens at the sequential position.
    if matches!(state.current(), Some(Keyword(KwTy::Struct))) {
        let (_name, _fields) = parse_struct_decl(state)?;
        return Ok(());
    }
    match state.current() {
        Some(Keyword(KwTy::Const)) => {
            // Parse top-level const: const NAME = VALUE
            state.advance(); // consume 'const'
            let name = state
                .take_ident_name()
                .ok_or_else(|| state.expected_ident_error("const name"))?;
            let explicit_ty = parse_optional_const_type(state)?;
            // C9 wire-A (plan task 6): the slot's declared type — `Some` with
            // a `: T` annotation or (annotation-less) a face that pins one
            // type (suffix / typed expression); `None` for the bare
            // unsuffixed spelling whose override law stays whole-uint-cluster
            // (no single declared width → the slot is not burnable). Same
            // derivation source as `default_override_ty` below.
            let mut inferred_declared: Option<ValueTy> = None;

            // PLAN §value: the initial value is OPTIONAL (`const NAME: ty`) — the
            // value comes from the override chain (fitsh.toml [const] <
            // state.json `const`/`addr` < CLI --const); the parse fails only
            // when no source provides one. A written initial value stays the
            // lowest-priority default (an override of the same name replaces
            // it).
            //
            // C8 (plan §C8 task 3): a written value is a full constant
            // EXPRESSION — integer arithmetic / shift / bitwise ops over
            // bare literals and earlier consts (the shared C3 folder, same
            // width law), the `++` bytes chain, or a plain literal. The
            // expression evaluates NOW; the const's stored node is its
            // single folded face.
            let literal = if let Some(Keyword(KwTy::Assign)) = state.current() {
                state.advance();

                let base = state.idx;
                let toks = &state.tokens[state.idx..state.max];
                let consts = state.consts.clone();
                let (mut expr, consumed) =
                    crate::lang::parse_const_expr(toks, &consts, |off, msg| {
                        state.errf_at(base + off, msg)
                    })?;
                state.idx = base + consumed;
                // C9 definition-dependency gate: every const this definition
                // folded in by name gains a definition dependent — the burn
                // slot gate refuses it (a binding would not reach the
                // dependent's fold; the recompile road refolds it).
                state
                    .const_def_dep_names
                    .extend(expr.def_dep_names.iter().cloned());
                // Override inference rides the expression's own face: the
                // bare-unsuffixed-int spelling keeps the whole-uint-cluster
                // law (`inferred_const_override_ty`'s Integer/Character
                // answer), every other face pins its produced family.
                let default_override_ty = if expr.bare_unsuffixed_int {
                    Some(DefaultOverrideTy::UintCluster)
                } else {
                    Some(DefaultOverrideTy::Pinned(expr.value.ty()))
                };
                if !expr.bare_unsuffixed_int {
                    inferred_declared = Some(expr.value.ty());
                }
                // Same declared-type face as the plain-literal path
                // (parse_const_literal): the WRITTEN default is checked
                // against its annotation BEFORE an override replaces it —
                // an ill-typed default fails even when a chain layer would
                // overwrite it (Golden T7 C4).
                if let Some(ty) = explicit_ty {
                    expr.node = crate::lang::cast_const_node_same_cluster(expr.node, ty)?;
                    expr.display = format!("{} as {}", expr.display, ty.name());
                }
                let mut literal = crate::lang::ConstLiteral {
                    node: expr.node,
                    display: expr.display,
                };
                if let Some((_, over)) = state.const_overrides.iter().find(|(n, _)| n == &name) {
                    literal.node = apply_const_override(explicit_ty, default_override_ty, over)?;
                }
                literal
            } else {
                // C8 (plan §C8 task 3): a value-less const MUST declare its
                // type — the declared width is what a burn binding's compat
                // check and the C9 placeholder value (numeric 0 / false /
                // empty bytes / placeholder address) ride.
                if explicit_ty.is_none() {
                    return errf!(
                        "{}const '{}' has no default value and no type annotation \
                         (plan C8: a value-less const must declare its type — \
                         write `const {name}: u64`)",
                        state.pos_here(),
                        name
                    );
                }
                let overridden = state.const_overrides.iter().find(|(n, _)| n == &name);
                let (over, is_placeholder) = match overridden {
                    Some((_, over)) => (over.clone(), false),
                    None if state.placeholder_missing_consts => {
                        // C9 wire-B (plan task 8): template-compile mode bakes
                        // the burn placeholder face (numeric 0 / false / empty
                        // bytes / version-1 placeholder address — the same
                        // construction `apply_const_override` gives a real
                        // binding, so the template and the burned artifact
                        // stay byte-law compatible). Everywhere else (flag
                        // off) the missing value stays the directed error.
                        let ty = explicit_ty.expect("typed by the value-less guard above");
                        match super::burn::placeholder_const_override(ty) {
                            Some(p) => {
                                // C9 wire-B: the unbound-placeholder gate's
                                // input (BurnSources.placeholder_consts).
                                state.placeholder_consts.push(name.clone());
                                (p, true)
                            }
                            None => {
                                return errf!(
                                    "{}const '{}' has no initial value and its type carries \
                                     no burn placeholder (internal: value-less consts must \
                                     declare a scalar type)",
                                    state.pos_here(),
                                    name
                                );
                            }
                        }
                    }
                    None => {
                        return errf!(
                            "{}const '{}' has no initial value and no override provides one \
                             (set [const] {name} = … in fitsh.toml, pass --const {name}=…, \
                             or add a state.json const/addr entry)",
                            state.pos_here(),
                            name
                        );
                    }
                };
                crate::lang::ConstLiteral {
                    node: apply_const_override(explicit_ty, None, &over)?,
                    display: if is_placeholder {
                        format!("placeholder({name})")
                    } else {
                        format!("override({name})")
                    },
                }
            };

            if state.consts.iter().any(|(n, _)| n == &name) {
                return errf!("{}duplicate const '{}'", state.pos_here(), name);
            }
            // C9 wire-B (plan C9 task 9): a value slot and an address slot of
            // one unit may not share a name — the binding table matches by
            // slot name, so one name naming both kinds is a redeclaration.
            if state.addr_slot_names.iter().any(|n| n == &name) {
                return errf!(
                    "{}redeclaration: const '{}' is already declared as a library/inherit \
                     slot of this unit (a value slot and an address slot may not share a \
                     name — plan C9 task 9)",
                    state.pos_here(),
                    name
                );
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
            state.consts.push((name.clone(), literal.node));
            // C9 wire-A: parallel declared-type sidecar (see the field doc).
            state
                .const_declared_tys
                .push((name, explicit_ty.or(inferred_declared)));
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
                // C9 wire-B (plan C9 task 9): no value slot under the same
                // name (consts are file-level; see the const arm).
                if state.consts.iter().any(|(n, _)| n == name) {
                    return errf!(
                        "{}redeclaration: library '{}' is already declared as a const of \
                         this unit (an address slot and a value slot may not share a \
                         name — plan C9 task 9)",
                        state.pos_here(),
                        name
                    );
                }
                if !state.addr_slot_names.iter().any(|n| n == name) {
                    state.addr_slot_names.push(name.clone());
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
                    return errf!(
                        "{}duplicate library address {}",
                        state.pos_here(),
                        addr.to_readable()
                    );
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
            for (name, _) in &inherit_list {
                if state.consts.iter().any(|(n, _)| n == name) {
                    return errf!(
                        "{}redeclaration: inherit '{}' is already declared as a const of \
                         this unit (an address slot and a value slot may not share a \
                         name — plan C9 task 9)",
                        state.pos_here(),
                        name
                    );
                }
            }
            for (name, addr) in inherit_list {
                if state.inherit_addrs.len() >= u8::MAX as usize {
                    return errf!(
                        "{}too many inherit contracts: max {}",
                        state.pos_here(),
                        u8::MAX
                    );
                }
                if !state.inherit_addrs.insert(addr) {
                    return errf!(
                        "{}duplicate inherit address {}",
                        state.pos_here(),
                        addr.to_readable()
                    );
                }
                state.contract = state.contract.clone().inh(addr);
                if !state.addr_slot_names.iter().any(|n| n == &name) {
                    state.addr_slot_names.push(name.clone());
                }
                state.inherit_slots.push((name, addr));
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
            if matches!(state.current(), Some(Keyword(KwTy::Inline)))
                && matches!(state.tokens.get(state.idx + 1), Some(t) if t.ident_text().is_some())
            {
                return errf!(
                    "{}modifier conflict: 'inline' cannot combine with 'abstract' \
                     (an abstract hook is never a spliceable unit function)",
                    state.pos_here()
                );
            }

            let (name, args, ret_ty) = parse_func_sig(state)?;
            // CN23 (plan §8.11 D-S20): `ref Struct` is not allowed in abstract
            // hook signatures (value-form structs are allowed, wire=Bytes).
            if let Some(shape) = state
                .sig_structs
                .params
                .iter()
                .flatten()
                .chain(state.sig_structs.ret.iter())
                .find(|s| s.is_ref())
            {
                return errf!(
                    "{}abstract hook '{}': reference-form struct 'ref {}' is not allowed \
                     in abstract hook signatures (plan §8.11 D-S20/CN23 — use value-form \
                     '{}' instead)",
                    state.pos_here(),
                    name,
                    shape.name(),
                    shape.name()
                );
            }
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
                &{
                    let mut env = state.struct_env_for_sig(args.len());
                    // CHANGES C4 (plan §2.4): an abstract hook is an
                    // instance-internal path (its body executes inside the
                    // inheriting instance, not on the external edge), so at
                    // L2 and below its framed boundary stays UNGUARDED; only
                    // the L3 insurance tier arms it (C⑦).
                    env.framed_entry = state.guard_level.framed_entry_arming(false);
                    env
                },
            )?;
            state.warnings.extend(warnings);
            // C9 wire-A (plan task 2): claim this hook's emission record and
            // pair it with its abstract-hook id — hook code enters the
            // relocation table exactly like a user function. The record is
            // keyed by the owning unit (C9 unit bucketing).
            if let Some(rec) = crate::ir::c9_take_body_record() {
                state.burn_records.push((
                    state.contract_name.clone(),
                    crate::fitshc::burn::FuncCodeTarget::Abst(aid),
                    rec,
                ));
            }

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
            let next_is_rv64im =
                matches!(state.tokens.get(state.idx + 1), Some(Keyword(KwTy::Rv64im)));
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

/// D-S20 pre-build: parse every declaration range of one scope and resolve
/// the group against the outer (file-level) table. Cursor jumps make each
/// declaration's grammar errors report at their own source position; the
/// resolved schemas land in the scope's table.
fn build_scope_structs(
    state: &mut ParseState,
    decls: &[super::collect::StructDeclRange],
) -> Ret<()> {
    if decls.is_empty() {
        return Ok(());
    }
    let outer = state.struct_schemas_file.clone();
    let file_level = decls[0].file_level;
    let group = resolve_scope_struct_table(state, decls, &outer, !file_level)?;
    if file_level {
        state.struct_schemas_file = group;
    } else {
        state.struct_schemas_block = group;
    }
    Ok(())
}

/// The shared core of the D-S20 scope-table builds: duplicate check, parse
/// every declaration range (cursor jumps keep each grammar error at its own
/// position), the no-shadow law for block scopes, and group resolution
/// against `outer`. Used by the sequential builder (`build_scope_structs`)
/// and the C3-R2 kernel pre-lowering path (`kernel_struct_env_for_kernel`).
fn resolve_scope_struct_table(
    state: &mut ParseState,
    decls: &[super::collect::StructDeclRange],
    outer: &std::collections::HashMap<String, std::rc::Rc<crate::ir::StructSchema>>,
    block_scope: bool,
) -> Ret<std::collections::HashMap<String, std::rc::Rc<crate::ir::StructSchema>>> {
    super::collect::check_struct_dup(decls)?;
    if !block_scope {
        super::collect::check_struct_shadow(&[], decls)?;
    }
    let mut pairs: Vec<(String, Vec<crate::ir::StructField>)> = Vec::new();
    let saved = state.idx;
    for d in decls {
        state.idx = d.at;
        let (name, fields) = parse_struct_decl(state)?;
        pairs.push((name, fields));
    }
    state.idx = saved;
    if block_scope {
        // D-S20 no-shadow law: a block declaration may not reuse a
        // file-level name. (Same-name across two BLOCKS is legal — the
        // block table resets per block.)
        let file_names: Vec<&str> = outer.keys().map(|s| s.as_str()).collect();
        for d in decls {
            if file_names.contains(&d.name.as_str()) {
                return Err(state.errf_at(
                    d.at,
                    format!(
                        "redeclaration: struct '{}' is already declared at file level; a block \
                         declaration never shadows the file-level table (plan §8.11 D-S20)",
                        d.name
                    ),
                ));
            }
        }
    }
    let (group, schema_warnings) = crate::ir::struct_schema::resolve_struct_group_with_warnings(
        &pairs, &outer,
    )
    .map_err(|e| {
        // Attach the position of the declaration the message names (the
        // messages all quote `struct '<name>'`); fall back to the scope's
        // first declaration.
        let msg = e.to_string();
        let at = decls
            .iter()
            .find(|d| msg.contains(&format!("'{}'", d.name)))
            .map(|d| d.at)
            .unwrap_or(decls[0].at);
        state.errf_at(at, msg)
    })?;
    // Zero-byte schema advisories (CHANGES C1/D2-a oversized-struct note,
    // C10 static half) surface through the ParseState warning list. The
    // kernel pre-lowering path resolves into its own local ParseState —
    // those warnings stay local; the sequential main path still emits them.
    state.warnings.extend(schema_warnings);
    Ok(group)
}

/// C3-R2 (CHANGES C3): the struct table a native rv64im kernel body sees,
/// under the real D-S20 scope law (plan §8.11) — the audit prototype's
/// merged single table corrected. The CLI kernel pre-lowering path
/// (`fitshc build` / `single_body_kernel`) has no `ParseState` scope, only
/// the file's token stream, so the law is replayed from tokens:
///
///   * the FILE-LEVEL table (shared across every block, forward references
///     resolve — `scan_unit_structs` pre-scan + parse + resolve against an
///     empty outer table), plus
///   * the table of THE ONE contract/lockscript block that declares the
///     kernel (`function rv64im <kernel>` at the block's top level): its
///     own duplicate check, the no-shadow check against the file table,
///     and group resolution against the file table.
///
/// Same-name declarations in two DIFFERENT blocks stay legal (each block
/// owns its namespace — the audit merge would have collided them); a
/// same-name file+block pair is the D-S20 redeclaration error on both
/// paths. A kernel without an owning block (defensive — the sequential
/// parser never produces one) sees the file table only. A file without
/// declarations of the relevant scope yields an empty table — every
/// non-struct kernel compiles byte-identically to the mainline.
pub fn kernel_struct_env_for_kernel(
    tokens: &[crate::rt::Token],
    kernel: &str,
    guard_level: crate::lang::syntax::GuardLevel,
) -> Ret<super::compile_body::StructEnv> {
    use crate::Token::Partition;
    use crate::rt::{KwTy, Token};
    let scan = super::collect::scan_unit_structs(tokens)?;
    // Locate the kernel's owning block: walk the contract/lockscript blocks
    // (same ranges the struct pre-scan uses) and scan each body's top level
    // for `function rv64im <kernel>` (nested bodies are skipped by brace
    // balance, mirroring `scan_block_struct_decls`).
    let mut owning: Option<Vec<super::collect::StructDeclRange>> = None;
    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            Token::Keyword(crate::rt::KwTy::Contract | crate::rt::KwTy::Lockscript)
                if tokens.get(i + 1).is_some_and(|t| t.ident_text().is_some())
                    && matches!(tokens.get(i + 2), Some(Partition('{'))) =>
            {
                let open = i + 2;
                let end = super::collect::skip_balanced_braces(tokens, open);
                let body = &tokens[open + 1..end.saturating_sub(1)];
                let base = open + 1;
                if owning.is_none() && block_declares_kernel(body, kernel) {
                    let mut decls = Vec::new();
                    super::collect::scan_block_struct_decls(body, base, &mut decls);
                    owning = Some(decls);
                }
                i = end;
            }
            _ => i += 1,
        }
    }
    let mut env = super::compile_body::StructEnv::default();
    let mut state = ParseState::new(tokens.to_vec());
    // The file-level table first (the block tables resolve against it).
    let file_table = if scan.file_decls.is_empty() {
        Default::default()
    } else {
        resolve_scope_struct_table(&mut state, &scan.file_decls, &Default::default(), false)?
    };
    if let Some(decls) = &owning {
        if !decls.is_empty() {
            let block_table = resolve_scope_struct_table(&mut state, decls, &file_table, true)?;
            env.schemas = file_table;
            env.schemas.extend(block_table);
            // C3-B3 R5/IV-1: the kernel BODY's guard level is the contract's
            // (the owning-block path — every contract-declared struct lives
            // here). Same law as the file-table-only path below.
            env.guard_level = guard_level;
            apply_kernel_param_sideband(&mut env, tokens, kernel, guard_level)?;
            return Ok(env);
        }
    }
    // C3-B3 R5/IV-1: the kernel BODY's guard level is the contract's —
    // the A-family ladder (as decodes, the B2 assembly asserts) follows
    // the build level with no special rule
    env.guard_level = guard_level;
    env.schemas = file_table;
    apply_kernel_param_sideband(&mut env, tokens, kernel, guard_level)?;
    Ok(env)
}

/// C3-B3 R5 (CHANGES C3, ruling IV-1): the kernel parameter's L1 sideband —
/// a declared value-form struct parameter rides wire `Bytes` (the ABI is
/// unchanged) with its schema on `param_l1`, so the body's field chains
/// type through it; the ENTRY decode guard arms at **L3 only** (the
/// kernel-internal boundary — `framed_entry_arming(false)` gives L2's
/// external-only arming no effect on kernels). The schema flows through
/// the same `with_structs` channel as every other guard emission site, so
/// the injected `build_entry_decode_guard` sequence is the CURRENT main
/// terminal state (the C1 ≤255 total check + the C4 level dispatch + the
/// C5-4 bool normalization).
fn apply_kernel_param_sideband(
    env: &mut super::compile_body::StructEnv,
    tokens: &[crate::rt::Token],
    kernel: &str,
    guard_level: crate::lang::syntax::GuardLevel,
) -> Ret<()> {
    let Some(name) = kernel_param_struct_name(tokens, kernel) else {
        return Ok(());
    };
    let Some(schema) = env.schemas.get(&name).cloned() else {
        // the type grammar accepted an identifier that resolves to nothing
        // — the same authority error the value-form grammar gives
        return errf!(
            "rv64im kernel '{kernel}': parameter type '{name}' is not a declared \
             struct in scope (C3-B3 R5: the value-form wire law)"
        );
    };
    env.param_l1 = vec![crate::ir::L1Ty::Struct(schema)];
    env.framed_entry = guard_level.framed_entry_arming(false);
    Ok(())
}

/// The declared type name of the kernel's single parameter, when it is a
/// bare identifier (the value-form struct shape — `k(p: Point)`). `bytes`
/// (the keyword) means a plain ABI param; the two-token `ref <Name>`
/// reference form stays grammar-rejected at the parser (C3 N3).
fn kernel_param_struct_name(tokens: &[crate::rt::Token], kernel: &str) -> Option<String> {
    use crate::rt::{KwTy, Token};
    // the same block walk `kernel_struct_env_for_kernel` uses: the owning
    // contract/lockscript block's top level only
    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            Token::Keyword(KwTy::Contract | KwTy::Lockscript)
                if tokens.get(i + 1).is_some_and(|t| t.ident_text().is_some())
                    && matches!(tokens.get(i + 2), Some(Token::Partition('{'))) =>
            {
                let open = i + 2;
                let end = super::collect::skip_balanced_braces(tokens, open);
                let body = &tokens[open + 1..end.saturating_sub(1)];
                if block_declares_kernel(body, kernel) {
                    return scan_kernel_param_type_name(body, kernel);
                }
                i = end;
            }
            _ => i += 1,
        }
    }
    None
}

/// The type-tail name of the target kernel's single parameter inside a
/// block body (top level only, the T5 skip discipline).
fn scan_kernel_param_type_name(body: &[crate::rt::Token], kernel: &str) -> Option<String> {
    use crate::rt::{KwTy, Token};
    let mut i = 0usize;
    while i < body.len() {
        if matches!(body[i], Token::Keyword(KwTy::Function))
            && super::collect::peek_rv64im_func_name(body, i).as_deref() == Some(kernel)
        {
            let mut j = i + 2;
            while j < body.len() && !matches!(body.get(j), Some(Token::Partition('('))) {
                j += 1;
            }
            if j >= body.len() {
                return None;
            }
            let end = super::collect::skip_parens(body, j);
            let inner = &body[j + 1..end.saturating_sub(1)];
            // one parameter: `name : Type` — the tail after the colon; the
            // ABI law caps the list at one, so the FIRST ':' splits it
            let mut tail = inner;
            for (k, t) in inner.iter().enumerate() {
                // the tokenizer records `:` as Keyword(Colon) (the parser
                // accepts both spellings — parse_func's param loop)
                if matches!(t, Token::Partition(':')) || matches!(t, Token::Keyword(KwTy::Colon)) {
                    tail = &inner[k + 1..];
                    break;
                }
            }
            // the type: a single identifier token (a declared struct name —
            // resolution against the scope tables happens in the sideband
            // applier); keywords (`bytes`) and longer forms stay None
            if tail.len() == 1
                && let Some(name) = tail[0].ident_text()
            {
                return Some(name.to_string());
            }
            return None;
        }
        i = super::collect::skip_rv64im_decl(body, i).max(i + 1);
    }
    None
}

/// Does this contract/lockscript block body declare `function rv64im
/// <kernel>` at its top level? The block-item walk mirrors
/// `scan_block_struct_decls` (function/abstract/define/deploy bodies are
/// skipped by brace balance) using the T5 declaration scanners.
fn block_declares_kernel(tokens: &[crate::rt::Token], kernel: &str) -> bool {
    use crate::Token::Partition;
    use crate::rt::{KwTy, Token};
    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            Token::Keyword(KwTy::Function) => {
                let is_target =
                    super::collect::peek_rv64im_func_name(tokens, i).as_deref() == Some(kernel);
                let j = super::collect::skip_rv64im_decl(tokens, i).max(i + 1);
                if is_target {
                    return true;
                }
                i = j;
            }
            Token::Keyword(KwTy::Abstract) => {
                i = super::collect::skip_abstract_decl(tokens, i);
            }
            Token::Keyword(KwTy::Define) => {
                // `define name(..) { body }` — skip by brace balance
                let mut j = i + 1;
                if tokens.get(j).is_some_and(|t| t.ident_text().is_some()) {
                    j += 1;
                    if matches!(tokens.get(j), Some(Partition('('))) {
                        j = super::collect::skip_parens(tokens, j);
                    }
                }
                if matches!(tokens.get(j), Some(Partition('{'))) {
                    j = super::collect::skip_balanced_braces(tokens, j);
                }
                i = j.max(i + 1);
            }
            Token::Keyword(KwTy::Deploy) => {
                let mut j = i + 1;
                if matches!(tokens.get(j), Some(Partition('{'))) {
                    j = super::collect::skip_balanced_braces(tokens, j);
                }
                i = j.max(i + 1);
            }
            Token::Keyword(KwTy::Struct) => {
                // a declaration (schema only) — skip its brace range
                if matches!(tokens.get(i + 1), Some(t) if t.ident_text().is_some())
                    && matches!(tokens.get(i + 2), Some(Partition('{')))
                {
                    i = super::collect::skip_balanced_braces(tokens, i + 2);
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    false
}

/// Parse `struct Name { field: type, .. }` at the cursor (plan §8.2/D-S8).
/// The declaration itself is schema-only (S1: zero artifact bytes). Fields
/// are `name: type` pairs, comma separated, trailing comma allowed; the
/// value-form field-type grammar is a scalar type keyword or a struct name
/// (`ref <Name>` fields are a directed D-S7/9.7 error; container keywords
/// are a directed D-S7/VM-check_scalar error). Non-empty enforcement and
/// duplicate-field checks happen at schema resolution (group build) so the
/// error names the declaration.
fn parse_struct_decl(state: &mut ParseState) -> Ret<(String, Vec<crate::ir::StructField>)> {
    state.advance(); // `struct`
    let name = state
        .take_ident_name()
        .ok_or_else(|| state.expected_ident_error("struct name"))?;
    state.eat_partition('{')?;
    let mut fields: Vec<crate::ir::StructField> = Vec::new();
    loop {
        state.skip_soft_separators();
        match state.current() {
            Some(Partition('}')) => {
                state.advance();
                break;
            }
            None => {
                return errf!(
                    "{}struct '{}' is not closed (missing '}}')",
                    state.pos_here(),
                    name
                );
            }
            _ => {}
        }
        let fname = state
            .take_ident_name()
            .ok_or_else(|| state.expected_ident_error("struct field name"))?;
        if !matches!(
            state.current(),
            Some(Keyword(KwTy::Colon)) | Some(Partition(':'))
        ) {
            return errf!(
                "{}expected ':' after struct field '{}' (a struct field is `name: type`)",
                state.pos_here(),
                fname
            );
        }
        state.advance();
        let ty = parse_struct_field_ty(state)?;
        fields.push(crate::ir::StructField { name: fname, ty });
    }
    Ok((name, fields))
}

/// One struct field's declared type (value-form grammar, plan §8.3 D-S7):
/// a scalar type keyword, or a struct name (declaredness is validated at
/// schema resolution so forward references parse here).
fn parse_struct_field_ty(state: &mut ParseState) -> Ret<crate::ir::StructFieldTy> {
    use crate::value::ValueTy;
    match state.current().cloned() {
        Some(crate::rt::Token::Identifier(n)) | Some(crate::rt::Token::RawIdentifier(n)) => {
            state.advance();
            Ok(crate::ir::StructFieldTy::Nested(n))
        }
        Some(crate::rt::Token::Keyword(kw)) => {
            let scalar = match kw {
                KwTy::Bool => Some(ValueTy::Bool),
                KwTy::U8 => Some(ValueTy::U8),
                KwTy::U16 => Some(ValueTy::U16),
                KwTy::U32 => Some(ValueTy::U32),
                KwTy::U64 => Some(ValueTy::U64),
                KwTy::U128 => Some(ValueTy::U128),
                KwTy::Bytes => Some(ValueTy::Bytes),
                KwTy::Address => Some(ValueTy::Address),
                _ => None,
            };
            if let Some(ty) = scalar {
                state.advance();
                return Ok(crate::ir::StructFieldTy::Scalar(ty));
            }
            if kw == KwTy::Ref {
                return errf!(
                    "{}a struct field cannot be `ref <Name>`: the reference form never nests                      (plan §8.3 D-S7 / decision 9.7); nest the value form, or store the \
                     reference outside the struct",
                    state.pos_here()
                );
            }
            if matches!(kw, KwTy::List | KwTy::Map | KwTy::Tuple) {
                return errf!(
                    "{}a struct field cannot be a container or tuple: struct fields are \
                     fixed-width scalars, `bytes`, or nested fixed-width structs (plan §8.3 \
                     D-S7; the VM scalar slot law rejects containers)",
                    state.pos_here()
                );
            }
            let desc = crate::lang::token_desc(&crate::rt::Token::Keyword(kw));
            let desc = desc.trim_matches('\'');
            Err(state.err_here(format!(
                "unsupported struct field type {desc} — struct fields are scalar type \
                 keywords (bool/u8/u16/u32/u64/u128/address/bytes) or declared struct names; \
                 a field named after a keyword needs the backtick escape `{desc}`"
            )))
        }
        other => {
            let _ = other;
            errf!("{}struct field type format invalid", state.pos_here())
        }
    }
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
    let name = match state.tokens.get(i).and_then(|t| t.ident_text()) {
        Some(text) => text.to_string(),
        None => return Err(state.errf_at(i, "expected macro name after 'define'")),
    };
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
        if matches!(state.tokens.get(i), Some(Keyword(KwTy::Define)))
            && matches!(state.tokens.get(i + 1), Some(t) if t.ident_text().is_some())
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

enum DefaultOverrideTy {
    Pinned(ValueTy),
    UintCluster,
}

// C8: the const-value token speller `inferred_const_override_ty` is gone —
// the RHS is now a full constant expression (`lang/const_expr.rs`), whose
// `bare_unsuffixed_int` / value face answers the same Pinned/UintCluster
// question inline at the const branch.

/// Plan §3.3 / D5 / Golden T7 C4: a const override rides the SAME same-cluster
/// cast + value-range law as an ordinary const literal
/// (`vm/src/lang/const_literal.rs::cast_const_node_same_cluster`): build the
/// node from the override kind, then run the unified same-cluster check + cast
/// builder against the declared type. Cross-cluster values (e.g. `bool` on
/// `: u64`) and range overflows (`300` on `: u8`) answer the exact same
/// compile-time error any ill-typed const literal gets — no override-specific
/// wording, and never a wider domain than source literals.
///
/// fsr/c9d review P10a: the node construction is `burn.rs`
/// [`const_override_to_node`] — the ONE builder the burn's region re-encode
/// uses, so the burned artifact and this recompile stay byte-identical by
/// construction (the differential law's two-sources-of-truth hazard is gone).
fn apply_const_override(
    explicit_ty: Option<ValueTy>,
    default_ty: Option<DefaultOverrideTy>,
    over: &super::state::ConstOverride,
) -> Ret<Box<dyn crate::IRNode>> {
    let node = super::burn::const_override_to_node(over)
        .map_err(|e| sys::Error::fault(format!("const override: {e}")))?;
    if let Some(ty) = explicit_ty {
        return crate::lang::cast_const_node_same_cluster(node, ty);
    }
    match default_ty {
        Some(DefaultOverrideTy::Pinned(ty)) => crate::lang::cast_const_node_same_cluster(node, ty),
        Some(DefaultOverrideTy::UintCluster) => {
            if let Some(value) = crate::lang::ir_literal_value(node.as_ref())? {
                crate::lang::check_const_value_same_cluster(&value, ValueTy::U128)?;
            }
            Ok(node)
        }
        None => Ok(node),
    }
}

/// `library` / `inherit` address lists. `kind` labels diagnostics.
///
/// Each entry is `Name` or `Name: <contract address>` (inline address, plan
/// C9 task 11 — the slot's source-level default). Name-only entries resolve
/// from `addr_overrides` (fitsh.toml `[addr]`, `--addr`, test Names); an
/// override binding the same name also wins over an inline default (the burn
/// binding precedence, plan C9 task 9). Simulation (`sim_addrlist`) may still
/// emit a placeholder and record the name so the runner can deploy/load and
/// recompile — an inline address is a concrete default, so it never lands in
/// `unresolved_addr_names`. An inline address must be a contract-type
/// address (compile-time check). Same-table duplicates — inline vs inline,
/// or inline vs a name resolving to the same address — are rejected by the
/// `*_addrs` sets at the call sites, since every entry flows through this
/// one list.
pub(super) fn parse_addr_list_kind(
    state: &mut ParseState,
    kind: &str,
) -> Ret<Vec<(String, field::Address)>> {
    let kind_label = if kind.is_empty() { "lib/inherit" } else { kind };
    state.eat_partition('[')?;
    let mut list = vec![];
    loop {
        state.skip_soft_separators();
        if let Some(Partition(']')) = state.current() {
            state.advance();
            break;
        }
        let name = state
            .take_ident_name()
            .ok_or_else(|| state.expected_ident_error(&format!("{kind_label} name")))?;
        // `Name: <contract address>` — the inline address slot (plan C9 task
        // 11): parsed and shape-checked here, used as the source-level
        // default unless an addr_override binds the same name.
        let inline = if matches!(state.current(), Some(Keyword(KwTy::Colon))) {
            state.advance();
            match state.current() {
                Some(Address(a)) => {
                    let a = *a;
                    if !a.is_contract() {
                        return errf!(
                            "{}inline address {} for {} '{}' is not a contract address: \
                             {} slots take contract-type addresses only",
                            state.pos_here(),
                            a.to_readable(),
                            kind_label,
                            name,
                            kind_label
                        );
                    }
                    state.advance();
                    Some(a)
                }
                _ => {
                    return errf!(
                        "{}expected a contract address after '{}:' \
                         (write {} [{}: <contract address>])",
                        state.pos_here(),
                        kind_label,
                        kind_label,
                        name
                    );
                }
            }
        } else {
            None
        };

        let addr = if let Some((_, over)) = state.addr_overrides.iter().find(|(n, _)| n == &name) {
            // D3 ruling (2026-12-07): an override for an address slot is
            // user input too — validate the contract version HERE so a
            // non-contract value is a directed error instead of reaching
            // `Contract::lib()/inh()`'s unwrap. CLI `--addr` and fitsh.toml
            // `[addr]` already validate; this also covers the value-road
            // (`[const]/--const` Address) and test-front overrides.
            if !over.is_contract() {
                return errf!(
                    "{}address for {} '{}' is not a contract address: {} — {} slots take \
                     contract-type addresses only",
                    state.pos_here(),
                    kind,
                    name,
                    over.to_readable(),
                    kind_label
                );
            }
            *over
        } else if let Some(a) = inline {
            a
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
                "{}no address for {} '{}' (write inline {} [{}: <contract address>], \
                 or set [addr] {} = \"…\" in fitsh.toml, or pass --addr {}=…)",
                state.pos_here(),
                kind,
                name,
                kind,
                name,
                name,
                name
            );
        };

        // C9 wire-C (plan task 11's record face): the SOURCE spelling decides
        // the default_addr face — an inline address is the source default
        // (`Some`), a name-only slot has none (`None`). An override binding
        // supplies the value but never a default. PER-BLOCK scope (fsr/c9d
        // review D6): `flush_unit_addr_tables` takes this map into the
        // per-unit sidecar at the block's completion, so a later block
        // re-declaring the same name with a different spelling never
        // rewrites an earlier unit's face.
        state
            .inline_addr_slots
            .insert(name.clone(), inline.is_some());
        list.push((name, addr));
        state.skip_soft_separators();
    }
    Ok(list)
}

#[cfg(test)]
mod struct_decl_tests {
    //! D-S20 declaration-position tests: file-level + block-level tables,
    //! duplicates, no-shadow, shape errors (plan §8.6 item 1 / §8.11).

    use super::*;
    use crate::lang::Tokenizer;

    fn compile_src(src: &str) -> Result<(), String> {
        let (tokens, spans) = Tokenizer::new(src.as_bytes())
            .parse_with_spans()
            .map_err(|e| e.to_string())?;
        let mut state = ParseState::with_spans(tokens, spans, None);
        parse_top_level(&mut state).map_err(|e| e.to_string())
    }

    #[test]
    fn block_struct_declaration_parses_and_registers() {
        let src = r#"
pragma fitsh 1.0.0
contract C {
    struct Point {
        x: u64,
        y: u64,
    }
    function external f() -> u64 { return 1 }
}
"#;
        compile_src(src).unwrap();
        // Schemas surface through a re-parse of the same source.
        let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
        let mut state = ParseState::with_spans(tokens, spans, None);
        parse_top_level(&mut state).unwrap();
        let schema = state.struct_schemas_block.get("Point").expect("registered");
        assert_eq!(schema.fixed_size(), Some(16));
        assert_eq!(schema.fields.len(), 2);
    }

    #[test]
    fn nested_and_varlen_layouts_register() {
        let src = r#"
pragma fitsh 1.0.0
contract C {
    struct Point { x: u64, y: u64 }
    struct Rect { a: Point, b: Point }
    struct Token { id: u64, name: bytes, meta: bytes }
    function external f() -> u64 { return 1 }
}
"#;
        let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
        let mut state = ParseState::with_spans(tokens, spans, None);
        parse_top_level(&mut state).unwrap();
        assert_eq!(state.struct_schemas_block["Rect"].fixed_size(), Some(32));
        assert_eq!(state.struct_schemas_block["Token"].fixed_size(), None);
    }

    #[test]
    fn file_level_struct_table_is_shared_across_blocks() {
        let src = r#"
pragma fitsh 1.0.0
struct Point { x: u64, y: u64 }
contract A {
    function external f() -> u64 { return 1 }
}
contract B {
    function external g() -> u64 { return 2 }
}
"#;
        let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
        let mut state = ParseState::with_spans(tokens, spans, None);
        parse_top_level(&mut state).unwrap();
        assert!(state.struct_schemas_file.contains_key("Point"));
    }

    #[test]
    fn file_struct_after_block_still_resolves_forward() {
        let src = r#"
pragma fitsh 1.0.0
contract A {
    function external f() -> u64 { return 1 }
}
struct Point { x: u64, y: u64 }
"#;
        let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
        let mut state = ParseState::with_spans(tokens, spans, None);
        parse_top_level(&mut state).unwrap();
        assert!(state.struct_schemas_file.contains_key("Point"));
    }

    #[test]
    fn duplicate_declaration_in_one_block_is_an_error() {
        let src = r#"
pragma fitsh 1.0.0
contract C {
    struct Point { x: u64 }
    struct Point { y: u64 }
    function external f() -> u64 { return 1 }
}
"#;
        let e = compile_src(src).unwrap_err();
        assert!(e.contains("duplicate struct 'Point'"), "{e}");
    }

    #[test]
    fn block_declaration_never_shadows_the_file_table() {
        let src = r#"
pragma fitsh 1.0.0
struct Point { x: u64 }
contract C {
    struct Point { y: u64 }
    function external f() -> u64 { return 1 }
}
"#;
        let e = compile_src(src).unwrap_err();
        assert!(e.contains("never shadows the file-level table"), "{e}");
    }

    #[test]
    fn same_name_in_two_blocks_is_legal() {
        let src = r#"
pragma fitsh 1.0.0
contract A {
    struct Point { x: u64 }
    function external f() -> u64 { return 1 }
}
contract B {
    struct Point { k: bytes }
    function external g() -> u64 { return 2 }
}
"#;
        let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
        let mut state = ParseState::with_spans(tokens, spans, None);
        parse_top_level(&mut state).unwrap();
        // Last block wins the visible block table.
        assert!(state.struct_schemas_block["Point"].fixed_size().is_none());
    }

    #[test]
    fn shape_errors_are_directed() {
        let empty = compile_src(
            "pragma fitsh 1.0.0
contract C { struct E { } function external f() -> u64 { return 1 } }
",
        )
        .unwrap_err();
        assert!(empty.contains("cannot be empty"), "{empty}");

        let rec = compile_src(
            "pragma fitsh 1.0.0
contract C { struct A { a: A } function external f() -> u64 { return 1 } }
",
        )
        .unwrap_err();
        assert!(rec.contains("recursive"), "{rec}");

        let ref_field = compile_src(
            "pragma fitsh 1.0.0
contract C { struct O { q: ref I } struct I { v: u64 } function external f() -> u64 { return 1 } }
",
        )
        .unwrap_err();
        assert!(ref_field.contains("never nests"), "{ref_field}");

        let container = compile_src(
            "pragma fitsh 1.0.0
contract C { struct Bad { items: list } function external f() -> u64 { return 1 } }
",
        )
        .unwrap_err();
        assert!(container.contains("container"), "{container}");
    }

    #[test]
    fn struct_inside_a_function_body_is_not_a_declaration() {
        // The pre-scan skips function bodies; the expression parser is the
        // error authority there.
        let src = r#"
pragma fitsh 1.0.0
contract C {
    function external f() -> u64 {
        var s = struct X { a: u64 }
        return 1
    }
}
"#;
        let e = compile_src(src).unwrap_err();
        assert!(!e.is_empty());
    }
}

#[cfg(test)]
mod addr_list_inline_tests {
    //! C9 task 11 (first item): inline address slots in `library` /
    //! `inherit` lists — `Name: <contract address>` mixes freely with
    //! name-only entries. Compile-time checks: the inline address must be a
    //! contract-type address, and one address table must not bind the same
    //! address twice (inline vs inline, inline vs an override resolving to
    //! the same address — both flow through the call-site `*_addrs` sets).

    use super::*;
    use crate::lang::Tokenizer;

    /// An address of the given version and its source spelling (readable
    /// base58check). The seed lands mid-body so distinct seeds give distinct
    /// addresses.
    fn readable_addr(version: u8, seed: u8) -> (field::Address, String) {
        let mut bytes = [0u8; field::Address::SIZE];
        bytes[0] = version;
        bytes[9] = seed;
        let a = field::Address::from(bytes);
        (a, a.to_readable())
    }

    fn parse_src(src: &str, addr_overrides: &[(String, field::Address)]) -> ParseState {
        let (tokens, spans) = Tokenizer::new(src.as_bytes())
            .parse_with_spans()
            .unwrap_or_else(|e| panic!("{e}"));
        let mut state = ParseState::with_spans(tokens, spans, None);
        state.addr_overrides = addr_overrides.to_vec();
        if let Err(e) = parse_top_level(&mut state) {
            panic!("{e}");
        }
        state
    }

    fn parse_err(src: &str, addr_overrides: &[(String, field::Address)]) -> String {
        let (tokens, spans) = Tokenizer::new(src.as_bytes())
            .parse_with_spans()
            .unwrap_or_else(|e| panic!("{e}"));
        let mut state = ParseState::with_spans(tokens, spans, None);
        state.addr_overrides = addr_overrides.to_vec();
        parse_top_level(&mut state).unwrap_err().to_string()
    }

    #[test]
    fn inline_library_address_compiles() {
        let (siglib, siglib_txt) = readable_addr(field::Address::VERSION_CONTRACT, 1);
        let src = format!(
            "pragma fitsh 1.0.0\ncontract C {{\n    library [SigLib: {siglib_txt}]\n    \
             function external f() -> u64 {{ return 1 }}\n}}\n"
        );
        let state = parse_src(&src, &[]);
        // C9 unit bucketing: the finished block's table lives in the
        // per-unit sidecar (keyed by the contract name).
        assert_eq!(
            state.unit_libs,
            vec![("C".to_string(), vec![("SigLib".to_string(), siglib)])]
        );
        // The inline address is a concrete source-level default: nothing is
        // left unresolved for the sim runner to fill in.
        assert!(state.unresolved_addr_names.is_empty());
    }

    #[test]
    fn inline_inherit_address_compiles() {
        let (base, base_txt) = readable_addr(field::Address::VERSION_CONTRACT, 2);
        let src = format!(
            "pragma fitsh 1.0.0\ncontract C {{\n    inherit [Base: {base_txt}]\n    \
             function external f() -> u64 {{ return 1 }}\n}}\n"
        );
        let state = parse_src(&src, &[]);
        assert!(state.inherit_addrs.contains(&base));
        assert!(state.unresolved_addr_names.is_empty());
    }

    #[test]
    fn inline_and_name_only_entries_mix() {
        let (siglib, siglib_txt) = readable_addr(field::Address::VERSION_CONTRACT, 3);
        let (bare, _) = readable_addr(field::Address::VERSION_CONTRACT, 4);
        let (base, base_txt) = readable_addr(field::Address::VERSION_CONTRACT, 5);
        let (parent, _) = readable_addr(field::Address::VERSION_CONTRACT, 6);
        let src = format!(
            "pragma fitsh 1.0.0\ncontract C {{\n    library [SigLib: {siglib_txt}, Bare]\n    \
             inherit [Base: {base_txt}, Parent]\n    \
             function external f() -> u64 {{ return 1 }}\n}}\n"
        );
        let overrides = [("Bare".to_string(), bare), ("Parent".to_string(), parent)];
        let state = parse_src(&src, &overrides);
        // List order follows source order: inline first, override-resolved
        // name second. C9 unit bucketing: read through the per-unit sidecar.
        assert_eq!(
            state.unit_libs,
            vec![(
                "C".to_string(),
                vec![("SigLib".to_string(), siglib), ("Bare".to_string(), bare)]
            )]
        );
        assert!(state.inherit_addrs.contains(&base));
        assert!(state.inherit_addrs.contains(&parent));
        assert!(state.unresolved_addr_names.is_empty());
    }

    #[test]
    fn inline_address_must_be_contract_type() {
        for version in [
            field::Address::VERSION_PRIVAKEY,
            field::Address::VERSION_SCRIPTMH,
        ] {
            let (_, txt) = readable_addr(version, 7);
            let src = format!(
                "pragma fitsh 1.0.0\ncontract C {{\n    library [Sig: {txt}]\n    \
                 function external f() -> u64 {{ return 1 }}\n}}\n"
            );
            let e = parse_err(&src, &[]);
            assert!(e.contains("is not a contract address"), "v{version}: {e}");
        }
    }

    #[test]
    fn colon_without_address_is_directed_error() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    library [Sig: ]\n    \
                   function external f() -> u64 { return 1 }\n}\n";
        let e = parse_err(src, &[]);
        assert!(e.contains("expected a contract address after"), "{e}");
    }

    #[test]
    fn duplicate_inline_address_in_library_table_is_error() {
        let (a, txt) = readable_addr(field::Address::VERSION_CONTRACT, 8);
        let src = format!(
            "pragma fitsh 1.0.0\ncontract C {{\n    library [A: {txt}, B: {txt}]\n    \
             function external f() -> u64 {{ return 1 }}\n}}\n"
        );
        let e = parse_err(&src, &[]);
        assert!(e.contains("duplicate library address"), "{e}");
    }

    #[test]
    fn inline_and_override_same_address_is_duplicate() {
        let (a, txt) = readable_addr(field::Address::VERSION_CONTRACT, 9);
        let src = format!(
            "pragma fitsh 1.0.0\ncontract C {{\n    library [A: {txt}, B]\n    \
             function external f() -> u64 {{ return 1 }}\n}}\n"
        );
        let overrides = [("B".to_string(), a)];
        let e = parse_err(&src, &overrides);
        assert!(e.contains("duplicate library address"), "{e}");
    }

    #[test]
    fn duplicate_inline_address_in_inherit_table_is_error() {
        let (a, txt) = readable_addr(field::Address::VERSION_CONTRACT, 10);
        let src = format!(
            "pragma fitsh 1.0.0\ncontract C {{\n    inherit [P: {txt}, Q: {txt}]\n    \
             function external f() -> u64 {{ return 1 }}\n}}\n"
        );
        let e = parse_err(&src, &[]);
        assert!(e.contains("duplicate inherit address"), "{e}");
    }

    #[test]
    fn addr_override_beats_inline_default() {
        let (_, inline_txt) = readable_addr(field::Address::VERSION_CONTRACT, 11);
        let (over, _) = readable_addr(field::Address::VERSION_CONTRACT, 12);
        let src = format!(
            "pragma fitsh 1.0.0\ncontract C {{\n    library [Sig: {inline_txt}]\n    \
             function external f() -> u64 {{ return 1 }}\n}}\n"
        );
        let overrides = [("Sig".to_string(), over)];
        let state = parse_src(&src, &overrides);
        // Burn binding precedence (plan C9 task 9): fitsh.toml/CLI overrides
        // sit above the source-level inline default. C9 unit bucketing: read
        // through the per-unit sidecar.
        assert_eq!(
            state.unit_libs,
            vec![("C".to_string(), vec![("Sig".to_string(), over)])]
        );
    }

    #[test]
    fn no_address_error_mentions_inline_syntax() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    library [Sig]\n    \
                   function external f() -> u64 { return 1 }\n}\n";
        let e = parse_err(src, &[]);
        assert!(e.contains("no address for library 'Sig'"), "{e}");
        assert!(
            e.contains("write inline library [Sig: <contract address>]"),
            "{e}"
        );
    }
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

    /// Plan §3.3 / D5 / §8.12 item 7 / Golden T7 C4 (law equivalence):
    /// `const` annotation casts are tightened to the §3.1 same-cluster domain
    /// (`uint <-> uint`, `Address <-> Bytes`, `T -> T`). Both ordinary source
    /// literals and overrides ride that EXACT same law:
    /// - `const X: u64 = true` (plain) and `ConstOverride::Bool(true)` on
    ///   `const X: u64` (override, with or without default) fail with the same
    ///   cross-cluster error (no override-specific wording, no wider override
    ///   domain);
    /// - same-cluster conversions (`uint -> uint` within range, `Address <->
    ///   Bytes` with valid 21B address, `Bool -> Bool`) pass identically on
    ///   both paths.
    #[test]
    fn t7_c4_override_rides_the_plain_const_cast_law() {
        // Cross-cluster plain literal is now a compile error (§3.3 / §8.12-7).
        let plain = "pragma fitsh 1.0.0\ncontract C {\n    const X: u64 = true\n    function f() -> u64 { return X }\n}\n";
        let err_plain = parse_with_override(plain, ("OTHER", ConstOverride::Int(1)))
            .expect_err("cross-cluster plain const must fail");
        assert!(
            err_plain.contains("same-cluster"),
            "expected same-cluster error, got: {err_plain}"
        );
        // Even if an override is provided, an ill-typed written default fails.
        let err_plain_with_over = parse_with_override(plain, ("X", ConstOverride::Int(1)))
            .expect_err("ill-typed written default must fail even with an override");
        assert!(
            err_plain_with_over.contains("same-cluster"),
            "{err_plain_with_over}"
        );

        // Cross-cluster override fails with the exact same law (no wider domain,
        // no override-specific wording).
        for src in [
            "pragma fitsh 1.0.0\ncontract C {\n    const X: u64 = 5\n    function f() -> u64 { return X }\n}\n",
            "pragma fitsh 1.0.0\ncontract C {\n    const X: u64\n    function f() -> u64 { return X }\n}\n",
        ] {
            let err_over = parse_with_override(src, ("X", ConstOverride::Bool(true)))
                .expect_err("cross-cluster override must fail");
            assert!(
                err_over.contains("same-cluster"),
                "expected same-cluster error, got: {err_over}"
            );
            assert!(
                !err_over.contains("override"),
                "no override-specific wording may remain: {err_over}"
            );
            assert_eq!(
                err_over, err_plain,
                "override must produce the exact same diagnostic as the plain literal"
            );
        }

        // Same-cluster Address <-> Bytes works identically for plain and override.
        let mut raw = [0u8; field::Address::SIZE];
        raw[0] = field::Address::VERSION_CONTRACT;
        raw[field::Address::SIZE - 1] = 0x2a;
        let addr = field::Address::from(raw);
        let addr_text = addr.to_readable();
        let addr_hex = format!("0x{}", hex::encode(addr.as_bytes()));

        let plain_addr_to_bytes = format!(
            "pragma fitsh 1.0.0\ncontract C {{\n    const B: bytes = {addr_text}\n    function f() -> bytes {{ return B }}\n}}\n"
        );
        parse_with_override(&plain_addr_to_bytes, ("OTHER", ConstOverride::Int(1)))
            .unwrap_or_else(|e| panic!("plain Address->Bytes const must compile: {e}"));
        let over_addr_to_bytes = "pragma fitsh 1.0.0\ncontract C {\n    const B: bytes\n    function f() -> bytes { return B }\n}\n";
        parse_with_override(over_addr_to_bytes, ("B", ConstOverride::Address(addr)))
            .unwrap_or_else(|e| panic!("override Address->Bytes const must compile: {e}"));

        let plain_bytes_to_addr = format!(
            "pragma fitsh 1.0.0\ncontract C {{\n    const A: address = {addr_hex}\n    function f() -> address {{ return A }}\n}}\n"
        );
        parse_with_override(&plain_bytes_to_addr, ("OTHER", ConstOverride::Int(1)))
            .unwrap_or_else(|e| panic!("plain valid Bytes->Address const must compile: {e}"));
        let over_bytes_to_addr = "pragma fitsh 1.0.0\ncontract C {\n    const A: address\n    function f() -> address { return A }\n}\n";
        parse_with_override(
            over_bytes_to_addr,
            ("A", ConstOverride::Bytes(addr.as_bytes().to_vec())),
        )
        .unwrap_or_else(|e| panic!("override valid Bytes->Address const must compile: {e}"));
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

    /// plan §7.1 (M1 slot decontrol) — function-body `lib` slot law after
    /// decontrol: every u8 slot 0..=255 may be hand-declared (`lib X = 0`,
    /// `lib X = 255` included — the pre-emptive band rejection is gone);
    /// conflicts are exactly the `bind_lib` duplicate-name / duplicate-slot
    /// checks; above u8 is the only range error left. The band conventions
    /// (slot 0 = main-call signer signalling, 200..=255 the injected band
    /// with 254/255 the harness `test`/`main` pair) live in the language
    /// documentation, not in the parser. Slot 0 with an explicit contract
    /// address (the standalone P2SH lockbox link, whose adrlibs table starts
    /// at 0 and has no signer) also still compiles.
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
        // L1: every band compiles, including the previously rejected ones.
        assert!(
            compile("        lib X = 0").is_none(),
            "bare slot 0 compiles"
        );
        for slot in [1u8, 199, 200, 250, 253, 254, 255] {
            assert!(
                compile(&format!("        lib X = {slot}")).is_none(),
                "slot {slot} compiles"
            );
        }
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
        // The only range law left: u8.
        let err = compile("        lib X = 256").expect("slot 256 must be rejected");
        assert!(err.contains("overflow"), "{err}");
        // L2: duplicate name and duplicate slot are binding conflicts.
        let err = compile("        lib X = 1\n        lib X = 2")
            .expect("duplicate lib name must be rejected");
        assert!(err.contains("lib 'X' already bound"), "{err}");
        let err = compile("        lib X = 5\n        lib Y = 5")
            .expect("duplicate lib slot must be rejected");
        assert!(err.contains("lib index 5 binding already exists"), "{err}");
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

#[cfg(test)]
mod const_same_cluster_tests {
    //! Plan §3.3 / D5 / A3 / R1 unit tests: same-cluster const domain,
    //! range validation, unannotated const effective width (`ir_node_effective_ty`),
    //! override parity, and 1-to-1 binding against runtime `Value::cast_param`.

    use super::*;
    use crate::fitshc::state::ConstOverride;
    use crate::lang::Tokenizer;

    fn parse_state_with_overrides(
        src: &str,
        overrides: Vec<(String, ConstOverride)>,
    ) -> Result<ParseState, String> {
        let (tokens, spans) = Tokenizer::new(src.as_bytes())
            .parse_with_spans()
            .map_err(|e| e.to_string())?;
        let mut state = ParseState::with_spans(tokens, spans, None);
        state.const_overrides = overrides;
        parse_top_level(&mut state).map_err(|e| e.to_string())?;
        Ok(state)
    }

    fn parse_ok(src: &str) -> ParseState {
        parse_state_with_overrides(src, Vec::new())
            .unwrap_or_else(|e| panic!("expected compile success, got: {e}\nsrc:\n{src}"))
    }

    fn parse_err(src: &str) -> String {
        parse_state_with_overrides(src, Vec::new())
            .err()
            .unwrap_or_else(|| panic!("expected compile error, but succeeded\nsrc:\n{src}"))
    }

    fn sample_contract_addr(tail: u8) -> field::Address {
        let mut raw = [0u8; field::Address::SIZE];
        raw[0] = field::Address::VERSION_CONTRACT;
        raw[field::Address::SIZE - 1] = tail;
        field::Address::from(raw)
    }

    /// A3 sentences 1–3:
    /// - `const X: u64 = 1` compiles and produces effective type `U64`
    /// - `const X: u8 = 300` fails with range overflow
    /// - `const X: u64 = true` fails with cross-cluster error
    /// - `const X: u128 = 1` compiles and produces effective type `U128`
    #[test]
    fn a3_const_typed_pass_overflow_and_cross_cluster() {
        let st = parse_ok(
            "pragma fitsh 1.0.0\ncontract C {\n    const X: u64 = 1\n    const W: u128 = 1\n    function f() -> u64 { return X }\n}\n",
        );
        let x_node = &st.consts.iter().find(|(n, _)| n == "X").unwrap().1;
        assert_eq!(
            crate::lang::ir_node_effective_ty(x_node.as_ref()),
            Some(ValueTy::U64)
        );
        let w_node = &st.consts.iter().find(|(n, _)| n == "W").unwrap().1;
        assert_eq!(
            crate::lang::ir_node_effective_ty(w_node.as_ref()),
            Some(ValueTy::U128)
        );

        let err_overflow = parse_err(
            "pragma fitsh 1.0.0\ncontract C {\n    const X: u8 = 300\n    function f() -> u64 { return X }\n}\n",
        );
        assert!(
            err_overflow.contains("integer 300 overflows u8"),
            "{err_overflow}"
        );

        let err_cross = parse_err(
            "pragma fitsh 1.0.0\ncontract C {\n    const X: u64 = true\n    function f() -> u64 { return X }\n}\n",
        );
        assert!(err_cross.contains("same-cluster"), "{err_cross}");
        assert!(err_cross.contains("true"), "{err_cross}");
        assert!(err_cross.contains("u64"), "{err_cross}");
    }

    /// A3 sentence 3: unannotated `const X = 1` carries the node's real output
    /// width (`ir_node_effective_ty` == `U8`, NOT `U128`), and flows into L1
    /// exact-width checks (struct field write `p.x = X` rejects `U8` on a `u64`
    /// field, while `const Y: u64 = 1` and `const Z = 1u64` pass).
    #[test]
    fn a3_unannotated_const_effective_width_is_node_output_width() {
        let st = parse_ok(
            r#"pragma fitsh 1.0.0
contract C {
    const A = 1
    const B = 300
    const C32 = 70000
    const D64 = 5000000000
    const E128 = 18446744073709551616
    const SUF = 1u64
    const CH = 'k'
    const FL = true
    const BY = "hi"
    const EM = 0x
    function f() -> u64 { return A }
}
"#,
        );
        let eff = |name: &str| {
            let node = &st.consts.iter().find(|(n, _)| n == name).unwrap().1;
            crate::lang::ir_node_effective_ty(node.as_ref())
        };
        assert_eq!(
            eff("A"),
            Some(ValueTy::U8),
            "const A = 1 must be U8, not U128"
        );
        assert_eq!(eff("B"), Some(ValueTy::U16));
        assert_eq!(eff("C32"), Some(ValueTy::U32));
        assert_eq!(eff("D64"), Some(ValueTy::U64));
        assert_eq!(eff("E128"), Some(ValueTy::U128));
        assert_eq!(eff("SUF"), Some(ValueTy::U64));
        assert_eq!(eff("CH"), Some(ValueTy::U8));
        assert_eq!(eff("FL"), Some(ValueTy::Bool));
        assert_eq!(eff("BY"), Some(ValueTy::Bytes));
        assert_eq!(eff("EM"), Some(ValueTy::Bytes));

        // Unannotated `const X = 1` (U8) must be rejected on an exact u64 field write.
        let err = parse_err(
            r#"pragma fitsh 1.0.0
contract C {
    struct Point { x: u64, y: u64 }
    const X = 1
    function f() -> u64 {
        var p = Point { x: 1, y: 2 }
        p.x = X
        return p.x
    }
}
"#,
        );
        assert!(err.contains("u8") && err.contains("u64"), "{err}");

        // Explicitly annotated `const X: u64 = 1`, suffixed `const Y = 1u64`,
        // and `const Z: u128 = 1` carry their declared widths into exact writes.
        parse_ok(
            r#"pragma fitsh 1.0.0
contract C {
    struct Point { x: u64, y: u64 }
    struct Wide { v: u128 }
    const X: u64 = 1
    const Y = 1u64
    const Z: u128 = 1
    function f() -> u128 {
        var p = Point { x: 1, y: 2 }
        p.x = X
        p.y = Y
        var w = Wide { v: 0 }
        w.v = Z
        return w.v
    }
}
"#,
        );
    }

    /// §3.1 boundary cases for source literals and function-body `const` statements:
    /// - `const B: bool = true` / `false` (same type) pass
    /// - `'k'` is U8: `const C: u8 = 'k'` and `const C64: u64 = 'k'` pass;
    ///   `const S: bytes = 'k'` is cross-cluster (`u8 -> bytes`) and rejected
    /// - `Address <-> Bytes` pass (with 21B + supported-version check for `Bytes -> Address`)
    /// - All cross-cluster scalar pairs (`bool <-> uint/bytes/address`,
    ///   `uint <-> bytes/address`) are rejected both at contract top level and
    ///   inside function bodies.
    #[test]
    fn const_same_cluster_boundary_cases() {
        let addr = sample_contract_addr(0x11);
        let addr_text = addr.to_readable();
        let addr_hex = format!("0x{}", hex::encode(addr.as_bytes()));

        // Valid same-cluster forms.
        let st = parse_ok(&format!(
            r#"pragma fitsh 1.0.0
contract C {{
    const B1: bool = true
    const B2: bool = false
    const C8: u8 = 'k'
    const C64: u64 = 'k'
    const N8: u8 = 1u64
    const AB: bytes = {addr_text}
    const BA: address = {addr_hex}
    function f() -> u64 {{
        const LOCAL_OK: u64 = 7
        const LOCAL_BOOL: bool = false
        return LOCAL_OK
    }}
}}
"#
        ));
        let eff = |name: &str| {
            let node = &st.consts.iter().find(|(n, _)| n == name).unwrap().1;
            crate::lang::ir_node_effective_ty(node.as_ref())
        };
        assert_eq!(eff("B1"), Some(ValueTy::Bool));
        assert_eq!(eff("C8"), Some(ValueTy::U8));
        assert_eq!(eff("C64"), Some(ValueTy::U64));
        assert_eq!(eff("N8"), Some(ValueTy::U8));
        assert_eq!(eff("AB"), Some(ValueTy::Bytes));
        assert_eq!(eff("BA"), Some(ValueTy::Address));

        // Cross-cluster forms that MUST fail.
        for decl in [
            "const X: u8 = false".to_string(),
            "const X: u128 = true".to_string(),
            "const X: bool = 1".to_string(),
            "const X: bool = 0".to_string(),
            "const X: bool = \"a\"".to_string(),
            format!("const X: bool = {addr_text}"),
            "const X: bytes = true".to_string(),
            "const X: bytes = 'k'".to_string(),
            "const X: bytes = 1".to_string(),
            "const X: u64 = \"a\"".to_string(),
            "const X: u64 = 0x01".to_string(),
            format!("const X: u64 = {addr_text}"),
            "const X: address = true".to_string(),
            "const X: address = 1".to_string(),
            "const X: address = 'k'".to_string(),
        ] {
            let src = format!(
                "pragma fitsh 1.0.0\ncontract C {{\n    {decl}\n    function f() -> u64 {{ return 1 }}\n}}\n"
            );
            let err = parse_err(&src);
            assert!(
                err.contains("same-cluster"),
                "decl `{decl}` should fail with same-cluster error, got: {err}"
            );
        }

        // Bytes -> Address value-domain checks (wrong length & invalid version).
        let bad_len = parse_err(
            "pragma fitsh 1.0.0\ncontract C {\n    const A: address = 0x0102\n    function f() -> u64 { return 1 }\n}\n",
        );
        assert!(!bad_len.contains("same-cluster"), "{bad_len}");
        let mut bad_ver_raw = [0u8; field::Address::SIZE];
        bad_ver_raw[0] = 0x02;
        bad_ver_raw[20] = 1;
        let bad_ver = parse_err(&format!(
            "pragma fitsh 1.0.0\ncontract C {{\n    const A: address = 0x{}\n    function f() -> u64 {{ return 1 }}\n}}\n",
            hex::encode(bad_ver_raw)
        ));
        assert!(!bad_ver.contains("same-cluster"), "{bad_ver}");

        // Function-body `const` statements share the exact same law.
        let body_cross = parse_err(
            "pragma fitsh 1.0.0\ncontract C {\n    function f() -> u64 {\n        const X: u64 = true\n        return X\n    }\n}\n",
        );
        assert!(body_cross.contains("same-cluster"), "{body_cross}");
        let body_overflow = parse_err(
            "pragma fitsh 1.0.0\ncontract C {\n    function f() -> u64 {\n        const X: u8 = 300\n        return X\n    }\n}\n",
        );
        assert!(
            body_overflow.contains("integer 300 overflows u8"),
            "{body_overflow}"
        );
    }

    /// Override path parity across all clusters, including unannotated defaults.
    #[test]
    fn const_override_same_cluster_enforcement() {
        let addr = sample_contract_addr(0x33);

        // Cross-cluster overrides rejected across all pairs.
        let cases: &[(&str, ConstOverride)] = &[
            ("const X: u64 = 5", ConstOverride::Bool(true)),
            ("const X: u64", ConstOverride::Bytes(vec![1])),
            ("const X: u64", ConstOverride::Address(addr)),
            ("const X: bool = true", ConstOverride::Int(1)),
            ("const X: bool", ConstOverride::Bytes(vec![1])),
            ("const X: bytes = 0x01", ConstOverride::Int(1)),
            ("const X: bytes", ConstOverride::Bool(false)),
            ("const X: address", ConstOverride::Int(1)),
            ("const X: address", ConstOverride::Bool(true)),
            // Unannotated defaults still enforce their inferred cluster.
            ("const X = 5", ConstOverride::Bool(true)),
            ("const X = 5", ConstOverride::Bytes(vec![1])),
            ("const X = true", ConstOverride::Int(1)),
        ];
        for (decl, over) in cases {
            let src = format!(
                "pragma fitsh 1.0.0\ncontract C {{\n    {decl}\n    function f() -> u64 {{ return 1 }}\n}}\n"
            );
            let err = parse_state_with_overrides(&src, vec![("X".to_string(), over.clone())])
                .err()
                .unwrap_or_else(|| panic!("expected cross-cluster error for `{decl}` + {over:?}"));
            assert!(
                err.contains("same-cluster"),
                "`{decl}` + {over:?} expected same-cluster error, got: {err}"
            );
        }

        // Unannotated `const X = 5` overridden with `Int(300)` stays natural U16
        // (neither falsely overflows u8 nor bloats to u128).
        let st = parse_state_with_overrides(
            "pragma fitsh 1.0.0\ncontract C {\n    const X = 5\n    function f() -> u64 { return X }\n}\n",
            vec![("X".to_string(), ConstOverride::Int(300))],
        )
        .unwrap();
        let x_node = &st.consts.iter().find(|(n, _)| n == "X").unwrap().1;
        assert_eq!(
            crate::lang::ir_node_effective_ty(x_node.as_ref()),
            Some(ValueTy::U16)
        );

        // Explicit `const X: u128` overridden with `Int(7)` produces effective U128.
        let st = parse_state_with_overrides(
            "pragma fitsh 1.0.0\ncontract C {\n    const X: u128\n    function f() -> u128 { return X }\n}\n",
            vec![("X".to_string(), ConstOverride::Int(7))],
        )
        .unwrap();
        let x_node = &st.consts.iter().find(|(n, _)| n == "X").unwrap().1;
        assert_eq!(
            crate::lang::ir_node_effective_ty(x_node.as_ref()),
            Some(ValueTy::U128)
        );

        // Bad Bytes -> Address override fails value-domain check.
        let err = parse_state_with_overrides(
            "pragma fitsh 1.0.0\ncontract C {\n    const A: address\n    function f() -> address { return A }\n}\n",
            vec![("A".to_string(), ConstOverride::Bytes(vec![0u8; 20]))],
        )
        .err()
        .expect("20-byte Bytes override on address const must fail");
        assert!(!err.contains("same-cluster"), "{err}");
    }

    /// Plan R1 regression: exhaustively cross-check the compile-time const
    /// same-cluster predicate against VM runtime `Value::check_param_type`
    /// across every scalar `(src, dst)` pair so the two tables can never drift.
    #[test]
    fn r1_const_same_cluster_matches_vm_cast_param_exhaustively() {
        use crate::value::Value;
        let addr = sample_contract_addr(0x77);
        let samples: &[(ValueTy, Value)] = &[
            (ValueTy::Nil, Value::Nil),
            (ValueTy::Bool, Value::Bool(true)),
            (ValueTy::U8, Value::U8(1)),
            (ValueTy::U16, Value::U16(1)),
            (ValueTy::U32, Value::U32(1)),
            (ValueTy::U64, Value::U64(1)),
            (ValueTy::U128, Value::U128(1)),
            (ValueTy::Bytes, Value::Bytes(addr.as_bytes().to_vec())),
            (ValueTy::Address, Value::Address(addr)),
        ];
        for (src_ty, sample) in samples {
            assert_eq!(sample.ty(), *src_ty);
            for (dst_ty, _) in samples {
                let compile_ok = crate::lang::is_const_same_cluster(*src_ty, *dst_ty);
                let runtime_ok = sample.check_param_type(*dst_ty).is_ok();
                assert_eq!(
                    compile_ok, runtime_ok,
                    "drift between const same-cluster table and VM cast_param for {src_ty:?} -> {dst_ty:?}"
                );
                let check_ok = crate::lang::check_const_value_same_cluster(sample, *dst_ty).is_ok();
                assert_eq!(
                    check_ok, runtime_ok,
                    "drift between check_const_value_same_cluster and VM cast_param for {src_ty:?} -> {dst_ty:?}"
                );
            }
        }
    }
}
