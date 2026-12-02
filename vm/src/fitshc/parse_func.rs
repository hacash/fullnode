use super::compile_body::{CompiledCode, compile_body_with_macros};
use super::state::ParseState;
use crate::Token::*;
use crate::contract::Func;
use crate::rt::SourceMap;
use crate::rt::{KwTy, Token, TokenSpan};
use crate::value::ValueTy;
use sys::*;
use sys::{Ret, errf};

pub(super) fn parse_type(state: &mut ParseState) -> Ret<Option<ValueTy>> {
    if state.idx >= state.max {
        return Ok(None);
    }
    let tk = &state.tokens[state.idx];
    let ty = type_token_to_ty(tk);

    if ty.is_some() {
        state.advance();
    }
    Ok(ty)
}

/// One token → `ValueTy` for the parameter/return type grammar (WP-C: shared
/// by the full parser above and the lenient unit-function pre-scan so the two
/// can never disagree).
pub(super) fn type_token_to_ty(tk: &Token) -> Option<ValueTy> {
    if let Keyword(k) = tk {
        match k {
            KwTy::U8 => Some(ValueTy::U8),
            KwTy::U16 => Some(ValueTy::U16),
            KwTy::U32 => Some(ValueTy::U32),
            KwTy::U64 => Some(ValueTy::U64),
            KwTy::U128 => Some(ValueTy::U128),
            KwTy::Address => Some(ValueTy::Address),
            KwTy::Bytes => Some(ValueTy::Bytes),
            KwTy::Bool => Some(ValueTy::Bool),
            KwTy::Tuple => Some(ValueTy::Tuple),
            KwTy::List | KwTy::Map => Some(ValueTy::Compo),
            _ => None,
        }
    } else if let Identifier(tn) = tk {
        match tn.as_str() {
            "u8" => Some(ValueTy::U8),
            "u16" => Some(ValueTy::U16),
            "u32" => Some(ValueTy::U32),
            "u64" => Some(ValueTy::U64),
            "u128" => Some(ValueTy::U128),
            "address" => Some(ValueTy::Address),
            "bytes" => Some(ValueTy::Bytes),
            "bool" => Some(ValueTy::Bool),
            "tuple" => Some(ValueTy::Tuple),
            "list" | "map" => Some(ValueTy::Compo),
            _ => None,
        }
    } else {
        None
    }
}

fn reserved_modifier_name(kw: KwTy) -> Option<&'static str> {
    match kw {
        KwTy::Virtual => Some("virtual"),
        KwTy::Inner => Some("inner"),
        KwTy::View => Some("view"),
        KwTy::Pure => Some("pure"),
        KwTy::Struct => Some("struct"),
        _ => None,
    }
}

fn reject_reserved_modifier(kw: KwTy, context: &str) -> Rerr {
    if let Some(name) = reserved_modifier_name(kw) {
        return errf!("reserved {} modifier '{}' is not supported", context, name);
    }
    Ok(())
}

pub(super) fn parse_optional_code_modifier(state: &mut ParseState, context: &str) -> Ret<bool> {
    let is_ircode = match state.current() {
        Some(Keyword(KwTy::IrCode)) => {
            state.advance();
            true
        }
        Some(Keyword(KwTy::ByteCode)) => {
            state.advance();
            false
        }
        Some(Keyword(kw)) => {
            reject_reserved_modifier(*kw, context)?;
            false
        }
        _ => false,
    };
    match state.current() {
        Some(Keyword(KwTy::IrCode)) | Some(Keyword(KwTy::ByteCode)) => {
            errf!("{} code modifier must appear at most once", context)
        }
        Some(Keyword(kw)) => {
            reject_reserved_modifier(*kw, context)?;
            Ok(is_ircode)
        }
        _ => Ok(is_ircode),
    }
}

fn asm_token_text(token: &Token) -> Ret<String> {
    Ok(match token {
        Token::Identifier(s) => s.clone(),
        Token::Integer(n) => n.to_string(),
        Token::Bytes(bytes) => format!("0x{}", hex::encode(bytes)),
        Token::Keyword(k) => {
            let name = format!("{:?}", k);
            let mut out = String::new();
            for (i, c) in name.chars().enumerate() {
                if c.is_ascii_uppercase() && i > 0 {
                    out.push('_');
                }
                out.push(c.to_ascii_lowercase());
            }
            out
        }
        Token::Operator(op) => op.symbol().to_string(),
        Token::Partition(c) => c.to_string(),
        other => {
            return errf!(
                "invalid token {} in raw bytecode function",
                crate::lang::token_desc(other)
            );
        }
    })
}

fn raw_bytecode_function(body: &[Token]) -> Ret<Vec<u8>> {
    if body.is_empty() {
        return errf!("raw bytecode function body cannot be empty");
    }

    // Function bodies have already passed through the FitSH tokenizer. Rebuild
    // a token-preserving assembly stream; the assembler then selects raw bytes
    // or readable mnemonics using its existing format detection.
    let mut asm = String::new();
    let mut previous: Option<&Token> = None;
    for token in body {
        let text = asm_token_text(token)?;
        let attach = matches!(
            token,
            Token::Partition(',' | ':' | ')' | ']') | Token::Keyword(KwTy::Dot)
        ) || matches!(
            previous,
            Some(Token::Keyword(KwTy::Dot) | Token::Partition('(' | '['))
        );
        if !asm.is_empty() && !attach {
            asm.push(' ');
        }
        asm.push_str(&text);
        previous = Some(token);
    }

    let codes = crate::rt::assemble_bytecode(&asm)?;
    crate::rt::verify_bytecodes(&codes).map_err(|e| e.to_string())?;
    Ok(codes)
}

fn parse_rv64im_param_type(state: &mut ParseState, name: &str) -> Ret<ValueTy> {
    // Capture the declared type token before parse_type() consumes it, so the
    // reject names what the user actually wrote (T5/E05).
    let got = crate::lang::token_desc_opt(state.current());
    let at = state.pos_here();
    match parse_type(state)? {
        Some(ValueTy::Bytes) => Ok(ValueTy::Bytes),
        _ => errf!(
            "{}rv64im function '{}' parameter type must be bytes (got {}); \
             rv64im kernels take at most one bytes parameter — the call data",
            at,
            name,
            got
        ),
    }
}

pub(super) fn parse_rv64im_function(state: &mut ParseState) -> Ret<(Func, String)> {
    let Some(Identifier(name)) = state.current() else {
        return errf!("{}expected rv64im function name", state.pos_here());
    };
    let name = name.clone();
    state.advance();

    let mut param_types = Vec::new();
    let mut arg_name: Option<String> = None;
    if matches!(state.current(), Some(Partition('('))) {
        state.advance();
        loop {
            while matches!(state.current(), Some(Partition(','))) {
                state.advance();
            }
            if matches!(state.current(), Some(Partition(')'))) {
                state.advance();
                break;
            }
            if state.idx >= state.max {
                return errf!("{}args list not closed (missing ')')", state.pos_here());
            }
            let Some(Identifier(pname)) = state.current() else {
                return errf!("{}expected arg name", state.pos_here());
            };
            if arg_name.is_none() {
                arg_name = Some(pname.clone());
            }
            state.advance();
            if param_types.len() >= crate::MAX_FUNC_PARAM_LEN {
                return errf!(
                    "rv64im function '{}' takes at most {} parameters",
                    name,
                    crate::MAX_FUNC_PARAM_LEN
                );
            }
            if matches!(
                state.current(),
                Some(Keyword(KwTy::Colon)) | Some(Partition(':'))
            ) {
                state.advance();
            } else {
                return errf!("{}expected ':' after arg name", state.pos_here());
            }
            param_types.push(parse_rv64im_param_type(state, &name)?);
            if matches!(state.current(), Some(Partition(','))) {
                state.advance();
            }
        }
    }
    match param_types.as_slice() {
        [] | [ValueTy::Bytes] => {}
        _ => {
            return errf!(
                "{}rv64im function '{}' params must be empty or one bytes",
                state.pos_here(),
                name
            );
        }
    }

    if matches!(state.current(), Some(Keyword(KwTy::Arrow))) {
        state.advance();
        let mut wrapped = false;
        if matches!(state.current(), Some(Partition('('))) {
            state.advance();
            wrapped = true;
        }
        let ty = parse_type(state)?;
        if ty != Some(ValueTy::Bytes) {
            return errf!(
                "{}rv64im function '{}' return type must be bytes",
                state.pos_here(),
                name
            );
        }
        if wrapped {
            state.eat_partition(')')?;
        }
    }

    let raw_bytes = if matches!(state.current(), Some(Keyword(KwTy::Assign))) {
        state.advance();
        match state.current().cloned() {
            Some(Bytes(bytes)) => {
                state.advance();
                bytes
            }
            Some(Identifier(const_name)) => {
                state.advance();
                let Some((_, node)) = state.consts.iter().find(|(n, _)| n == &const_name) else {
                    return errf!("{}unknown const '{}'", state.pos_here(), const_name);
                };
                match crate::lang::ir_literal_value(node.as_ref())? {
                    Some(crate::value::Value::Bytes(bytes)) => bytes,
                    _ => return errf!("{}const '{}' is not bytes", state.pos_here(), const_name),
                }
            }
            other => {
                return errf!(
                    "rv64im function '{}' requires bytes literal or const, got {}",
                    name,
                    crate::lang::token_desc_opt(other.as_ref())
                );
            }
        }
    } else if matches!(state.current(), Some(Partition('{'))) {
        // Native fitsh kernel body: lower with the fitsh→RV64IM backend.
        // When the build tool already compiled the body (with its `// fitshc:`
        // metadata) it injected the container bytes via `external_rv64im` —
        // consume the tokens and use those bytes; otherwise this is the pure
        // library path and the body lowers here with default metadata.
        let (body_tokens, body_spans) = parse_func_body_tokens_spans(state)?;
        match state.external_rv64im.get(&name) {
            Some(bytes) => bytes.clone(),
            None => crate::fitshc::kernel::compile_rv64im_body_kernel_at(
                &name,
                body_tokens,
                &body_spans,
                arg_name.as_deref(),
                &state.libs,
                &state.consts,
                &state.macros,
                &crate::fitshc::kernel::Rv64imBodyMeta::default(),
                &crate::fitshc::kernel::format_space_cap(),
                state.file.as_deref(),
            )?,
        }
    } else {
        state.external_rv64im.get(&name).cloned().ok_or_else(|| {
            format!(
                "rv64im function '{}' requires '= 0x...' container bytes or an external_rv64im entry",
                name
            )
        })?
    };

    let mut func = Func::new(&name)?;
    func = func.types(Some(ValueTy::Bytes), param_types);
    func = if raw_bytes.starts_with(b"\x7fELF") {
        // Minimum memory that still fits the image, the guard, the 2 KiB
        // minimum stack and the declared IO regions: a kernel is not charged
        // for memory it never touches.
        func.rv64im_elf_min_mem_with_cap(
            &raw_bytes,
            1024,
            1024,
            &crate::fitshc::kernel::format_space_cap(),
        )?
    } else {
        func.rv64im_container_bytes_with_cap(raw_bytes, &crate::fitshc::kernel::format_space_cap())?
    };
    Ok((func, name))
}

/// WP-C (TESTRT §3.2.5): `function inline name(params) -> T { body }` — the
/// full-parse validation of an inline declaration. The declaration never
/// becomes a `Func`: an inline function is not independently compiled, takes
/// no function-table slot, has no selector and no runtime identity. Its body
/// was already captured by the block pre-scan
/// ([`super::collect::scan_unit_functions`] into `state.unit_fns`); what this
/// pass adds is the authority check: modifier conflicts, the signature,
/// typed parameters, the mandatory inline body, and the unit-namespace
/// redeclaration check (inline functions share the symbols namespace with
/// consts/macros/functions — §3.2.3).
pub fn parse_inline_function(state: &mut ParseState) -> Ret<()> {
    state.advance(); // `function`
    let helper = match state.current() {
        Some(Identifier(w)) if w == "inline" => "inline",
        Some(Keyword(KwTy::Inner)) => "inner",
        _ => {
            return errf!(
                "{}expected 'inline' or 'inner' after 'function'",
                state.pos_here()
            );
        }
    };
    state.advance();
    // Modifier conflict (§3.2.5): helpers never combine with the other
    // function modifiers.
    if matches!(
        state.current(),
        Some(Keyword(KwTy::External | KwTy::IrCode | KwTy::ByteCode))
    ) {
        return errf!(
            "{}function modifier conflict: '{helper}' cannot combine with \
             'external'/'ircode'/'bytecode'",
            state.pos_here()
        );
    }
    let (name, args, _ret_ty) = parse_func_sig(state)?;
    // Parameters bind one spliced argument each — types are required.
    if let Some((pname, _)) = args.iter().find(|(_, t)| t.is_none()) {
        return errf!(
            "{}{helper} function '{}' parameter '{}' must declare its type: {helper} \
             parameters each bind one spliced argument at the call site",
            state.pos_here(),
            name,
            pname
        );
    }
    // An inline/inner declaration only has meaning with an inline `{ .. }` body
    // (no T2 external-body form, no payload forms).
    if !matches!(state.current(), Some(Partition('{'))) {
        return errf!(
            "{}{helper} function '{}' requires an inline '{{ .. }}' body",
            state.pos_here(),
            name
        );
    }
    let (_body_tokens, _body_spans) = parse_func_body_tokens_spans(state)?;
    // Unit-namespace redeclaration check (§3.2.3: one namespace for unit
    // functions ∪ symbols; a repeat is a redeclaration error).
    if state.consts.iter().any(|(n, _)| n == &name) {
        return errf!(
            "{}redeclaration: {helper} function '{}' is already declared as a const",
            state.pos_here(),
            name
        );
    }
    if state.macros.iter().any(|m| m.name == name) {
        return errf!(
            "{}redeclaration: {helper} function '{}' is already declared as a macro",
            state.pos_here(),
            name
        );
    }
    let sign = crate::rt::calc_func_sign(&name);
    if !state.userfunc_signs.insert(sign) {
        return errf!(
            "{}redeclaration: '{}' is already declared as a function or {helper} \
             function of this unit",
            state.pos_here(),
            name
        );
    }
    Ok(())
}

pub fn parse_function(state: &mut ParseState, consume_kw: bool) -> Ret<(Func, SourceMap, String)> {
    // function external/ircode Name(...) -> Ret { ... }
    // T2: `decl_start` anchors the entry-declaration token range compared
    // against the body file's signature prefix (the `function` keyword).
    let decl_start = if consume_kw {
        state.idx
    } else {
        state.idx.saturating_sub(1) // keyword already consumed by the caller
    };
    if consume_kw {
        state.advance(); // function
    }

    let is_external = if matches!(state.current(), Some(Keyword(KwTy::External))) {
        if state.in_lockscript {
            return errf!(
                "{}'function external' is not allowed in a lockscript",
                state.pos_here()
            );
        }
        state.advance();
        true
    } else {
        false
    };
    let is_raw_bytecode = matches!(state.current(), Some(Keyword(KwTy::ByteCode)));
    let is_ircode = parse_optional_code_modifier(state, "function")?;
    if matches!(state.current(), Some(Keyword(KwTy::External))) {
        return errf!(
            "{}function modifier 'external' must appear before code modifier",
            state.pos_here()
        );
    }
    // WP-C (§3.2.5): modifier-conflict condition of this same pass — 'inline'
    // is only legal directly after 'function' (dispatched before this path),
    // so an 'inline' identifier in the name/modifier position followed by
    // another name or modifier is a conflict. (`function inline(..)` — a
    // function actually named "inline" — falls through untouched.)
    if matches!(state.current(), Some(Identifier(w)) if w == "inline")
        && matches!(
            state.tokens.get(state.idx + 1),
            Some(Identifier(_)) | Some(Keyword(KwTy::External | KwTy::IrCode | KwTy::ByteCode))
        )
    {
        return errf!(
            "{}function modifier conflict: 'inline' must appear directly after \
             'function' and cannot combine with 'external'/'ircode'/'bytecode'",
            state.pos_here()
        );
    }

    let (name, args, ret_ty) = parse_func_sig(state)?;
    // T2: a declaration without `{ ... }` takes its body from an externally
    // supplied text (the CLI's `.fi` file). An inline body always wins; a
    // signature followed by anything that cannot end a declaration is a
    // missing-`{` typo and falls through to the inline parser for the
    // pre-T2 `expected '{' but got …` diagnostic.
    let (mut body_tokens, mut body_spans, body_file): (Vec<_>, Vec<_>, Option<String>) =
        if matches!(state.current(), Some(Partition('{'))) {
            let (tokens, spans) = parse_func_body_tokens_spans(state)?;
            (tokens, spans, state.file.clone())
        } else if super::collect::ends_bodyless_decl(state.current()) {
            let (tokens, spans, file) = take_external_body(state, decl_start, &name, false)?;
            (tokens, spans, Some(file))
        } else {
            let (tokens, spans) = parse_func_body_tokens_spans(state)?;
            (tokens, spans, state.file.clone())
        };
    let body_file = body_file.as_deref(); // errors inside the body carry its positions

    if state.in_lockscript {
        check_lockscript_leaf_params(state, &name, &args, &body_tokens, is_raw_bytecode)?;
    }

    // Setup Func
    let mut func = Func::new(&name)?;
    if is_external {
        func = func.external();
    }

    // Parameters that omit their type compile to the `()` signature plus a
    // `param { .. }` prelude injected in front of the body — the exact path a
    // hand-written `param` block takes, so the emitted code is byte-identical.
    // A single untyped parameter binds the whole call data (scalar or tuple);
    // several untyped parameters unpack it (the UNPACK instruction constrains
    // the count). Mixing typed and untyped parameters is rejected: the `()`
    // signature would silently drop the declared type checks.
    // Lockscript leaves take the P2SH transfer tuple
    // `(witness, kind, to, p1, p2)`. A declared prefix is enough: inject
    // `param { .. }` padded to 5 locals so UNPACK of the 5-tuple fits.
    // Zero-param leaves keep the empty prelude (POP argv). Empty ABI.
    const P2SH_ENTRY_ARITY: usize = 5;
    let untyped_names: Vec<String> = args
        .iter()
        .filter(|&(_n, t)| t.is_none())
        .map(|(n, _t)| n.clone())
        .collect();
    let compile_args: Vec<(String, ValueTy)> = if state.in_lockscript && !is_raw_bytecode {
        let mut names: Vec<String> = args.iter().map(|(n, _)| n.clone()).collect();
        func = func.types(None, Vec::new());
        if names.is_empty() {
            Vec::new()
        } else {
            while names.len() < P2SH_ENTRY_ARITY {
                names.push(format!("__p{}", names.len()));
            }
            inject_param_prelude(&mut body_tokens, &mut body_spans, &names);
            Vec::new()
        }
    } else if untyped_names.is_empty() {
        let arg_types: Vec<ValueTy> = args.iter().map(|(_, t)| t.unwrap()).collect();
        func = func.types(ret_ty, arg_types);
        args.iter().map(|(n, t)| (n.clone(), t.unwrap())).collect()
    } else {
        if untyped_names.len() != args.len() {
            return errf!(
                "{}function '{}' mixes typed and untyped parameters: either annotate \
                 every parameter or omit every type",
                state.pos_here(),
                name
            );
        }
        if is_raw_bytecode {
            // A `bytecode` body is a raw assembly stream — a `param` prelude
            // has no meaning there (same as a hand-written one).
            return errf!(
                "{}function '{}' omits parameter types, which requires the FitSH \
                 'param {{ .. }}' prelude; a 'bytecode' body is a raw assembly \
                 stream and cannot carry one",
                state.pos_here(),
                name
            );
        }
        func = func.types(ret_ty, Vec::new());
        inject_param_prelude(&mut body_tokens, &mut body_spans, &untyped_names);
        Vec::new()
    };

    // Compile body using shared compile function
    // A function-level `bytecode` modifier makes the body a complete assembly
    // stream, so no FitSH parameter prelude or local-slot allocation is added.
    let source_map = if is_raw_bytecode {
        let codes = raw_bytecode_function(&body_tokens)?;
        func = func.bytecode(codes)?;
        SourceMap::default()
    } else {
        let mut warnings = Vec::new();
        let libs_for_leaf: Vec<(String, field::Address)> = if state.in_lockscript {
            let all_names: Vec<String> = state.libs.iter().map(|(n, _)| n.clone()).collect();
            let used = leaf_referenced_lib_names(&body_tokens, &state.unit_fns, &all_names);
            state
                .libs
                .iter()
                .filter(|(n, _)| used.iter().any(|u| u == n))
                .cloned()
                .collect()
        } else {
            state.libs.clone()
        };
        if state.in_lockscript {
            state.lockscript_last_libs = libs_for_leaf.iter().map(|(_, a)| *a).collect();
        }
        let libs_some: Vec<super::compile_body::LibSlotEntry> = libs_for_leaf
            .iter()
            .enumerate()
            .map(|(i, (n, a))| (n.clone(), i as u8, Some(*a)))
            .collect();
        let (irnodes, compiled, source_map) = compile_body_with_macros(
            body_tokens,
            compile_args,
            &libs_some,
            &state.consts,
            is_ircode,
            &state.macros,
            &body_spans,
            body_file,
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

        func = match compiled {
            CompiledCode::IrCode(_) => func.irnode(irnodes)?,
            CompiledCode::Bytecode(bts) => func.bytecode(bts)?,
        };
        source_map
    };

    Ok((func, source_map, name))
}

/// Prepend `param { a b .. }` tokens (and matching spans) to a body. The
/// synthesized tokens carry no position (line 0), exactly like the
/// auto-appended terminal `end`; emitted code and source-map param names are
/// identical to a hand-written prelude.
fn inject_param_prelude(
    body_tokens: &mut Vec<Token>,
    body_spans: &mut Vec<TokenSpan>,
    names: &[String],
) {
    let mut prelude = vec![Token::Keyword(KwTy::Param), Token::Partition('{')];
    for (i, name) in names.iter().enumerate() {
        if i > 0 {
            prelude.push(Token::Partition(','));
        }
        prelude.push(Token::Identifier(name.clone()));
    }
    prelude.push(Token::Partition('}'));
    let prelude_spans = vec![TokenSpan::NONE; prelude.len()];
    body_spans.splice(0..0, prelude_spans);
    body_tokens.splice(0..0, prelude);
}

/// Libraries a lockscript leaf actually references (`LibName::` and, via
/// spliced helpers, the same scan of those helpers). Order follows `all`.
fn leaf_referenced_lib_names(
    body: &[Token],
    unit_fns: &[crate::lang::SpliceFn],
    all: &[String],
) -> Vec<String> {
    let mut used = std::collections::BTreeSet::new();
    let mut visited = std::collections::BTreeSet::new();
    scan_leaf_lib_refs(body, unit_fns, all, &mut used, &mut visited);
    all.iter().filter(|n| used.contains(*n)).cloned().collect()
}

fn scan_leaf_lib_refs(
    tokens: &[Token],
    unit_fns: &[crate::lang::SpliceFn],
    all: &[String],
    used: &mut std::collections::BTreeSet<String>,
    visited: &mut std::collections::BTreeSet<String>,
) {
    for i in 0..tokens.len() {
        // `codecall <lib>.<selector>(..)` claims its target lib too — the
        // splice target resolves through the same injected binding as the
        // `Lib::` Use form, so the scanner must see both shapes.
        if matches!(tokens[i], Keyword(KwTy::CodeCall)) {
            if let Some(Identifier(n)) = tokens.get(i + 1)
                && all.iter().any(|a| a == n)
                && matches!(tokens.get(i + 2), Some(Keyword(KwTy::Dot)))
            {
                used.insert(n.clone());
            }
            continue;
        }
        let Identifier(n) = &tokens[i] else {
            continue;
        };
        if all.iter().any(|a| a == n) && matches!(tokens.get(i + 1), Some(Keyword(KwTy::DColon))) {
            used.insert(n.clone());
        }
        if matches!(tokens.get(i + 1), Some(Partition('(')))
            && let Some(uf) = unit_fns.iter().find(|f| f.name == *n)
            && visited.insert(n.clone())
        {
            scan_leaf_lib_refs(&uf.tokens, unit_fns, all, used, visited);
        }
    }
}

/// A function signature's parameters: each entry is `(name, Some(ty))` when
/// declared `name: ty`, or `(name, None)` when the type is omitted (T4).
/// A lockscript leaf's 4th and 5th parameters are the asset payload. Their
/// type depends on the transfer action (`kind`), so a declared type would
/// not be checked and must not be written. Declaring either slot requires
/// a comparison on the kind parameter in the leaf body.
fn check_lockscript_leaf_params(
    state: &ParseState,
    name: &str,
    args: &[(String, Option<ValueTy>)],
    body: &[Token],
    raw_bytecode: bool,
) -> Ret<()> {
    const P2SH_ENTRY_ARITY: usize = 5;
    if args.len() > P2SH_ENTRY_ARITY {
        return errf!(
            "{}lockscript leaf '{}': at most {} parameters (witness, kind, to, and two asset slots)",
            state.pos_here(),
            name,
            P2SH_ENTRY_ARITY
        );
    }
    let asset: Vec<&str> = args.iter().skip(3).map(|(n, _)| n.as_str()).collect();
    if asset.is_empty() {
        return Ok(());
    }
    for (n, ty) in args.iter().skip(3) {
        if ty.is_some() {
            return errf!(
                "{}lockscript leaf '{}': parameter '{}' is an asset payload and must not \
                 declare a type; compare the kind parameter to tell the assets apart",
                state.pos_here(),
                name,
                n
            );
        }
    }
    let kind_name = &args[1].0;
    if raw_bytecode || !leaf_compares_param(body, kind_name) {
        return errf!(
            "{}lockscript leaf '{}': asset parameter {} requires a comparison on '{}' \
             (the transfer action kind), for example `require N, {} == 12`",
            state.pos_here(),
            name,
            asset.join(", "),
            kind_name,
            kind_name
        );
    }
    Ok(())
}

fn leaf_compares_param(body: &[Token], kind_name: &str) -> bool {
    fn is_cmp(tok: &Token) -> bool {
        matches!(
            tok,
            Operator(
                crate::rt::OpTy::EQ
                    | crate::rt::OpTy::NEQ
                    | crate::rt::OpTy::GT
                    | crate::rt::OpTy::LT
                    | crate::rt::OpTy::GE
                    | crate::rt::OpTy::LE
            )
        )
    }
    for (i, tok) in body.iter().enumerate() {
        if !matches!(tok, Identifier(w) if w == kind_name) {
            continue;
        }
        let prev = i > 0 && is_cmp(&body[i - 1]);
        let next = i + 1 < body.len() && is_cmp(&body[i + 1]);
        if prev || next {
            return true;
        }
    }
    false
}

pub type FuncSigArgs = Vec<(String, Option<ValueTy>)>;

/// `{file}:{line}:{col}: ` position prefix for a token of an externally
/// supplied body text (T2). Falls back to the plain file name when the span
/// table cannot identify the token.
fn external_pos(file: &str, spans: &[TokenSpan], idx: usize) -> String {
    match spans.get(idx) {
        Some(span) if span.known() => format!("{file}:{span}: "),
        _ => format!("{file}: "),
    }
}

/// `line:col` of a body-file token, `?` when unknown.
fn external_span(spans: &[TokenSpan], idx: usize) -> String {
    spans
        .get(idx)
        .filter(|s| s.known())
        .map(|s| s.to_string())
        .unwrap_or_else(|| "?".to_string())
}

/// T2: fetch the body of a bodyless declaration from `state.external_bodies`,
/// checking the signature token by token. `decl_start..state.idx` spans the
/// entry declaration (`function`/`abstract` keyword through the signature);
/// the body source must repeat that exact token prefix before its `{`.
/// Returns the body tokens (inside the braces), their spans (line/columns of
/// the body file, so body errors use the `.fi` file's own positions) and the
/// display file name to compile against. The vm reads no file: the text was
/// supplied by the build tool.
pub(super) fn take_external_body(
    state: &mut ParseState,
    decl_start: usize,
    name: &str,
    is_abstract: bool,
) -> Ret<(Vec<Token>, Vec<TokenSpan>, String)> {
    let kind = if is_abstract { "abstract" } else { "function" };
    // Owned clone: the flavor-marker flag below mutates `state`, so the body
    // must not keep a borrow alive.
    let body = state.external_bodies.get(name).cloned().ok_or_else(|| {
        sys::Error::fault(format!(
            "{}{kind} '{name}' is declared without a body; write the body inline with \
             '{{ ... }}' or supply it as an external body (the CLI uses a sibling \
             {name}.fi file or --body {name}=<path>)",
            state.pos_prefix(state.idx)
        ))
    })?;

    let (tokens, spans) = crate::lang::Tokenizer::new(body.text.as_bytes())
        .parse_with_spans()
        .map_err(|e| sys::Error::fault(format!("{}: {kind} '{name}': {e}", body.file)))?;
    // T7: the body file may carry `function debug/release <name>(..)` markers
    // (and statement markers inside the body); the entry declaration arriving
    // here is already stripped of its marker, so the body text is stripped
    // with the same flavor first — the marker token disappears from the
    // signature and the other half of a pair (if any) is dropped whole.
    // Markers seen here must reach the flavor compile driver: when only the
    // bodies carry them, the entry token stream reports `markers_present ==
    // false` and the two-pass compile would wrongly reuse pass 1 (debug
    // statements left in the release artifact).
    let (tokens, spans) = {
        let (t, s, info) =
            super::debug_flavor::strip_for_flavor(tokens, spans, state.flavor, Some(&body.file))
                .map_err(|e| sys::Error::fault(format!("{}: {kind} '{name}': {e}", body.file)))?;
        if info.markers_present {
            state.external_body_markers = true;
        }
        (t, s)
    };

    // The body of a signature-bearing token stream starts at its first `{`:
    // signatures (modifiers, name, parameter list, return type) contain no
    // brace tokens.
    let brace = tokens
        .iter()
        .position(|t| matches!(t, Partition('{')))
        .ok_or_else(|| {
            sys::Error::fault(format!(
                "{}{kind} '{name}': body file {} contains no '{{' — expected \
                 '{kind} ... {{ ... }}'",
                state.pos_prefix(state.idx),
                body.file
            ))
        })?;

    // Signature comparison, token by token (modifiers, parameters, return
    // type): a mismatch reports the position on both sides.
    let entry_sig = &state.tokens[decl_start..state.idx];
    let file_sig = &tokens[..brace];
    if entry_sig != file_sig {
        return Err(sys::Error::fault(signature_mismatch_msg(
            state, decl_start, &body.file, file_sig, &spans, kind, name,
        )));
    }

    // Capture the balanced-brace body; a body file holds exactly one
    // definition and nothing after it.
    let mut depth = 1usize;
    let mut j = brace + 1;
    while j < tokens.len() && depth > 0 {
        match &tokens[j] {
            Partition('{') => depth += 1,
            Partition('}') => depth -= 1,
            _ => {}
        }
        j += 1;
    }
    if depth != 0 {
        return Err(sys::Error::fault(format!(
            "{}{kind} '{name}': body file {} does not close the function body \
             (missing '}}')",
            state.pos_prefix(state.idx),
            body.file
        )));
    }
    let body_end = j - 1; // index of the closing '}'
    if j < tokens.len() {
        return Err(sys::Error::fault(format!(
            "{}unexpected token {} after the function body in {} — a body file \
             holds exactly one function definition",
            external_pos(&body.file, &spans, j),
            crate::lang::token_desc(&tokens[j]),
            body.file
        )));
    }

    let body_tokens = tokens[brace + 1..body_end].to_vec();
    let body_spans = spans[brace + 1..body_end].to_vec();
    Ok((body_tokens, body_spans, body.file.clone()))
}

/// Build the two-sided signature mismatch error (T2): the entry declaration's
/// position and the body file's position both carry `file:line:col`.
fn signature_mismatch_msg(
    state: &ParseState,
    decl_start: usize,
    body_file: &str,
    file_sig: &[Token],
    file_spans: &[TokenSpan],
    kind: &str,
    name: &str,
) -> String {
    let entry_sig = &state.tokens[decl_start..state.idx];
    for (i, (a, b)) in entry_sig.iter().zip(file_sig.iter()).enumerate() {
        if a != b {
            return format!(
                "{}{kind} '{name}' signature differs from body file {}:{}: entry \
                 declares {}, body file declares {}",
                state.pos_prefix(decl_start + i),
                body_file,
                external_span(file_spans, i),
                crate::lang::token_desc(a),
                crate::lang::token_desc(b)
            );
        }
    }
    // One signature is a strict prefix of the other: point each side at its
    // first extra token (the shorter side reports its end position).
    let common = entry_sig.len().min(file_sig.len());
    format!(
        "{}{kind} '{name}' signature differs from body file {}:{}: entry declares \
         {} signature tokens, body file has {}",
        state.pos_prefix((decl_start + common).min(state.max)),
        body_file,
        external_span(file_spans, common),
        entry_sig.len(),
        file_sig.len()
    )
}

pub fn parse_func_sig(state: &mut ParseState) -> Ret<(String, FuncSigArgs, Option<ValueTy>)> {
    // Name(args?) -> Ret
    let name = if let Some(Identifier(n)) = state.current() {
        let n = n.clone();
        state.advance();
        n
    } else {
        return errf!(
            "{}expected function name but got {}",
            state.pos_here(),
            crate::lang::token_desc_opt(state.current())
        );
    };

    let mut args: FuncSigArgs = Vec::new();
    if let Some(Partition('(')) = state.current() {
        state.advance();
        loop {
            while let Some(Partition(',')) = state.current() {
                state.advance();
            }
            if let Some(Partition(')')) = state.current() {
                state.advance();
                break;
            }
            if state.idx >= state.max {
                return errf!("{}args list not closed (missing ')')", state.pos_here());
            }

            // arg: type
            let arg_name = if let Some(Identifier(n)) = state.current() {
                let n = n.clone();
                state.advance();
                n
            } else {
                return errf!("{}expected arg name", state.pos_here());
            };

            // ':' — optional since T4: `function entry(x)` declares x
            // without a type and the whole call data binds to it.
            if let Some(Keyword(KwTy::Colon)) = state.current() {
                state.advance();
            } else if let Some(Partition(':')) = state.current() {
                state.advance();
            } else if matches!(state.current(), Some(Partition(',' | ')'))) {
                args.push((arg_name, None));
                if let Some(Partition(',')) = state.current() {
                    state.advance();
                }
                continue;
            } else {
                return errf!(
                    "{}expected ':' or ',' after parameter '{}' (a parameter either \
                     declares 'name: type' or omits the type entirely)",
                    state.pos_here(),
                    arg_name
                );
            }

            // type
            let rtype = parse_type(state)?;
            let aty = match rtype {
                Some(t) => t,
                None => {
                    return errf!(
                        "{}unknown type for parameter '{}': got {} (supported: u8, \
                         u16, u32, u64, u128, address, bytes, bool, tuple, list, map)",
                        state.pos_here(),
                        arg_name,
                        crate::lang::token_desc_opt(state.current())
                    );
                }
            };
            aty.check_func_argv_type()?;
            args.push((arg_name, Some(aty)));

            // comma
            if let Some(Partition(',')) = state.current() {
                state.advance();
            }
        }
    }

    // -> Ret
    let mut ret_ty = None;
    if let Some(Keyword(KwTy::Arrow)) = state.current() {
        state.advance();

        // Optional parenthesized return type, but if '(' appears then ')' is required.
        let mut wrapped = false;
        if let Some(Partition('(')) = state.current() {
            state.advance();
            wrapped = true;
        }

        if state.idx >= state.max {
            return errf!("expected return type");
        }
        let rtype = parse_type(state)?;

        ret_ty = match rtype {
            Some(t) => Some(t),
            None => {
                return errf!(
                    "unknown return type: got {} (supported: u8, u16, u32, u64, \
                     u128, address, bytes, bool, tuple, list, map)",
                    crate::lang::token_desc_opt(state.current())
                );
            }
        };

        if wrapped {
            if let Some(Partition(')')) = state.current() {
                state.advance();
            } else {
                return errf!("{}expected ')' after return type", state.pos_here());
            }
        }
    }

    Ok((name, args, ret_ty))
}

pub fn parse_func_body_tokens(state: &mut ParseState) -> Ret<Vec<Token>> {
    parse_func_body_tokens_spans(state).map(|(tokens, _)| tokens)
}

/// P2-D03 T1: body tokens with their span sidecar (a contiguous slice of the
/// outer stream), so body-level errors carry positions.
pub fn parse_func_body_tokens_spans(state: &mut ParseState) -> Ret<(Vec<Token>, Vec<TokenSpan>)> {
    state.eat_partition('{')?;
    let start = state.idx;
    let mut inner = Vec::new();
    let mut depth = 1;
    while state.idx < state.max {
        let t = &state.tokens[state.idx];
        if let Partition('{') = t {
            depth += 1;
        }
        if let Partition('}') = t {
            depth -= 1;
        }
        if depth == 0 {
            state.advance(); // consume closing }
            let spans = state
                .spans
                .get(start..state.idx - 1)
                .unwrap_or(&Vec::new())
                .to_vec();
            return Ok((inner, spans));
        }
        inner.push(t.clone());
        state.advance();
    }
    Err(state.err_here("bracket mismatch: function body not closed (missing '}')".to_string()))
}

#[cfg(test)]
mod parse_func_tests {
    use super::*;
    use crate::lang::Tokenizer;

    fn parse_sig(src: &str) -> Ret<(Func, SourceMap, String)> {
        let tokens = Tokenizer::new(src.as_bytes()).parse()?;
        let mut state = ParseState::new(tokens);
        parse_function(&mut state, true)
    }

    #[test]
    fn parse_function_rejects_unknown_argument_type() {
        let err = match parse_sig("function probe(a: u256) { return a }") {
            Ok(_) => panic!("expected unknown type error"),
            Err(err) => err,
        };
        assert!(err.contains("unknown type"), "{}", err);
    }

    #[test]
    fn parse_function_rejects_unknown_return_type() {
        let err = match parse_sig("function probe() -> uint { return 1 }") {
            Ok(_) => panic!("expected unknown type error"),
            Err(err) => err,
        };
        assert!(err.contains("unknown return type"), "{}", err);
    }

    fn assemble_body(src: &str) -> Ret<Vec<u8>> {
        let tokens = Tokenizer::new(src.as_bytes()).parse()?;
        raw_bytecode_function(&tokens)
    }

    fn compiled_bytecode(src: &str) -> Ret<Vec<u8>> {
        let (func, _, _) = parse_sig(src)?;
        let sto = crate::contract::Contract::new().func(func).into_sto();
        Ok(sto.userfuncs[0].code_stuff.data.to_vec())
    }

    #[test]
    fn raw_bytecode_function_accepts_machine_bytes_and_mnemonics() {
        let machine = assemble_body("0x1200e85fde5d").unwrap();
        let raw_mnemonic = assemble_body("CODE_CALL 0 0xe85fde5d").unwrap();
        let readable_mnemonic = assemble_body("code_call 0, 0xe85fde5d").unwrap();
        let expected = vec![0x12, 0x00, 0xe8, 0x5f, 0xde, 0x5d];

        assert_eq!(machine, expected);
        assert_eq!(raw_mnemonic, expected);
        assert_eq!(readable_mnemonic, expected);
    }

    #[test]
    fn bytecode_function_parses_direct_assembly_body() {
        let expected = vec![0x12, 0x00, 0xe8, 0x5f, 0xde, 0x5d];
        assert_eq!(
            compiled_bytecode("function bytecode open() { CODE_CALL 0 0xe85fde5d }").unwrap(),
            expected
        );
        assert_eq!(
            compiled_bytecode("function bytecode open() { 0x1200e85fde5d }").unwrap(),
            expected
        );
    }

    #[test]
    fn ircode_modifier_still_emits_ir_node_code() {
        let (func, _, _) =
            parse_sig("function ircode probe(value: u64) -> u64 { return value }").unwrap();
        let sto = crate::contract::Contract::new().func(func).into_sto();
        let code_stuff = &sto.userfuncs[0].code_stuff;

        assert!(matches!(
            code_stuff.parse_conf().unwrap().code_type(),
            crate::rt::CodeType::IRNode
        ));
        assert!(!code_stuff.data.is_empty());
    }
}
