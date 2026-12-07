//! Pure pre-scan of `function rv64im` declarations for build tooling.
//!
//! [`collect_calc_requests`] walks the token stream of a `.fitsh` source and
//! reports every rv64im calc declaration that does not carry an inline
//! `= 0x...` payload, so a build tool (the `fitshc` CLI) can resolve each
//! kernel to container bytes (compile a `<name>.rs`, load a `.hcf1`, pack an
//! `.elf`) before calling [`crate::fitshc::compile_with_rv64im`]. The scan is
//! intentionally cheap and total on well-formed declarations; the full parse
//! in [`parse_rv64im_function`] stays the authority for signatures and
//! duplicates. Like the rest of `fitshc`, this module touches no file system
//! and spawns no process, so the library stays usable from wasm/SDK builds.

use crate::Token::*;
use crate::lang::Tokenizer;
use crate::rt::{
    FnParamShape, FnShapeEntry, HeaderCallTable, HeaderSigTable, KwTy, OpTy, TokenSpan,
    calc_func_sign,
};
use std::collections::HashMap;
use sys::{Rerr, Ret, errf};

/// `{line}:{col}: ` prefix from the span sidecar (empty when unknown).
fn span_pre(spans: &[TokenSpan], idx: usize) -> String {
    if idx < spans.len() && spans[idx].known() {
        format!("{}: ", spans[idx])
    } else {
        String::new()
    }
}

/// One `function rv64im <name>` declaration without an inline payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalcRequest {
    pub name: String,
    /// `kernel(data: bytes)` (caller supplies call data) vs `kernel()`
    /// (input is empty). The wrapper generator uses this to pick the Rust
    /// signature users must write: `(input: &[u8], out: &mut [u8]) -> usize`
    /// vs `(out: &mut [u8]) -> usize`.
    pub has_input: bool,
    /// The declared parameter name (`Some("data")` for the call-data form).
    pub arg_name: Option<String>,
    /// Tokens inside the braces of a native fitsh kernel body
    /// (`function rv64im kern(data: bytes) -> bytes { ... }`); `None` for
    /// the rust-kernel / container-file resolution form.
    pub body: Option<Vec<crate::rt::Token>>,
    /// P2-D03 T1: parallel span sidecar for `body` (same length); empty when
    /// the body is `None`.
    pub body_spans: Vec<crate::rt::TokenSpan>,
}

/// P2-D03 T5 pre-scan check: every `name: type` pair inside an rv64im
/// parameter list must declare `bytes`. Diagnoses the declared type at the
/// source level instead of letting the backend report the type confusion.
fn validate_rv64im_param_types(
    name: &str,
    params: &[crate::rt::Token],
    spans: &[TokenSpan],
) -> Rerr {
    let mut i = 0usize;
    while i < params.len() {
        let at = span_pre(spans, i);
        let pname = match params.get(i).and_then(|t| t.ident_text()) {
            Some(text) => text.to_string(),
            None => {
                return errf!(
                    "{}rv64im function '{}': expected parameter name, got {}",
                    at,
                    name,
                    crate::lang::token_desc(params.get(i).unwrap_or(&Identifier(String::new())))
                );
            }
        };
        i += 1;
        match params.get(i) {
            Some(Keyword(KwTy::Colon)) | Some(Partition(':')) => i += 1,
            other => {
                return errf!(
                    "{}rv64im function '{}': expected ':' after parameter '{}', got {}",
                    span_pre(spans, i),
                    name,
                    pname,
                    other
                        .map(crate::lang::token_desc)
                        .unwrap_or_else(|| "end of input".to_string())
                );
            }
        }
        match params.get(i) {
            // §7.3.1: the type is compared by NAME TEXT, so the escaped
            // spelling `` `bytes` `` binds the same bytes type at this
            // position; the keyword form stays the norm.
            Some(Keyword(KwTy::Bytes)) => {}
            Some(t) if t.ident_text() == Some("bytes") => {}
            // C3-B3 R5 (CHANGES C3): a declared value-form struct name rides
            // wire `Bytes` (the ABI is unchanged); the identifier-shaped type
            // resolves against the scope's struct tables in the kernel env
            // (an unknown name errors there — the schema sideband is the
            // authority). The two-token `ref <Name>` reference form stays
            // rejected (C3 N3, the grammar seal).
            Some(t) if t.ident_text().is_some() => {}
            other => {
                return errf!(
                    "{}rv64im function '{}': parameter '{}' type must be bytes or a \
                     declared value-form struct, got {}; \
                     rv64im kernels take at most one bytes parameter — the call data",
                    span_pre(spans, i),
                    name,
                    pname,
                    other
                        .map(crate::lang::token_desc)
                        .unwrap_or_else(|| "end of input".to_string())
                );
            }
        }
        i += 1;
        if matches!(params.get(i), Some(Partition(','))) {
            i += 1;
        }
    }
    Ok(())
}

/// Collect the rv64im calc requests of a contract source. Declarations with
/// an inline `= 0x...` / `= CONST` payload are already self-contained and are
/// skipped; a fitsh kernel body `{ ... }` is captured (balanced-brace) as a
/// native-body request the build tool lowers with the fitsh→RV64IM backend.
pub fn collect_calc_requests(code: &str) -> Ret<Vec<CalcRequest>> {
    let (tokens, spans) = Tokenizer::new(code.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())?;
    collect_calc_requests_tokens(&tokens, &spans)
}

/// [`collect_calc_requests`] on an already tokenized, flavor-stripped stream.
pub fn collect_calc_requests_tokens(
    tokens: &[crate::rt::Token],
    spans: &[TokenSpan],
) -> Ret<Vec<CalcRequest>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 1 < tokens.len() {
        if !matches!(&tokens[i], Keyword(KwTy::Function)) {
            i += 1;
            continue;
        }
        // `parse_top_level` dispatches on exactly this pair; anything else is
        // an ordinary function and left to the full parser.
        let is_rv64im = matches!(&tokens[i + 1], Keyword(KwTy::Rv64im));
        if !is_rv64im {
            i += 1;
            continue;
        }
        let mut j = i + 2;
        // §7.3.1: the function NAME is an identifier position — a raw
        // identifier (escaped keyword-named kernel, `` function rv64im
        // `hash`(..) ``) binds its name text like a plain one. The old
        // `Identifier(..)` exact match silently skipped raw-named kernels.
        let Some(name) = tokens
            .get(j)
            .and_then(|t| t.ident_text())
            .map(|s| s.to_string())
        else {
            i += 1;
            continue;
        };
        j += 1;
        // Optional parameter list: `()` or `(data: bytes[, ...])`. Skip to the
        // matching `)` (depth-aware even though the grammar has no nesting).
        let mut has_input = false;
        let mut arg_name: Option<String> = None;
        if matches!(tokens.get(j), Some(Partition('('))) {
            let mut depth = 1usize;
            let start = j + 1;
            j += 1;
            while j < tokens.len() && depth > 0 {
                if let Partition('(') = &tokens[j] {
                    depth += 1;
                } else if let Partition(')') = &tokens[j] {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                j += 1;
            }
            if j >= tokens.len() {
                return errf!(
                    "{}rv64im function '{}' args list not closed",
                    span_pre(spans, tokens.len().saturating_sub(1)),
                    name
                );
            }
            has_input = j > start;
            if has_input {
                // §7.3.1: the call-data parameter NAME is an identifier
                // position (raw escapes included).
                if let Some(arg) = tokens.get(start).and_then(|t| t.ident_text()) {
                    arg_name = Some(arg.to_string());
                }
                // P2-D03 T5: reject non-bytes parameter types here, before the
                // build tool pre-lowers the body. Without this the CLI path
                // bound the parameter as bytes regardless of the declared type
                // and the lowering rejected it with the misleading
                // `expected an int value, got bytes` (doc 66 §5 E05). The full
                // parser (parse_rv64im_param_type) remains the authority and
                // rejects the same declarations.
                validate_rv64im_param_types(&name, &tokens[start..j], &spans[start..j])?;
            }
            j += 1; // consume ')'
        }
        // Optional `-> bytes` (parenthesized form allowed, as in the parser).
        if matches!(tokens.get(j), Some(Keyword(KwTy::Arrow))) {
            j += 1;
            let wrapped = matches!(tokens.get(j), Some(Partition('(')));
            if wrapped {
                j += 1;
            }
            if j < tokens.len() {
                j += 1; // the type token itself
            }
            if wrapped && matches!(tokens.get(j), Some(Partition(')'))) {
                j += 1;
            }
        }
        match tokens.get(j) {
            Some(Keyword(KwTy::Assign)) => {
                // Inline payload: exactly one token (`0x...` bytes literal or a
                // const name). Not a request; keep scanning after it.
                j += 2;
            }
            Some(Partition('{')) => {
                // Native fitsh kernel body: capture the balanced-brace token
                // range for the fitsh→RV64IM lowering.
                let mut depth = 1usize;
                let start = j + 1;
                j += 1;
                while j < tokens.len() && depth > 0 {
                    match &tokens[j] {
                        Partition('{') => depth += 1,
                        Partition('}') => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                if depth != 0 {
                    return errf!(
                        "{}rv64im function '{}' body braces not closed",
                        span_pre(spans, tokens.len().saturating_sub(1)),
                        name
                    );
                }
                let body = tokens[start..j].to_vec();
                j += 1; // consume '}'
                out.push(CalcRequest {
                    name,
                    has_input,
                    arg_name,
                    body: Some(body),
                    body_spans: spans[start..j].to_vec(),
                });
            }
            _ => {
                out.push(CalcRequest {
                    name,
                    has_input,
                    arg_name,
                    body: None,
                    body_spans: Vec::new(),
                });
                // Nothing else belongs to the declaration; continue from j.
            }
        }
        i = j;
    }
    Ok(out)
}

/// T3: scan every `function` declaration's parameter list (rv64im kernels
/// included), keyed by selector — the cross-contract checker's own-function
/// table, so `self::<kernel>(..)` calls resolve. rv64im parameters are plain
/// `(data: bytes)` / `()` lists, which [`scan_param_list`] already
/// understands. The scan never fails: malformed declarations are skipped
/// here and rejected by the full parser, which stays the error authority.
pub(crate) fn scan_func_shapes_with_rv64im(
    tokens: &[crate::rt::Token],
) -> HashMap<[u8; 4], FnShapeEntry> {
    scan_func_shapes_impl(tokens)
}

fn scan_func_shapes_impl(tokens: &[crate::rt::Token]) -> HashMap<[u8; 4], FnShapeEntry> {
    let struct_fps = scan_header_struct_fingerprints(tokens);
    let mut out = HashMap::new();
    let mut i = 0usize;
    while i < tokens.len() {
        if !matches!(&tokens[i], Keyword(KwTy::Function)) {
            i += 1;
            continue;
        }
        let (j, decl) = scan_function_decl(tokens, i, true);
        if let Some((name, shape)) = decl {
            let (param_tys, ret_ty) = scan_fn_sig_types(tokens, i, j, &struct_fps);
            out.insert(
                calc_func_sign(&name),
                FnShapeEntry {
                    name,
                    shape,
                    param_tys,
                    ret_ty,
                },
            );
        }
        // Skip the `{ .. }` body so nothing inside can be mistaken for a
        // declaration (statements never start with `function`, but the skip
        // keeps the scan O(n) and future-proof).
        let mut j = j.max(i + 1);
        if matches!(tokens.get(j), Some(Partition('{'))) {
            j = skip_balanced_braces(tokens, j);
        }
        i = j;
    }
    out
}

/// Compute `struct name -> canonical layout fingerprint` for all struct
/// declarations in `tokens` (G8 / A9). Returns an empty map on legacy headers
/// without structs or if struct schemas cannot be resolved.
fn scan_header_struct_fingerprints(tokens: &[crate::rt::Token]) -> HashMap<String, [u8; 32]> {
    let Ok(scan) = scan_unit_structs(tokens) else {
        return HashMap::new();
    };
    let mut raw_decls: Vec<(String, Vec<crate::ir::StructField>)> = Vec::new();
    let all_ranges = scan
        .file_decls
        .iter()
        .chain(scan.block_decls.iter().flat_map(|b| b.iter()));
    for decl in all_ranges {
        let mut fields = Vec::new();
        let body = &tokens[(decl.open + 1)..decl.end.saturating_sub(1).min(tokens.len())];
        let mut j = 0usize;
        while j < body.len() {
            let fname = match &body[j] {
                Identifier(n) | RawIdentifier(n) => n.clone(),
                _ => {
                    j += 1;
                    continue;
                }
            };
            j += 1;
            if !matches!(body.get(j), Some(Keyword(KwTy::Colon) | Partition(':'))) {
                continue;
            }
            j += 1;
            let fty = match body.get(j) {
                Some(Keyword(kw)) => {
                    let vt = match kw {
                        KwTy::Bool => Some(crate::value::ValueTy::Bool),
                        KwTy::U8 => Some(crate::value::ValueTy::U8),
                        KwTy::U16 => Some(crate::value::ValueTy::U16),
                        KwTy::U32 => Some(crate::value::ValueTy::U32),
                        KwTy::U64 => Some(crate::value::ValueTy::U64),
                        KwTy::U128 => Some(crate::value::ValueTy::U128),
                        KwTy::Bytes => Some(crate::value::ValueTy::Bytes),
                        KwTy::Address => Some(crate::value::ValueTy::Address),
                        _ => None,
                    };
                    j += 1;
                    vt.map(crate::ir::StructFieldTy::Scalar)
                }
                Some(Identifier(n) | RawIdentifier(n)) => {
                    let n = n.clone();
                    j += 1;
                    Some(crate::ir::StructFieldTy::Nested(n))
                }
                _ => None,
            };
            if let Some(ty) = fty {
                fields.push(crate::ir::StructField { name: fname, ty });
            }
            if matches!(body.get(j), Some(Partition(','))) {
                j += 1;
            }
        }
        raw_decls.push((decl.name.clone(), fields));
    }
    if raw_decls.is_empty() {
        return HashMap::new();
    }
    let Ok(schemas) = crate::ir::struct_schema::resolve_struct_group(&raw_decls, &HashMap::new())
    else {
        return HashMap::new();
    };
    schemas
        .into_iter()
        .map(|(name, schema)| {
            let fp = crate::rt::struct_layout_fingerprint(&schema);
            (name, fp)
        })
        .collect()
}

/// Parse a single type token sequence (`u64`, `bytes`, `Point`, `ref Point`,
/// `list`, `map`, etc.) into a `HeaderParamTy` using `struct_fps` to attach
/// canonical layout fingerprints.
fn parse_header_param_ty(
    slice: &[crate::rt::Token],
    struct_fps: &HashMap<String, [u8; 32]>,
) -> crate::rt::HeaderParamTy {
    use crate::rt::HeaderParamTy;
    let first = match slice.first() {
        Some(t) => t,
        None => return HeaderParamTy::Dynamic,
    };
    if matches!(first, Keyword(KwTy::Ref)) {
        if let Some(Identifier(name) | RawIdentifier(name)) = slice.get(1) {
            return HeaderParamTy::RefStruct {
                name: name.clone(),
                fingerprint: struct_fps.get(name).copied(),
            };
        }
        return HeaderParamTy::Dynamic;
    }
    // Flat container annotations (`list<T>` / `map<K, V>`, plan §3.6 D9):
    // must precede bare `list`/`map` keyword matching so `<...>` is preserved.
    if let (_, _, Some(cshape), after) = scan_type_tail_full(slice, 0)
        && after == slice.len()
    {
        return HeaderParamTy::Container(cshape);
    }
    if let Keyword(kw) = first {
        let vt = match kw {
            KwTy::Nil => Some(crate::value::ValueTy::Nil),
            KwTy::Bool => Some(crate::value::ValueTy::Bool),
            KwTy::U8 => Some(crate::value::ValueTy::U8),
            KwTy::U16 => Some(crate::value::ValueTy::U16),
            KwTy::U32 => Some(crate::value::ValueTy::U32),
            KwTy::U64 => Some(crate::value::ValueTy::U64),
            KwTy::U128 => Some(crate::value::ValueTy::U128),
            KwTy::Bytes => Some(crate::value::ValueTy::Bytes),
            KwTy::Address => Some(crate::value::ValueTy::Address),
            KwTy::List | KwTy::Map => Some(crate::value::ValueTy::Compo),
            _ => None,
        };
        if let Some(vt) = vt {
            return HeaderParamTy::Scalar(vt);
        }
    }
    if let Identifier(name) | RawIdentifier(name) = first {
        if let Some(fp) = struct_fps.get(name).copied() {
            return HeaderParamTy::Struct {
                name: name.clone(),
                fingerprint: Some(fp),
            };
        }
        // Unknown struct name (e.g. legacy header without struct defs):
        // record nominal name with `fingerprint: None` so legacy fallback
        // applies cleanly.
        return HeaderParamTy::Struct {
            name: name.clone(),
            fingerprint: None,
        };
    }
    HeaderParamTy::Dynamic
}

/// Extract `(param_tys, ret_ty)` from the token slice `tokens[start..end]`
/// of a `function` signature already recognized by `scan_function_decl`.
fn scan_fn_sig_types(
    tokens: &[crate::rt::Token],
    start: usize,
    end: usize,
    struct_fps: &HashMap<String, [u8; 32]>,
) -> (
    Vec<crate::rt::HeaderParamTy>,
    Option<crate::rt::HeaderParamTy>,
) {
    let sig = &tokens[start..end.min(tokens.len())];
    let Some(lparen) = sig.iter().position(|t| matches!(t, Partition('('))) else {
        return (Vec::new(), None);
    };
    let mut depth = 0usize;
    let mut rparen = None;
    for (idx, tok) in sig.iter().enumerate().skip(lparen) {
        match tok {
            Partition('(') => depth += 1,
            Partition(')') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    rparen = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(rparen) = rparen else {
        return (Vec::new(), None);
    };
    let mut param_tys = Vec::new();
    let inner = &sig[lparen + 1..rparen];
    if !inner.is_empty() {
        let mut seg_start = 0usize;
        let mut angle_depth = 0usize;
        for idx in 0..=inner.len() {
            let at_end = idx == inner.len();
            if !at_end {
                match &inner[idx] {
                    Operator(crate::rt::OpTy::LT) => angle_depth += 1,
                    Operator(crate::rt::OpTy::GT) => angle_depth = angle_depth.saturating_sub(1),
                    Operator(crate::rt::OpTy::BSHR) => angle_depth = angle_depth.saturating_sub(2),
                    _ => {}
                }
            }
            if at_end || (angle_depth == 0 && matches!(inner[idx], Partition(','))) {
                let seg = &inner[seg_start..idx];
                if let Some(colon) = seg
                    .iter()
                    .position(|t| matches!(t, Keyword(KwTy::Colon) | Partition(':')))
                {
                    param_tys.push(parse_header_param_ty(&seg[colon + 1..], struct_fps));
                } else if !seg.is_empty() {
                    param_tys.push(crate::rt::HeaderParamTy::Dynamic);
                }
                seg_start = idx + 1;
            }
        }
    }
    let after = &sig[rparen + 1..];
    let ret_ty = if matches!(after.first(), Some(Keyword(KwTy::Arrow))) && after.len() >= 2 {
        let mut ret_slice = &after[1..];
        if ret_slice.len() >= 2
            && matches!(ret_slice.first(), Some(Partition('(')))
            && matches!(ret_slice.last(), Some(Partition(')')))
        {
            ret_slice = &ret_slice[1..ret_slice.len() - 1];
        }
        Some(parse_header_param_ty(ret_slice, struct_fps))
    } else {
        None
    };
    (param_tys, ret_ty)
}

/// Parse one `function` declaration starting at `tokens[at] == function`:
/// modifiers, name, parameter list and optional return type. Returns the
/// index just past the signature (before any `{ .. }` body — the caller
/// skips it) and the `(name, shape)` when the signature was understood.
/// `None` with `at + 1` means "not a declaration here" (the full parser
/// reports it); `None` with a later index means an rv64im declaration the
/// caller asked to exclude (`include_rv64im == false`, the T5 only_fn
/// peek/skip path), or a parameter list [`scan_param_list`] does not
/// recognize (mixed/garbled — skipped leniently).
/// `function inline name` — splice helpers, not function-table entries
/// (the `function inner` spelling retired per plan §7.2). Shared by the
/// sequential parse and the pre-scans.
pub(crate) fn is_unit_helper_head(tokens: &[crate::rt::Token], fn_idx: usize) -> bool {
    match tokens.get(fn_idx + 1) {
        Some(Keyword(KwTy::Inline)) => {
            // The name after the modifier sits at an identifier position: a
            // plain or raw (escaped) identifier both make the helper head.
            // A `debug`/`release` flavor marker also continues the head
            // (`function inline debug a(..)` — the marker is a keyword since
            // §7.3); `external`/`ircode`/`bytecode` after `inline` stay a
            // modifier-conflict error in the sequential parse.
            matches!(
                tokens.get(fn_idx + 2),
                Some(t)
                    if t.ident_text().is_some()
                        || matches!(t, Keyword(KwTy::Debug | KwTy::Release))
            )
        }
        // `function inner` is retired (plan §7.2): never a helper head. The
        // scans stay lenient here — the sequential parse answers the
        // directed `inline` migration error.
        _ => false,
    }
}

fn scan_function_decl(
    tokens: &[crate::rt::Token],
    at: usize,
    include_rv64im: bool,
) -> (usize, Option<(String, FnParamShape)>) {
    // `parse_top_level` dispatches rv64im on exactly the `function rv64im`
    // pair; anything else is an ordinary function.
    if matches!(tokens.get(at + 1), Some(Keyword(KwTy::Rv64im))) {
        if !include_rv64im {
            return (at + 2, None);
        }
        let mut j = at + 2;
        // Modifiers after the designator are accepted leniently (ordering
        // errors stay the full parser's).
        while matches!(
            tokens.get(j),
            Some(Keyword(KwTy::External | KwTy::IrCode | KwTy::ByteCode))
        ) {
            j += 1;
        }
        let name = match tokens.get(j).and_then(|t| t.ident_text()) {
            Some(text) => text.to_string(),
            None => return (at + 1, None),
        };
        j += 1;
        let Some(shape) = scan_param_list(tokens, &mut j) else {
            return (j, None);
        };
        return (skip_return_type(tokens, j), Some((name, shape)));
    }
    let mut j = at + 1;
    // WP-C: `function inline name(..)` — skip the helper modifier. The
    // declaration below reports None: helpers have no function-table
    // identity. (`function inner` is retired — plan §7.2.)
    let is_inline_decl = is_unit_helper_head(tokens, at);
    if is_inline_decl {
        j += 1;
    }
    while matches!(
        tokens.get(j),
        Some(Keyword(KwTy::External | KwTy::IrCode | KwTy::ByteCode))
    ) {
        j += 1;
    }
    let name = match tokens.get(j).and_then(|t| t.ident_text()) {
        Some(text) => text.to_string(),
        None => return (at + 1, None),
    };
    j += 1;
    let Some(shape) = scan_param_list(tokens, &mut j) else {
        return (j, None);
    };
    if is_inline_decl {
        return (skip_return_type(tokens, j), None);
    }
    (skip_return_type(tokens, j), Some((name, shape)))
}

/// Skip a balanced `<...>` generic type argument group starting at
/// `tokens[at] == Operator(OpTy::LT)`. Handles `>>` (`OpTy::BSHR`) closing two
/// levels at once (e.g. `list<list<u8>>`), and stops before `{` / `}` / `)` /
/// EOF so an unclosed `<` can never swallow a function body (SG6).
fn skip_angle_brackets(tokens: &[crate::rt::Token], at: usize) -> usize {
    if !matches!(tokens.get(at), Some(Operator(OpTy::LT))) {
        return at;
    }
    let mut depth = 1usize;
    let mut j = at + 1;
    while j < tokens.len() && depth > 0 {
        match &tokens[j] {
            Operator(OpTy::LT) => {
                depth += 1;
                j += 1;
            }
            Operator(OpTy::GT) => {
                depth -= 1;
                j += 1;
            }
            Operator(OpTy::BSHR) => {
                depth = depth.saturating_sub(2);
                j += 1;
            }
            Partition('{' | '}' | ')') => break,
            _ => j += 1,
        }
    }
    j
}

/// Split a parameter-list token slice on top-level commas only — commas inside
/// `<...>` (such as `map<u64, bytes>`) or `(...)` stay intact (plan R6 / M3).
fn split_top_level_commas(inner: &[crate::rt::Token]) -> Vec<&[crate::rt::Token]> {
    let mut segments = Vec::new();
    if inner.is_empty() {
        return segments;
    }
    let mut start = 0usize;
    let mut angle_depth = 0usize;
    let mut paren_depth = 0usize;
    for (i, tok) in inner.iter().enumerate() {
        match tok {
            Operator(OpTy::LT) => angle_depth += 1,
            Operator(OpTy::GT) => angle_depth = angle_depth.saturating_sub(1),
            Operator(OpTy::BSHR) => angle_depth = angle_depth.saturating_sub(2),
            Partition('(') => paren_depth += 1,
            Partition(')') => paren_depth = paren_depth.saturating_sub(1),
            Partition(',') if angle_depth == 0 && paren_depth == 0 => {
                segments.push(&inner[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    segments.push(&inner[start..]);
    segments
}

/// Advance past an optional `-> T` / `-> (T)` return type starting at `j`.
/// R6 / plan §8.6.2 + M3-container: covers scalar/struct single tokens,
/// `ref <Name>` two-token tails, and `<...>` balanced-bracket container tails
/// (`list<T>`, `map<K, V>`).
pub(super) fn skip_return_type(tokens: &[crate::rt::Token], mut j: usize) -> usize {
    if matches!(tokens.get(j), Some(Keyword(KwTy::Arrow))) {
        j += 1;
        if matches!(tokens.get(j), Some(Partition('('))) {
            j = skip_parens(tokens, j);
        } else if matches!(tokens.get(j), Some(Keyword(KwTy::Ref)))
            && tokens.get(j + 1).is_some_and(|t| t.ident_text().is_some())
        {
            j += 2; // `ref` + the struct name
        } else if j < tokens.len() {
            j += 1; // the type token itself (scalar keyword, container head, or struct name)
            if matches!(tokens.get(j), Some(Operator(OpTy::LT))) {
                j = skip_angle_brackets(tokens, j);
            }
        }
    }
    j
}

fn is_container_head(tk: &crate::rt::Token, kw: KwTy, spelling: &str) -> bool {
    matches!(tk, Keyword(k) if *k == kw) || matches!(tk, Identifier(s) if s == spelling)
}

/// Lenient flat-container element/key token classifier for the pre-scanner
/// (plan §3.6 D9; full parser stays the error authority).
fn scan_container_elem_token(
    tk: &crate::rt::Token,
    is_key: bool,
) -> Option<crate::ir::ContainerElemShape> {
    if matches!(
        tk,
        Keyword(KwTy::Ref | KwTy::List | KwTy::Map | KwTy::Tuple | KwTy::Nil)
    ) || is_container_head(tk, KwTy::List, "list")
        || is_container_head(tk, KwTy::Map, "map")
        || is_container_head(tk, KwTy::Tuple, "tuple")
    {
        return None;
    }
    if let Some(vt) = super::parse_func::type_token_to_ty(tk) {
        let valid = if is_key {
            crate::ir::ContainerElemTy::is_valid_map_key_scalar(vt)
        } else {
            crate::ir::ContainerElemTy::is_valid_elem_scalar(vt)
        };
        return valid.then_some(crate::ir::ContainerElemShape::Scalar(vt));
    }
    tk.ident_text()
        .map(|name| crate::ir::ContainerElemShape::Struct(name.to_string()))
}

/// One TYPE TAIL starting at `j` (R6 + M3-container): `ref <Name>`, flat
/// `list<T>` / `map<K, V>`, a struct name (identifier-shaped, §7.3.1 raw
/// escapes included), or a single scalar/bare-container type token. Returns
/// `(wire_ty, struct_shape, container_shape, index_after_tail)`.
///
/// The pre-scan only needs the WIRE BASE (plan §8.2/D-S1, §3.6/D9): a
/// value-form struct rides `Bytes`, a `ref`-form struct or `list<T>`/`map<K,V>`
/// rides `Compo`. Nominal struct identity and flat container element/key shapes
/// ride the sideband outputs into [`crate::lang::SpliceFn`] and container
/// signature tables. The full parser stays the error authority.
fn scan_type_tail_full(
    tokens: &[crate::rt::Token],
    j: usize,
) -> (
    Option<crate::value::ValueTy>,
    Option<crate::ir::StructRefShape>,
    Option<crate::ir::ContainerTypeShape>,
    usize,
) {
    if matches!(tokens.get(j), Some(Keyword(KwTy::Ref)))
        && tokens.get(j + 1).is_some_and(|t| t.ident_text().is_some())
    {
        let name = tokens[j + 1].ident_text().unwrap().to_string();
        return (
            Some(crate::value::ValueTy::Compo),
            Some(crate::ir::StructRefShape::Ref(name)),
            None,
            j + 2,
        );
    }
    let Some(t) = tokens.get(j) else {
        return (None, None, None, j);
    };
    let next_is_lt = matches!(tokens.get(j + 1), Some(Operator(OpTy::LT)));
    if next_is_lt && is_container_head(t, KwTy::List, "list") {
        let after = skip_angle_brackets(tokens, j + 1);
        // Valid flat `list<T>`: exactly `[LT, elem, GT]`.
        if after == j + 4
            && matches!(tokens.get(j + 3), Some(Operator(OpTy::GT)))
            && let Some(elem) = scan_container_elem_token(&tokens[j + 2], false)
        {
            return (
                Some(crate::value::ValueTy::Compo),
                None,
                Some(crate::ir::ContainerTypeShape::List(elem)),
                after,
            );
        }
        return (None, None, None, after);
    }
    if next_is_lt && is_container_head(t, KwTy::Map, "map") {
        let after = skip_angle_brackets(tokens, j + 1);
        // Valid flat `map<K, V>`: exactly `[LT, K, ',', V, GT]`.
        if after == j + 6
            && matches!(tokens.get(j + 3), Some(Partition(',')))
            && matches!(tokens.get(j + 5), Some(Operator(OpTy::GT)))
            && let Some(k) = scan_container_elem_token(&tokens[j + 2], true)
            && let Some(v) = scan_container_elem_token(&tokens[j + 4], false)
        {
            return (
                Some(crate::value::ValueTy::Compo),
                None,
                Some(crate::ir::ContainerTypeShape::Map(k, v)),
                after,
            );
        }
        return (None, None, None, after);
    }
    if next_is_lt && is_container_head(t, KwTy::Tuple, "tuple") {
        let after = skip_angle_brackets(tokens, j + 1);
        return (None, None, None, after);
    }
    if let Some(ty) = super::parse_func::type_token_to_ty(t) {
        return (Some(ty), None, None, j + 1);
    }
    // struct NAME fallback: any identifier-shaped type token not covered by the
    // scalar spellings is a value-form struct (wire `bytes`) — generic
    // acceptance; the full parser stays the error authority.
    if let Some(name) = t.ident_text() {
        return (
            Some(crate::value::ValueTy::Bytes),
            Some(crate::ir::StructRefShape::Value(name.to_string())),
            None,
            j + 1,
        );
    }
    (None, None, None, j)
}

/// Skip a balanced `{ .. }` group starting at `tokens[at] == '{'`; returns
/// the index after the matching `}`, or the end of input when unclosed.
pub(super) fn skip_balanced_braces(tokens: &[crate::rt::Token], mut at: usize) -> usize {
    let mut depth = 1usize;
    at += 1;
    while at < tokens.len() && depth > 0 {
        match &tokens[at] {
            Partition('{') => depth += 1,
            Partition('}') => depth -= 1,
            _ => {}
        }
        at += 1;
    }
    at
}

/// Classify one `( .. )` parameter list starting at `*j` (which must point at
/// `(`). Advances `*j` past the closing `)` on success. `None` = not a plain
/// parameter list (malformed or mixed typed/untyped — the full parser
/// reports it).
fn scan_param_list(tokens: &[crate::rt::Token], j: &mut usize) -> Option<FnParamShape> {
    use crate::rt::Token;
    if !matches!(tokens.get(*j), Some(Token::Partition('('))) {
        return None;
    }
    *j += 1;
    let start = *j;
    let mut depth = 1usize;
    while *j < tokens.len() {
        match &tokens[*j] {
            Token::Partition('(') => depth += 1,
            Token::Partition(')') => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        *j += 1;
    }
    if *j >= tokens.len() {
        return None; // unclosed — the parser reports it
    }
    let inner = &tokens[start..*j];
    *j += 1; // consume ')'

    if inner.is_empty() {
        return Some(FnParamShape::Zero);
    }
    // Each `,`-separated segment is `name` (untyped) or `name : type`
    // (typed). R6 / plan §8.6.2: the type tail is accepted broadly here —
    // the scalar keywords, a struct name (identifier-shaped, §7.3.1 raw
    // escapes included), and the two-token `ref <Name>` reference form —
    // so a `grow(t: ref Token, w: bytes)` shape registers as `Typed`
    // instead of being rejected (the shape consumer [`scan_type_tail`]
    // carries the same grammar for the typed walk). The `<...>` container
    // spellings split on their commas at this level and stay M3 (plan R6).
    // Anything else is left to the parser.
    let mut typed = 0usize;
    let mut untyped = 0usize;
    for segment in split_top_level_commas(inner) {
        match segment {
            [Token::Identifier(_)] | [Token::RawIdentifier(_)] => untyped += 1,
            [Token::Identifier(_), Token::Keyword(KwTy::Colon), ..]
            | [Token::Identifier(_), Token::Partition(':'), ..]
            | [Token::RawIdentifier(_), Token::Keyword(KwTy::Colon), ..]
            | [Token::RawIdentifier(_), Token::Partition(':'), ..] => typed += 1,
            _ => return None,
        }
    }
    match (typed, untyped) {
        (0, n) => Some(FnParamShape::Untyped(n)),
        (n, 0) => Some(FnParamShape::Typed(n)),
        _ => None, // mixed — rejected by the parser
    }
}

/// One `function` / `abstract` declaration whose entry carries no inline
/// `{ ... }` body (T2). The build tool finds the body text (a sibling
/// `<name>.fi` file or a `--body name=path` override) and feeds it back
/// through `compile_with_rv64im_at`'s `external_bodies`; the full parser
/// stays the authority for signatures and duplicates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodylessFunc {
    pub name: String,
    /// `abstract Name(...)` vs `function name(...)`.
    pub is_abstract: bool,
    /// Declaration tokens (`function`/`abstract` keyword through the end of
    /// the signature, modifiers included) for the CLI's "write this
    /// declaration" hint — see [`render_sig_tokens`].
    pub sig_tokens: Vec<crate::rt::Token>,
    /// Parallel span sidecar for `sig_tokens`.
    pub sig_spans: Vec<TokenSpan>,
}

/// Render scanned declaration tokens back to source-ish text:
/// `function external foo(a: u64) -> u32`. Spacing follows the PLAN examples
/// (no space before `,` `)` `:` or a call's `(`, none after `(`); everything
/// else separates with one space.
pub fn render_sig_tokens(tokens: &[crate::rt::Token]) -> String {
    let mut out = String::new();
    for t in tokens {
        let text = crate::lang::token_text(t);
        let attach = match t {
            crate::rt::Token::Partition(',' | ')' | ':')
            | Keyword(KwTy::Colon)
            | Operator(OpTy::LT | OpTy::GT) => true,
            // `foo(` but keep `-> (bytes)` spaced (only identifiers hug `(`).
            crate::rt::Token::Partition('(') => out
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_'),
            _ => false,
        };
        if !out.is_empty() && !attach && !out.ends_with('(') && !out.ends_with('<') {
            out.push(' ');
        }
        out.push_str(&text);
    }
    out
}

/// Skip a balanced `(...)` group starting at `tokens[i] == '('`; returns the
/// index after the closing `)`, or the position where the input ran out.
pub(super) fn skip_parens(tokens: &[crate::rt::Token], mut i: usize) -> usize {
    let mut depth = 1usize;
    i += 1;
    while i < tokens.len() && depth > 0 {
        match &tokens[i] {
            crate::rt::Token::Partition('(') => depth += 1,
            crate::rt::Token::Partition(')') => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    i
}

/// WP-C (TESTRT §3.2.6, unit-composition driver interface): scan the
/// spliceable unit functions of a token stream — every `function` /
/// `function inline` declaration that carries an inline `{ .. }` FitSH
/// statement body. Excluded (no spliceable statement body here):
/// `function external` (linkage form), `function bytecode` (raw assembly
/// body), `function rv64im` (kernel payload), and bodyless declarations
/// (T2 external-body form — their text is not in this stream).
///
/// This is the tool a driver uses to build a unit composition: the contract
/// backend feeds the scan of one contract block; the test backend (WP-H)
/// feeds the scan of a function region and filters `is_inline` for its
/// test-body / main-call-template units. The full parser stays the authority
/// for signatures and duplicates — a declaration the scan does not
/// understand is skipped here and reported there.
///
/// Never fails on unknown shapes (the lenient-precedent rule of this module);
/// unclosed braces are the one hard error, same as the sibling scanners.
pub fn scan_unit_functions(
    tokens: &[crate::rt::Token],
    spans: &[TokenSpan],
    file: Option<&str>,
) -> Ret<Vec<crate::lang::SpliceFn>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        if !matches!(&tokens[i], Keyword(KwTy::Function)) {
            i += 1;
            continue;
        }
        // `function rv64im` dispatches on exactly this pair (parse_top_level);
        // kernels have no FitSH statement body. Skip the declaration whole:
        // name, optional params, optional `-> bytes`, then `= payload` or
        // a balanced `{ .. }` kernel body.
        if matches!(tokens.get(i + 1), Some(Keyword(KwTy::Rv64im))) {
            i = skip_rv64im_decl(tokens, i);
            continue;
        }
        let mut j = i + 1;
        // `function inline name(..)` (the `inner` spelling retired — §7.2).
        let is_inline = is_unit_helper_head(tokens, i);
        if is_inline {
            j += 1;
        }
        // `external` / `bytecode` bodies never splice; skip the declaration.
        let mut excluded = false;
        loop {
            match tokens.get(j) {
                Some(Keyword(KwTy::External)) => {
                    excluded = true;
                    j += 1;
                }
                Some(Keyword(KwTy::ByteCode)) => {
                    excluded = true;
                    j += 1;
                }
                Some(Keyword(KwTy::IrCode)) => {
                    j += 1; // fitsh statement body; splices fine
                }
                _ => break,
            }
        }
        let name = match tokens.get(j).and_then(|t| t.ident_text()) {
            Some(text) => text.to_string(),
            None => {
                i += 1;
                continue; // not a declaration here; the parser reports it
            }
        };
        j += 1;
        // Parameter list: `(name[: ty], ..)` — lenient per segment; a shape
        // the scan does not recognize skips the declaration.
        let mut params: Vec<(String, Option<crate::value::ValueTy>)> = Vec::new();
        let mut param_structs: Vec<Option<crate::ir::StructRefShape>> = Vec::new();
        let mut param_containers: Vec<Option<crate::ir::ContainerTypeShape>> = Vec::new();
        if matches!(tokens.get(j), Some(Partition('('))) {
            let close = match skip_parens(tokens, j).checked_sub(1) {
                Some(c) if c > j => c,
                _ => {
                    i += 1;
                    continue; // unclosed: parser reports
                }
            };
            match scan_typed_param_list(&tokens[j + 1..close]) {
                Some((parsed, names, containers)) => {
                    params = parsed;
                    param_structs = names;
                    param_containers = containers;
                }
                None => {
                    i += 1;
                    continue;
                }
            }
            j = close + 1;
        }
        // Optional `-> T` / `-> (T)` — R6 + M3-container: covers scalar/struct,
        // `ref <Name>`, and flat `list<T>` / `map<K, V>`.
        let mut ret_ty = None;
        let mut ret_struct = None;
        let mut ret_container = None;
        if matches!(tokens.get(j), Some(Keyword(KwTy::Arrow))) {
            j += 1;
            let wrapped = matches!(tokens.get(j), Some(Partition('(')));
            if wrapped {
                j += 1;
            }
            let (ty, sname, cname, after) = scan_type_tail_full(tokens, j);
            ret_ty = ty;
            ret_struct = sname;
            ret_container = cname;
            if ret_ty.is_none() {
                i += 1;
                continue;
            }
            j = after;
            if wrapped {
                if matches!(tokens.get(j), Some(Partition(')'))) {
                    j += 1;
                } else {
                    i += 1;
                    continue;
                }
            }
        }
        // The body: only an inline `{ .. }` makes the function spliceable.
        if !matches!(tokens.get(j), Some(Partition('{'))) {
            // Bodyless declaration (T2 external body) — skip; the full
            // parser handles it. Also covers `= payload` forms. Advance to `j`
            // directly when `j > i` so an immediately following `function`
            // keyword is never skipped.
            i = if j > i { j } else { i + 1 };
            continue;
        }
        let open = j;
        let mut depth = 1usize;
        j += 1;
        while j < tokens.len() && depth > 0 {
            match &tokens[j] {
                Partition('{') => depth += 1,
                Partition('}') => depth -= 1,
                _ => {}
            }
            j += 1;
        }
        if depth != 0 {
            let at = span_pre(spans, tokens.len().saturating_sub(1));
            return errf!("{}function '{}' body braces not closed", at, name);
        }
        let body_end = j - 1; // closing '}'
        if !excluded {
            out.push(crate::lang::SpliceFn {
                name,
                params,
                ret_ty,
                ret_struct,
                param_structs,
                ret_container,
                param_containers,
                is_inline,
                tokens: tokens[open + 1..body_end].to_vec(),
                spans: spans
                    .get(open + 1..body_end)
                    .map(|s| s.to_vec())
                    .unwrap_or_default(),
                file: file.map(|f| f.to_string()),
            });
        }
        i = j;
    }
    Ok(out)
}

/// Lenient `(name[: ty], ..)` segment walk for [`scan_unit_functions`]:
/// `None` on any shape the scan does not recognize (the full parser stays
/// the authority). Untyped params are `(name, None)`. R6 + M3-container: the
/// typed tail is [`scan_type_tail_full`]'s grammar — scalar/struct,
/// `ref <Name>`, and flat `list<T>` / `map<K, V>` (commas inside `<...>` stay
/// inside their segment).
#[allow(clippy::type_complexity)]
fn scan_typed_param_list(
    inner: &[crate::rt::Token],
) -> Option<(
    Vec<(String, Option<crate::value::ValueTy>)>,
    Vec<Option<crate::ir::StructRefShape>>,
    Vec<Option<crate::ir::ContainerTypeShape>>,
)> {
    let mut params = Vec::new();
    let mut struct_names = Vec::new();
    let mut container_shapes = Vec::new();
    if inner.is_empty() {
        return Some((params, struct_names, container_shapes));
    }
    for segment in split_top_level_commas(inner) {
        // The parameter NAME is an identifier position (§7.3.1: raw escapes
        // bind the same name text).
        let (name, rest) = match segment.split_first() {
            Some((first, rest)) if first.ident_text().is_some() => {
                (first.ident_text().unwrap().to_string(), rest)
            }
            _ => return None,
        };
        match rest {
            [] => {
                params.push((name, None));
                struct_names.push(None);
                container_shapes.push(None);
            }
            [Keyword(KwTy::Colon) | Partition(':'), tail @ ..] if !tail.is_empty() => {
                let (ty, sname, cname, after) = scan_type_tail_full(tail, 0);
                if ty.is_none() || after != tail.len() {
                    return None;
                }
                params.push((name, ty));
                struct_names.push(sname);
                container_shapes.push(cname);
            }
            _ => return None,
        }
    }
    Some((params, struct_names, container_shapes))
}

/// Whether the token after a signature can end a **bodyless** declaration:
/// only tokens that legitimately continue the contract body (the closing
/// `}`, a soft separator, or the start of another item). Anything else —
/// `return`, a literal, an operator — is a missing-`{` typo and is left to
/// the full parser's `expected '{' but got …` diagnostic (P2-D03 T8
/// wording). EOF also keeps the old diagnostics. Shared by the pre-scan and
/// the parser so the two never disagree.
pub(crate) fn ends_bodyless_decl(t: Option<&crate::rt::Token>) -> bool {
    match t {
        None => false,
        Some(crate::rt::Token::Partition('}' | ',')) => true,
        Some(crate::rt::Token::Keyword(
            KwTy::Function
            | KwTy::Abstract
            | KwTy::Const
            | KwTy::Library
            | KwTy::Inherit
            | KwTy::Deploy,
        )) => true,
        Some(crate::rt::Token::Keyword(KwTy::Define)) => true,
        _ => false,
    }
}

/// Collect the bodyless `function` / `abstract` declarations of a contract
/// source (T2). Inline bodies (`{ ... }`) and `function rv64im` declarations
/// (not applicable — they take `= 0x..` or `{ ... }` kernels) are skipped.
/// Like [`collect_calc_requests`], this is a cheap total pre-scan; the full
/// parser remains the authority.
pub fn collect_bodyless_functions(code: &str) -> Ret<Vec<BodylessFunc>> {
    let (tokens, spans) = Tokenizer::new(code.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())?;
    collect_bodyless_functions_tokens(&tokens, &spans)
}

/// [`collect_bodyless_functions`] on an already tokenized, flavor-stripped stream.
pub fn collect_bodyless_functions_tokens(
    tokens: &[crate::rt::Token],
    spans: &[TokenSpan],
) -> Ret<Vec<BodylessFunc>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let is_abstract = matches!(&tokens[i], Keyword(KwTy::Abstract));
        let is_function = matches!(&tokens[i], Keyword(KwTy::Function));
        if !is_abstract && !is_function {
            i += 1;
            continue;
        }
        // `parse_top_level` dispatches rv64im on exactly this pair; those
        // declarations never take a body file.
        if is_function && matches!(tokens.get(i + 1), Some(Keyword(KwTy::Rv64im))) {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        // Modifiers (`external` / `ircode` / `bytecode`): lax single pass —
        // ordering errors are the full parser's to report.
        while matches!(
            tokens.get(j),
            Some(Keyword(KwTy::External | KwTy::IrCode | KwTy::ByteCode))
        ) {
            j += 1;
        }
        let name = match tokens.get(j).and_then(|t| t.ident_text()) {
            Some(text) => text.to_string(),
            None => {
                i += 1;
                continue;
            }
        };
        j += 1;
        if matches!(tokens.get(j), Some(Partition('('))) {
            j = skip_parens(tokens, j);
        }
        j = skip_return_type(tokens, j);
        match tokens.get(j) {
            Some(Partition('{')) => {
                // Inline body: skip it balanced and keep scanning.
                let mut depth = 1usize;
                j += 1;
                while j < tokens.len() && depth > 0 {
                    match &tokens[j] {
                        Partition('{') => depth += 1,
                        Partition('}') => depth -= 1,
                        _ => {}
                    }
                    j += 1;
                }
                if depth != 0 {
                    let kind = if is_abstract { "abstract" } else { "function" };
                    return errf!(
                        "{}{kind} '{}' body braces not closed",
                        span_pre(spans, tokens.len().saturating_sub(1)),
                        name
                    );
                }
            }
            _ => {
                // Bodyless only when the next token can legitimately follow
                // a declaration; a missing-`{` typo stays the parser's error.
                if ends_bodyless_decl(tokens.get(j)) {
                    out.push(BodylessFunc {
                        name,
                        is_abstract,
                        sig_tokens: tokens[i..j].to_vec(),
                        sig_spans: spans[i..j].to_vec(),
                    });
                }
            }
        }
        i = j;
    }
    Ok(out)
}

/// One top-level item of a contract body, as seen by the lenient T3 walker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ContractItem {
    /// `inherit [A, ..]` — the referenced names.
    Inherit { names: Vec<String> },
    /// `library [A, ..]` — the referenced names.
    Library { names: Vec<String> },
    /// A `function` declaration (rv64im included) with its parameter shape.
    Function { name: String, shape: FnParamShape },
}

/// Walk the top-level items of a contract source (`pragma .. contract Name
/// { .. }`), skipping function/abstract bodies, macro definitions, const
/// declarations and top-level `debug <section> { .. }` test sections (T6)
/// by brace balance — independent of the T6 parser work. `visit` receives
/// every inherit / library item (with the keyword's token index) and every
/// function declaration; everything else is skipped silently. Total on
/// malformed input: fewer items surface, and the full parser stays the
/// error authority.
pub(crate) fn walk_contract_items(
    tokens: &[crate::rt::Token],
    visit: &mut impl FnMut(usize, ContractItem),
) {
    for (start, end) in named_block_ranges(tokens) {
        walk_named_block_items(&tokens[start..end], start, visit);
    }
}

fn walk_named_block_items(
    tokens: &[crate::rt::Token],
    abs_start: usize,
    visit: &mut impl FnMut(usize, ContractItem),
) {
    let mut i = 0usize;
    // `contract Name {` / `lockscript Name {`
    if !(matches!(
        &tokens.get(i),
        Some(Keyword(KwTy::Contract | KwTy::Lockscript))
    ) && matches!(tokens.get(i + 1), Some(t) if t.ident_text().is_some())
        && matches!(tokens.get(i + 2), Some(Partition('{'))))
    {
        return;
    }
    i += 3;
    while i < tokens.len() {
        match &tokens[i] {
            Partition('}') | Partition(',') => i += 1,
            Keyword(KwTy::Inherit) | Keyword(KwTy::Library) => {
                let is_inherit = matches!(&tokens[i], Keyword(KwTy::Inherit));
                let at = i;
                // `[A : addr, B : addr]` — each comma-separated segment's
                // first identifier is the reference name; skip to `]`.
                let mut names = Vec::new();
                let mut j = i + 1;
                if matches!(tokens.get(j), Some(Partition('['))) {
                    j += 1;
                    let mut expect_name = true;
                    while j < tokens.len() {
                        match &tokens[j] {
                            Partition(']') => {
                                j += 1;
                                break;
                            }
                            Partition(',') => {
                                expect_name = true;
                                j += 1;
                            }
                            t if expect_name && t.ident_text().is_some() => {
                                names.push(t.ident_text().unwrap().to_string());
                                expect_name = false;
                                j += 1;
                            }
                            _ => j += 1,
                        }
                    }
                } else {
                    // `library Name` without brackets does not exist in the
                    // grammar; skip the keyword and let the parser complain.
                    j += 1;
                }
                let item = if is_inherit {
                    ContractItem::Inherit { names }
                } else {
                    ContractItem::Library { names }
                };
                visit(abs_start + at, item);
                i = j;
            }
            Keyword(KwTy::Function) => {
                let (j, decl) = scan_function_decl(tokens, i, true);
                if let Some((name, shape)) = decl {
                    visit(abs_start + i, ContractItem::Function { name, shape });
                }
                let mut j = j.max(i + 1);
                if matches!(tokens.get(j), Some(Partition('{'))) {
                    j = skip_balanced_braces(tokens, j);
                }
                i = j;
            }
            Keyword(KwTy::Abstract) => {
                // `abstract [ircode|bytecode] Name(..) [-> T]` then `{ .. }`
                // (or a bodyless declaration — the next item handles itself).
                // §7.3.1: the hook NAME is an identifier position (raw
                // escapes included) — a raw name must still route the scan
                // over the signature and body, or the body's tokens are
                // walked as contract items.
                let mut j = i + 1;
                while matches!(tokens.get(j), Some(Keyword(KwTy::IrCode | KwTy::ByteCode))) {
                    j += 1;
                }
                if matches!(tokens.get(j), Some(t) if t.ident_text().is_some()) {
                    j += 1;
                    if matches!(tokens.get(j), Some(Partition('('))) {
                        j = skip_parens(tokens, j);
                    }
                    j = skip_return_type(tokens, j);
                    if matches!(tokens.get(j), Some(Partition('{'))) {
                        j = skip_balanced_braces(tokens, j);
                    }
                }
                i = j.max(i + 1);
            }
            Keyword(KwTy::Const) => {
                // `const NAME [: type] = VALUE` (single-token literal).
                // §7.3.1: the const NAME is an identifier position (raw
                // escapes included).
                let mut j = i + 1;
                if matches!(tokens.get(j), Some(t) if t.ident_text().is_some()) {
                    j += 1;
                }
                if matches!(
                    tokens.get(j),
                    Some(Keyword(KwTy::Colon)) | Some(Partition(':'))
                ) {
                    j += 2; // `:` and the type token
                }
                if matches!(tokens.get(j), Some(Keyword(KwTy::Assign))) {
                    j += 2; // `=` and the value token
                }
                i = j.max(i + 1);
            }
            Keyword(KwTy::Deploy) => {
                // Legacy `deploy { .. }` block (removed by T8): skip it so an
                // old header still scans. The parser rejects it in sources.
                let mut j = i + 1;
                if matches!(tokens.get(j), Some(Partition('{'))) {
                    j = skip_balanced_braces(tokens, j);
                }
                i = j;
            }
            Keyword(KwTy::Define) => {
                // `define $name(params) { balanced }` — skip through the body.
                let mut j = i + 1;
                if matches!(tokens.get(j), Some(t) if t.ident_text().is_some()) {
                    j += 1;
                    if matches!(tokens.get(j), Some(Partition('('))) {
                        j = skip_parens(tokens, j);
                    }
                    if matches!(tokens.get(j), Some(Partition('{'))) {
                        j = skip_balanced_braces(tokens, j);
                    }
                }
                i = j.max(i + 1);
            }
            Keyword(KwTy::Debug) => {
                // Top-level `debug <section> { .. }` (T6 test section): skip
                // the whole section by brace balance — the T3 header scanner
                // must tolerate it without depending on the T6 parser.
                let mut j = i + 1;
                if matches!(tokens.get(j), Some(t) if t.ident_text().is_some())
                    && matches!(tokens.get(j + 1), Some(Partition('{')))
                {
                    j += 1;
                    j = skip_balanced_braces(tokens, j);
                    i = j;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
}

/// The inherit / library names a contract source references directly (T3).
/// The CLI uses this to decide which sibling `<Name>.fitsh` header files to
/// load; `parse_top_level` uses it to build the call-check table. Reference
/// order is preserved, duplicates included (harmless for both consumers).
pub fn scan_contract_refs(tokens: &[crate::rt::Token]) -> (Vec<String>, Vec<String>) {
    let mut inherits = Vec::new();
    let mut libs = Vec::new();
    walk_contract_items(tokens, &mut |_at, item| match item {
        ContractItem::Inherit { names } => inherits.extend(names),
        ContractItem::Library { names } => libs.extend(names),
        ContractItem::Function { .. } => {}
    });
    (inherits, libs)
}

/// One `struct Name { .. }` declaration found by the D-S20 pre-scan: the
/// token range plus the scope it was declared in (plan §8.11: file-level
/// table shared across blocks; block-level table per contract/lockscript).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructDeclRange {
    pub name: String,
    /// Token index of the `struct` keyword.
    pub at: usize,
    /// Token index of the declaration's opening `{`.
    pub open: usize,
    /// Token index just past the matching `}`.
    pub end: usize,
    /// True at file level (outside every contract/lockscript block).
    pub file_level: bool,
}

/// Result of the struct declaration pre-scan: the file-level declarations
/// (file order) and one list per contract/lockscript block (file order).
#[derive(Debug, Clone, Default)]
pub struct StructScan {
    pub file_decls: Vec<StructDeclRange>,
    pub block_decls: Vec<Vec<StructDeclRange>>,
}

/// D-S20 struct pre-scan (plan §8.6 item 1 / §8.11): a file-level +
/// block-level double scan. Walks the whole token stream, skipping
/// `define` bodies, function/abstract bodies and `debug` sections by brace
/// balance, and records every `struct Name { .. }` at a declaration
/// position (file level or contract/lockscript block body top level).
///
/// The scan only finds ranges and reports DUPLICATE declarations (same
/// scope) — shape validation (D-S7/D-S8) and schema resolution happen when
/// the caller builds each scope's table from these ranges, up front, so
/// forward references resolve regardless of textual order. The full parser
/// stays the error authority for everything else.
pub fn scan_unit_structs(tokens: &[crate::rt::Token]) -> Ret<StructScan> {
    let mut scan = StructScan::default();
    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            Keyword(KwTy::Contract | KwTy::Lockscript)
                if tokens.get(i + 1).is_some_and(|t| t.ident_text().is_some())
                    && matches!(tokens.get(i + 2), Some(Partition('{'))) =>
            {
                let open = i + 2;
                let end = skip_balanced_braces(tokens, open); // index past '}'
                let body = &tokens[open + 1..end.saturating_sub(1)];
                let base = open + 1;
                let mut decls = Vec::new();
                scan_block_struct_decls(body, base, &mut decls);
                scan.block_decls.push(decls);
                i = end;
            }
            Keyword(KwTy::Debug)
                if tokens.get(i + 1).is_some_and(|t| t.ident_text().is_some())
                    && matches!(tokens.get(i + 2), Some(Partition('{'))) =>
            {
                // Top-level `debug <section> { .. }`: skip whole (the test
                // frontend parses its own closed set, structs included).
                i = skip_balanced_braces(tokens, i + 2);
            }
            Keyword(KwTy::Struct)
                if tokens.get(i + 1).is_some_and(|t| t.ident_text().is_some())
                    && matches!(tokens.get(i + 2), Some(Partition('{'))) =>
            {
                let open = i + 2;
                let end = skip_balanced_braces(tokens, open);
                scan.file_decls.push(StructDeclRange {
                    name: tokens[i + 1].ident_text().unwrap().to_string(),
                    at: i,
                    open,
                    end,
                    file_level: true,
                });
                i = end;
            }
            _ => i += 1,
        }
    }
    Ok(scan)
}

/// Walk one contract/lockscript block body, capturing struct declarations at
/// the body's top level (function/abstract/define bodies and `deploy { }`
/// leftovers are skipped by brace balance — a `struct` inside a function
/// body is NOT a declaration and the expression parser reports it).
pub(crate) fn scan_block_struct_decls(
    tokens: &[crate::rt::Token],
    base: usize,
    out: &mut Vec<StructDeclRange>,
) {
    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            Keyword(KwTy::Struct)
                if tokens.get(i + 1).is_some_and(|t| t.ident_text().is_some())
                    && matches!(tokens.get(i + 2), Some(Partition('{'))) =>
            {
                let open = i + 2;
                let end = skip_balanced_braces(tokens, open);
                out.push(StructDeclRange {
                    name: tokens[i + 1].ident_text().unwrap().to_string(),
                    at: base + i,
                    open: base + open,
                    end: base + end,
                    file_level: false,
                });
                i = end;
            }
            Keyword(KwTy::Function) => {
                let mut j = i + 1;
                while matches!(
                    tokens.get(j),
                    Some(Keyword(
                        KwTy::External | KwTy::IrCode | KwTy::ByteCode | KwTy::Inline
                    ))
                ) {
                    j += 1;
                }
                if tokens.get(j).is_some_and(|t| t.ident_text().is_some()) {
                    j += 1;
                    if matches!(tokens.get(j), Some(Partition('('))) {
                        j = skip_parens(tokens, j);
                    }
                    j = skip_return_type(tokens, j);
                }
                if matches!(tokens.get(j), Some(Partition('{'))) {
                    j = skip_balanced_braces(tokens, j);
                }
                i = j.max(i + 1);
            }
            Keyword(KwTy::Abstract) => {
                let mut j = i + 1;
                while matches!(tokens.get(j), Some(Keyword(KwTy::IrCode | KwTy::ByteCode))) {
                    j += 1;
                }
                if tokens.get(j).is_some_and(|t| t.ident_text().is_some()) {
                    j += 1;
                    if matches!(tokens.get(j), Some(Partition('('))) {
                        j = skip_parens(tokens, j);
                    }
                    j = skip_return_type(tokens, j);
                }
                if matches!(tokens.get(j), Some(Partition('{'))) {
                    j = skip_balanced_braces(tokens, j);
                }
                i = j.max(i + 1);
            }
            Keyword(KwTy::Define) => {
                let mut j = i + 1;
                if tokens.get(j).is_some_and(|t| t.ident_text().is_some()) {
                    j += 1;
                    if matches!(tokens.get(j), Some(Partition('('))) {
                        j = skip_parens(tokens, j);
                    }
                }
                if matches!(tokens.get(j), Some(Partition('{'))) {
                    j = skip_balanced_braces(tokens, j);
                }
                i = j.max(i + 1);
            }
            Keyword(KwTy::Deploy) => {
                let mut j = i + 1;
                if matches!(tokens.get(j), Some(Partition('{'))) {
                    j = skip_balanced_braces(tokens, j);
                }
                i = j;
            }
            _ => i += 1,
        }
    }
}

/// Duplicate-declaration law over one scope's pre-scanned ranges (D-S20):
/// the same name twice in one scope is a redeclaration error, reported at
/// the second declaration's `struct` keyword.
pub(super) fn check_struct_dup(decls: &[StructDeclRange]) -> Ret<()> {
    let mut seen: HashMap<&str, usize> = HashMap::new();
    for d in decls {
        if let Some(&_first) = seen.get(d.name.as_str()) {
            return errf!("duplicate struct '{}'", d.name);
        }
        seen.insert(d.name.as_str(), d.at);
    }
    Ok(())
}

/// Cross-scope no-shadow law (D-S20): a block-level declaration may not
/// reuse a file-level name (report at the block declaration's keyword).
pub(super) fn check_struct_shadow(
    file_decls: &[StructDeclRange],
    block_decls: &[StructDeclRange],
) -> Ret<()> {
    let file_names: Vec<&str> = file_decls.iter().map(|d| d.name.as_str()).collect();
    for d in block_decls {
        if file_names.contains(&d.name.as_str()) {
            return errf!(
                "redeclaration: struct '{}' is already declared at file level; a block                  declaration never shadows the file-level table (plan §8.11 D-S20)",
                d.name
            );
        }
    }
    Ok(())
}

/// Text form of [`scan_contract_refs`] for the CLI (it reads the entry file,
/// the vm never does).
pub fn collect_contract_refs(code: &str) -> Ret<(Vec<String>, Vec<String>)> {
    let (tokens, _) = Tokenizer::new(code.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())?;
    Ok(scan_contract_refs(&tokens))
}

/// `{file}:{line}:{col}: ` (or `{file}: ` when the span is unknown) prefix
/// for header-file diagnostics.
fn header_pos(file: &str, spans: &[TokenSpan], idx: usize) -> String {
    match spans.get(idx).filter(|s| s.known()) {
        Some(s) => format!("{file}:{s}: "),
        None => format!("{file}: "),
    }
}

/// Scan one header file's text (`<Name>.fitsh`, T3): contract name check,
/// function signatures (rv64im included), referenced library names, and the
/// reject rules — a header must not declare `inherit` (a parent's own
/// parents are not loaded). Top-level `debug <section> { .. }` blocks are
/// skipped whole. Only signatures are read; bodies are never compiled.
pub fn scan_header_signatures(text: &str, expect_name: &str, file: &str) -> Ret<HeaderSigTable> {
    let (tokens, spans) = Tokenizer::new(text.as_bytes())
        .parse_with_spans()
        .map_err(|e| format!("{file}: {e}"))?;
    // Locate `contract <Name>` and check it matches the reference name.
    let mut ci = 0usize;
    while ci < tokens.len() && !matches!(&tokens[ci], Keyword(KwTy::Contract)) {
        ci += 1;
    }
    match tokens.get(ci + 1).and_then(|t| t.ident_text()) {
        Some(declared) if declared == expect_name => {}
        Some(declared) => {
            return errf!(
                "{}header file declares contract '{}' but the entry references it as '{}'",
                header_pos(file, &spans, ci + 1),
                declared,
                expect_name
            );
        }
        _ => {
            return errf!(
                "{}header file has no contract name after 'contract'",
                header_pos(file, &spans, ci)
            );
        }
    }
    let struct_fingerprints = scan_header_struct_fingerprints(&tokens);
    let mut funcs = HashMap::new();
    let mut lib_refs: Vec<String> = Vec::new();
    let mut inherit_at: Option<usize> = None;
    let mut dup: Option<(String, usize)> = None;
    walk_contract_items(&tokens, &mut |at, item| match item {
        ContractItem::Inherit { .. } => {
            if inherit_at.is_none() {
                inherit_at = Some(at);
            }
        }
        ContractItem::Library { names } => lib_refs.extend(names),
        ContractItem::Function { name, shape } => {
            let sign = calc_func_sign(&name);
            if let std::collections::hash_map::Entry::Vacant(e) = funcs.entry(sign) {
                let (end, _) = scan_function_decl(&tokens, at, true);
                let (param_tys, ret_ty) = scan_fn_sig_types(&tokens, at, end, &struct_fingerprints);
                e.insert(FnShapeEntry {
                    name,
                    shape,
                    param_tys,
                    ret_ty,
                });
            } else if dup.is_none() {
                dup = Some((name, at));
            }
        }
    });
    if let Some(at) = inherit_at {
        return errf!(
            "{}header contract '{}' must not declare inherit (a parent's own parents are not loaded)",
            header_pos(file, &spans, at),
            expect_name
        );
    }
    if let Some((name, at)) = dup {
        return errf!(
            "{}header contract '{}' declares function '{}' more than once",
            header_pos(file, &spans, at),
            expect_name,
            name
        );
    }
    Ok(HeaderSigTable {
        contract_name: expect_name.to_string(),
        funcs,
        lib_refs,
        struct_fingerprints,
    })
}

/// Parse every externally supplied header text and check the reject rules
/// (contract name mismatch, `inherit` in a header, cycles between headers)
/// before compilation starts (T3). Called from the compile entry with the
/// texts the CLI read; the vm itself touches no file system.
pub fn build_header_tables(
    headers: &[super::state::ExternalHeader],
) -> Ret<HashMap<String, HeaderSigTable>> {
    let mut tables = HashMap::new();
    for h in headers {
        let table = scan_header_signatures(&h.text, &h.name, &h.file)?;
        tables.insert(h.name.clone(), table);
    }
    detect_header_cycle(&tables)?;
    Ok(tables)
}

/// Reject cycles between loaded headers: header A referencing library B,
/// header B referencing library A (self-reference included). References to
/// names without a loaded header file are not edges (the library simply has
/// no signature table). Deterministic: nodes visit in name order.
fn detect_header_cycle(tables: &HashMap<String, HeaderSigTable>) -> Rerr {
    fn visit<'a>(
        node: &'a str,
        tables: &'a HashMap<String, HeaderSigTable>,
        state: &mut HashMap<&'a str, u8>,
        path: &mut Vec<String>,
    ) -> Rerr {
        state.insert(node, 1); // gray
        path.push(node.to_string());
        let mut refs: Vec<&String> = tables[node]
            .lib_refs
            .iter()
            .filter(|r| tables.contains_key(r.as_str()))
            .collect();
        refs.sort();
        for r in refs {
            match state.get(r.as_str()).copied().unwrap_or(0) {
                1 => {
                    // Found the cycle: cut `path` to start at the repeated
                    // node and close the loop.
                    path.push(r.clone());
                    let start = path.iter().position(|p| p == r).unwrap_or(0);
                    let cycle = path[start..].join(" -> ");
                    return errf!("header files form a cycle: {cycle}");
                }
                0 => visit(r, tables, state, path)?,
                _ => {}
            }
        }
        path.pop();
        state.insert(node, 2); // black
        Ok(())
    }
    let mut names: Vec<&String> = tables.keys().collect();
    names.sort();
    let mut state: HashMap<&str, u8> = HashMap::new();
    for name in names {
        if state.get(name.as_str()).copied().unwrap_or(0) == 0 {
            visit(name, tables, &mut state, &mut Vec::new())?;
        }
    }
    Ok(())
}

/// Build the call-site check table (T3) from the entry's own token stream
/// and the parsed header tables: this contract's functions (rv64im
/// included), the directly inherited contracts and the directly declared
/// libraries. A parent or library without a loaded header contributes no
/// signatures — and `parents_complete` records whether name checks against
/// the parent set may run at all (missing headers must not fabricate "not
/// found" errors). Same-name functions in several direct parents warn here.
///
/// The `tokens` slice must cover exactly one `contract Name { .. }` block
/// (see [`contract_block_ranges`]): the check surface is that block's own
/// functions and its own direct references — never a sibling block's.
/// `enabled` is the feature master switch (audit A1 IA-BUILD-04):
/// `--no-header-check` passes `false`, which disables every check in the
/// table — not only the header-derived ones — so `self.f` / `super.f` /
/// `upper.f` lookups stay silent too, as the README promises.
pub fn build_call_table(
    tokens: &[crate::rt::Token],
    header_tables: &HashMap<String, HeaderSigTable>,
    warnings: &mut Vec<String>,
    enabled: bool,
) -> HeaderCallTable {
    let own_funcs = scan_func_shapes_with_rv64im(tokens);
    let (own_ret_structs, own_param_structs) = scan_func_struct_sigs(tokens);
    let (own_ret_containers, own_param_containers) = scan_func_container_sigs(tokens);
    let (parents, libs) = scan_contract_refs(tokens);
    let parent_tables: HashMap<String, HeaderSigTable> = parents
        .iter()
        .filter_map(|p| header_tables.get(p).map(|t| (p.clone(), t.clone())))
        .collect();
    let parents_complete = parents.iter().all(|p| header_tables.contains_key(p));
    let lib_tables: HashMap<String, HeaderSigTable> = libs
        .iter()
        .filter_map(|l| header_tables.get(l).map(|t| (l.clone(), t.clone())))
        .collect();
    // Same-name functions in more than one direct parent: warn once per name.
    if parent_tables.len() > 1 {
        let mut declared_by: HashMap<String, &str> = HashMap::new();
        let mut warned: std::collections::HashSet<String> = std::collections::HashSet::new();
        for parent in &parents {
            let Some(table) = parent_tables.get(parent) else {
                continue;
            };
            let mut fns: Vec<&FnShapeEntry> = table.funcs.values().collect();
            fns.sort_by(|a, b| a.name.cmp(&b.name));
            for entry in fns {
                if warned.contains(&entry.name) {
                    continue;
                }
                if let Some(first) = declared_by.get(&entry.name) {
                    warned.insert(entry.name.clone());
                    warnings.push(format!(
                        "function '{}' is declared in more than one direct parent contract \
                         ({first} and {parent}); super.{}() dispatch follows the chain's \
                         inherit order",
                        entry.name, entry.name
                    ));
                } else {
                    declared_by.insert(entry.name.clone(), parent);
                }
            }
        }
    }
    HeaderCallTable {
        enabled,
        own_funcs,
        own_ret_structs,
        own_param_structs,
        own_ret_containers,
        own_param_containers,
        parents,
        parent_tables,
        parents_complete,
        lib_tables,
    }
}

/// Scan a contract body's `function ... name(...) -> ...` declarations and
/// map each selector to its declared return and parameter struct shapes.
fn scan_func_struct_sigs(
    tokens: &[crate::rt::Token],
) -> (
    HashMap<crate::rt::FnSign, crate::ir::StructRefShape>,
    HashMap<crate::rt::FnSign, Vec<Option<crate::ir::StructRefShape>>>,
) {
    let mut rets = HashMap::new();
    let mut params = HashMap::new();
    let mut i = 0;
    while i < tokens.len() {
        if !matches!(tokens[i], Keyword(KwTy::Function)) {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while matches!(
            tokens.get(j),
            Some(Keyword(
                KwTy::External | KwTy::Inline | KwTy::Rv64im | KwTy::View | KwTy::Pure
            ))
        ) {
            j += 1;
        }
        let Some(name) = tokens.get(j).and_then(|t| t.ident_text()) else {
            i += 1;
            continue;
        };
        let sign = crate::rt::calc_func_sign(name);
        j += 1;
        if matches!(tokens.get(j), Some(Partition('('))) {
            let after = skip_parens(tokens, j);
            if after == j {
                i += 1;
                continue;
            }
            if after >= j + 2
                && let Some((_, pshapes, _)) = scan_typed_param_list(&tokens[j + 1..after - 1])
                && pshapes.iter().any(|s| s.is_some())
            {
                params.insert(sign, pshapes);
            }
            j = after;
        }
        if matches!(tokens.get(j), Some(Keyword(KwTy::Arrow))) {
            j += 1;
            if matches!(tokens.get(j), Some(Partition('('))) {
                j += 1;
            }
            let (_ty, shape, _cshape, after) = scan_type_tail_full(tokens, j);
            if let Some(s) = shape {
                rets.insert(sign, s);
            }
            j = after;
            if matches!(tokens.get(j), Some(Partition(')'))) {
                j += 1;
            }
        }
        if matches!(tokens.get(j), Some(Partition('{'))) {
            j = skip_balanced_braces(tokens, j);
        }
        i = i.max(j);
    }
    (rets, params)
}

/// Compile-time exact container signature table for a contract body
/// (plan §3.4/§3.6 D9): maps each function selector to its declared return and
/// parameter `list<T>`/`map<K, V>` shapes (wire stays `ValueTy::Compo`; no
/// runtime element checks are emitted). Exposed for call-site boundary
/// checking (integration seam with M3-track's `HeaderCallTable`/`HeaderSigTable`).
#[allow(clippy::type_complexity)]
pub fn scan_func_container_sigs(
    tokens: &[crate::rt::Token],
) -> (
    HashMap<crate::rt::FnSign, crate::ir::ContainerTypeShape>,
    HashMap<crate::rt::FnSign, Vec<Option<crate::ir::ContainerTypeShape>>>,
) {
    let mut rets = HashMap::new();
    let mut params = HashMap::new();
    let mut i = 0;
    while i < tokens.len() {
        if !matches!(tokens[i], Keyword(KwTy::Function)) {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while matches!(
            tokens.get(j),
            Some(Keyword(
                KwTy::External
                    | KwTy::Inline
                    | KwTy::Rv64im
                    | KwTy::IrCode
                    | KwTy::ByteCode
                    | KwTy::View
                    | KwTy::Pure
            ))
        ) {
            j += 1;
        }
        let Some(name) = tokens.get(j).and_then(|t| t.ident_text()) else {
            i += 1;
            continue;
        };
        let sign = crate::rt::calc_func_sign(name);
        j += 1;
        if matches!(tokens.get(j), Some(Partition('('))) {
            let after = skip_parens(tokens, j);
            if after == j {
                i += 1;
                continue;
            }
            if after >= j + 2
                && let Some((_, _, cshapes)) = scan_typed_param_list(&tokens[j + 1..after - 1])
                && cshapes.iter().any(|c| c.is_some())
            {
                params.insert(sign, cshapes);
            }
            j = after;
        }
        if matches!(tokens.get(j), Some(Keyword(KwTy::Arrow))) {
            j += 1;
            if matches!(tokens.get(j), Some(Partition('('))) {
                j += 1;
            }
            let (_ty, _shape, cshape, after) = scan_type_tail_full(tokens, j);
            if let Some(c) = cshape {
                rets.insert(sign, c);
            }
            j = after;
            if matches!(tokens.get(j), Some(Partition(')'))) {
                j += 1;
            }
        }
        if matches!(tokens.get(j), Some(Partition('{'))) {
            j = skip_balanced_braces(tokens, j);
        }
        i = i.max(j);
    }
    (rets, params)
}

/// Token ranges of every `contract Name { .. }` block of a file, in file
/// order: `(index of the `contract` keyword, index just past the closing
/// `}`)`. Bodies are skipped by brace balance, so `contract` keywords and
/// items inside function/hook/macro/test bodies never produce ranges.
/// Lenient on malformed input: a block without a closing `}` yields no
/// range (the full parser reports it).
pub(crate) fn contract_block_ranges(tokens: &[crate::rt::Token]) -> Vec<(usize, usize)> {
    named_block_ranges(tokens)
}

/// Token ranges of every `contract` / `lockscript` named block, file order.
pub(crate) fn named_block_ranges(tokens: &[crate::rt::Token]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        if !matches!(&tokens[i], Keyword(KwTy::Contract | KwTy::Lockscript)) {
            i += 1;
            continue;
        }
        // §7.3.1: the contract NAME is an identifier position (raw escapes
        // included).
        if !matches!(tokens.get(i + 1), Some(t) if t.ident_text().is_some())
            || !matches!(tokens.get(i + 2), Some(Partition('{')))
        {
            i += 1;
            continue;
        }
        let mut depth = 0usize;
        let mut j = i + 2;
        while j < tokens.len() {
            match &tokens[j] {
                Partition('{') => depth += 1,
                Partition('}') => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            j += 1;
        }
        if depth != 0 {
            // Unterminated block: the parse fails later anyway; do not
            // emit a range that would swallow the rest of the file.
            break;
        }
        out.push((i, j + 1));
        i = j + 1;
    }
    out
}

/// T3/T6M: one call-check table per `contract` block of the file, in file
/// order. Each block's check surface is exactly its own functions plus its
/// own direct inherit / library references — in a multi-contract file a
/// sibling block's functions, parents or libraries never leak into another
/// block's checks ("own contract + direct parents/libraries" per block). Tables are built up front
/// from token slices, so forward references inside a block keep working;
/// the per-block same-name-parent warnings join the pre-parse warnings in
/// file order. A file without contract blocks produces no tables (the
/// checks stay disabled for tests-only files — nothing compiles a body
/// there). `enabled` threads the feature master switch (`--no-header-check`,
/// audit A1 IA-BUILD-04): `false` marks every table disabled, so the
/// own-function / parent / library checks stay silent too.
pub(crate) fn build_contract_call_tables(
    tokens: &[crate::rt::Token],
    header_tables: &HashMap<String, HeaderSigTable>,
    warnings: &mut Vec<String>,
    enabled: bool,
) -> Vec<HeaderCallTable> {
    let ranges = contract_block_ranges(tokens);
    let mut in_file: Vec<(usize, String, HeaderSigTable)> = Vec::new();
    for (start, end) in &ranges {
        let slice = &tokens[*start..*end];
        if !matches!(slice.first(), Some(Keyword(KwTy::Contract))) {
            continue;
        }
        // §7.3.1: the block NAME is an identifier position (raw included).
        let Some(name) = slice
            .get(1)
            .and_then(|t| t.ident_text())
            .map(|s| s.to_string())
        else {
            continue;
        };
        let funcs = scan_func_shapes_with_rv64im(slice);
        let struct_fingerprints = scan_header_struct_fingerprints(slice);
        let (_, libs) = scan_contract_refs(slice);
        in_file.push((
            *start,
            name.clone(),
            HeaderSigTable {
                contract_name: name,
                funcs,
                lib_refs: libs,
                struct_fingerprints,
            },
        ));
    }
    ranges
        .iter()
        .map(|(start, end)| {
            let mut merged = header_tables.clone();
            for (s, name, table) in &in_file {
                if *s < *start {
                    merged.insert(name.clone(), table.clone());
                }
            }
            build_call_table(&tokens[*start..*end], &merged, warnings, enabled)
        })
        .collect()
}

/// T5: one plain or rv64im `function` declaration of a contract, in source
/// order — the inspection tool's function inventory (`fitshc fn --all`,
/// `fitshc show --as sizes` for sources).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuncDecl {
    pub name: String,
    /// `function rv64im <name>` (a container/ELF kernel, not a fitsh body).
    pub is_rv64im: bool,
    /// Declared parameter shape (count of parameters for the inventory).
    pub shape: FnParamShape,
    /// Declaration tokens (`function` keyword through the signature) for
    /// rendering the signature line back to source-ish text.
    pub sig_tokens: Vec<crate::rt::Token>,
    /// 1-based line of the `function` keyword in the source.
    pub line: u32,
}

impl FuncDecl {
    /// Declared parameter count (typed + untyped; `()` → 0).
    pub fn param_count(&self) -> usize {
        match self.shape {
            FnParamShape::Zero => 0,
            FnParamShape::Typed(n) | FnParamShape::Untyped(n) => n,
        }
    }
}

/// T5: the contract's `function` declarations in source order (rv64im
/// included, marked). Total on malformed input: unrecognized declarations
/// are skipped, exactly like the other pre-scans.
pub fn collect_func_decls(code: &str) -> Ret<Vec<FuncDecl>> {
    let (tokens, spans) = Tokenizer::new(code.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        if !matches!(&tokens[i], Keyword(KwTy::Function)) {
            i += 1;
            continue;
        }
        let is_rv64im = matches!(tokens.get(i + 1), Some(Keyword(KwTy::Rv64im)));
        let (j, decl) = scan_function_decl(&tokens, i, true);
        if let Some((name, shape)) = decl {
            let end = j.max(i + 1).min(tokens.len());
            out.push(FuncDecl {
                name,
                is_rv64im,
                shape,
                sig_tokens: tokens[i..end].to_vec(),
                line: spans
                    .get(i)
                    .filter(|s| s.known())
                    .map(|s| s.line)
                    .unwrap_or(0),
            });
        }
        let mut j = j.max(i + 1);
        if matches!(tokens.get(j), Some(Partition('{'))) {
            j = skip_balanced_braces(&tokens, j);
        }
        i = j;
    }
    Ok(out)
}

/// T5: the name of the plain `function` declaration starting at
/// `tokens[at] == function` (rv64im designator already excluded by the
/// caller), after the modifiers — for the only_fn skip decision.
pub(super) fn peek_plain_func_name(tokens: &[crate::rt::Token], at: usize) -> Option<String> {
    let (j, decl) = scan_function_decl(tokens, at, false);
    let _ = j;
    decl.map(|(name, _)| name)
}

/// T5: index just past a whole plain `function` declaration (signature,
/// then a balanced-brace body when present; bodyless declarations end at
/// the signature).
pub(super) fn skip_plain_func_decl(tokens: &[crate::rt::Token], at: usize) -> usize {
    let (j, _) = scan_function_decl(tokens, at, false);
    let j = j.max(at + 1);
    if matches!(tokens.get(j), Some(Partition('{'))) {
        skip_balanced_braces(tokens, j)
    } else {
        j
    }
}

/// T5: name of the `function rv64im <name>` declaration at `at` (which
/// points at the `function` keyword).
pub(super) fn peek_rv64im_func_name(tokens: &[crate::rt::Token], at: usize) -> Option<String> {
    if !matches!(tokens.get(at + 1), Some(Keyword(KwTy::Rv64im))) {
        return None;
    }
    scan_function_decl(tokens, at, true).1.map(|(name, _)| name)
}

/// T5: index just past a whole rv64im declaration: signature, then `=
/// <payload>` (one token), a balanced-brace native body, or nothing (the
/// bodyless form the build tool fills from external bytes).
pub(super) fn skip_rv64im_decl(tokens: &[crate::rt::Token], at: usize) -> usize {
    let (j, _) = scan_function_decl(tokens, at, true);
    let j = j.max(at + 1);
    match tokens.get(j) {
        Some(Keyword(KwTy::Assign)) => (j + 2).min(tokens.len()),
        Some(Partition('{')) => skip_balanced_braces(tokens, j),
        _ => j,
    }
}

/// T5: index just past a whole `abstract [ircode|bytecode] Name(..) [-> T]`
/// declaration including its balanced-brace body when present.
pub(super) fn skip_abstract_decl(tokens: &[crate::rt::Token], at: usize) -> usize {
    let mut j = at + 1;
    while matches!(tokens.get(j), Some(Keyword(KwTy::IrCode | KwTy::ByteCode))) {
        j += 1;
    }
    // §7.3.1: the hook NAME is an identifier position (raw escapes included).
    if matches!(tokens.get(j), Some(t) if t.ident_text().is_some()) {
        j += 1;
        if matches!(tokens.get(j), Some(Partition('('))) {
            j = skip_parens(tokens, j);
        }
        j = skip_return_type(tokens, j);
        if matches!(tokens.get(j), Some(Partition('{'))) {
            j = skip_balanced_braces(tokens, j);
        }
    }
    j.max(at + 1)
}

#[cfg(test)]
mod collect_tests {
    use super::*;

    fn names(src: &str) -> Vec<(String, bool)> {
        collect_calc_requests(src)
            .unwrap()
            .into_iter()
            .map(|r| (r.name, r.has_input))
            .collect()
    }

    #[allow(dead_code)]
    fn bodies(src: &str) -> Vec<(String, bool, bool)> {
        collect_calc_requests(src)
            .unwrap()
            .into_iter()
            .map(|r| (r.name, r.body.is_some(), r.arg_name.is_some()))
            .collect()
    }

    #[test]
    fn collects_plain_and_zero_arg_requests() {
        let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function rv64im hash(data: bytes) -> bytes
    function rv64im tick()
    function external run(x: bytes) -> bytes { return self::hash(x) }
}
"#;
        assert_eq!(
            names(src),
            vec![("hash".to_string(), true), ("tick".to_string(), false)]
        );
    }

    #[test]
    fn inline_payload_and_const_are_not_requests() {
        let src = r#"
pragma fitsh 1.0.0
contract Demo {
    const IMG = 0x484346310100000000000004000010000000000100000000
    function rv64im small(data: bytes) -> bytes = 0x4843463101000000000000040000100000000001000000
    function rv64im viaconst() = IMG
    function rv64im big(data: bytes) -> bytes
}
"#;
        assert_eq!(names(src), vec![("big".to_string(), true)]);
    }

    #[test]
    fn ordinary_functions_are_ignored() {
        let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function rv64im_not(data: bytes) -> bytes { return data }
    function rv64 real(data: bytes) -> bytes { return real(data) }
}
"#;
        assert_eq!(names(src), Vec::<(String, bool)>::new());
    }

    #[test]
    fn body_form_is_collected_as_a_native_request() {
        let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function rv64im kern(data: bytes) -> bytes {
        var n = size(data)
        return n as bytes
    }
    function external run(x: bytes) -> bytes { return self::kern(x) }
}
"#;
        let reqs = collect_calc_requests(src).unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].name, "kern");
        assert!(reqs[0].has_input);
        assert_eq!(reqs[0].arg_name.as_deref(), Some("data"));
        let body = reqs[0].body.as_ref().unwrap();
        // balanced-brace capture: the body's own braces stay inside
        assert!(
            !body
                .iter()
                .any(|t| matches!(t, crate::rt::Token::Partition('}'))),
            "closing contract brace leaked into the body"
        );
    }

    #[test]
    fn body_brace_mismatch_is_an_error() {
        let src = "function rv64im kern() -> bytes { var x = 1";
        let err = collect_calc_requests(src).unwrap_err().to_string();
        assert!(err.contains("braces not closed"), "{err}");
    }

    #[test]
    fn parenthesized_return_type_is_skipped() {
        let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function rv64im hash(data: bytes) -> (bytes)
}
"#;
        assert_eq!(names(src), vec![("hash".to_string(), true)]);
    }

    #[test]
    fn matches_the_full_parser_on_declared_and_missing_payloads() {
        // The scanner and `compile_with_rv64im` must agree on which
        // declarations need external bytes.
        let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function rv64im a(data: bytes) -> bytes
    function rv64im b()
}
"#;
        let reqs = collect_calc_requests(src).unwrap();
        let missing: Vec<String> = crate::fitshc::compile_with_rv64im(src, &[])
            .err()
            .map(|e| e.to_string())
            .into_iter()
            .collect();
        assert_eq!(reqs.len(), 2);
        assert!(!missing.is_empty(), "full parser must reject missing bytes");
    }

    // ------------------- T2: bodyless declarations -------------------

    fn bodyless(src: &str) -> Vec<(String, bool)> {
        collect_bodyless_functions(src)
            .unwrap()
            .into_iter()
            .map(|r| (r.name, r.is_abstract))
            .collect()
    }

    #[test]
    fn scan_finds_bodyless_function_and_abstract() {
        let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function external ping(a: u64) -> u64
    abstract PermitHACD(to: address, count: u32, names: bytes)
}
"#;
        assert_eq!(
            bodyless(src),
            vec![
                ("ping".to_string(), false),
                ("PermitHACD".to_string(), true),
            ]
        );
    }

    #[test]
    fn scan_skips_inline_bodies_and_rv64im() {
        let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function rv64im hash(data: bytes) -> bytes
    function external inline_fn(a: u64) -> u64 { return a }
    abstract PermitHACD(to: address, count: u32, names: bytes) { require 1001, true }
    function rv64im kern(data: bytes) -> bytes { var n = size(data) return n as bytes }
    const ONE = 1
}
"#;
        assert_eq!(bodyless(src), Vec::<(String, bool)>::new());
    }

    #[test]
    fn scan_reports_mixed_inline_and_split() {
        let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function a(x: u32) -> u32 { return x }
    function b(x: u32) -> u32
    function c()
}
"#;
        assert_eq!(
            bodyless(src),
            vec![("b".to_string(), false), ("c".to_string(), false)]
        );
    }

    /// Signatures render back to the declaration the body file must carry
    /// (modifiers included).
    #[test]
    fn scan_renders_signatures_with_modifiers() {
        let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function external ircode pick(x: bool, names: bytes) -> u8
    abstract ircode PermitHACD(to: address, count: u32, names: bytes) -> u32
    function bytecode raw()
}
"#;
        let decls = collect_bodyless_functions(src).unwrap();
        let texts: Vec<String> = decls
            .iter()
            .map(|d| render_sig_tokens(&d.sig_tokens))
            .collect();
        assert_eq!(
            texts,
            vec![
                "function external ircode pick(x: bool, names: bytes) -> u8".to_string(),
                "abstract ircode PermitHACD(to: address, count: u32, names: bytes) -> u32"
                    .to_string(),
                "function bytecode raw()".to_string(),
            ]
        );
    }

    #[test]
    fn scan_spans_point_at_the_declaration() {
        let src = "pragma fitsh 1.0.0\ncontract Demo {\n    function ping(a: u64) -> u64\n}\n";
        let decls = collect_bodyless_functions(src).unwrap();
        assert_eq!(decls.len(), 1);
        // `function` starts at line 3 col 5
        assert_eq!(
            decls[0].sig_spans.first().copied(),
            Some(TokenSpan {
                line: 3,
                col: 5,
                file: 0,
            })
        );
    }

    #[test]
    fn scan_unclosed_inline_body_is_an_error() {
        let src = "contract Demo {\n    function ping(a: u64) -> u64 { return a\n";
        let err = collect_bodyless_functions(src).unwrap_err().to_string();
        assert!(err.contains("braces not closed"), "{err}");
    }

    /// A missing-`{` typo (`function f() return 1 }`) is not a bodyless
    /// declaration: the parser keeps its `expected '{' but got …` diagnostic.
    #[test]
    fn scan_ignores_missing_brace_typos() {
        let src = "contract Demo {\n    function f() return 1 }\n}\n";
        assert_eq!(bodyless(src), Vec::<(String, bool)>::new());
        let src2 = "contract Demo {\n    abstract PermitHACD(to: address) require 1 }\n}\n";
        assert_eq!(bodyless(src2), Vec::<(String, bool)>::new());
    }

    // ------------------- T3: header signatures -------------------

    use super::super::state::ExternalHeader;

    fn header(name: &str, text: &str) -> ExternalHeader {
        ExternalHeader {
            name: name.to_string(),
            file: format!("{name}.fitsh"),
            text: text.to_string(),
        }
    }

    /// The header scan reads function shapes (plain, rv64im, untyped, `()`),
    /// records the header's own library references and skips bodies, consts,
    /// defines, abstracts and top-level `debug` sections whole.
    #[test]
    fn header_scan_reads_signatures_and_skips_everything_else() {
        let text = r#"pragma fitsh 1.0.0
contract Demo {
    const BASE = 10
    define double($x, $out) {
        var $out = $x + $x
    }
    library [Kern]
    debug in_or_out {
        account alice = "alice-pass"
        deploy Demo by alice construct 0x01
    }
    function balance(a: u64) -> u64 { return a + BASE }
    function external pick(x) { }
    function rv64im hash(data: bytes) -> bytes { return data }
    function ping() { }
    abstract PermitHACD(to: address, count: u32, names: bytes) {
        require 1001, count > 0
    }
}
"#;
        let table = scan_header_signatures(text, "Demo", "Demo.fitsh").unwrap();
        assert_eq!(table.contract_name, "Demo");
        let shape_of = |n: &str| table.funcs.get(&calc_func_sign(n)).map(|e| e.shape);
        assert_eq!(shape_of("balance"), Some(FnParamShape::Typed(1)));
        assert_eq!(shape_of("pick"), Some(FnParamShape::Untyped(1)));
        assert_eq!(shape_of("hash"), Some(FnParamShape::Typed(1)));
        assert_eq!(shape_of("ping"), Some(FnParamShape::Zero));
        // abstract hooks are not callable from source: not in the table
        assert_eq!(shape_of("PermitHACD"), None);
        // the debug section's `deploy Demo` did not disturb anything
        assert_eq!(table.lib_refs, vec!["Kern".to_string()]);
    }

    /// A bodyless declaration in a header contributes its signature too
    /// (the header's bodies are never compiled, present or not).
    #[test]
    fn header_scan_reads_bodyless_signatures() {
        let text =
            "pragma fitsh 1.0.0\ncontract Demo {\n    function external ping(a: u64) -> u64\n}\n";
        let table = scan_header_signatures(text, "Demo", "Demo.fitsh").unwrap();
        assert_eq!(
            table.funcs.get(&calc_func_sign("ping")).map(|e| e.shape),
            Some(FnParamShape::Typed(1))
        );
    }

    #[test]
    fn header_scan_rejects_name_mismatch_with_position() {
        let err = scan_header_signatures(
            "pragma fitsh 1.0.0\ncontract Other {\n    function f() { }\n}\n",
            "Demo",
            "Demo.fitsh",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("Demo.fitsh:2:"), "{err}");
        assert!(err.contains("declares contract 'Other'"), "{err}");
        assert!(err.contains("references it as 'Demo'"), "{err}");
    }

    #[test]
    fn header_scan_rejects_inherit() {
        let err = scan_header_signatures(
            "pragma fitsh 1.0.0\ncontract Demo {\n    inherit [X]\n    function f() { }\n}\n",
            "Demo",
            "Demo.fitsh",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("must not declare inherit"), "{err}");
        assert!(err.contains("Demo.fitsh:3:"), "{err}");
    }

    #[test]
    fn header_scan_rejects_duplicate_function_names() {
        let err = scan_header_signatures(
            "pragma fitsh 1.0.0\ncontract Demo {\n    function f() { }\n    function f(a: u64) { }\n}\n",
            "Demo",
            "Demo.fitsh",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("'f' more than once"), "{err}");
    }

    #[test]
    fn header_scan_without_contract_is_rejected() {
        let err = scan_header_signatures("function f() { }\n", "Demo", "Demo.fitsh")
            .unwrap_err()
            .to_string();
        assert!(err.contains("no contract"), "{err}");
    }

    /// build_header_tables rejects a two-header cycle and a self-reference.
    #[test]
    fn header_tables_reject_cycles() {
        let a = header(
            "A",
            "pragma fitsh 1.0.0\ncontract A {\n    library [B]\n    function f() { }\n}\n",
        );
        let b = header(
            "B",
            "pragma fitsh 1.0.0\ncontract B {\n    library [A]\n    function g() { }\n}\n",
        );
        let err = build_header_tables(&[a, b]).unwrap_err().to_string();
        assert!(err.contains("form a cycle"), "{err}");
        assert!(
            err.contains("A -> B -> A") || err.contains("B -> A -> B"),
            "{err}"
        );

        let self_ref = header(
            "S",
            "pragma fitsh 1.0.0\ncontract S {\n    library [S]\n    function f() { }\n}\n",
        );
        let err = build_header_tables(&[self_ref]).unwrap_err().to_string();
        assert!(err.contains("form a cycle"), "{err}");
        assert!(err.contains("S -> S"), "{err}");
    }

    /// The entry reference scan finds inherit and library names anywhere in
    /// the contract body and ignores same-named noise inside bodies.
    #[test]
    fn contract_refs_scan_finds_inherit_and_library_names() {
        let src = r#"pragma fitsh 1.0.0
contract C {
    inherit [P]
    function external run(x: bytes) -> bytes {
        return super.balance(1) as bytes
    }
    library [L, M]
    function rv64im hash(data: bytes) -> bytes { return data }
}
"#;
        let (inherits, libs) = collect_contract_refs(src).unwrap();
        assert_eq!(inherits, vec!["P".to_string()]);
        assert_eq!(libs, vec!["L".to_string(), "M".to_string()]);
    }

    /// The own-function table used for call checks includes rv64im kernels.
    #[test]
    fn own_tables_differ_on_rv64im_inclusion() {
        let src = "pragma fitsh 1.0.0\ncontract D {\n    function rv64im hash(data: bytes) -> bytes { return data }\n    function ping() { }\n}\n";
        let (tokens, _) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
        let own = scan_func_shapes_with_rv64im(&tokens);
        assert!(own.contains_key(&calc_func_sign("hash")));
        assert!(own.contains_key(&calc_func_sign("ping")));
    }

    // ------------------- T6M: per-block call tables -------------------

    /// Every `contract` block of one file gets its own call-check table: a
    /// block's own-function surface is its own functions only, so a sibling
    /// block's functions never leak into another block's checks.
    #[test]
    fn per_contract_call_tables_scope_own_functions_per_block() {
        let src = "pragma fitsh 1.0.0\ncontract A {\n    function aaa() { }\n}\ncontract B {\n    function bbb() { }\n}\n";
        let (tokens, _) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
        let ranges = contract_block_ranges(&tokens);
        assert_eq!(ranges.len(), 2);
        assert!(ranges[0].0 < ranges[0].1 && ranges[0].1 <= ranges[1].0);
        let mut warnings = Vec::new();
        let tables = build_contract_call_tables(&tokens, &HashMap::new(), &mut warnings, true);
        assert_eq!(tables.len(), 2);
        assert!(tables[0].own_funcs.contains_key(&calc_func_sign("aaa")));
        assert!(!tables[0].own_funcs.contains_key(&calc_func_sign("bbb")));
        assert!(tables[1].own_funcs.contains_key(&calc_func_sign("bbb")));
        assert!(!tables[1].own_funcs.contains_key(&calc_func_sign("aaa")));
        assert!(warnings.is_empty());
        // Audit A1 IA-BUILD-04: `--no-header-check` marks every table
        // disabled, so the own-function checks stay silent too.
        let disabled = build_contract_call_tables(&tokens, &HashMap::new(), &mut warnings, false);
        assert_eq!(disabled.len(), 2);
        assert!(!disabled[0].enabled && !disabled[1].enabled);
    }

    /// Inherit/library references are scoped per block too: a second block's
    /// parent must not appear in the first block's parent set, and a library
    /// referenced only by the second block only lands in that block's table.
    #[test]
    fn per_contract_call_tables_scope_references_per_block() {
        let src = format!(
            "pragma fitsh 1.0.0\ncontract A {{\n    inherit [P]\n    function aaa() {{ }}\n}}\ncontract B {{\n    inherit [Q]\n    library [M]\n    function bbb() {{ }}\n}}\n"
        );
        let (tokens, _) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
        let headers = vec![
            header(
                "P",
                "pragma fitsh 1.0.0\ncontract P {\n    function pf() { }\n}\n",
            ),
            header(
                "M",
                "pragma fitsh 1.0.0\ncontract M {\n    function mf() { }\n}\n",
            ),
        ];
        let header_tables = build_header_tables(&headers).unwrap();
        let mut warnings = Vec::new();
        let tables = build_contract_call_tables(&tokens, &header_tables, &mut warnings, true);
        assert_eq!(tables.len(), 2);
        // Block A: only its own parent P, no libraries.
        assert_eq!(tables[0].parents, vec!["P".to_string()]);
        assert!(tables[0].parent_tables.contains_key("P"));
        assert!(tables[0].lib_tables.is_empty());
        // Block B: its own parent Q (no header loaded → no table) and its
        // own library M (loaded → table present).
        assert_eq!(tables[1].parents, vec!["Q".to_string()]);
        assert!(!tables[1].parent_tables.contains_key("Q"));
        assert!(!tables[1].parents_complete);
        assert!(tables[1].lib_tables.contains_key("M"));
    }

    // ---------- R6 / §8.6.2: `ref T` and struct-name type tails ----------

    fn splice_units(src: &str) -> Vec<crate::lang::SpliceFn> {
        let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
        scan_unit_functions(&tokens, &spans, None).unwrap()
    }

    /// The R6 headline shape: `function grow(t: ref Token, w: bytes) ->
    /// ref Token` used to be silently skipped — the parameter walk saw a
    /// four-token segment it could not classify and the return walk ended
    /// its tail at `ref`, stranding `Token`. Now the declaration registers
    /// as a full spliceable unit: both parameters typed, the return in its
    /// wire form (`ref T` rides `list` = Compo, plan §8.2/D-S1), and the
    /// shape walk (`scan_param_list`) agrees on `Typed(2)`.
    #[test]
    fn ref_struct_params_and_return_register_whole() {
        let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function grow(t: ref Token, w: bytes) -> ref Token {
        return t
    }
    function value(p: Point, n: u64) -> Point {
        return p
    }
}
"#;
        let (tokens, _) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
        let units = splice_units(src);
        assert_eq!(units.len(), 2, "both declarations must register: {units:?}");
        let grow = units.iter().find(|u| u.name == "grow").unwrap();
        assert_eq!(
            grow.params,
            vec![
                ("t".to_string(), Some(crate::value::ValueTy::Compo)),
                ("w".to_string(), Some(crate::value::ValueTy::Bytes)),
            ]
        );
        assert_eq!(grow.ret_ty, Some(crate::value::ValueTy::Compo));
        let value = units.iter().find(|u| u.name == "value").unwrap();
        // A bare struct NAME is a value-form struct (wire `bytes`).
        assert_eq!(
            value.params,
            vec![
                ("p".to_string(), Some(crate::value::ValueTy::Bytes)),
                ("n".to_string(), Some(crate::value::ValueTy::U64)),
            ]
        );
        assert_eq!(value.ret_ty, Some(crate::value::ValueTy::Bytes));
        // The function-shape pre-scan (call table) sees the same shapes.
        let shapes = scan_func_shapes_with_rv64im(&tokens);
        assert_eq!(
            shapes.get(&calc_func_sign("grow")).map(|e| e.shape),
            Some(FnParamShape::Typed(2))
        );
        assert_eq!(
            shapes.get(&calc_func_sign("value")).map(|e| e.shape),
            Some(FnParamShape::Typed(2))
        );
    }

    /// Parenthesized reference-form returns and raw (escaped) struct names
    /// follow the same tail grammar (§7.3.1 identifier positions).
    #[test]
    fn parenthesized_and_raw_struct_type_tails() {
        let src = "pragma fitsh 1.0.0\ncontract Demo {\n    function mk(n: u64) -> (ref `Point`) { return n }\n    function raw(p: `Point`) -> `Point` { return p }\n}\n";
        let units = splice_units(src);
        assert_eq!(units.len(), 2, "both declarations must register: {units:?}");
        let mk = units.iter().find(|u| u.name == "mk").unwrap();
        assert_eq!(mk.ret_ty, Some(crate::value::ValueTy::Compo));
        let raw = units.iter().find(|u| u.name == "raw").unwrap();
        assert_eq!(
            raw.params,
            vec![("p".to_string(), Some(crate::value::ValueTy::Bytes))]
        );
        assert_eq!(raw.ret_ty, Some(crate::value::ValueTy::Bytes));
    }

    /// Bodyless declarations with `ref T` tails (T2 external-body form):
    /// the signature ends after the whole tail and the declaration
    /// registers; before the fix `-> ref Token` stranded `Token` past the
    /// signature and the next-item boundary check failed.
    #[test]
    fn bodyless_ref_tails_register() {
        let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function external grow(t: ref Token, w: bytes) -> ref Token
    function plain() { }
}
"#;
        assert_eq!(bodyless(src), vec![("grow".to_string(), false)]);
        // The rendered signature carries the whole tail (the body file must
        // repeat it verbatim).
        let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
        let decls = collect_bodyless_functions_tokens(&tokens, &spans).unwrap();
        assert_eq!(
            render_sig_tokens(&decls[0].sig_tokens),
            "function external grow(t: ref Token, w: bytes) -> ref Token"
        );
    }

    /// RawIdentifier audit (R10): a raw-named rv64im kernel, a raw-named
    /// function, and a raw call-data parameter register under their name
    /// TEXT — the old exact `Identifier(..)` matches silently skipped them.
    #[test]
    fn raw_identifier_names_register_everywhere() {
        let src = r#"
pragma fitsh 1.0.0
contract Demo {
    function rv64im `hash`(`data`: bytes) -> bytes
    function `release`(x: u64) -> u64 { return x }
    function external `probe`(a: u64) -> u64
}
"#;
        // rv64im request under its text name with the raw parameter bound.
        let reqs = collect_calc_requests(src).unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].name, "hash");
        assert_eq!(reqs[0].arg_name.as_deref(), Some("data"));
        // Unit splice registration under the escaped keyword name.
        let units = splice_units(src);
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].name, "release");
        // Bodyless registration too.
        assert_eq!(bodyless(src), vec![("probe".to_string(), false)]);
        // And the shape table.
        let (tokens, _) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
        let shapes = scan_func_shapes_with_rv64im(&tokens);
        assert!(shapes.contains_key(&calc_func_sign("release")));
        assert!(shapes.contains_key(&calc_func_sign("probe")));
    }
}
