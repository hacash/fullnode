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
    FnParamShape, FnShapeEntry, HeaderCallTable, HeaderSigTable, KwTy, TokenSpan, calc_func_sign,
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
        let Some(Identifier(pname)) = params.get(i) else {
            return errf!(
                "{}rv64im function '{}': expected parameter name, got {}",
                at,
                name,
                crate::lang::token_desc(params.get(i).unwrap_or(&Identifier(String::new())))
            );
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
            Some(Identifier(t)) if t == "bytes" => {}
            Some(Keyword(KwTy::Bytes)) => {}
            other => {
                return errf!(
                    "{}rv64im function '{}': parameter '{}' type must be bytes, got {}; \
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
        let is_rv64im = matches!(&tokens[i + 1], Identifier(word) if word == "rv64im");
        if !is_rv64im {
            i += 1;
            continue;
        }
        let mut j = i + 2;
        let Some(Identifier(name)) = tokens.get(j).cloned() else {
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
                if let Some(Identifier(arg)) = tokens.get(start) {
                    arg_name = Some(arg.clone());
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
    let mut out = HashMap::new();
    let mut i = 0usize;
    while i < tokens.len() {
        if !matches!(&tokens[i], Keyword(KwTy::Function)) {
            i += 1;
            continue;
        }
        let (j, decl) = scan_function_decl(tokens, i, true);
        if let Some((name, shape)) = decl {
            out.insert(calc_func_sign(&name), FnShapeEntry { name, shape });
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

/// Parse one `function` declaration starting at `tokens[at] == function`:
/// modifiers, name, parameter list and optional return type. Returns the
/// index just past the signature (before any `{ .. }` body — the caller
/// skips it) and the `(name, shape)` when the signature was understood.
/// `None` with `at + 1` means "not a declaration here" (the full parser
/// reports it); `None` with a later index means an rv64im declaration the
/// caller asked to exclude (`include_rv64im == false`, the T5 only_fn
/// peek/skip path), or a parameter list [`scan_param_list`] does not
/// recognize (mixed/garbled — skipped leniently).
/// `function inline name` or `function inner name` — splice helpers, not
/// function-table entries. Shared by the sequential parse and the pre-scans.
pub(crate) fn is_unit_helper_head(tokens: &[crate::rt::Token], fn_idx: usize) -> bool {
    match tokens.get(fn_idx + 1) {
        Some(Identifier(w)) if w == "inline" => {
            matches!(tokens.get(fn_idx + 2), Some(Identifier(_)))
        }
        Some(Keyword(KwTy::Inner)) => {
            matches!(tokens.get(fn_idx + 2), Some(Identifier(_)))
        }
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
    if matches!(tokens.get(at + 1), Some(Identifier(w)) if w == "rv64im") {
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
        let Some(Identifier(name)) = tokens.get(j) else {
            return (at + 1, None);
        };
        let name = name.clone();
        j += 1;
        let Some(shape) = scan_param_list(tokens, &mut j) else {
            return (j, None);
        };
        return (skip_return_type(tokens, j), Some((name, shape)));
    }
    let mut j = at + 1;
    // WP-C: `function inline name(..)` / `function inner name(..)` — skip
    // the helper modifier. The declaration below reports None: helpers have
    // no function-table identity.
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
    let Some(Identifier(name)) = tokens.get(j) else {
        return (at + 1, None);
    };
    let name = name.clone();
    j += 1;
    let Some(shape) = scan_param_list(tokens, &mut j) else {
        return (j, None);
    };
    if is_inline_decl {
        return (skip_return_type(tokens, j), None);
    }
    (skip_return_type(tokens, j), Some((name, shape)))
}

/// Advance past an optional `-> T` / `-> (T)` return type starting at `j`.
fn skip_return_type(tokens: &[crate::rt::Token], mut j: usize) -> usize {
    if matches!(tokens.get(j), Some(Keyword(KwTy::Arrow))) {
        j += 1;
        if matches!(tokens.get(j), Some(Partition('('))) {
            j = skip_parens(tokens, j);
        } else if j < tokens.len() {
            j += 1; // the type token itself
        }
    }
    j
}

/// Skip a balanced `{ .. }` group starting at `tokens[at] == '{'`; returns
/// the index after the matching `}`, or the end of input when unclosed.
fn skip_balanced_braces(tokens: &[crate::rt::Token], mut at: usize) -> usize {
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
    // (typed, one type token). Anything else is left to the parser.
    let mut typed = 0usize;
    let mut untyped = 0usize;
    for segment in inner.split(|t| matches!(t, Token::Partition(','))) {
        match segment {
            [Token::Identifier(_)] => untyped += 1,
            [Token::Identifier(_), Token::Keyword(KwTy::Colon), ..]
            | [Token::Identifier(_), Token::Partition(':'), ..] => typed += 1,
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
            crate::rt::Token::Partition(',' | ')' | ':') | Keyword(KwTy::Colon) => true,
            // `foo(` but keep `-> (bytes)` spaced (only identifiers hug `(`).
            crate::rt::Token::Partition('(') => out
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_'),
            _ => false,
        };
        if !out.is_empty() && !attach && !out.ends_with('(') {
            out.push(' ');
        }
        out.push_str(&text);
    }
    out
}

/// Skip a balanced `(...)` group starting at `tokens[i] == '('`; returns the
/// index after the closing `)`, or the position where the input ran out.
fn skip_parens(tokens: &[crate::rt::Token], mut i: usize) -> usize {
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
        if matches!(tokens.get(i + 1), Some(Identifier(w)) if w == "rv64im") {
            i = skip_rv64im_decl(tokens, i);
            continue;
        }
        let mut j = i + 1;
        // `function inline name(..)` / `function inner name(..)`.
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
        let Some(Identifier(name)) = tokens.get(j).cloned() else {
            i += 1;
            continue; // not a declaration here; the parser reports it
        };
        j += 1;
        // Parameter list: `(name[: ty], ..)` — lenient per segment; a shape
        // the scan does not recognize skips the declaration.
        let mut params: Vec<(String, Option<crate::value::ValueTy>)> = Vec::new();
        if matches!(tokens.get(j), Some(Partition('('))) {
            let close = match skip_parens(tokens, j).checked_sub(1) {
                Some(c) if c > j => c,
                _ => {
                    i += 1;
                    continue; // unclosed: parser reports
                }
            };
            if let Some(parsed) = scan_typed_param_list(&tokens[j + 1..close]) {
                params = parsed;
            } else {
                i += 1;
                continue;
            }
            j = close + 1;
        }
        // Optional `-> T` / `-> (T)`.
        let mut ret_ty = None;
        if matches!(tokens.get(j), Some(Keyword(KwTy::Arrow))) {
            j += 1;
            let wrapped = matches!(tokens.get(j), Some(Partition('(')));
            if wrapped {
                j += 1;
            }
            if let Some(t) = tokens.get(j) {
                ret_ty = super::parse_func::type_token_to_ty(t);
            }
            if ret_ty.is_none() {
                i += 1;
                continue;
            }
            j += 1;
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
            // parser handles it. Also covers `= payload` forms.
            i = i.max(j) + 1;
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
/// the authority). Untyped params are `(name, None)`.
fn scan_typed_param_list(
    inner: &[crate::rt::Token],
) -> Option<Vec<(String, Option<crate::value::ValueTy>)>> {
    let mut params = Vec::new();
    if inner.is_empty() {
        return Some(params);
    }
    for segment in inner.split(|t| matches!(t, Partition(','))) {
        match segment {
            [Identifier(n)] => params.push((n.clone(), None)),
            [Identifier(n), Keyword(KwTy::Colon), ty] | [Identifier(n), Partition(':'), ty] => {
                params.push((n.clone(), super::parse_func::type_token_to_ty(ty)));
            }
            _ => return None,
        }
    }
    Some(params)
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
        Some(crate::rt::Token::Identifier(w)) => w == "define",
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
        if is_function && matches!(tokens.get(i + 1), Some(Identifier(word)) if word == "rv64im") {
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
        let Some(Identifier(name)) = tokens.get(j) else {
            i += 1;
            continue;
        };
        let name = name.clone();
        j += 1;
        if matches!(tokens.get(j), Some(Partition('('))) {
            j = skip_parens(tokens, j);
        }
        if matches!(tokens.get(j), Some(Keyword(KwTy::Arrow))) {
            j += 1;
            if matches!(tokens.get(j), Some(Partition('('))) {
                j = skip_parens(tokens, j);
            } else if j < tokens.len() {
                j += 1; // the return type token itself
            }
        }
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
    ) && matches!(tokens.get(i + 1), Some(Identifier(_)))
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
                            Identifier(n) if expect_name => {
                                names.push(n.clone());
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
                let mut j = i + 1;
                while matches!(tokens.get(j), Some(Keyword(KwTy::IrCode | KwTy::ByteCode))) {
                    j += 1;
                }
                if matches!(tokens.get(j), Some(Identifier(_))) {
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
                let mut j = i + 1;
                if matches!(tokens.get(j), Some(Identifier(_))) {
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
            Identifier(w) if w == "define" => {
                // `define $name(params) { balanced }` — skip through the body.
                let mut j = i + 1;
                if matches!(tokens.get(j), Some(Identifier(_))) {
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
            Identifier(w) if w == "debug" => {
                // Top-level `debug <section> { .. }` (T6 test section): skip
                // the whole section by brace balance — the T3 header scanner
                // must tolerate it without depending on the T6 parser.
                let mut j = i + 1;
                if matches!(tokens.get(j), Some(Identifier(_)))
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
    match tokens.get(ci + 1) {
        Some(Identifier(declared)) if declared == expect_name => {}
        Some(Identifier(declared)) => {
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
                e.insert(FnShapeEntry { name, shape });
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
        parents,
        parent_tables,
        parents_complete,
        lib_tables,
    }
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
        if !matches!(tokens.get(i + 1), Some(Identifier(_)))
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
        let Some(Identifier(name)) = slice.get(1).cloned() else {
            continue;
        };
        let funcs = scan_func_shapes_with_rv64im(slice);
        let (_, libs) = scan_contract_refs(slice);
        in_file.push((
            *start,
            name.clone(),
            HeaderSigTable {
                contract_name: name,
                funcs,
                lib_refs: libs,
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
        let is_rv64im = matches!(tokens.get(i + 1), Some(Identifier(w)) if w == "rv64im");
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
    if !matches!(tokens.get(at + 1), Some(Identifier(w)) if w == "rv64im") {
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
    if matches!(tokens.get(j), Some(Identifier(_))) {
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
}
