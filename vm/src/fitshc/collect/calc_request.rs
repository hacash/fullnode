//! The rv64im calc-kernel pre-scan (build-tool face): which
//! `function rv64im` declarations need external kernel bytes, with the
//! param-type gate the build tool lowers against. The full parse in
//! [`parse_rv64im_function`] stays the authority for signatures and
//! duplicates. Like the rest of `fitshc`, this module touches no file
//! system and spawns no process, so the library stays usable from
//! wasm/SDK builds.

use crate::Token::*;
use crate::lang::Tokenizer;
use crate::rt::{KwTy, TokenSpan};
use sys::{Rerr, Ret, errf};

/// `{line}:{col}: ` prefix from the span sidecar (empty when unknown) — the
/// shared span-prefix helper of the lenient pre-scans.
/// `{line}:{col}: ` prefix from the span sidecar (empty when unknown).
pub(super) fn span_pre(spans: &[TokenSpan], idx: usize) -> String {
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
