//! Spliceable-unit and bodyless-declaration pre-scans (the unit-composition
//! driver interface and the T2 external-body build-tool face):
//! [`scan_unit_functions`] lists the declarations carrying inline FitSH
//! statement bodies, [`collect_bodyless_functions`] lists the declarations
//! whose bodies live in external `.fi` files, and [`render_sig_tokens`] renders
//! scanned declaration tokens back to source-ish text. The full parser stays
//! the authority for signatures and duplicates — anything these lenient
//! scans do not understand is skipped and reported there.

use super::calc_request::span_pre;
use super::decl_scan::{
    is_unit_helper_head, scan_type_tail_full, skip_parens, skip_return_type, skip_rv64im_decl,
    split_top_level_commas,
};

use crate::Token::*;
use crate::lang::Tokenizer;
use crate::rt::{KwTy, OpTy, TokenSpan};
use sys::{Ret, errf};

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
pub(super) fn scan_typed_param_list(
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
