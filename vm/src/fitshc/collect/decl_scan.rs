//! The shared token-cursor grammar of the fitshc pre-scans: recognition and
//! skipping of `function` / `abstract` / rv64im declarations, parameter
//! lists and type tails, plus the function-declaration inventory
//! ([`FuncDecl`], [`collect_func_decls`]) built on top of it.
//!
//! COUPLING (see `vm/src/fitshc/grammar_consistency_tests.rs`): this cursor
//! grammar is a parallel hand-rolled walker that must keep agreeing with the
//! full parser's `parse_type`/signature grammar. The `skip_*` / `peek_*`
//! family and the balanced-bracket walks are intentionally NOT merged into
//! the parser's logic — each pre-scan stays lenient (the full parser stays
//! the error authority) while the tests pin the equivalence. Change these
//! walks only together with those pins.

use super::headers::scan_unit_structs;

use crate::Token::*;
use crate::lang::Tokenizer;
use crate::rt::{FnParamShape, FnShapeEntry, KwTy, OpTy, calc_func_sign};
use std::collections::HashMap;
use sys::Ret;

/// T3: scan every `function` declaration's parameter list (rv64im kernels
/// included), keyed by selector — the cross-contract checker's own-function
/// table, so `self::<kernel>(..)` calls resolve. rv64im parameters are plain
/// `(data: bytes)` / `()` lists, which [`scan_param_list`] already
/// understands. The scan never fails: malformed declarations are skipped
/// here and rejected by the full parser, which stays the error authority.
pub(crate) fn scan_func_shapes_with_rv64im(
    tokens: &[crate::rt::Token],
) -> HashMap<[u8; 4], FnShapeEntry> {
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
pub fn scan_header_struct_fingerprints(tokens: &[crate::rt::Token]) -> HashMap<String, [u8; 32]> {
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
pub fn scan_fn_sig_types(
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
pub fn scan_function_decl(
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
pub fn split_top_level_commas(inner: &[crate::rt::Token]) -> Vec<&[crate::rt::Token]> {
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
pub fn skip_return_type(tokens: &[crate::rt::Token], mut j: usize) -> usize {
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
    if let Some(vt) = crate::fitshc::parse_func::type_token_to_ty(tk) {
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
pub fn scan_type_tail_full(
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
    if let Some(ty) = crate::fitshc::parse_func::type_token_to_ty(t) {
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
pub fn skip_balanced_braces(tokens: &[crate::rt::Token], mut at: usize) -> usize {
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
/// Skip a balanced `(...)` group starting at `tokens[i] == '('`; returns the
/// index after the closing `)`, or the position where the input ran out.
pub fn skip_parens(tokens: &[crate::rt::Token], mut i: usize) -> usize {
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
pub fn peek_plain_func_name(tokens: &[crate::rt::Token], at: usize) -> Option<String> {
    let (j, decl) = scan_function_decl(tokens, at, false);
    let _ = j;
    decl.map(|(name, _)| name)
}
/// T5: index just past a whole plain `function` declaration (signature,
/// then a balanced-brace body when present; bodyless declarations end at
/// the signature).
pub fn skip_plain_func_decl(tokens: &[crate::rt::Token], at: usize) -> usize {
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
pub fn peek_rv64im_func_name(tokens: &[crate::rt::Token], at: usize) -> Option<String> {
    if !matches!(tokens.get(at + 1), Some(Keyword(KwTy::Rv64im))) {
        return None;
    }
    scan_function_decl(tokens, at, true).1.map(|(name, _)| name)
}
/// T5: index just past a whole rv64im declaration: signature, then `=
/// <payload>` (one token), a balanced-brace native body, or nothing (the
/// bodyless form the build tool fills from external bytes).
pub fn skip_rv64im_decl(tokens: &[crate::rt::Token], at: usize) -> usize {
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
pub fn skip_abstract_decl(tokens: &[crate::rt::Token], at: usize) -> usize {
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
