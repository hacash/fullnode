use sys::*;

#[cfg(feature = "syntax")]
use field::Address as FieldAddress;

use super::ir::*;
pub(crate) mod compound;
// `tokenizer.rs` builds `Token` variants unqualified; `formater.rs` uses `*`
// inline and needs no import.
#[cfg(feature = "syntax")]
use super::rt::Token::*;
use super::rt::*;
use super::*;

include! {"print_option.rs"}
include! {"decompilation_helper.rs"}
include! {"ir_payload.rs"}
include! {"ir_literal.rs"}

#[cfg(feature = "syntax")]
pub mod syntax;
/// P2-D03 T1: re-export the tokenizer's span sidecar type for external
/// consumers (the `rt` module itself is `pub(crate)`).
#[cfg(feature = "syntax")]
pub use crate::rt::TokenSpan;
#[cfg(feature = "syntax")]
pub use syntax::{SpliceFn, Syntax};

#[cfg(feature = "syntax")]
include! {"const_literal.rs"}
#[cfg(feature = "syntax")]
include! {"const_expr.rs"}
#[cfg(feature = "syntax")]
include! {"tokenizer.rs"}
include! {"formater.rs"}
#[cfg(all(test, feature = "syntax"))]
include! {"test.rs"}

pub mod asm;
pub use asm::{
    AsmFormat, DecodedInst, assemble_bytecode, assemble_bytecode_as, assemble_ircode,
    assemble_ircode_as, decode_bytecode, disassemble_bytecode_asm, disassemble_bytecode_raw,
    disassemble_ircode_asm, disassemble_ircode_raw, format_bytecode, format_ircode,
};

#[cfg(test)]
mod asm_accept;

#[cfg(feature = "syntax")]
fn try_consume_display_lib_prelude(tokens: &[Token], start: usize) -> Option<usize> {
    let mut idx = start;
    if !matches!(tokens.get(idx), Some(Token::Keyword(KwTy::Lib))) {
        return None;
    }
    idx += 1;
    if !matches!(tokens.get(idx), Some(Token::Identifier(_))) {
        return None;
    }
    idx += 1;
    if !matches!(tokens.get(idx), Some(Token::Keyword(KwTy::Assign))) {
        return None;
    }
    idx += 1;
    if !matches!(tokens.get(idx), Some(Token::Integer(_))) {
        return None;
    }
    idx += 1;
    if matches!(
        tokens.get(idx),
        Some(Token::Keyword(KwTy::Colon)) | Some(Token::Partition(':'))
    ) {
        idx += 1;
        if !matches!(
            tokens.get(idx),
            Some(Token::Address(_)) | Some(Token::Identifier(_))
        ) {
            return None;
        }
        idx += 1;
    }
    Some(idx)
}

#[cfg(feature = "syntax")]
fn try_consume_display_const_prelude(tokens: &[Token], start: usize) -> Option<usize> {
    let mut idx = start;
    if !matches!(tokens.get(idx), Some(Token::Keyword(KwTy::Const))) {
        return None;
    }
    idx += 1;
    if !matches!(tokens.get(idx), Some(Token::Identifier(_))) {
        return None;
    }
    idx += 1;
    if !matches!(tokens.get(idx), Some(Token::Keyword(KwTy::Assign))) {
        return None;
    }
    idx += 1;
    if !matches!(
        tokens.get(idx),
        Some(Token::Integer(_)) | Some(Token::Bytes(_)) | Some(Token::Address(_))
    ) {
        return None;
    }
    Some(idx + 1)
}

#[cfg(feature = "syntax")]
fn skip_display_prelude(tokens: &[Token]) -> usize {
    let mut idx = 0usize;
    loop {
        if let Some(next) = try_consume_display_lib_prelude(tokens, idx) {
            idx = next;
            continue;
        }
        if let Some(next) = try_consume_display_const_prelude(tokens, idx) {
            idx = next;
            continue;
        }
        break;
    }
    idx
}

#[cfg(feature = "syntax")]
fn strip_display_root_block(tokens: &mut Vec<Token>) {
    let body_start = skip_display_prelude(tokens);
    if tokens.len() < body_start + 2 {
        return;
    }
    if !matches!(tokens.get(body_start), Some(Token::Partition('{'))) {
        return;
    }
    if !matches!(tokens.last(), Some(Token::Partition('}'))) {
        return;
    }
    let mut depth: isize = 0;
    let mut close_at: Option<usize> = None;
    for (i, tk) in tokens.iter().enumerate().skip(body_start) {
        match tk {
            Token::Partition('{') => depth += 1,
            Token::Partition('}') => {
                depth -= 1;
                if depth == 0 {
                    close_at = Some(i);
                    break;
                }
                if depth < 0 {
                    break;
                }
            }
            _ => {}
        }
    }
    if close_at != Some(tokens.len() - 1) {
        return;
    }
    let mut stripped = Vec::with_capacity(tokens.len() - 2);
    stripped.extend(tokens[..body_start].iter().cloned());
    stripped.extend(tokens[body_start + 1..tokens.len() - 1].iter().cloned());
    *tokens = stripped;
}

/// Human-readable token description for error messages (P2-D03 T8): never
/// leaks Rust enum variants or Debug output; identifiers/literals are quoted,
/// keywords mirror their source spelling.
#[cfg(feature = "syntax")]
pub fn token_desc(t: &Token) -> String {
    match t {
        Token::Keyword(k) => format!("'{}'", kw_desc(*k)),
        Token::Operator(o) => format!("'{}'", o.symbol()),
        Token::Partition(c) => format!("'{}'", c),
        Token::Identifier(s) => format!("'{}'", s),
        Token::RawIdentifier(s) => format!("'`{}`'", s),
        Token::Integer(n) => format!("'{}'", n),
        Token::IntegerWithSuffix(n, k) => format!("'{}{}'", n, kw_desc(*k)),
        Token::Character(c) => format!("'{}'", *c as char),
        Token::Bytes(b) => format!("'0x{}'", hex::encode(b)),
        Token::Address(a) => format!("'{}'", a.to_readable()),
    }
}

/// `token_desc` for an optional lookahead: a missing token renders as
/// `end of input` instead of `None`.
#[cfg(feature = "syntax")]
pub fn token_desc_opt(t: Option<&Token>) -> String {
    t.map(token_desc)
        .unwrap_or_else(|| "end of input".to_string())
}

/// Source spelling of a token without the quotes [`token_desc`] adds
/// (T2: rendering scanned declaration tokens for build-tool hints).
#[cfg(feature = "syntax")]
pub fn token_text(t: &Token) -> String {
    match t {
        Token::Keyword(k) => kw_desc(*k),
        Token::Operator(o) => o.symbol().to_string(),
        Token::Partition(c) => c.to_string(),
        Token::Identifier(s) => s.clone(),
        // The raw identifier renders back WITH its escape so rendered
        // declarations re-parse to the same token (§7.3.1).
        Token::RawIdentifier(s) => format!("`{}`", s),
        Token::Integer(n) => n.to_string(),
        Token::IntegerWithSuffix(n, k) => format!("{}{}", n, kw_desc(*k)),
        Token::Character(c) => (*c as char).to_string(),
        Token::Bytes(b) => format!("0x{}", hex::encode(b)),
        Token::Address(a) => a.to_readable(),
    }
}

/// The NAME TEXT a selector position (after `.` / `:` / `::`) resolves to
/// (§9.13①): an identifier or raw identifier answers its text; a bare
/// keyword answers its source spelling (the `test.view` / `test.deploy` /
/// `test.log` hook pass-through). Static scans use this so their
/// registration matches the runtime selector bytes exactly.
#[cfg(feature = "syntax")]
pub fn selector_name_text(t: &Token) -> Option<String> {
    match t {
        Token::Keyword(k) => Some(kw_source_spelling(*k)),
        other => other.ident_text().map(|s| s.to_string()),
    }
}

/// The source-safe spelling of an identifier NAME (§7.3.1): a name that
/// spells a reserved keyword is rendered as `` `name` `` so decompiled /
/// formatted output is legal source again (K7); any other name passes
/// through unchanged. Used by the decompiler and `fitshc fmt`.
pub fn escape_ident_name(name: &str) -> String {
    if KwTy::build(name).is_ok() {
        format!("`{}`", name)
    } else {
        name.to_string()
    }
}

/// Source spelling of a keyword. Symbol-shaped keywords are table-driven;
/// word-shaped ones derive from the Debug name (compound words lose the
/// underscore: `CallExt` → `callext`, `Self_` → `self`).
#[cfg(feature = "syntax")]
pub fn kw_source_spelling(k: KwTy) -> String {
    let s = match k {
        KwTy::Arrow => "->",
        KwTy::DColon => "::",
        KwTy::Colon => ":",
        KwTy::Dot => ".",
        KwTy::Assign => "=",
        KwTy::AsgAdd => "+=",
        KwTy::AsgSub => "-=",
        KwTy::AsgMul => "*=",
        KwTy::AsgDiv => "/=",
        KwTy::LineCms => "//",
        KwTy::BlkCmsL => "/*",
        KwTy::BlkCmsR => "*/",
        other => {
            return format!("{:?}", other).to_ascii_lowercase().replace('_', "");
        }
    };
    s.to_string()
}

/// Source spelling of a keyword for error messages. Symbol-shaped keywords
/// are table-driven; word-shaped ones derive from the Debug name (compound
/// words lose the underscore: `CallExt` → `callext`, `Self_` → `self`).
#[cfg(feature = "syntax")]
fn kw_desc(k: KwTy) -> String {
    kw_source_spelling(k)
}

#[cfg(feature = "syntax")]
pub fn lang_to_irnode_with_sourcemap(langscript: &str) -> Ret<(IRNodeArray, SourceMap)> {
    let tkr = Tokenizer::new(langscript.as_bytes());
    let mut tks = tkr.parse()?;
    // A file-level `{ ... }` wrapper (when `trim_root_block` is off) can appear after `lib`/`const`
    // prelude lines; skip those declarations before judging whether the braces are presentation-only.
    strip_display_root_block(&mut tks);
    let syx = Syntax::new(tks);
    syx.parse()
}

#[cfg(feature = "syntax")]
pub fn lang_to_irnode(langscript: &str) -> Ret<IRNodeArray> {
    let (block, _) = lang_to_irnode_with_sourcemap(langscript)?;
    Ok(block)
}

#[cfg(feature = "syntax")]
pub fn lang_to_ircode(langscript: &str) -> Ret<Vec<u8>> {
    let ir = lang_to_irnode(langscript)?;
    drop_irblock_wrap(ir.serialize()?)
}

#[cfg(feature = "syntax")]
pub fn lang_to_ircode_with_sourcemap(langscript: &str) -> Ret<(Vec<u8>, SourceMap)> {
    let (ir, smap) = lang_to_irnode_with_sourcemap(langscript)?;
    Ok((drop_irblock_wrap(ir.serialize()?)?, smap))
}

pub fn irnode_to_lang_with_sourcemap(block: IRNodeArray, smap: &SourceMap) -> Ret<String> {
    let mut opt = PrintOption::new("  ", 0);
    opt.map = Some(smap);
    Ok(Formater::new(&opt).print(&block))
}

pub fn irnode_to_lang(block: IRNodeArray) -> Ret<String> {
    let mut opt = PrintOption::new("  ", 0);
    opt.recover_literals = true;
    opt.simplify_numeric_as_suffix = true;
    Ok(Formater::new(&opt).print(&block))
}

pub use crate::rt::SourceMap;

/// Decompile serialized IR to fitsh text. `map` supplies source names (libs,
/// functions, slots, consts) for maximum readability; `None` degrades to
/// structural names. Codec-safe.
pub fn format_ircode_to_lang(ircode: &[u8], map: Option<&SourceMap>) -> Ret<String> {
    format_ircode_to_lang_indent(ircode, map, "  ")
}

/// T5: [`format_ircode_to_lang`] with an explicit indent unit (`fitshc show
/// --tab` decompiles with tabs; the default remains two spaces).
pub fn format_ircode_to_lang_indent(
    ircode: &[u8],
    map: Option<&SourceMap>,
    indent: &str,
) -> Ret<String> {
    let mut seek = 0;
    let block = parse_ir_block(ircode, &mut seek)?;
    let mut opt = PrintOption::new(indent, 0);
    if let Some(map) = map {
        opt.map = Some(map);
        // Named display mode: resolve lib aliases inline (`AMM.swap` instead of
        // `ext(1).swap`) and emit the `lib Name = idx: address` prelude so the
        // alias→index binding sits auditable right above the code.
        opt.resolve_lib_alias = true;
        opt.emit_lib_prelude = true;
    }
    opt.trim_root_block = true;
    opt.trim_head_alloc = true;
    opt.trim_param_unpack = true;
    opt.hide_default_call_argv = true;
    opt.call_short_syntax = true;
    opt.flatten_call_list = true;
    opt.flatten_array_list = true;
    opt.flatten_syscall_cat = true;
    opt.recover_literals = true;
    opt.simplify_numeric_as_suffix = true;
    Ok(Formater::new(&opt).print(&block))
}

/// Security-oriented FitSH view for transaction review. It preserves the
/// serialized operation structure and numeric literals; callers may provide
/// labels separately, but they are intentionally not allowed to rewrite text.
pub fn format_ircode_to_review(ircode: &[u8]) -> Ret<String> {
    let mut seek = 0;
    let block = parse_ir_block(ircode, &mut seek)?;
    if seek != ircode.len() {
        return errf!("irnode has trailing bytes after parsed block");
    }
    let opt = PrintOption::new("  ", 0);
    Ok(Formater::new(&opt).print(&block))
}

pub fn ircode_to_lang_with_sourcemap(ircode: &[u8], smap: &SourceMap) -> Ret<String> {
    let mut seek = 0;
    let block = parse_ir_block(ircode, &mut seek)?;
    irnode_to_lang_with_sourcemap(block, smap)
}

pub fn ircode_to_lang(ircode: &[u8]) -> Ret<String> {
    let mut seek = 0;
    let block = parse_ir_block(ircode, &mut seek)?;
    irnode_to_lang(block)
}

#[cfg(feature = "syntax")]
pub fn lang_to_bytecode(langscript: &str) -> Ret<Vec<u8>> {
    let ir = lang_to_irnode(langscript)?;
    let codes = ir.codegen()?;
    Ok(codes)
}

/// Structural IR tree view (node types and raw params), codec-safe. Lower
/// fidelity than fitsh text but never ambiguous — useful for debugging and
/// for rendering IR whose fitsh recovery fails.
pub fn ir_tree_text(ircode: &[u8]) -> Ret<String> {
    let mut seek = 0;
    let block = parse_ir_block(ircode, &mut seek).map_err(|e| sys::Error::normal(e.to_string()))?;
    Ok(block.print())
}
