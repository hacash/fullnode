//! Contract / lockscript block structure and the cross-contract check
//! tables: block ranges, the inherit / library reference walk, the struct
//! declaration pre-scan (D-S20) with its duplicate/shadow laws, the T3
//! header-signature scanner (sibling `<Name>.fitsh` texts, reject rules,
//! cycle detection) and the per-block call-site check tables built from all
//! of it. The full parser stays the error authority for everything else.

use super::decl_scan::{
    scan_fn_sig_types, scan_func_shapes_with_rv64im, scan_function_decl,
    scan_header_struct_fingerprints, scan_type_tail_full, skip_balanced_braces, skip_parens,
    skip_return_type,
};
use super::units::scan_typed_param_list;

use crate::Token::*;
use crate::lang::Tokenizer;
use crate::rt::{
    FnParamShape, FnShapeEntry, HeaderCallTable, HeaderSigTable, KwTy, TokenSpan, calc_func_sign,
};
use std::collections::HashMap;
use sys::{Rerr, Ret, errf};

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
fn scan_contract_refs(tokens: &[crate::rt::Token]) -> (Vec<String>, Vec<String>) {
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
                // DEF-h10-1 (hard-b5): an unclosed contract/lockscript body
                // (`contract App {` straight to EOF) walks the stream end
                // without ever consuming a closer, and slicing
                // `[open + 1..end - 1]` inverts (`slice index starts at N
                // but ends at N-1` — a bare panic). The full parser owns
                // that error; the pre-scan only scans a body that actually
                // closed and otherwise just moves past the stream end.
                if matches!(
                    end.checked_sub(1).and_then(|k| tokens.get(k)),
                    Some(Partition('}'))
                ) {
                    let body = &tokens[open + 1..end - 1];
                    let base = open + 1;
                    let mut decls = Vec::new();
                    scan_block_struct_decls(body, base, &mut decls);
                    scan.block_decls.push(decls);
                }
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
pub fn check_struct_dup(decls: &[StructDeclRange]) -> Ret<()> {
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
pub fn check_struct_shadow(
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
        .map_err(|e| format!("{file}:{e}"))?;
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
    headers: &[crate::fitshc::state::ExternalHeader],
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
