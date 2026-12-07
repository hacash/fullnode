//! Pipeline stage 1 of the test frontend: the section-body parser (the
//! `SectionRt` model; the driver interface and stage seam are documented in
//! the parent module).

use std::collections::BTreeMap;

use vm::fitshc::collect::scan_unit_functions;
use vm::fitshc::macro_expand::expand_macros_with_spans;
use vm::fitshc::state::MacroDef;
use vm::ir::{push_addr, push_bytes, push_num};
use vm::lang::{TokenSpan, Tokenizer};
use vm::{KwTy, Token, Value, ValueTy};

use super::resolve::{collect_main_refs, uses_test_hooks};
use super::{
    ConstRt, DeployRt, FuncRt, LockscriptAccountRt, MAIN_LIB_SLOT, SectionLibSlot, SectionRt,
    StepRt, TEST_LIB_SLOT,
};

// ---------------------------------------------------------------------------
// Section parsing (strict closed set; functions via the WP-C scanner)
// ---------------------------------------------------------------------------

struct Cursor<'a> {
    toks: &'a [Token],
    spans: &'a [TokenSpan],
    i: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<&'a Token> {
        self.toks.get(self.i)
    }
    fn next(&mut self) -> Option<&'a Token> {
        let t = self.toks.get(self.i);
        self.i += 1;
        t
    }
    fn line(&self) -> u32 {
        self.spans
            .get(self.i.min(self.spans.len().saturating_sub(1)))
            .map(|s| s.line)
            .unwrap_or(0)
    }
    fn err(&self, msg: impl std::fmt::Display) -> String {
        format!("line {}: {}", self.line(), msg)
    }
    fn skip_commas(&mut self) {
        while matches!(self.peek(), Some(Token::Partition(','))) {
            self.i += 1;
        }
    }
    fn parse_instance_const(&mut self) -> Result<crate::lockscript::InstanceConst, String> {
        use crate::lockscript::InstanceConst;
        match self.next() {
            Some(Token::Identifier(acct)) => Ok(InstanceConst::Account(acct.clone())),
            Some(Token::Integer(n) | Token::IntegerWithSuffix(n, _)) => Ok(InstanceConst::Int(*n)),
            Some(Token::Keyword(KwTy::True)) => Ok(InstanceConst::Bool(true)),
            Some(Token::Keyword(KwTy::False)) => Ok(InstanceConst::Bool(false)),
            Some(Token::Address(addr)) => Ok(InstanceConst::Address(*addr)),
            other => Err(self.err(format!(
                "const override expects an account name, integer, bool, or address, got {}",
                token_desc(&other.cloned())
            ))),
        }
    }
    fn eat_keyword(&mut self, kw: KwTy) -> Result<(), String> {
        match self.next() {
            Some(Token::Keyword(k)) if *k == kw => Ok(()),
            other => Err(self.err(format!(
                "expected '{}' but got {}",
                keyword_text(&kw),
                token_desc(&other.cloned())
            ))),
        }
    }
    fn eat_partition(&mut self, c: char) -> Result<(), String> {
        match self.next() {
            Some(Token::Partition(p)) if *p == c => Ok(()),
            other => Err(self.err(format!(
                "expected '{c}' but got {}",
                token_desc(&other.cloned())
            ))),
        }
    }
    fn eat_identifier(&mut self, what: &str) -> Result<String, String> {
        match self.next() {
            // §7.3.1: a raw identifier binds its name text like a plain one
            // (``account `release` = ".."`` names the account `release`).
            Some(Token::Identifier(s)) | Some(Token::RawIdentifier(s)) => Ok(s.clone()),
            other => Err(self.err(format!(
                "expected {what} but got {}",
                token_desc(&other.cloned())
            ))),
        }
    }
}

fn keyword_text(k: &KwTy) -> String {
    format!("{k:?}").to_lowercase()
}

fn token_desc(t: &Option<Token>) -> String {
    match t {
        Some(Token::Identifier(s)) => format!("'{s}'"),
        Some(Token::RawIdentifier(s)) => format!("'`{s}`'"),
        Some(Token::Keyword(k)) => format!("keyword '{}'", keyword_text(k)),
        Some(Token::Integer(n)) => format!("integer {n}"),
        Some(Token::Bytes(b)) => format!("bytes ({}B)", b.len()),
        Some(Token::Address(a)) => format!("address {}", a.to_readable()),
        Some(Token::Partition(c)) => format!("'{c}'"),
        other => format!("{:?}", other),
    }
}

/// The deploy map's `gas_max` slot (REFACTOR-LIST §3.3; C6 renamed the key
/// from `gas` — the old spelling is a directed error at the map arm).
/// Golden T7 C6: the u8 ceiling is no longer a compile-time rule — an
/// integer literal of any width, or a `const` name whose value is an
/// integer of any unsigned width, is accepted and rides the deploy
/// transaction. An out-of-range ceiling fails where the protocol encodes
/// the 1-byte gas field (`txbuild::build_deploy_tx` → `Uint1 … exceeds max
/// 255`), a deterministic RUNTIME gas error. The slot's structural law
/// stays: the operand must be an integer (literal or const).
fn parse_gas_max_slot(c: &mut Cursor<'_>, decl: &str, consts: &[ConstRt]) -> Result<u64, String> {
    match c.next() {
        Some(Token::Integer(n)) => Ok(u64::try_from(*n).map_err(|_| {
            c.err(format!(
                "deploy '{decl}' gas_max integer {n} does not fit u64"
            ))
        })?),
        Some(Token::Identifier(id)) => {
            let val = consts
                .iter()
                .find(|cst| cst.name == *id)
                .map(|cst| cst.value.clone());
            match val {
                Some(Value::U8(n)) => Ok(n as u64),
                Some(Value::U16(n)) => Ok(n as u64),
                Some(Value::U32(n)) => Ok(n as u64),
                Some(Value::U64(n)) => Ok(n),
                Some(Value::U128(n)) => u64::try_from(n).map_err(|_| {
                    c.err(format!(
                        "deploy '{decl}' gas_max const '{id}' does not fit u64"
                    ))
                }),
                Some(other) => Err(c.err(format!(
                    "deploy '{decl}' gas_max expects an integer const, got {other:?}"
                ))),
                None => Err(c.err(format!(
                    "deploy '{decl}' gas_max — '{id}' is not a declared const"
                ))),
            }
        }
        other => Err(c.err(format!(
            "deploy '{decl}' gas_max expects an integer, got {}",
            token_desc(&other.cloned())
        ))),
    }
}

/// The deploy map's construct slot (REFACTOR-LIST §3.3): bytes literal,
/// or a `const` name whose value is bytes.
fn parse_construct_slot(
    c: &mut Cursor<'_>,
    decl: &str,
    consts: &[ConstRt],
) -> Result<Vec<u8>, String> {
    match c.next() {
        Some(Token::Bytes(b)) => Ok(b.clone()),
        Some(Token::Identifier(id)) => match consts.iter().find(|cst| cst.name == *id) {
            Some(cst) => match &cst.value {
                Value::Bytes(b) => Ok(b.clone()),
                other => Err(c.err(format!(
                    "deploy '{decl}' construct const '{id}' must be bytes, got {other:?}"
                ))),
            },
            None => Err(c.err(format!(
                "deploy '{decl}' construct expects bytes — '{id}' is not a declared const"
            ))),
        },
        other => Err(c.err(format!(
            "deploy '{decl}' construct expects bytes, got {}",
            token_desc(&other.cloned())
        ))),
    }
}

/// Top-level tokens that would start a sibling declaration — a `function`
/// hitting one before its `{` has no body.
fn starts_sibling_decl(t: &Token) -> bool {
    match t {
        Token::Keyword(KwTy::Deploy | KwTy::Const | KwTy::Function | KwTy::Include | KwTy::Lib) => {
            true
        }
        // §7.3: `account` / `define` are hard keywords (GP-B1 T2 kept: the
        // declaration set shrank — balance / storage / advance left the
        // area; the token after `function` never counts as a sibling).
        Token::Keyword(KwTy::Account | KwTy::Define) => true,
        // §8.6.5: `struct` declarations joined the closed set — a bodyless
        // function must not swallow the struct's `{ .. }` as its body.
        Token::Keyword(KwTy::Struct) => true,
        _ => false,
    }
}

/// Parse one debug section body into the [`SectionRt`] model. `line_off`
/// shifts the tokenizer's body-local line numbers to file-global ones.
pub(super) fn parse_section_body(
    section: &vm::fitshc::DebugSection,
    file_label: &str,
    // IMP-3 (PLAN §value): the EFFECTIVE const override chain (already folded
    // low → high by [`super::merge_const_overrides`] — fitsh.toml [const] <
    // state.json `const`/contract-addr anchors < CLI --const). Feeds the
    // value-less segment consts and replaces written initial values, the
    // same law the contract-block const rides.
    const_overrides: &[(String, vm::fitshc::ConstOverride)],
) -> Result<SectionRt, String> {
    let sec_name = section.name.as_str();
    let preexpanded = !section.body_tokens.is_empty();
    let (toks, spans) = if preexpanded {
        (section.body_tokens.clone(), section.body_spans.clone())
    } else {
        let line_off = section.body_start_line.saturating_sub(1);
        let (toks, spans) = Tokenizer::new(section.body_text.as_bytes())
            .parse_with_spans()
            .map_err(|e| format!("section '{sec_name}': {e}"))?;
        let spans = spans
            .into_iter()
            .map(|mut s| {
                if s.line != 0 {
                    s.line += line_off;
                }
                s
            })
            .collect();
        (toks, spans)
    };
    let body = section.body_text.as_str();
    let line_off = if preexpanded {
        0
    } else {
        section.body_start_line.saturating_sub(1)
    };
    let mut c = Cursor {
        toks: &toks,
        spans: &spans,
        i: 0,
    };
    let mut out = SectionRt {
        name: sec_name.to_string(),
        file_label: file_label.to_string(),
        structs: Vec::new(),
        accounts: Vec::new(),
        libs: Vec::new(),
        lockscripts: Vec::new(),
        steps: Vec::new(),
        consts: Vec::new(),
        functions: Vec::new(),
        macros: Vec::new(),
        macro_lines: Vec::new(),
        decl_order: Vec::new(),
        body_text: body.to_string(),
        body_line_off: line_off,
        files: section.files.clone(),
        file_lines: section.file_lines.clone(),
    };
    // Includes never reach this parser: `include "path"` in the declaration
    // area is spliced by the single loader (`crate::include::load_source`)
    // BEFORE the vm compile runs (plan §preprocess) — the section's tokens and
    // `body_text` arrive already merged, with each fragment carrying its own
    // file id + original line numbers (assert-site lookup goes through
    // `files` / `file_lines`). A `Token::Keyword(Include)` here is the
    // un-spliced keyword-misuse shape and answers the closed-set error below
    // like any other unexpected statement.
    loop {
        c.skip_commas();
        match c.peek() {
            None => break,
            // §8.6.5: `struct Name { field: type, .. }` — the debug segment
            // declares struct schemas the segment's functions use (the same
            // grammar the contract block carries; D-S8: at least one field,
            // each field `name: type`). The declaration is validated and
            // recorded here; feeding the schema table into the unit
            // projection's compile state is M2-core wiring (the TODO on
            // [`SectionStructRt`] names the injection point).
            Some(Token::Keyword(KwTy::Struct)) => {
                c.next();
                let line = c.line();
                let name = c.eat_identifier("struct name")?;
                c.eat_partition('{')?;
                let mut fields: Vec<(String, super::SectionFieldTy)> = Vec::new();
                loop {
                    c.skip_commas();
                    if matches!(c.peek(), Some(Token::Partition('}'))) {
                        c.next();
                        break;
                    }
                    if c.peek().is_none() {
                        return Err(c.err(format!("struct '{name}' is not closed (missing '}}')")));
                    }
                    let fname = c.eat_identifier("struct field name")?;
                    c.eat_keyword(KwTy::Colon)?;
                    let ty = parse_struct_field_ty(&mut c, &name, &fname)?;
                    if fields.iter().any(|(n, _)| n == &fname) {
                        return Err(c.err(format!("struct '{name}': duplicate field '{fname}'")));
                    }
                    fields.push((fname, ty));
                }
                if fields.is_empty() {
                    return Err(c.err(format!(
                        "struct '{name}' has no fields (a struct declares at least \
                         one field — plan §8.3 D-S8)"
                    )));
                }
                out.structs
                    .push(super::SectionStructRt { name, fields, line });
            }
            Some(Token::Keyword(KwTy::Account)) => {
                c.next();
                let line = c.line();
                let name = c.eat_identifier("account name")?;
                // REFACTOR-LIST §5.1: `account` is the only production with
                // an OPTIONAL right-hand side. bare `account X` imports the
                // world-layer identity (state.json `names`) — its abilities
                // follow the world entry's facts (no passphrase → cannot
                // sign; a contract-version address is callable). The RHS
                // form is the local declaration/override. bare imports sit
                // in the prelude area and join the default-`by` pool in
                // source order (§3.5).
                let pass = if matches!(c.peek(), Some(Token::Keyword(KwTy::Assign))) {
                    c.next();
                    match c.next() {
                        Some(Token::Bytes(b)) => Some(b.clone()),
                        Some(Token::Identifier(script)) => {
                            c.eat_partition('{')?;
                            let mut consts = Vec::new();
                            loop {
                                c.skip_commas();
                                if matches!(c.peek(), Some(Token::Partition('}'))) {
                                    c.next();
                                    break;
                                }
                                let cname = c.eat_identifier("lockscript const name")?;
                                c.eat_keyword(KwTy::Colon)?;
                                if consts.iter().any(|(n, _)| n == &cname) {
                                    return Err(c.err(format!("const '{cname}' is overridden twice")));
                                }
                                consts.push((cname, c.parse_instance_const()?));
                            }
                            out.lockscripts.push(LockscriptAccountRt {
                                name: name.clone(),
                                script: script.clone(),
                                consts,
                                line,
                            });
                            out.decl_order.push(name);
                            continue;
                        }
                        other => {
                            return Err(c.err(format!(
                                "account '{name}' expects a passphrase string or lockscript '{{ .. }}', got {}",
                                token_desc(&other.cloned())
                            )))
                        }
                    }
                } else {
                    None // bare import — no local declaration
                };
                out.accounts.push((name, pass, line));
                // Only RHS declarations add a render-table name (§4.5 merge
                // order): a bare import's name already rides the world
                // layer's JSON-order slot.
                if out.accounts.last().unwrap().1.is_some() {
                    out.decl_order.push(out.accounts.last().unwrap().0.clone());
                }
            }
            // §0.3 decision 2: test-domain `define NAME($p, ..) { body }` macro
            // declarations — the contract domain's grammar and expansion
            // engine, one namespace with every other section name.
            Some(Token::Keyword(KwTy::Define)) => {
                c.next();
                let line = c.line();
                let name = c.eat_identifier("macro name")?;
                c.eat_partition('(')?;
                let mut params: Vec<String> = Vec::new();
                c.skip_commas();
                if !matches!(c.peek(), Some(Token::Partition(')'))) {
                    loop {
                        c.skip_commas();
                        let param = match c.next() {
                            Some(Token::Identifier(p)) => p.clone(),
                            other => {
                                return Err(c.err(format!(
                                    "macro '{name}' expects $-prefixed parameters, got {}",
                                    token_desc(&other.cloned())
                                )));
                            }
                        };
                        if !param.starts_with('$') || param.len() < 2 {
                            return Err(
                                c.err(format!("macro parameter '{param}' must start with '$'"))
                            );
                        }
                        if params.contains(&param) {
                            return Err(c.err(format!("duplicate macro parameter '{param}'")));
                        }
                        params.push(param);
                        if matches!(c.peek(), Some(Token::Partition(','))) {
                            c.next();
                        } else {
                            break;
                        }
                    }
                }
                c.eat_partition(')')?;
                c.eat_partition('{')?;
                let body_open = c.i;
                let mut depth = 1usize;
                loop {
                    match c.next() {
                        Some(Token::Partition('{')) => depth += 1,
                        Some(Token::Partition('}')) => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        None => {
                            return Err(
                                c.err(format!("macro '{name}' is not closed (missing '}}')"))
                            );
                        }
                        _ => {}
                    }
                }
                // CHANGES C7: the carrier-grammar rewrite is retired — the
                // macro body keeps its RAW tokens here. Asserts rewrite
                // AFTER expansion, uniformly on every expanded function body
                // (the compile entries rewrite what the segment expansion
                // pass below hands them), so a macro-body assert reports the
                // INVOCATION site's line (substituted tokens inherit the
                // invocation span — the assert behaves as if written at the
                // call site).
                let body = toks[body_open..c.i - 1].to_vec();
                out.macros.push(MacroDef { name, params, body });
                out.macro_lines.push(line);
            }
            // plan §domain-table: `lib <name> = <slot>` — a debug segment's slot
            // declaration row. The segment top declares the reserved pair
            // (`lib main = 255`, `lib test = 254`) whenever the section uses
            // `main.` / `test.`; other names may take user slots 0..=199 or
            // injected slots 200..=253 (rows are table entries only — call
            // indexes are fixed at unit projection, not here).
            Some(Token::Keyword(KwTy::Lib)) => {
                c.next();
                let line = c.line();
                let name = c.eat_identifier("lib name")?;
                c.eat_keyword(KwTy::Assign)?;
                let slot = match c.next() {
                    Some(Token::Integer(n)) => u8::try_from(*n).map_err(|_| {
                        c.err(format!(
                            "lib '{name}' slot {n} does not fit u8 (slots are 0..=255)"
                        ))
                    })?,
                    other => {
                        return Err(c.err(format!(
                            "lib '{name}' expects an integer slot number, got {}",
                            token_desc(&other.cloned())
                        )));
                    }
                };
                // The reserved pair: fixed values, exact. No other name may
                // take the two injected slots the harness owns.
                if name == "main" && slot != MAIN_LIB_SLOT {
                    return Err(c.err(format!(
                        "lib main must declare slot {MAIN_LIB_SLOT} (got {slot})"
                    )));
                }
                if name == "test" && slot != TEST_LIB_SLOT {
                    return Err(c.err(format!(
                        "lib test must declare slot {TEST_LIB_SLOT} (got {slot})"
                    )));
                }
                if name != "main" && name != "test" && slot >= super::INJECTED_SLOT_MIN {
                    return Err(c.err(format!(
                        "lib '{name}' cannot take reserved injected slot {slot} (only \
                         'main' = {} and 'test' = {} bind the injected band)",
                        super::MAIN_LIB_SLOT,
                        super::TEST_LIB_SLOT
                    )));
                }
                if out.libs.iter().any(|l| l.name == name) {
                    return Err(c.err(format!(
                        "duplicate lib '{name}': each lib name declares once per segment"
                    )));
                }
                // plan §7.1: the duplicate-slot law mirrors the function-body
                // `bind_lib` — one slot binds at most once per segment, so a
                // re-declaration cannot silently shadow an earlier row.
                if out.libs.iter().any(|l| l.slot == slot) {
                    return Err(c.err(format!(
                        "duplicate lib slot {slot}: each slot binds once per segment"
                    )));
                }
                out.libs.push(SectionLibSlot { name, slot, line });
            }
            Some(Token::Keyword(KwTy::Deploy)) => {
                c.next();
                let line = c.line();
                let name = c.eat_identifier("deploy name")?;
                // Golden T7 C1 stands: the old step-DSL modifiers (`deploy X
                // by alice gas N construct 0x..`) get no directed hint — a
                // miss here is the plain shape error every production
                // answers with. GP-B1 T3: the RHS is the map body — the old
                // positional tuple `(...)` misses at the same `{` shape
                // error.
                c.eat_keyword(KwTy::Assign)?;
                c.eat_partition('{')?;
                let mut dep = DeployRt {
                    name: name.clone(),
                    lib_path: None,
                    by: None,
                    gas: None,
                    construct: None,
                    bindings: Vec::new(),
                    line,
                };
                // T3 map form — `deploy X = { src: …, by: …, gas_max: …,
                // construct: … }`. C6: the src value takes three spellings,
                // resolved by `resolve_deploy_path_rt` — a stem (`"c"` tries
                // `c.fitsh`, then `c.code`), an exact `.fitsh` source, or an
                // exact `.code` artifact; any other extension is a directed
                // resolution error, and the old "exact existing path wins,
                // any extension" law is retired there (the `--deploy
                // Name=path` CLI rides the same law). Same grammar as the
                // lockscript instance map (`account X = Script { KEY: value
                // … }`): keys in any order, optional commas, each key at
                // most once; `{ }` is the all-defaults deploy.
                // REFACTOR-LIST §3.3: the gas_max and construct slots accept
                // a `const` name reference (the const's value undergoes the
                // same checks as a literal; the by slot is a symbol lookup
                // already).
                loop {
                    c.skip_commas();
                    if matches!(c.peek(), Some(Token::Partition('}'))) {
                        c.next();
                        break;
                    }
                    let key = match c.next() {
                        Some(Token::Identifier(k)) => k.clone(),
                        other => {
                            return Err(c.err(format!(
                                "deploy '{name}' expects a map key (src / by / gas_max / \
                                 construct), a NAME: value binding, or '}}', got {}",
                                token_desc(&other.cloned())
                            )));
                        }
                    };
                    c.eat_keyword(KwTy::Colon)?;
                    match key.as_str() {
                        "src" => {
                            if dep.lib_path.is_some() {
                                return Err(
                                    c.err(format!("deploy '{name}': duplicate map key 'src'"))
                                );
                            }
                            let stem = match c.next() {
                                Some(Token::Bytes(b)) => {
                                    String::from_utf8(b.clone()).map_err(|_| {
                                        c.err(format!("deploy '{name}' source name must be UTF-8"))
                                    })?
                                }
                                other => {
                                    return Err(c.err(format!(
                                        "deploy '{name}' src expects a source-name \
                                         string, got {}",
                                        token_desc(&other.cloned())
                                    )));
                                }
                            };
                            dep.lib_path = Some(stem);
                        }
                        "by" => {
                            if dep.by.is_some() {
                                return Err(
                                    c.err(format!("deploy '{name}': duplicate map key 'by'"))
                                );
                            }
                            dep.by = Some(c.eat_identifier("deploy 'by' account")?);
                        }
                        // C6: the key is `gas_max`; the bare `gas` spelling
                        // is retired with a directed error naming the new
                        // key.
                        "gas" => {
                            return Err(c.err(format!(
                                "deploy '{name}': map key 'gas' is retired — \
                                 write 'gas_max'"
                            )));
                        }
                        "gas_max" => {
                            if dep.gas.is_some() {
                                return Err(
                                    c.err(format!("deploy '{name}': duplicate map key 'gas_max'"))
                                );
                            }
                            dep.gas = Some(parse_gas_max_slot(&mut c, &name, &out.consts)?);
                        }
                        "construct" => {
                            if dep.construct.is_some() {
                                return Err(c.err(format!(
                                    "deploy '{name}': duplicate map key 'construct'"
                                )));
                            }
                            dep.construct = Some(parse_construct_slot(&mut c, &name, &out.consts)?);
                        }
                        // C9 wire-B (plan tasks 8/9): any other key is a brace
                        // BINDING for the deployed unit — the same grammar the
                        // lockscript instance map uses (`KEY: value`, value =
                        // account name / integer / bool / address). Built-in
                        // keys won by match order above (a binding cannot
                        // shadow `src` / `by` / `gas_max` / `construct`);
                        // binding names keep their spelling (no case rules:
                        // `Src` is a binding, `src` is the built-in). Slot
                        // matching happens at plan time — a name that hits no
                        // slot of the unit is a directed error there.
                        other => {
                            if dep.bindings.iter().any(|(n, _)| n == &other) {
                                return Err(c.err(format!(
                                    "deploy '{name}': binding '{other}' is overridden twice"
                                )));
                            }
                            dep.bindings
                                .push((other.to_string(), c.parse_instance_const()?));
                        }
                    }
                }
                out.decl_order.push(dep.name.clone());
                out.steps.push(StepRt::Deploy(dep));
            }
            Some(Token::Keyword(KwTy::Const)) => {
                c.next();
                let line = c.line();
                let name = c.eat_identifier("const name")?;
                // PLAN §value (B2): the optional declared type — `const NAME: u64
                // = ..` / `const FLAG: bool = true`, syntax parity with the
                // contract-block const. The resolved value (literal or
                // chain-fed, IMP-3) must fit the declared family (checked
                // after it resolves below).
                let explicit_ty = if matches!(c.peek(), Some(Token::Keyword(KwTy::Colon))) {
                    c.next();
                    let ty_token = c.next().cloned();
                    let Some(ty) = ty_token.as_ref().and_then(section_const_ty) else {
                        return Err(c.err(format!(
                            "const '{name}' type invalid (expected \
                             u8/u16/u32/u64/u128/bytes/address/bool)"
                        )));
                    };
                    Some(ty)
                } else {
                    None
                };
                // PLAN §value (IMP-3): the initial value is OPTIONAL — `const
                // NAME: ty` takes its value from the SAME folded override
                // chain as the contract const (source init < fitsh.toml
                // [const] < state.json `const`/contract-addr anchors < CLI
                // --const). A written initial value stays the
                // lowest-priority default: a same-name chain entry replaces
                // it.
                let mut crt = if !matches!(c.peek(), Some(Token::Keyword(KwTy::Assign))) {
                    // No written value: the folded chain must carry the
                    // name — otherwise the contract const's directed
                    // all-sources-empty error names this const.
                    let Some((_, over)) = const_overrides.iter().find(|(n, _)| n == &name) else {
                        return Err(c.err(format!(
                            "const '{name}' has no initial value and no override provides one \
                             (set [const] {name} = … in fitsh.toml, pass --const {name}=…, \
                             or add a state.json const/addr entry)"
                        )));
                    };
                    const_override_rt(&name, over, &c, line)?
                } else {
                    c.eat_keyword(KwTy::Assign)?;
                    // C8 (plan §C8 task 4): the SAME definition-style constant
                    // expression the contract const runs
                    // (vm/src/lang/const_expr.rs) — integer arithmetic /
                    // shift / bitwise ops over the shared C3 folder, type
                    // suffixes, earlier const names, and the `++` bytes chain
                    // (REFACTOR-LIST §3.3: the derived bytes then serve a
                    // deploy map's construct slot, the const-hoisting form).
                    // The expression is self-delimiting: precedence climbing
                    // stops at any sibling token, so the next declaration
                    // terminates it.
                    let start = c.i;
                    let toks: &[Token] = c.toks;
                    let spans: &[TokenSpan] = c.spans;
                    let spans_len = spans.len().saturating_sub(1);
                    let line_at = move |off: usize| -> u32 {
                        spans
                            .get((start + off).min(spans_len))
                            .map(|s| s.line)
                            .unwrap_or(0)
                    };
                    // Earlier section consts are the reference set (their
                    // compile-time values substitute in — definition-site
                    // references never become slots).
                    let consts_lookup: Vec<(String, Box<dyn vm::ir::IRNode>)> = out
                        .consts
                        .iter()
                        .map(|cst| (cst.name.clone(), dyn_clone::clone_box(cst.node.as_ref())))
                        .collect();
                    let (expr, consumed) =
                        vm::lang::parse_const_expr(&toks[start..], &consts_lookup, |off, msg| {
                            format!("line {}: {}", line_at(off), msg)
                        })?;
                    c.i = start + consumed;
                    let mut lit = ConstRt {
                        name: name.clone(),
                        node: expr.node,
                        value: expr.value,
                        line,
                    };
                    // Validate the written default under its declared type before an
                    // override can replace it (same law as contract consts in parse_top.rs).
                    if let Some(ty) = explicit_ty {
                        validate_section_const_ty(&name, &mut lit, ty, &c)?;
                    }
                    // PLAN §value: levels 2–4 replace the written level-1 default.
                    match const_overrides.iter().find(|(n, _)| n == &name) {
                        Some((_, over)) => {
                            let over_rt = const_override_rt(&name, over, &c, line)?;
                            if explicit_ty.is_none()
                                && !vm::lang::is_const_same_cluster(
                                    over_rt.value.ty(),
                                    lit.value.ty(),
                                )
                            {
                                return Err(c.err(format!(
                                    "const '{name}': value (type '{}') does not fit the declared \
                                     type {} (outside same-cluster domain)",
                                    over_rt.value.ty().name(),
                                    lit.value.ty().name()
                                )));
                            }
                            over_rt
                        }
                        None => lit,
                    }
                };
                if let Some(ty) = explicit_ty {
                    validate_section_const_ty(&name, &mut crt, ty, &c)?;
                }
                out.consts.push(crt);
                out.decl_order.push(name);
            }
            Some(Token::Keyword(KwTy::Function)) => {
                let line = c.line();
                let start = c.i;
                // Locate the body `{ .. }` (params / `-> T` keep paren
                // depth > 0); a sibling declaration first = no body.
                let mut j = start + 1;
                let mut depth = 0usize;
                let body_open = loop {
                    match c.toks.get(j) {
                        None => {
                            return Err(c.err(format!(
                                "function declaration at line {line} is not closed"
                            )));
                        }
                        Some(Token::Partition('(')) => {
                            depth += 1;
                            j += 1;
                        }
                        Some(Token::Partition(')')) => {
                            depth = depth.saturating_sub(1);
                            j += 1;
                        }
                        // BTP T6: the sibling set grew to storage/advance —
                        // a function may legitimately be NAMED one of those
                        // words (`function advance() { .. }`), so the token
                        // right after `function` (the name) never counts as
                        // a sibling.
                        Some(t) if depth == 0 && j > start + 1 && starts_sibling_decl(t) => {
                            return Err(c.err(format!(
                                "function declaration at line {line} has no {{ .. }} body \
                                 (external / bytecode / rv64im / bodyless forms are not \
                                 part of the test-file grammar)"
                            )));
                        }
                        Some(Token::Partition('{')) if depth == 0 => break j,
                        _ => j += 1,
                    }
                };
                let mut k = body_open + 1;
                let mut bd = 1usize;
                while bd > 0 {
                    match c.toks.get(k) {
                        Some(Token::Partition('{')) => bd += 1,
                        Some(Token::Partition('}')) => bd -= 1,
                        None => {
                            return Err(c.err(format!(
                                "function declaration at line {line} is not closed"
                            )));
                        }
                        _ => {}
                    }
                    k += 1;
                }
                let body_close = k - 1; // index of the closing '}'
                // Extract the declaration through the WP-C scanner — the
                // single signature authority shared with the splice engine.
                let fns = scan_unit_functions(
                    &c.toks[start..=body_close],
                    &c.spans[start..=body_close],
                    Some(file_label),
                )
                .map_err(|e| format!("{file_label}: section '{sec_name}': {e}"))?;
                let f = match fns.as_slice() {
                    [one] => one,
                    _ => {
                        return Err(c.err(format!(
                            "function declaration at line {line} is not a plain \
                             `function [inline] name(params) [-> T] {{ .. }}` declaration"
                        )));
                    }
                };
                let mut params: Vec<(String, ValueTy)> = Vec::with_capacity(f.params.len());
                for (pname, pty) in &f.params {
                    let Some(ty) = pty else {
                        return Err(c.err(format!(
                            "parameter '{pname}' of function '{}' must declare a type \
                             (test-file functions are main-calls / roots / inline helpers — \
                             all typed)",
                            f.name
                        )));
                    };
                    params.push((pname.clone(), *ty));
                }
                out.functions.push(FuncRt {
                    name: f.name.clone(),
                    inline: f.is_inline,
                    params,
                    ret_ty: f.ret_ty,
                    param_structs: f.param_structs.clone(),
                    ret_struct: f.ret_struct.clone(),
                    param_containers: f.param_containers.clone(),
                    ret_container: f.ret_container.clone(),
                    body_tokens: f.tokens.clone(),
                    body_spans: f.spans.clone(),
                    line,
                });
                c.i = body_close + 1;
            }
            other => {
                let other = other.cloned();
                // BTP T6: the retired step-DSL's `expect_revert` gets a
                // directed error pointing at the new shape.
                if let Some(Token::Identifier(w)) = &other
                    && w == "expect_revert"
                {
                    return Err(c.err(
                        "expect_revert is no longer supported — submit in a test \
                             root and assert the receipt (r[\"ok\"] == false, \
                             r[\"error\"] = the error text)",
                    ));
                }
                // T9 D7: the F8.3 Levenshtein "did you mean" suffix is
                // retired — the closed set listing below stays as the only
                // guidance (GP-B1 T2: it names the six binding keywords; a
                // retired `balance` / `storage` / `advance` line lands here
                // as the same unexpected-statement error).
                return Err(c.err(format!(
                    "unexpected {} in test section (the declaration area is the closed \
                     set account / define / include / deploy / const / lib / struct / \
                     function; world writes are the test.* hooks inside the roots)",
                    token_desc(&other)
                )));
            }
        }
    }

    // One namespace across every top-level name (§3.2.3) — every repeat is
    // a redeclaration (REFACTOR-LIST §5.4: the one-name-per-section law
    // covers bare imports, RHS declarations and include-merged names
    // alike).
    //
    // plan §domain-table: `test` and `main` are the segment's reserved slot-binding
    // names — accounts, deploys, consts, macros, functions and `lib` rows
    // alike may not take them (anything that would collide with the slot
    // lines). Contract blocks are exempt (the reservation is a debug-segment
    // law; `parse_top.rs` knows no such rule).
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    let mut claim = |kind: &str, name: &str, line: u32| -> Result<(), String> {
        // The lib rows ARE the slot declarations — `lib main`/`lib test`
        // pass through here (their exact slots were validated at parse);
        // every OTHER kind collides with them.
        if kind != "lib" && (name == "test" || name == "main") {
            return Err(format!(
                "line {line}: '{name}' is a reserved harness slot name ({kind} collides with \
                 the segment's 'lib main = {MAIN_LIB_SLOT}' / 'lib test = {TEST_LIB_SLOT}' \
                 declarations)"
            ));
        }
        match seen.entry(name.to_string()) {
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(kind.to_string());
                Ok(())
            }
            std::collections::btree_map::Entry::Occupied(o) => {
                let prev = o.get();
                Err(format!(
                    "line {line}: duplicate name '{name}' ({kind} redeclares a {prev})"
                ))
            }
        }
    };
    for s in &out.structs {
        claim("struct", &s.name, s.line)?;
    }
    for (n, _, line) in &out.accounts {
        claim("account", n, *line)?;
    }
    for ls in &out.lockscripts {
        claim("account", &ls.name, ls.line)?;
    }
    for d in out.steps.iter() {
        let StepRt::Deploy(d) = d;
        claim("deploy", &d.name, d.line)?;
    }
    for cst in &out.consts {
        claim("const", &cst.name, cst.line)?;
    }
    for l in &out.libs {
        claim("lib", &l.name, l.line)?;
    }
    for (m, line) in out.macros.iter().zip(&out.macro_lines) {
        claim("macro", &m.name, *line)?;
    }
    for f in &out.functions {
        claim("function", &f.name, f.line)?;
    }

    // CHANGES C7 (the segment expansion pass): every function body expands
    // its `macro` invocations ONCE, here — BEFORE compose.rs's role scan
    // and every compile path run (macro-hidden `main.` / `test.` call
    // points join the static scans; the test-domain compiles carry no
    // macro table anymore — `compile_body_with_macros` keeps expansion for
    // the contract domain). The reserved-name set is the WHOLE SECTION:
    // every identifier the section carries (any body, macro body or
    // declaration) blocks a hygiene rename, not just the expanding body's
    // own names. Expansion runs even with an empty table so a stray
    // `macro f(..)` invocation is the same directed error, one stage
    // earlier.
    //
    // The assert rewrite stays with the compile entries (it runs on the
    // EXPANDED bodies these now carry — `compile_call_body_unit_structs`
    // / `compile_maincall_template` / `FuncRt::to_splice_fn` all rewrite):
    // a macro-body assert inherits the invocation site's span through the
    // expansion, so its `require <line>` reports the call site, and the
    // driver's assert-line site collection keeps scanning the raw `assert`
    // tokens (resolve.rs `collect_assert_lines`).
    let mut reserved: Vec<String> = Vec::new();
    for token in toks.iter() {
        if let Some(name) = token.ident_text()
            && !reserved.iter().any(|r| r == name)
        {
            reserved.push(name.to_string());
        }
    }
    for m in &out.macros {
        if !reserved.iter().any(|r| r == &m.name) {
            reserved.push(m.name.clone());
        }
    }
    for f in out.functions.iter_mut() {
        let expand_err = |e: String| {
            format!(
                "{file_label}:{}: function '{}': macro expansion: {e}",
                f.line, f.name
            )
        };
        let (tokens, spans) = expand_macros_with_spans(
            std::mem::take(&mut f.body_tokens),
            &f.body_spans,
            &out.macros,
            &reserved,
        )
        .map_err(|e| expand_err(e.to_string()))?;
        f.body_tokens = tokens;
        f.body_spans = spans;
    }

    // CHANGES C7: the positional receipt subscript (`r[0]`, `r[1]`, …) is
    // retired — receipts are maps now (keys ok / error / code /
    // gas_compute / gas_resource / gas_storage; deploy receipts add
    // `address`). A subscript on a receipt-carrying name is a directed
    // compile error naming the map keys; `r["ok"]` is the successor
    // spelling. A name is receipt-carrying when the same body binds it
    // from `main.<name>(..)`, `test.submit(..)`, `test.deploy(..)` or
    // `test.update(..)` (values these return ARE receipts; a helper
    // parameter receiving a receipt stays outside this scan and answers
    // with the runtime keyed-read error instead).
    for f in &out.functions {
        if let Some((name, line)) = first_receipt_subscript(&f.body_tokens, &f.body_spans) {
            return Err(format!(
                "{file_label}:{}: function '{}': receipt subscripts are retired — receipts \
                 are maps now; read r[\"ok\"] / r[\"error\"] / r[\"code\"] / \
                 r[\"gas_compute\"] / r[\"gas_resource\"] / r[\"gas_storage\"] (deploy \
                 receipts add r[\"address\"]) instead of '{name}[<n>]'",
                line, f.name
            ));
        }
    }

    // plan §domain-table: a segment that uses `main.` / `test.` MUST declare the
    // pair at its top (`lib main = 255`, `lib test = 254`). The scan covers
    // every function of the segment (roots, main-calls, inline helpers —
    // the unit scope rides the same set); the missing declaration is a
    // compile error here, before any unit compiles.
    let declares_main = out.libs.iter().any(|l| l.is_main());
    let declares_test = out.libs.iter().any(|l| l.is_test());
    for f in &out.functions {
        if !declares_main && !collect_main_refs(&f.body_tokens).is_empty() {
            return Err(format!(
                "{file_label}: line {}: function '{}' calls main.<name>(..) but the segment \
                 never declares 'lib main = {MAIN_LIB_SLOT}' (every debug segment using \
                 main/test declares the pair at its top)",
                f.line, f.name
            ));
        }
        if !declares_test && uses_test_hooks(&f.body_tokens) {
            return Err(format!(
                "{file_label}: line {}: function '{}' calls test.<hook>(..) but the segment \
                 never declares 'lib test = {TEST_LIB_SLOT}' (every debug segment using \
                 main/test declares the pair at its top)",
                f.line, f.name
            ));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Value helpers (const parsing — natural widths, `push_num` law)
// ---------------------------------------------------------------------------

/// The first `<receipt-name>[<integer>]` subscript site in a function body
/// (CHANGES C7): returns `(name, line)`. A name is receipt-carrying when the
/// same body binds it from a receipt-producing call — `main.<name>(…)`,
/// `test.submit(..)`, `test.deploy(..)`, `test.update(..)`. Purely
/// token-level: the frontend compiles bodies before any result type is
/// known, so this scan is the directed-retirement net (receipts are maps
/// since C7), not a type check.
fn first_receipt_subscript(tokens: &[Token], spans: &[TokenSpan]) -> Option<(String, u32)> {
    const RECEIPT_HOOKS: [&str; 3] = ["deploy", "update", "submit"];
    // The hook name after `test.` — `deploy` is a hard keyword (§7.3), the
    // other two spell as identifiers; selector positions accept both.
    let hook_name = |t: Option<&Token>| -> Option<String> {
        match t? {
            Token::Identifier(s) | Token::RawIdentifier(s) => Some(s.clone()),
            Token::Keyword(KwTy::Deploy) => Some("deploy".to_string()),
            _ => None,
        }
    };
    let mut receipts: Vec<String> = Vec::new();
    for i in 0..tokens.len() {
        let mut j = i;
        if matches!(
            tokens[j],
            Token::Keyword(KwTy::Var | KwTy::Let | KwTy::Const | KwTy::Bind)
        ) {
            j += 1;
        }
        let Some(name) = tokens.get(j).and_then(|t| t.ident_text()) else {
            continue;
        };
        if !matches!(tokens.get(j + 1), Some(Token::Keyword(KwTy::Assign))) {
            continue;
        }
        let rhs_ok = match (tokens.get(j + 2), tokens.get(j + 3)) {
            (Some(Token::Identifier(h)), Some(Token::Keyword(KwTy::Dot))) if h == "main" => true,
            (Some(Token::Identifier(h)), Some(Token::Keyword(KwTy::Dot))) if h == "test" => {
                hook_name(tokens.get(j + 4))
                    .is_some_and(|hook| RECEIPT_HOOKS.contains(&hook.as_str()))
            }
            _ => false,
        };
        if rhs_ok && !receipts.iter().any(|r| r == name) {
            receipts.push(name.to_string());
        }
    }
    if receipts.is_empty() {
        return None;
    }
    for i in 0..tokens.len() {
        if let Some(name) = tokens[i].ident_text()
            && receipts.iter().any(|r| r == name)
            && matches!(tokens.get(i + 1), Some(Token::Partition('[')))
            && matches!(
                tokens.get(i + 2),
                Some(Token::Integer(_) | Token::IntegerWithSuffix(..))
            )
        {
            let line = spans.get(i).map(|s| s.line).unwrap_or(0);
            return Some((name.to_string(), line));
        }
    }
    None
}

/// One struct FIELD type spelling (plan §8.6.5): a scalar/wire keyword, a
/// value-form struct name (identifier-shaped; §7.3.1 raw escapes included),
/// or the two-token reference form `ref <Name>`. The parse layer accepts
/// the spellings generically; D-S7 field legality (no container / `ref` /
/// tuple fields, no recursion) is M2-core resolution (TODO on
/// [`super::SectionFieldTy`]).
fn parse_struct_field_ty(
    c: &mut Cursor<'_>,
    struct_name: &str,
    field_name: &str,
) -> Result<super::SectionFieldTy, String> {
    let what = format!("struct '{struct_name}' field '{field_name}'");
    if matches!(c.peek(), Some(Token::Keyword(KwTy::Ref))) {
        c.next();
        let name = c
            .peek()
            .and_then(|t| t.ident_text())
            .map(|s| s.to_string())
            .ok_or_else(|| {
                c.err(format!(
                    "{what}: 'ref' expects a struct name, got {}",
                    token_desc(&c.peek().cloned())
                ))
            })?;
        c.next();
        return Ok(super::SectionFieldTy::RefNamed(name));
    }
    match c.next().cloned() {
        Some(Token::Keyword(k)) => match section_wire_ty(k) {
            Some(ty) => Ok(super::SectionFieldTy::Scalar(ty)),
            None => Err(c.err(format!(
                "{what}: unsupported field type keyword '{}'",
                keyword_text(&k)
            ))),
        },
        Some(t) if t.ident_text().is_some() => Ok(super::SectionFieldTy::Named(
            t.ident_text().unwrap().to_string(),
        )),
        other => Err(c.err(format!(
            "{what} expects a type (scalar keyword, struct name, or 'ref' struct \
             name), got {}",
            token_desc(&other)
        ))),
    }
}

/// The wire type of a scalar type KEYWORD in a struct field position (the
/// fixed scalar/wire set; `tuple`/`list`/`map` map to their wire forms and
/// stay M2-core rejections under D-S7).
fn section_wire_ty(k: KwTy) -> Option<ValueTy> {
    match k {
        KwTy::Bool => Some(ValueTy::Bool),
        KwTy::U8 => Some(ValueTy::U8),
        KwTy::U16 => Some(ValueTy::U16),
        KwTy::U32 => Some(ValueTy::U32),
        KwTy::U64 => Some(ValueTy::U64),
        KwTy::U128 => Some(ValueTy::U128),
        KwTy::Bytes => Some(ValueTy::Bytes),
        KwTy::Address => Some(ValueTy::Address),
        KwTy::Tuple | KwTy::List | KwTy::Map => Some(ValueTy::Compo),
        _ => None,
    }
}

/// The declared type of a section `const NAME: <ty> = ..` (PLAN §value, B2):
/// the same fixed set the contract const accepts.
fn section_const_ty(token: &Token) -> Option<ValueTy> {
    match token {
        Token::Keyword(k) => match k {
            KwTy::Bool => Some(ValueTy::Bool),
            KwTy::U8 => Some(ValueTy::U8),
            KwTy::U16 => Some(ValueTy::U16),
            KwTy::U32 => Some(ValueTy::U32),
            KwTy::U64 => Some(ValueTy::U64),
            KwTy::U128 => Some(ValueTy::U128),
            KwTy::Bytes => Some(ValueTy::Bytes),
            KwTy::Address => Some(ValueTy::Address),
            _ => None,
        },
        _ => None,
    }
}

/// Plan §3.1 / §3.3 / D5 same-cluster + value-range validation for section
/// `const` values (both source literals and overrides). Shares the single
/// same-cluster predicate and range/address validator from
/// `vm::lang::const_literal.rs` so debug-section consts and contract consts
/// obey the exact same domain (`uint <-> uint` with overflow check,
/// `Address <-> Bytes` with 21B/version check, `Bool <-> Bool`).
/// For `uint <-> uint`, `crt.value` and `crt.node` retain natural widths (the
/// segment's const table rides natural widths); for `Address <-> Bytes`, both
/// `value` and `node` convert to the declared type.
fn validate_section_const_ty(
    name: &str,
    crt: &mut ConstRt,
    ty: ValueTy,
    c: &Cursor<'_>,
) -> Result<(), String> {
    let actual = crt.value.ty();
    if !vm::lang::is_const_same_cluster(actual, ty) {
        return Err(c.err(format!(
            "const '{name}': value (type '{}') does not fit the declared type {} \
             (outside same-cluster domain)",
            actual.name(),
            ty.name()
        )));
    }
    vm::lang::check_const_value_same_cluster(&crt.value, ty)
        .map_err(|e| c.err(format!("const '{name}': {e}")))?;
    if matches!(
        (actual, ty),
        (ValueTy::Address, ValueTy::Bytes) | (ValueTy::Bytes, ValueTy::Address)
    ) {
        crt.value
            .cast_param(ty)
            .map_err(|e| c.err(format!("const '{name}': {}", e.1)))?;
        let dummy = vm::ir::push_empty();
        let node = std::mem::replace(&mut crt.node, dummy);
        crt.node = vm::lang::cast_const_node_same_cluster(node, ty)
            .map_err(|e| c.err(format!("const '{name}': {e}")))?;
    }
    Ok(())
}

/// IMP-3 (PLAN §value): one folded-chain entry converted into the segment's
/// `ConstRt` — the SAME node shapes the literal path builds (PTRUE/PFALSE,
/// `push_num`, `push_addr`, `push_bytes`; mirrors `apply_const_override`'s
/// cast law in `vm/src/fitshc/parse_top.rs` minus the cast node: the
/// segment's const table rides natural widths, so `const N: u64` fed 7
/// carries `U8(7)` — the shape the literal `const N: u64 = 7` builds too).
/// The declared type family-checks at the arm's single trailing check.
fn const_override_rt(
    name: &str,
    over: &vm::fitshc::ConstOverride,
    c: &Cursor<'_>,
    line: u32,
) -> Result<ConstRt, String> {
    let value = match over {
        vm::fitshc::ConstOverride::Bool(b) => Value::Bool(*b),
        vm::fitshc::ConstOverride::Int(n) => integer_value(*n),
        vm::fitshc::ConstOverride::Address(a) => Value::Address(*a),
        vm::fitshc::ConstOverride::Bytes(b) => Value::Bytes(b.clone()),
    };
    let node = match over {
        vm::fitshc::ConstOverride::Bool(b) => vm::ir::push_inst(if *b {
            vm::Bytecode::PTRUE
        } else {
            vm::Bytecode::PFALSE
        }),
        vm::fitshc::ConstOverride::Int(n) => push_num(*n),
        vm::fitshc::ConstOverride::Address(a) => push_addr(*a),
        vm::fitshc::ConstOverride::Bytes(b) => {
            push_bytes(b).map_err(|e| c.err(format!("const '{name}': {e}")))?
        }
    };
    Ok(ConstRt {
        name: name.to_string(),
        node,
        value,
        line,
    })
}

/// The `Value` an integer literal compiles to (interpreter const widths:
/// ≤255 → U8, ≤65535 → U16, ≤u32 → U32, ≤u64 → U64, else U128).
fn integer_value(n: u128) -> Value {
    match n {
        0..=255 => Value::U8(n as u8),
        256..=65535 => Value::U16(n as u16),
        65536..=4294967295 => Value::U32(n as u32),
        4294967296..=18446744073709551615 => Value::U64(n as u64),
        _ => Value::U128(n),
    }
}
