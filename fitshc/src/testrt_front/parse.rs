//! Pipeline stage 1 of the test frontend: the section-body parser (the
//! `SectionRt` model; the driver interface and stage seam are documented in
//! the parent module).

use std::collections::BTreeMap;

use vm::fitshc::call_body::rewrite_asserts;
use vm::fitshc::collect::scan_unit_functions;
use vm::fitshc::state::MacroDef;
use vm::ir::{push_addr, push_bytes, push_num};
use vm::lang::{TokenSpan, Tokenizer};
use vm::{KwTy, OpTy, Token, Value, ValueTy};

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
            Some(Token::Identifier(s)) => Ok(s.clone()),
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
        Some(Token::Keyword(k)) => format!("keyword '{}'", keyword_text(k)),
        Some(Token::Integer(n)) => format!("integer {n}"),
        Some(Token::Bytes(b)) => format!("bytes ({}B)", b.len()),
        Some(Token::Address(a)) => format!("address {}", a.to_readable()),
        Some(Token::Partition(c)) => format!("'{c}'"),
        other => format!("{:?}", other),
    }
}

/// One operand of a const `++` derivation chain (REFACTOR-LIST §3.3): a
/// bytes literal, or an earlier const's name whose value is bytes.
fn const_bytes_operand(
    t: &Token,
    decl: &str,
    consts: &[ConstRt],
    c: &Cursor<'_>,
) -> Result<Vec<u8>, String> {
    match t {
        Token::Bytes(b) => Ok(b.clone()),
        Token::Identifier(id) => match consts.iter().find(|cst| &cst.name == id) {
            Some(cst) => match &cst.value {
                Value::Bytes(b) => Ok(b.clone()),
                other => Err(c.err(format!(
                    "const '{decl}': '++' operand '{id}' must be bytes, got {other:?}"
                ))),
            },
            None => Err(c.err(format!(
                "const '{decl}': '++' operand '{id}' is not a declared const"
            ))),
        },
        other => Err(c.err(format!(
            "const '{decl}': '++' expects bytes operands, got {}",
            token_desc(&Some(other.clone()))
        ))),
    }
}

/// The deploy map's gas slot (REFACTOR-LIST §3.3). Golden T7 C6: the u8
/// ceiling is no longer a compile-time rule — an integer literal of any
/// width, or a `const` name whose value is an integer of any unsigned
/// width, is accepted and rides the deploy transaction. An out-of-range
/// ceiling fails where the protocol encodes the 1-byte gas field
/// (`txbuild::build_deploy_tx` → `Uint1 … exceeds max 255`), a deterministic
/// RUNTIME gas error. The slot's structural law stays: the operand must be
/// an integer (literal or const).
fn parse_gas_slot(c: &mut Cursor<'_>, decl: &str, consts: &[ConstRt]) -> Result<u64, String> {
    match c.next() {
        Some(Token::Integer(n)) => Ok(u64::try_from(*n)
            .map_err(|_| c.err(format!("deploy '{decl}' gas integer {n} does not fit u64")))?),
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
                    c.err(format!("deploy '{decl}' gas const '{id}' does not fit u64"))
                }),
                Some(other) => Err(c.err(format!(
                    "deploy '{decl}' gas expects an integer const, got {other:?}"
                ))),
                None => Err(c.err(format!(
                    "deploy '{decl}' gas — '{id}' is not a declared const"
                ))),
            }
        }
        other => Err(c.err(format!(
            "deploy '{decl}' gas expects an integer, got {}",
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
        Token::Identifier(w) => {
            // GP-B1 T2: the declaration set shrank — balance / storage /
            // advance left the area (a function may still be NAMED one of
            // those words; the token after `function` never counts anyway).
            // `include` is a hard keyword (plan §preprocess) and always spliced
            // away by `include::load_source` before this parser runs.
            w == "account" || w == "define"
        }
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
            Some(Token::Identifier(w)) if w == "account" => {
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
            Some(Token::Identifier(w)) if w == "define" => {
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
                // Carrier-grammar law: asserts inside a macro body rewrite
                // to `require <line>` HERE — the compile paths rewrite the
                // body BEFORE macro expansion, so a macro-body assert would
                // otherwise ride through unrewritten (the line is the
                // assert's own source line in this file).
                let (body, _macro_spans) =
                    rewrite_asserts(&toks[body_open..c.i - 1], &spans[body_open..c.i - 1])
                        .map_err(|e| c.err(format!("macro '{name}': {e}")))?;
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
                    line,
                };
                // T3 map form — `deploy X = { by: …, gas: …, construct: … }`,
                // the fused stem slot-ized as `src:` (`src: "stem"` may carry
                // a relative directory and carries NO extension; resolution
                // reuses the by-name fallback `{stem}.fitsh` → `{stem}.code`).
                // Same grammar as the lockscript instance map (`account X =
                // Script { KEY: value … }`): keys in any order, optional
                // commas, each key at most once; `{ }` is the all-defaults
                // deploy. REFACTOR-LIST §3.3: the gas and construct slots
                // accept a `const` name reference (the const's value
                // undergoes the same checks as a literal; the by slot is a
                // symbol lookup already).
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
                                "deploy '{name}' expects a map key (src / by / gas / \
                                 construct) or '}}', got {}",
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
                                        c.err(format!("deploy '{name}' source stem must be UTF-8"))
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
                        "gas" => {
                            if dep.gas.is_some() {
                                return Err(
                                    c.err(format!("deploy '{name}': duplicate map key 'gas'"))
                                );
                            }
                            dep.gas = Some(parse_gas_slot(&mut c, &name, &out.consts)?);
                        }
                        "construct" => {
                            if dep.construct.is_some() {
                                return Err(c.err(format!(
                                    "deploy '{name}': duplicate map key 'construct'"
                                )));
                            }
                            dep.construct = Some(parse_construct_slot(&mut c, &name, &out.consts)?);
                        }
                        other => {
                            return Err(c.err(format!(
                                "deploy '{name}': unknown map key '{other}' \
                                 (src / by / gas / construct)"
                            )));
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
                let crt = if !matches!(c.peek(), Some(Token::Keyword(KwTy::Assign))) {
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
                    // REFACTOR-LIST §3.3: a bytes const may derive through `++`
                    // at compile time (`const X = A ++ B`, operands = bytes
                    // literals or earlier const names) — the §3.2.2 "RHS =
                    // compile-time expression" principle landing, not a new
                    // surface. The derived bytes then serve as a deploy map's
                    // construct slot (the const-hoisting form).
                    let first_tok = c.next().cloned();
                    let lit = if matches!(c.peek(), Some(Token::Operator(OpTy::CAT))) {
                        let first = first_tok
                            .as_ref()
                            .expect("a CAT operator always has a left operand");
                        let mut acc = const_bytes_operand(first, &name, &out.consts, &c)?;
                        while matches!(c.peek(), Some(Token::Operator(OpTy::CAT))) {
                            c.next();
                            let t = c.next().cloned().ok_or_else(|| {
                                c.err(format!("const '{name}': '++' expects a right operand"))
                            })?;
                            acc.extend(const_bytes_operand(&t, &name, &out.consts, &c)?);
                        }
                        ConstRt {
                            name: name.clone(),
                            node: push_bytes(&acc)
                                .map_err(|e| c.err(format!("const '{name}': {e}")))?,
                            value: Value::Bytes(acc),
                            line,
                        }
                    } else {
                        match first_tok {
                            Some(Token::Address(a)) => ConstRt {
                                name: name.clone(),
                                node: push_addr(a),
                                value: Value::Address(a),
                                line,
                            },
                            Some(Token::Bytes(b)) => ConstRt {
                                name: name.clone(),
                                node: push_bytes(&b)
                                    .map_err(|e| c.err(format!("const '{name}': {e}")))?,
                                value: Value::Bytes(b.clone()),
                                line,
                            },
                            Some(Token::Integer(n)) => ConstRt {
                                name: name.clone(),
                                node: push_num(n),
                                value: integer_value(n),
                                line,
                            },
                            // PLAN §value (B2): bool literals join the section const
                            // surface (`const FLAG: bool = true`).
                            Some(Token::Keyword(KwTy::True | KwTy::False)) => {
                                let b = matches!(first_tok, Some(Token::Keyword(KwTy::True)));
                                ConstRt {
                                    name: name.clone(),
                                    node: vm::ir::push_inst(if b {
                                        vm::Bytecode::PTRUE
                                    } else {
                                        vm::Bytecode::PFALSE
                                    }),
                                    value: Value::Bool(b),
                                    line,
                                }
                            }
                            other => {
                                return Err(c.err(format!(
                                    "const '{name}' expects a compile-time literal (address / \
                                 bytes / integer / bool), got {}",
                                    token_desc(&other)
                                )));
                            }
                        }
                    };
                    // PLAN §value: levels 2–4 replace the written level-1 default.
                    match const_overrides.iter().find(|(n, _)| n == &name) {
                        Some((_, over)) => const_override_rt(&name, over, &c, line)?,
                        None => lit,
                    }
                };
                if let Some(ty) = explicit_ty {
                    let fits = value_fits_family(&crt.value, ty);
                    if !fits {
                        return Err(c.err(format!(
                            "const '{name}': value does not fit the declared type {}",
                            ty.name()
                        )));
                    }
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
                             root and assert the receipt (r[0] == false, r[1] = the \
                             error text)",
                    ));
                }
                // T9 D7: the F8.3 Levenshtein "did you mean" suffix is
                // retired — the closed set listing below stays as the only
                // guidance (GP-B1 T2: it names the six binding keywords; a
                // retired `balance` / `storage` / `advance` line lands here
                // as the same unexpected-statement error).
                return Err(c.err(format!(
                    "unexpected {} in test section (the declaration area is the closed \
                     set account / define / include / deploy / const / lib / function; \
                     world writes are the test.* hooks inside the roots)",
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

/// The strict segment value-family table (B2's literal law; IMP-3 makes it
/// uniform for chain-fed values): bool↔bool, integer↔integer, bytes↔bytes,
/// address↔address. STRICTER than the contract const's generic cast law —
/// a bool value on a `: u64` const is the directed family error here
/// (the segment has no cross-family literal folding to keep consistent).
fn value_fits_family(value: &Value, ty: ValueTy) -> bool {
    match (value, ty) {
        (Value::Bool(_), ValueTy::Bool) => true,
        (
            Value::U8(_) | Value::U16(_) | Value::U32(_) | Value::U64(_) | Value::U128(_),
            ValueTy::U8 | ValueTy::U16 | ValueTy::U32 | ValueTy::U64 | ValueTy::U128,
        ) => true,
        (Value::Bytes(_), ValueTy::Bytes) => true,
        (Value::Address(_), ValueTy::Address) => true,
        _ => false,
    }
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
