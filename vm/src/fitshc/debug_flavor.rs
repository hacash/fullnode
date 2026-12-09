//! T7: debug / release flavor selection at the token layer.
//!
//! PLAN T7: debug code stays in the source and is visible in tests, the
//! official artifact drops it entirely. The mechanism is a token-stream pass
//! that runs right after tokenization, before any parsing:
//!
//! * `debug <statement>` / `debug { .. }` — kept (marker removed) in the debug
//!   artifact, dropped in the release artifact;
//! * `release <statement>` / `release { .. }` — the mirror image;
//! * `function debug <name>(..)` / `function release <name>(..)` — flavor halves; the
//!   artifact keeps its half with the marker token removed, the other half is
//!   dropped whole (indices re-derive from the plain parse, so stripping
//!   backfills every function index for free); a same-name pair must agree
//!   token by token (modifiers, parameters, return type).
//!
//! Debug output is plain `log(..)` written inside the debug forms; there is
//! no `print` shorthand (GP-T1: retired — `print` is not a keyword, any
//! occurrence fails as generic unknown syntax).
//!
//! A file with no markers passes through token-identically, so every legacy
//! compile is unchanged. Because the strip runs before
//! [`super::parse_top::parse_top_level`], the pre-scans (param shapes,
//! cross-contract call tables) see exactly the artifact's functions — a call
//! into a half the artifact does not carry fails with the normal
//! "function not found" errors.
//!
//! Top-level `debug <section-name> { }` test sections and `include` lines are T6
//! material and stay in the stream for both flavors (the parser records and
//! skips them; the artifact never depends on them).

use sys::{Ret, errf};

use super::state::span_pos_prefix;
use crate::Token::*;
use crate::rt::{KwTy, OpTy, Token, TokenSpan};

/// Which artifact a compile produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    /// All debug code, no release-only code (pass 1 always runs this one).
    Debug,
    /// The official artifact: debug code stripped, release code kept.
    Release,
}

impl Flavor {
    fn keeps(&self, half: Flavor) -> bool {
        *self == half
    }
}

/// What the scan learned about the T7 markers in one file.
#[derive(Debug, Default, Clone)]
pub struct FlavorInfo {
    /// Any debug/release statement, block or marked function was seen.
    pub markers_present: bool,
    /// `(contract, function)` of `function debug` halves without a release
    /// counterpart — callable only from the debug artifact. Call bodies
    /// referencing one become debug-only tests (skipped in the default run).
    pub debug_only_funcs: Vec<(String, String)>,
    /// `(contract, function)` of `function release` halves without a debug
    /// counterpart — absent from the debug artifact.
    pub release_only_funcs: Vec<(String, String)>,
}

/// One marked `function debug/release` declaration found by the scan.
struct MarkedFunc {
    contract: String,
    name: String,
    half: Flavor,
    /// Signature tokens after `function`, marker excluded — the pair-check
    /// basis ("signatures match token by token").
    sig: Vec<Token>,
    line: u32,
}

/// Strip `tokens`/`spans` down to the `flavor` artifact. `file` only labels
/// error positions.
pub fn strip_for_flavor(
    tokens: Vec<Token>,
    spans: Vec<TokenSpan>,
    flavor: Flavor,
    file: Option<&str>,
) -> Ret<(Vec<Token>, Vec<TokenSpan>, FlavorInfo)> {
    strip_for_flavor_files(tokens, spans, flavor, file, &[])
}

/// [`strip_for_flavor`] with the loader file table so errors name the file
/// `TokenSpan::file` points at.
pub fn strip_for_flavor_files(
    tokens: Vec<Token>,
    spans: Vec<TokenSpan>,
    flavor: Flavor,
    file: Option<&str>,
    files: &[String],
) -> Ret<(Vec<Token>, Vec<TokenSpan>, FlavorInfo)> {
    let mut stripper = Stripper {
        toks: tokens,
        spans,
        out: Vec::new(),
        out_spans: Vec::new(),
        flavor,
        file: file.map(|f| f.to_string()),
        files: files.to_vec(),
        info: FlavorInfo::default(),
        marked: Vec::new(),
        contract: String::new(),
    };
    stripper.run()?;
    let info = std::mem::take(&mut stripper.info);
    let out = std::mem::take(&mut stripper.out);
    let out_spans = std::mem::take(&mut stripper.out_spans);
    Ok((out, out_spans, info))
}

struct Stripper {
    toks: Vec<Token>,
    spans: Vec<TokenSpan>,
    out: Vec<Token>,
    out_spans: Vec<TokenSpan>,
    flavor: Flavor,
    file: Option<String>,
    files: Vec<String>,
    info: FlavorInfo,
    marked: Vec<MarkedFunc>,
    /// Contract currently being scanned ("" outside any contract).
    contract: String,
}

/// Tokens that end a declaration when they appear where a body `{` was
/// expected: the next contract-body item, or the contract's closing brace.
/// Mirrors `collect::ends_bodyless_decl` (comma soft separators and the
/// retired `deploy` keyword included).
fn at_item_boundary(t: Option<&Token>) -> bool {
    match t {
        Some(Partition('{' | '}' | ',')) => true,
        Some(Keyword(
            KwTy::Function
            | KwTy::Abstract
            | KwTy::Const
            | KwTy::Library
            | KwTy::Inherit
            | KwTy::Deploy
            // `include` is a hard keyword; its statement ends the previous
            // declaration (the loader splices it away before the vm parse
            // on the fitshc path).
            | KwTy::Include,
        )) => true,
        Some(Keyword(KwTy::Define)) => true,
        _ => false,
    }
}

/// Calling context of [`Stripper::scan_expr_end`] (plan R4 / §8.6.5). It
/// decides what a depth-0 post-operand `{` means:
///
/// * [`ExprCtx::IfWhileHead`] — the scan is an if/while CONDITION head, so a
///   depth-0 post-operand `{` is always the statement's block (`if x { ..
///   }` with a bare-identifier condition included) and ends the condition;
/// * [`ExprCtx::Statement`] — a plain statement, where a depth-0 `{` whose
///   preceding token is an identifier is the struct composite literal
///   (`var p = Point { x: 1 }`, `var q = ref Point { .. }` — plan D7/C:
///   `composite := head "{" items "}"` with `head ∈ { StructName | "ref"
///   StructName }`); any other depth-0 post-operand `{` still ends the
///   statement (the enclosing if/while block).
///
/// This is the plan's tie-break for the genuine lexical ambiguity `if x {`:
/// the two forms share the token shape `Identifier {`, so the distinction
/// rides the CALL SITE, not the tokens. Statement-level if/while never
/// reaches [`ExprCtx::Statement`] (the body dispatcher routes `if`/`while`
/// to [`Stripper::emit_if`] / [`Stripper::emit_while`] first), and an
/// if/while expression operand (`x = if c { 1 } else { 2 }`) scans through
/// [`Stripper::scan_if_extent`], which keeps the block reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExprCtx {
    Statement,
    IfWhileHead,
}

/// A type name in KEYWORD form — the operand tail after `is` / `as` in
/// [`Stripper::scan_expr_end`]. Mirrors the parser's accepted spellings
/// (`lang/syntax/expr.rs`: `is` takes `list`/`map`/`nil` or a scalar type
/// keyword, `as` takes a scalar type keyword). Identifier-shaped names are
/// already operands and need no special case.
fn is_type_name_token(t: Option<&Token>) -> bool {
    matches!(
        t,
        Some(Keyword(
            KwTy::U8
                | KwTy::U16
                | KwTy::U32
                | KwTy::U64
                | KwTy::U128
                | KwTy::Address
                | KwTy::Bytes
                | KwTy::Bool
                | KwTy::Tuple
                | KwTy::List
                | KwTy::Map
                | KwTy::Nil
        ))
    )
}

impl Stripper {
    fn n(&self) -> usize {
        self.toks.len()
    }

    fn tk(&self, i: usize) -> Option<&Token> {
        self.toks.get(i)
    }

    fn pos(&self, i: usize) -> String {
        match self.spans.get(i) {
            Some(s) if s.known() => span_pos_prefix(*s, &self.files, self.file.as_deref()),
            _ => String::new(),
        }
    }

    fn push(&mut self, i: usize) {
        self.out.push(self.toks[i].clone());
        self.out_spans
            .push(self.spans.get(i).copied().unwrap_or(TokenSpan::NONE));
    }

    fn run(&mut self) -> Ret<()> {
        let mut i = 0usize;
        let mut in_contract = false;
        while i < self.n() {
            if in_contract {
                if matches!(self.tk(i), Some(Partition('}'))) {
                    self.push(i);
                    i += 1;
                    in_contract = false;
                    self.contract.clear();
                    continue;
                }
                i = self.scan_contract_item(i)?;
                continue;
            }
            match self.tk(i) {
                Some(Keyword(KwTy::Contract | KwTy::Lockscript)) => {
                    self.push(i);
                    i += 1;
                    if let Some(name) = self
                        .tk(i)
                        .and_then(|t| t.ident_text().map(|x| x.to_string()))
                    {
                        self.contract = name;
                        self.push(i);
                        i += 1;
                    }
                    if matches!(self.tk(i), Some(Partition('{'))) {
                        self.push(i);
                        i += 1;
                        in_contract = true;
                    }
                }
                // T2 body files hold one top-level `function`/`abstract`
                // definition; their markers are processed exactly like
                // in-contract ones (the contract name stays empty — the info
                // of a body file is discarded, the entry decl already
                // carries it).
                Some(Keyword(KwTy::Function)) => {
                    i = self.scan_function(i)?;
                }
                Some(Keyword(KwTy::Abstract)) => {
                    i = self.scan_abstract(i)?;
                }
                _ => {
                    self.push(i);
                    i += 1;
                }
            }
        }
        self.check_function_pairs()?;
        Ok(())
    }

    /// Verify every same-name marked pair agrees token by token and derive
    /// the debug-only / release-only function lists.
    fn check_function_pairs(&mut self) -> Ret<()> {
        let i = 0usize;
        while i < self.marked.len() {
            let name = self.marked[i].name.clone();
            let contract = self.marked[i].contract.clone();
            let half = self.marked[i].half;
            let mut j = i + 1;
            let mut pair: Option<usize> = None;
            while j < self.marked.len() {
                if self.marked[j].name == name
                    && self.marked[j].contract == contract
                    && self.marked[j].half != half
                {
                    pair = Some(j);
                    break;
                }
                j += 1;
            }
            match pair {
                Some(j) => {
                    if self.marked[i].sig != self.marked[j].sig {
                        let a = &self.marked[i];
                        let b = &self.marked[j];
                        return errf!(
                            "{}function pair '{}' of contract '{}' signatures differ token \
                             by token (the {} half at line {} vs the {} half at line {}); \
                             modifiers, parameters and the return type must match exactly",
                            self.pos_of_line(b.line),
                            name,
                            contract,
                            flavor_name(half),
                            a.line,
                            flavor_name(b.half),
                            b.line
                        );
                    }
                    // Remove the whole name group (further duplicate halves
                    // surface as duplicate-signature errors in the parse).
                    let mut k = i;
                    while k < self.marked.len() {
                        if self.marked[k].name == name && self.marked[k].contract == contract {
                            self.marked.remove(k);
                        } else {
                            k += 1;
                        }
                    }
                }
                None => {
                    let rec = &self.marked[i];
                    let is_debug = rec.half == Flavor::Debug;
                    let entry = (rec.contract.clone(), rec.name.clone());
                    if is_debug {
                        self.info.debug_only_funcs.push(entry);
                    } else {
                        self.info.release_only_funcs.push(entry);
                    }
                    self.marked.remove(i);
                }
            }
        }
        Ok(())
    }

    fn pos_of_line(&self, line: u32) -> String {
        match &self.file {
            Some(f) if line != 0 => format!("{f}:{line}: "),
            Some(f) => format!("{f}: "),
            None if line != 0 => format!("{line}: "),
            None => String::new(),
        }
    }

    /// One contract-body item (or a stray token of one). Returns the next
    /// index. Items without braces (const, library, inherit, rv64im
    /// `= 0x..` payloads) simply copy through.
    fn scan_contract_item(&mut self, i: usize) -> Ret<usize> {
        match self.tk(i) {
            Some(Keyword(KwTy::Function)) => self.scan_function(i),
            Some(Keyword(KwTy::Abstract)) => self.scan_abstract(i),
            Some(Keyword(KwTy::Define)) => self.scan_define(i),
            _ => {
                self.push(i);
                Ok(i + 1)
            }
        }
    }

    /// `define name($params) { body }` — macro bodies pass through opaquely
    /// (markers are function-body syntax, not macro syntax).
    ///
    /// WP2 F2.6: the body is one balanced `{ .. }` group — brace-depth
    /// tracking keeps composite literals (`bind $o = {1:2}`) from closing
    /// the scan early.  The old first-`}` law ended the macro mid-body, so
    /// the macro's own closing brace fell to the contract walker, which
    /// closed the contract there and cleared the contract attribution of
    /// every later item (a `function debug` after the define recorded as
    /// contract `""`).  The body expands unprocessed in BOTH artifacts (no
    /// marker rewrite runs here) — macro bodies carry no debug-only syntax.
    fn scan_define(&mut self, mut i: usize) -> Ret<usize> {
        self.push(i); // define
        i += 1;
        // signature (`name ( $params )`) up to the body `{`
        while !matches!(self.tk(i), Some(Partition('{'))) {
            if i >= self.n() {
                return errf!("{}macro definition has no '{{' body", self.pos(i));
            }
            self.push(i);
            i += 1;
        }
        self.push(i); // body '{'
        i += 1;
        let mut depth = 1usize;
        while i < self.n() {
            match self.tk(i) {
                Some(Partition('{')) => {
                    depth += 1;
                    self.push(i);
                    i += 1;
                }
                Some(Partition('}')) => {
                    depth -= 1;
                    self.push(i);
                    i += 1;
                    if depth == 0 {
                        return Ok(i);
                    }
                }
                _ => {
                    self.push(i);
                    i += 1;
                }
            }
        }
        errf!(
            "{}bracket mismatch: macro body not closed (missing '}}')",
            self.pos(i)
        )
    }

    /// `abstract [modifier] Name(args) [-> ret] { body }` — markers are
    /// processed inside the hook body (PLAN: "inside function bodies, abstract hooks included").
    /// A signature without a `{` body (T2 external body) ends at the next
    /// item boundary.
    ///
    /// The parameter list is skipped as one balanced `(...)` group (HVM:
    /// commas inside it are argument separators, not item boundaries — a
    /// multi-argument hook must not end the scan mid-signature, which used
    /// to clear the contract attribution for every marked function after
    /// the hook and left the hook body's markers unprocessed). Nested
    /// parens and a parenthesized return type are covered by the same
    /// balance walk.
    fn scan_abstract(&mut self, mut i: usize) -> Ret<usize> {
        self.push(i); // abstract
        i += 1;
        while i < self.n() {
            match self.tk(i) {
                Some(Partition('(')) => {
                    // Copy the whole balanced group: signature output stays
                    // token-identical in both artifacts.
                    let (next, copied) = self.copy_balanced(i, '(')?;
                    for &k in &copied {
                        self.push(k);
                    }
                    i = next;
                }
                Some(Operator(OpTy::LT)) => {
                    let next = self.skip_angle_group(i);
                    for k in i..next {
                        self.push(k);
                    }
                    i = next;
                }
                Some(Partition('{')) => {
                    return self.scan_funcbody(i);
                }
                t if at_item_boundary(t) => {
                    return Ok(i);
                }
                _ => {
                    self.push(i);
                    i += 1;
                }
            }
        }
        Ok(i)
    }

    /// `function [external] [debug|release] [modifier] Name(args) [-> ret]
    /// { body }` (a bodyless declaration or an rv64im `= payload` cannot
    /// carry a marker).
    fn scan_function(&mut self, mut i: usize) -> Ret<usize> {
        let fn_idx = i;
        let fn_line = self.spans.get(i).map(|s| s.line).unwrap_or(0);
        i += 1; // `function`
        let mut sig_idx: Vec<usize> = Vec::new();
        let mut half: Option<Flavor> = None;
        // modifiers and the optional marker, in either order
        loop {
            match self.tk(i).cloned() {
                // §7.3: the flavor markers are hard keywords now. Modifier /
                // marker positions never accept a RawIdentifier (§7.3.1).
                Some(Keyword(kw @ (KwTy::Debug | KwTy::Release))) if self.is_func_marker(i) => {
                    half = Some(if kw == KwTy::Debug {
                        Flavor::Debug
                    } else {
                        Flavor::Release
                    });
                    self.info.markers_present = true;
                    i += 1; // the marker token never reaches the output
                }
                Some(Keyword(KwTy::External | KwTy::IrCode | KwTy::ByteCode)) => {
                    sig_idx.push(i);
                    i += 1;
                }
                // WP-C: `function inline name(..)` — the modifier passes
                // through to the output (part of the declaration);
                // recognizing it here keeps the marked-function name
                // extraction (pairing below) on the real function name.
                // Only a modifier when a name follows (`function inline(..)`
                // is a function named `inline`, spelled `` `inline` `` since
                // §7.3 — a bare keyword cannot be the name).
                Some(Keyword(KwTy::Inline))
                    if matches!(
                        self.tk(i + 1),
                        Some(t)
                            if t.ident_text().is_some()
                                || matches!(t, Keyword(KwTy::Debug | KwTy::Release))
                    ) =>
                {
                    sig_idx.push(i);
                    i += 1;
                }
                _ => break,
            }
        }
        // name, argument list, optional return type — up to the body
        while i < self.n() {
            match self.tk(i) {
                Some(Partition('(')) => {
                    let (next, copied) = self.copy_balanced(i, '(')?;
                    sig_idx.extend(copied);
                    i = next;
                }
                Some(Operator(OpTy::LT)) => {
                    // M3-container: keep commas inside `-> map<K, V>` inside the
                    // return type tail instead of tripping `at_item_boundary`.
                    let next = self.skip_angle_group(i);
                    for k in i..next {
                        sig_idx.push(k);
                    }
                    i = next;
                }
                Some(Partition('{')) => break,
                Some(Keyword(KwTy::Assign)) => break,
                t if at_item_boundary(t) => break,
                Some(_) => {
                    sig_idx.push(i);
                    i += 1;
                }
                None => break,
            }
        }
        let name = sig_idx
            .iter()
            .find_map(|&k| {
                // WP2 F2.7 + §7.3: the `inline` modifier is a Keyword now, so
                // every identifier-position token in the signature IS the
                // name — plain or raw (escaped) alike. Keeps the
                // marked-function pairing (and the debug-only /
                // release-only tables) on the real function name.
                self.toks[k].ident_text().map(|t| t.to_string())
            })
            .unwrap_or_default();
        if let Some(h) = half {
            self.marked.push(MarkedFunc {
                contract: self.contract.clone(),
                name: name.clone(),
                half: h,
                sig: sig_idx.iter().map(|&k| self.toks[k].clone()).collect(),
                line: fn_line,
            });
        }
        match self.tk(i) {
            Some(Partition('{')) => {
                let keep = half.map(|h| self.flavor.keeps(h)).unwrap_or(true);
                if !keep {
                    let (next, _) = self.skip_balanced(i, '{');
                    return Ok(next);
                }
                self.push(fn_idx);
                for &k in &sig_idx {
                    self.push(k);
                }
                self.scan_funcbody(i)
            }
            Some(Keyword(KwTy::Assign)) => {
                if half.is_some() {
                    return errf!(
                        "{}a debug/release marked function requires an inline '{{ .. }}' body",
                        self.pos(i)
                    );
                }
                // rv64im `= <payload>`: `=` plus one literal/const token
                self.push(fn_idx);
                for &k in &sig_idx {
                    self.push(k);
                }
                self.push(i);
                i += 1;
                if i < self.n() {
                    self.push(i);
                    i += 1;
                }
                Ok(i)
            }
            _ => {
                // bodyless declaration (external body file): the marker is
                // stripped here and the body file is stripped with the same
                // flavor at parse time, so a marked pair may also live in
                // `.fi` files. A dropped half leaves nothing behind.
                if half == Some(Flavor::Release) && self.flavor == Flavor::Debug {
                    return Ok(i);
                }
                if half == Some(Flavor::Debug) && self.flavor == Flavor::Release {
                    return Ok(i);
                }
                self.push(fn_idx);
                for &k in &sig_idx {
                    self.push(k);
                }
                Ok(i)
            }
        }
    }

    /// A `{ .. }` group of body statements: the `{` pushed, the inner
    /// statements recursed through [`Self::scan_body_statement`], the `}`
    /// pushed; returns the index after `}`. Shared verbatim by the
    /// function-body face ([`Self::scan_funcbody`]) and the plain nested
    /// block face ([`Self::emit_block_contents`]) — only the unclosed-brace
    /// diagnostic differs (both texts are pinned), so the caller passes it.
    fn emit_braced_statements(&mut self, i: usize, unclosed: &str) -> Ret<usize> {
        self.push(i); // '{'
        let mut j = i + 1;
        while j < self.n() {
            match self.tk(j) {
                Some(Partition('}')) => {
                    self.push(j);
                    return Ok(j + 1);
                }
                Some(Partition(',')) => {
                    self.push(j);
                    j += 1;
                }
                _ => j = self.scan_body_statement(j, true)?,
            }
        }
        errf!("{}{}", self.pos(j), unclosed)
    }

    /// The zero-extent belt (pinned by
    /// `zero_extent_statement_is_a_directed_error_not_a_hang`): a boundary
    /// partition at statement position — the stranded-`)` shape any extent
    /// desync would produce — must fail the strip with a directed error
    /// instead of spinning the body loop forever.
    fn zero_extent_error(&self, i: usize) -> sys::Error {
        sys::Error::fault(format!(
            "{}statement scan did not advance (extent desync at statement position)",
            self.pos(i)
        ))
    }

    /// `function debug Name` / `function debug external Name`: the marker is
    /// followed by the name or a modifier. A function actually *named*
    /// debug/release is followed by `(`; `rv64im` kernels never take markers
    /// (their bodies are not FitSH statement code).
    fn is_func_marker(&self, i: usize) -> bool {
        match self.tk(i + 1) {
            // A modifier continues the declaration (`function debug external
            // name(..)`); the `rv64im` designator means `debug`/`release` is
            // the function NAME position (which only a raw identifier can
            // spell since §7.3 — a bare keyword name reaches the K8 error in
            // the parse, never the flavor scan).
            Some(Keyword(KwTy::External | KwTy::IrCode | KwTy::ByteCode | KwTy::Inline)) => true,
            Some(Keyword(KwTy::Rv64im)) => false,
            Some(Identifier(_)) | Some(RawIdentifier(_)) => true,
            _ => false,
        }
    }

    /// A `{ .. }` function/abstract body with statement-level marker
    /// processing. Returns the index after the closing `}`.
    fn scan_funcbody(&mut self, i: usize) -> Ret<usize> {
        // Same user-facing diagnostic as the parse phase (parse_func's body
        // scan) — the T7 flavor scan is a second walker over the same braces
        // and must not report the same EOF under a different label.
        self.emit_braced_statements(
            i,
            "bracket mismatch: function body not closed (missing '}')",
        )
    }

    /// One statement inside a function body. `emit == false` only measures
    /// the extent (dropped code still walks the same extents).
    fn scan_body_statement(&mut self, i: usize, emit: bool) -> Ret<usize> {
        if let Some(Keyword(kw @ (KwTy::Debug | KwTy::Release))) = self.tk(i).cloned()
            && self.is_body_marker(i)
        {
            self.info.markers_present = true;
            let half = if kw == KwTy::Debug {
                Flavor::Debug
            } else {
                Flavor::Release
            };
            let keep = self.flavor.keeps(half);
            let j = i + 1;
            if matches!(self.tk(j), Some(Partition('{'))) {
                // block form
                if keep && emit {
                    let mut j = j + 1; // drop the braces, splice the contents
                    loop {
                        match self.tk(j) {
                            Some(Partition('}')) => {
                                j += 1;
                                break;
                            }
                            Some(Partition(',')) => {
                                j += 1; // drop separators left by the splice
                            }
                            _ => j = self.scan_body_statement(j, true)?,
                        }
                    }
                    return Ok(j);
                }
                let (next, _) = self.skip_balanced(j, '{');
                return Ok(next);
            }
            // statement form
            if keep && emit {
                return self.scan_body_statement(j, true);
            }
            return self.scan_body_statement(j, false);
        }
        if !emit {
            let end = self.scan_statement_end(i)?;
            if end == i {
                return Err(self.zero_extent_error(i));
            }
            return Ok(end);
        }
        // if / while statements need structural recursion (nested markers)
        match self.tk(i) {
            Some(Keyword(KwTy::If)) => self.emit_if(i),
            Some(Keyword(KwTy::While)) => self.emit_while(i),
            Some(Partition('{')) => self.emit_block_contents(i),
            _ => {
                let end = self.scan_statement_end(i)?;
                if end == i {
                    return Err(self.zero_extent_error(i));
                }
                for k in i..end {
                    self.push(k);
                }
                Ok(end)
            }
        }
    }

    /// `debug`/`release` at statement position is a marker unless clearly a
    /// variable use: an assignment / selector / call / index / operator
    /// continuation (back-compat for locals named `debug`).
    fn is_body_marker(&self, i: usize) -> bool {
        !matches!(
            self.tk(i + 1),
            Some(Keyword(
                KwTy::Assign
                    | KwTy::AsgAdd
                    | KwTy::AsgSub
                    | KwTy::AsgMul
                    | KwTy::AsgDiv
                    | KwTy::Dot
                    | KwTy::Colon
                    | KwTy::DColon
                    | KwTy::Is
                    | KwTy::As
                    | KwTy::And
                    | KwTy::Or
            )) | Some(Token::Operator(_))
                | Some(Partition('('))
                | Some(Partition('['))
                | Some(Partition('?'))
        )
    }

    /// Emit the condition tokens of an if/while head (`i` at the first
    /// condition token); returns the index of the block's `{`. Shared by
    /// [`Self::emit_if`] and [`Self::emit_while`].
    fn emit_condition(&mut self, i: usize) -> Ret<usize> {
        let cond_end = self.scan_expr_end(i, ExprCtx::IfWhileHead)?;
        for k in i..cond_end {
            self.push(k);
        }
        Ok(cond_end)
    }

    fn emit_if(&mut self, mut i: usize) -> Ret<usize> {
        self.push(i); // if
        i += 1;
        i = self.emit_condition(i)?;
        if !matches!(self.tk(i), Some(Partition('{'))) {
            return errf!("{}if statement missing '{{' block", self.pos(i));
        }
        i = self.emit_block_contents(i)?;
        while matches!(self.tk(i), Some(Keyword(KwTy::Else))) {
            self.push(i);
            i += 1;
            if matches!(self.tk(i), Some(Keyword(KwTy::If))) {
                // `else if` chain: the nested if consumes any further else
                return self.emit_if(i);
            }
            if !matches!(self.tk(i), Some(Partition('{'))) {
                return errf!("{}else branch missing '{{' block", self.pos(i));
            }
            i = self.emit_block_contents(i)?;
        }
        Ok(i)
    }

    fn emit_while(&mut self, mut i: usize) -> Ret<usize> {
        self.push(i); // while
        i += 1;
        i = self.emit_condition(i)?;
        if !matches!(self.tk(i), Some(Partition('{'))) {
            return errf!("{}while statement missing '{{' block", self.pos(i));
        }
        self.emit_block_contents(i)
    }

    /// Emit `{` .. `}` recursing into the inner statements. Returns the index
    /// after `}`.
    fn emit_block_contents(&mut self, i: usize) -> Ret<usize> {
        self.emit_braced_statements(i, "block not closed (missing '}')")
    }

    /// Extent (exclusive end) of one statement starting at `i`, no emission.
    fn scan_statement_end(&self, i: usize) -> Ret<usize> {
        match self.tk(i) {
            Some(Keyword(KwTy::If)) | Some(Keyword(KwTy::While)) => self.scan_if_extent(i),
            Some(Keyword(KwTy::Require)) => {
                // `require err, cond`: the comma belongs to the statement.
                let a = self.scan_expr_end(i + 1, ExprCtx::Statement)?;
                if matches!(self.tk(a), Some(Partition(','))) {
                    self.scan_expr_end(a + 1, ExprCtx::Statement)
                } else {
                    Ok(a)
                }
            }
            _ => self.scan_expr_end(i, ExprCtx::Statement),
        }
    }

    /// if / while extent: condition, then-block, else chain.
    fn scan_if_extent(&self, mut i: usize) -> Ret<usize> {
        i += 1; // if / while
        i = self.scan_expr_end(i, ExprCtx::IfWhileHead)?;
        if matches!(self.tk(i), Some(Partition('{'))) {
            let (next, _) = self.skip_balanced(i, '{');
            i = next;
        }
        while matches!(self.tk(i), Some(Keyword(KwTy::Else))) {
            i += 1;
            if matches!(self.tk(i), Some(Keyword(KwTy::If))) {
                return self.scan_if_extent(i);
            }
            if matches!(self.tk(i), Some(Partition('{'))) {
                let (next, _) = self.skip_balanced(i, '{');
                i = next;
            }
        }
        Ok(i)
    }

    /// Expression extent from `i` (exclusive end). A brace opened while an
    /// operand is expected is a literal/group container; a brace after a
    /// complete operand at depth 0 belongs to an enclosing if/while and ends
    /// the expression, as do `,` and `}` at depth 0 — EXCEPT in the
    /// [`ExprCtx::Statement`] context when the preceding token is an
    /// identifier (plain or raw): that is the depth-0 struct composite
    /// literal `Point { .. }` / `ref Point { .. }` (plan R4 / §8.6.5). Inside
    /// `(..)` / `[..]` a brace after an operand is always a literal
    /// (`f(Point { x: 1 })`), never an enclosing block — the depth-0 rule
    /// alone would stop the extent at the literal's `{` and leave its `)`
    /// stranded, spinning the statement scanner.
    fn scan_expr_end(&self, mut i: usize, ctx: ExprCtx) -> Ret<usize> {
        let mut depth = 0usize;
        let mut expect_operand = true;
        while i < self.n() {
            match self.tk(i) {
                Some(Partition('(')) | Some(Partition('[')) => {
                    depth += 1;
                    expect_operand = true;
                }
                Some(Partition(')')) | Some(Partition(']')) => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                    expect_operand = false;
                }
                Some(Partition('{')) => {
                    // A `{` while an operand is expected nests like `(` / `[`
                    // (map/list/tuple literal heads). Inside brackets a
                    // post-operand `{` is a composite literal too
                    // (`f(Point { .. })`). At depth 0 a post-operand `{` is an
                    // if/while block and ends the expression — unless the
                    // statement context sees an identifier right in front of
                    // it: `var p = Point { x: 1 }`, `var q = ref Point { .. }`
                    // (the `ref`-prefixed head is covered because the token
                    // before the brace is the struct NAME token). The
                    // if/while-head context keeps the block reading for the
                    // ambiguous bare-identifier condition (`if x {`).
                    if expect_operand || depth > 0 {
                        depth += 1;
                        expect_operand = true;
                    } else if ctx == ExprCtx::Statement
                        && matches!(
                            self.tk(i.wrapping_sub(1)),
                            Some(Identifier(_)) | Some(RawIdentifier(_))
                        )
                    {
                        depth += 1;
                        expect_operand = true;
                    } else {
                        break;
                    }
                }
                Some(Partition('}')) => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                    expect_operand = false;
                }
                Some(Partition(',')) => {
                    if depth == 0 {
                        break;
                    }
                    expect_operand = true;
                }
                Some(Partition('?')) | Some(Token::Operator(_)) => {
                    expect_operand = true;
                }
                // WA defect 1 + plan R4: `is` / `as` take a TYPE NAME
                // (`is [not] <type>` in the parser, `as <scalar type>` for
                // casts, both extended by M2 with the reference-form struct
                // types). The name is the operand's tail, so consume it here
                // and mark the operand complete: the `{` of `if a is u8 {`
                // then starts the block instead of being read as a map
                // literal. `ref <Name>` is a TWO-token tail (`l as ref
                // Point`, plan D7) — consuming only `ref` used to leave the
                // name stranded, ending the extent mid-conversion and
                // desynchronizing the statement scan.
                Some(Keyword(KwTy::Is)) => {
                    i = self.scan_is_tail(i);
                    expect_operand = false;
                    continue;
                }
                Some(Keyword(KwTy::As)) => {
                    i = self.scan_as_tail(i);
                    expect_operand = false;
                    continue;
                }
                // M3-container: `list<T>` / `map<K, V>` / `tuple<...>` inside
                // annotations (`debug var m: map<u64, u64> = ..`) must not let
                // their inner `,` terminate the statement at depth 0. Scoped
                // strictly to these three keywords followed by `<` so ordinary
                // `<` comparisons (`if a < b`, `require 1, a < b`) never enter.
                Some(Keyword(KwTy::List | KwTy::Map | KwTy::Tuple))
                    if matches!(self.tk(i + 1), Some(Operator(OpTy::LT))) =>
                {
                    i = self.skip_angle_group(i + 1);
                    expect_operand = false;
                    continue;
                }
                Some(Keyword(
                    KwTy::Assign
                    | KwTy::AsgAdd
                    | KwTy::AsgSub
                    | KwTy::AsgMul
                    | KwTy::AsgDiv
                    | KwTy::Dot
                    | KwTy::Colon
                    | KwTy::DColon
                    | KwTy::Arrow
                    | KwTy::Not
                    | KwTy::And
                    | KwTy::Or,
                )) => {
                    expect_operand = true;
                }
                Some(Keyword(KwTy::If)) | Some(Keyword(KwTy::While)) if expect_operand => {
                    i = self.scan_if_extent(i)?;
                    expect_operand = false;
                    continue;
                }
                Some(Keyword(KwTy::Abort | KwTy::End | KwTy::Break | KwTy::Continue))
                    if expect_operand =>
                {
                    i += 1;
                    break;
                }
                // `include` is a hard keyword (plan §preprocess). A function-body
                // `include "path"` is never spliced (depth ≥ 2) — the compile
                // fails later as keyword misuse; here it only needs a correct
                // statement extent: the keyword plus its path string, then the
                // statement ends, so flavor statements after it keep exact
                // bounds in both artifacts.
                Some(Keyword(KwTy::Include)) if expect_operand => {
                    i += 1;
                    if matches!(self.tk(i), Some(Bytes(_))) {
                        i += 1;
                    }
                    break;
                }
                // Complete value keywords (`nil`, `true`, `false`, `self`,
                // `this`, `upper`, `super` are operands in their own right —
                // the parser accepts them where a value is expected; `upper`
                // joins with the §7.3 keyword registry so an `upper` operand
                // cannot break the extent).
                Some(Keyword(
                    KwTy::Nil
                    | KwTy::True
                    | KwTy::False
                    | KwTy::Self_
                    | KwTy::This
                    | KwTy::Upper
                    | KwTy::Super,
                )) => {
                    if expect_operand {
                        expect_operand = false;
                    } else {
                        break;
                    }
                }
                Some(Keyword(_)) if expect_operand => {
                    // operand-start keywords (log/var/return/require/throw/
                    // assert/..) keep waiting for the operand itself
                }
                Some(Keyword(_)) => break,
                Some(Identifier(_))
                | Some(RawIdentifier(_))
                | Some(Integer(_))
                | Some(IntegerWithSuffix(..))
                | Some(Character(_))
                | Some(Bytes(_))
                | Some(Address(_)) => {
                    if expect_operand {
                        expect_operand = false;
                    } else {
                        break;
                    }
                }
                // Any other partition (`;`, `:`, `<`, ...) cannot continue an
                // operand here; treat it as the statement boundary.
                Some(Partition(_)) => break,
                None => break,
            }
            i += 1;
        }
        Ok(i)
    }

    /// WA defect 1 + plan R4: the `is [not] [ref] <type>` operand tail. The
    /// type name is the operand's tail, so consuming it here marks the
    /// operand complete: the `{` of `if a is u8 {` then starts the block
    /// instead of being read as a map literal. `ref <Name>` is a TWO-token
    /// tail (`l as ref Point`, plan D7) — consuming only `ref` used to leave
    /// the name stranded, ending the extent mid-conversion and
    /// desynchronizing the statement scan. Exactly ONE type token follows
    /// the head (two for `ref Name`): `list` / `map` / `nil`, a scalar type
    /// keyword, or an identifier-shaped name (`ValueTy::from_name` —
    /// `lang/syntax/expr.rs`; struct names since M2). No `<...>` tail here:
    /// the parse's `is` arm never accepts a parameterized container
    /// (`is list<T>` is a directed error, plan §3.6 D9), and a `<` after the
    /// type belongs to the expression level (comparison). The angle-group
    /// skip that used to sit below misfired on `is u64 < n` shapes exactly
    /// like the `as` one did.
    ///
    /// Returns the index after the consumed tail.
    fn scan_is_tail(&self, i: usize) -> usize {
        let mut i = i + 1; // `is`
        if matches!(self.tk(i), Some(Keyword(KwTy::Not))) {
            i += 1;
        }
        if matches!(self.tk(i), Some(Keyword(KwTy::Ref))) {
            i += 1;
        }
        if is_type_name_token(self.tk(i))
            || matches!(self.tk(i), Some(Identifier(_)) | Some(RawIdentifier(_)))
        {
            i += 1;
        }
        i
    }

    /// The `as <type>` cast operand tail: one type token (two for
    /// `ref Name`, plus a `<...>` container annotation tail for container
    /// heads) — a scalar type keyword, a container type, or an
    /// identifier-shaped name (the struct decode target, mirroring the `is`
    /// branch and the parser's struct-type positions). Leaving the name
    /// unconsumed would desynchronize the extent scan and strand the
    /// following `)`. §7.3.1: a raw identifier (escaped keyword-named
    /// struct) counts too. Returns the index after the consumed tail.
    fn scan_as_tail(&self, i: usize) -> usize {
        let mut i = i + 1; // `as`
        if matches!(self.tk(i), Some(Keyword(KwTy::Ref))) {
            i += 1;
        }
        if is_type_name_token(self.tk(i))
            || matches!(self.tk(i), Some(Identifier(_)) | Some(RawIdentifier(_)))
        {
            // Mirror the parse's cast arm (`lang/syntax/expr.rs`): only
            // `as list<..>` / `as map<..>` / `as tuple<..>` take a `<...>`
            // container-annotation tail. After a scalar or struct type a `<`
            // is an ordinary comparison operator (`assert x as u16 < 10000`,
            // the defi flashloan/cpmm construct bodies): reading it as an
            // annotation made skip_angle_group run ahead for a `>` that
            // never comes and strand the next statement's `)` as a
            // zero-extent statement, spinning the body loop forever.
            let head_container = matches!(
                self.tk(i),
                Some(Keyword(KwTy::List | KwTy::Map | KwTy::Tuple))
            );
            i += 1;
            if head_container && matches!(self.tk(i), Some(Operator(OpTy::LT))) {
                i = self.skip_angle_group(i);
            }
        }
        i
    }

    /// Skip a balanced `<...>` container type-argument group starting at
    /// `self.tk(i) == Operator(OpTy::LT)`. Handles `>>` (`OpTy::BSHR`) closing
    /// two nested levels and stops before `{` / `}` / `)` / EOF so malformed
    /// annotations never hang or swallow a body.
    fn skip_angle_group(&self, i: usize) -> usize {
        if !matches!(self.tk(i), Some(Operator(OpTy::LT))) {
            return i;
        }
        let mut depth = 1usize;
        let mut j = i + 1;
        while j < self.n() && depth > 0 {
            match self.tk(j) {
                Some(Operator(OpTy::LT)) => {
                    depth += 1;
                    j += 1;
                }
                Some(Operator(OpTy::GT)) => {
                    depth -= 1;
                    j += 1;
                }
                Some(Operator(OpTy::BSHR)) => {
                    depth = depth.saturating_sub(2);
                    j += 1;
                }
                Some(Partition('{' | '}' | ')')) => break,
                _ => j += 1,
            }
        }
        j
    }

    /// Copy a balanced bracket group starting at `i` (which must be `open`),
    /// returning (index after close, indices of the copied tokens, `i`'s
    /// opening included).
    fn copy_balanced(&mut self, i: usize, open: char) -> Ret<(usize, Vec<usize>)> {
        let close = match open {
            '(' => ')',
            '{' => '}',
            '[' => ']',
            _ => return errf!("internal: unsupported bracket"),
        };
        let mut depth = 0usize;
        let mut copied = Vec::new();
        let mut j = i;
        while j < self.n() {
            if let Some(Partition(c)) = self.tk(j) {
                if *c == open {
                    depth += 1;
                } else if *c == close {
                    depth -= 1;
                    copied.push(j);
                    if depth == 0 {
                        return Ok((j + 1, copied));
                    }
                    j += 1;
                    continue;
                }
            }
            copied.push(j);
            j += 1;
        }
        errf!("{}bracket not closed (missing '{}')", self.pos(i), close)
    }

    /// Skip a balanced bracket group starting at `i`, no emission.
    fn skip_balanced(&self, i: usize, open: char) -> (usize, Vec<Token>) {
        let close = match open {
            '(' => ')',
            '{' => '}',
            _ => ']',
        };
        let mut depth = 0usize;
        let mut j = i;
        while j < self.n() {
            if let Some(Partition(c)) = self.tk(j) {
                if *c == open {
                    depth += 1;
                } else if *c == close {
                    depth -= 1;
                    if depth == 0 {
                        return (j + 1, Vec::new());
                    }
                }
            }
            j += 1;
        }
        (self.n(), Vec::new())
    }
}

fn flavor_name(f: Flavor) -> &'static str {
    match f {
        Flavor::Debug => "debug",
        Flavor::Release => "release",
    }
}

#[cfg(test)]
mod flavor_tests {
    use super::*;
    use crate::lang::Tokenizer;

    fn strip(src: &str, flavor: Flavor) -> Ret<(Vec<Token>, FlavorInfo)> {
        let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans()?;
        let (out, _, info) = strip_for_flavor(tokens, spans, flavor, Some("t.fitsh"))?;
        Ok((out, info))
    }

    fn tokenize(src: &str) -> Vec<Token> {
        Tokenizer::new(src.as_bytes()).parse().unwrap()
    }

    /// Soft separators (`,`) are normalized by the tokenizer, so expected
    /// sources may not carry stray commas.
    fn assert_tokens_eq(got: &[Token], want_src: &str) {
        let want = tokenize(want_src);
        assert_eq!(
            got, want,
            "\ngot:  {got:?}\nwant: {want:?}\nwant src: {want_src}"
        );
    }

    #[test]
    fn no_markers_pass_through_identically() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function f() -> u64 { return 1 }\n}\ndebug sec { test t { call { } } }\n";
        for flavor in [Flavor::Debug, Flavor::Release] {
            let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
            let (out, out_spans, info) = strip_for_flavor(tokens, spans, flavor, None).unwrap();
            let (want, want_spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
            assert_eq!(out, want, "{flavor:?}");
            assert_eq!(out_spans, want_spans);
            assert!(!info.markers_present);
        }
    }

    const BASE: &str = "pragma fitsh 1.0.0\ncontract C {\n    function f(x: u64) -> u64 {\n        var a = 0\n        debug a = a + 2\n        release a = a + 1\n        release {\n            a += 3\n        }\n        debug {\n            log('d', [a, a * 2])\n        }\n        log('a', a)\n        return a\n    }\n}\n";

    #[test]
    fn statements_and_blocks_split_by_flavor() {
        let (rel, info) = strip(BASE, Flavor::Release).unwrap();
        assert!(info.markers_present);
        // 'a' is a single character, so it keeps the Character token form
        assert_tokens_eq(
            &rel,
            "pragma fitsh 1.0.0 contract C { function f ( x : u64 ) -> u64 { var a = 0 a = a + 1 a += 3 log ( 'a' , a ) return a } }",
        );
        let (dbg, _) = strip(BASE, Flavor::Debug).unwrap();
        assert_tokens_eq(
            &dbg,
            "pragma fitsh 1.0.0 contract C { function f ( x : u64 ) -> u64 { var a = 0 a = a + 2 log ( 'd' , [ a , a * 2 ] ) log ( 'a' , a ) return a } }",
        );
    }

    /// GP-T1: `print` is no longer a keyword. Every occurrence is generic
    /// unknown syntax — a deterministic compile failure in plain code,
    /// inside debug code, and inside a macro body (the body expands
    /// unprocessed), in both flavors. No print-specific diagnostic remains.
    #[test]
    fn print_is_not_a_keyword_fails_everywhere() {
        let sources = [
            // plain code
            "pragma fitsh 1.0.0\ncontract C {\n    function f() { print 1 }\n}\n",
            // inside a debug statement
            "pragma fitsh 1.0.0\ncontract C {\n    function f() { debug print 1 }\n}\n",
            // inside a debug block
            "pragma fitsh 1.0.0\ncontract C {\n    function f() { debug { print 1 } }\n}\n",
            // inside a `function debug` half
            "pragma fitsh 1.0.0\ncontract C {\n    function debug f() { print 1 }\n}\n",
            // inside a macro body (only expands — and fails — when called)
            "pragma fitsh 1.0.0\ncontract C {\n    define m($v) {\n        print $v\n    }\n    function f() { m(1) }\n}\n",
        ];
        for src in sources {
            let err = match crate::fitshc::compile_with_rv64im(src, &[]) {
                Ok(_) => panic!("'print' must fail as unknown syntax: {src}"),
                Err(e) => e.to_string(),
            };
            assert!(
                !err.contains("'print' is only legal"),
                "print-specific legality diagnostic survived: {err}"
            );
            assert!(
                !err.contains("'print' is not legal inside a macro body"),
                "print-specific macro diagnostic survived: {err}"
            );
        }
    }

    /// WP2 F2.6: a macro body with a nested composite literal must close on
    /// ITS OWN brace, not the literal's.  The old first-`}` law ended the
    /// scan mid-body, the macro's closing brace then closed the contract
    /// early, and the `function debug` after the define was recorded with
    /// contract `""` instead of `C`. (T11: the inner literal is written in
    /// the spaced form — the tight `1:2` spelling is now an amount literal.)
    #[test]
    fn macro_body_brace_depth_keeps_contract_attribution() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    define m($o) {\n        bind $o = { 1 : 2 }\n    }\n    function debug x() { }\n}\n";
        let want_debug_only = vec![("C".to_string(), "x".to_string())];
        let (dbg, info) = strip(src, Flavor::Debug).unwrap();
        assert_eq!(info.debug_only_funcs, want_debug_only);
        let (rel, info2) = strip(src, Flavor::Release).unwrap();
        assert_eq!(info2.debug_only_funcs, want_debug_only);
        // Kept artifact: the define passes through opaquely, inner braces
        // intact; the marker is stripped from the kept half.
        assert_tokens_eq(
            &dbg,
            "pragma fitsh 1.0.0 contract C { define m ( $o ) { bind $o = { 1 : 2 } } function x ( ) { } }",
        );
        assert_tokens_eq(
            &rel,
            "pragma fitsh 1.0.0 contract C { define m ( $o ) { bind $o = { 1 : 2 } } }",
        );
    }

    /// Regression: a brace composite used as a call argument (`f(Point { x: 1 })`)
    /// sits at bracket depth > 0. The old depth-0-only rule ended the extent at
    /// the literal's `{`; the statement scanner then met the stranded `)` at
    /// depth 0 and returned without advancing — an infinite compile loop. The
    /// flavor strip must terminate and pass the tokens through unchanged.
    #[test]
    fn composite_literal_call_arg_terminates_scan() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function g() -> u64 {\n        var p = f(Point { x: 0, y: 1 })\n        return scale(b as Point, 1) as bytes\n    }\n}\n";
        for flavor in [Flavor::Debug, Flavor::Release] {
            let (out, _) = strip(src, flavor).unwrap();
            assert_tokens_eq(
                &out,
                "pragma fitsh 1.0.0 contract C { function g ( ) -> u64 { var p = f ( Point { x : 0 , y : 1 } ) return scale ( b as Point , 1 ) as bytes } }",
            );
        }
    }

    /// WP2 F2.7: the marked-function name extraction skips the `inline`
    /// modifier — `function inline debug a()` records the name `a` (the old
    /// first-identifier law recorded the modifier `inline`).
    #[test]
    fn inline_modifier_skipped_in_marked_name_extraction() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function inline debug a() { }\n}\n";
        let want = vec![("C".to_string(), "a".to_string())];
        let (dbg, info) = strip(src, Flavor::Debug).unwrap();
        assert_eq!(
            info.debug_only_funcs, want,
            "debug half keeps the real name"
        );
        let (rel, info2) = strip(src, Flavor::Release).unwrap();
        assert_eq!(info2.debug_only_funcs, want);
        assert_tokens_eq(
            &dbg,
            "pragma fitsh 1.0.0 contract C { function inline a ( ) { } }",
        );
        assert_tokens_eq(&rel, "pragma fitsh 1.0.0 contract C { }");
    }

    const PAIR: &str = "pragma fitsh 1.0.0\ncontract C {\n    function external debug tag(v: u64) { log('d', v) }\n    function external release tag(v: u64) { log('r', v) }\n    function debug only() { }\n    function plain() { }\n}\n";

    #[test]
    fn function_pairs_keep_one_half_each() {
        let (rel, info) = strip(PAIR, Flavor::Release).unwrap();
        assert_eq!(
            info.debug_only_funcs,
            vec![("C".to_string(), "only".to_string())]
        );
        assert!(info.release_only_funcs.is_empty());
        assert_tokens_eq(
            &rel,
            "pragma fitsh 1.0.0 contract C { function external tag ( v : u64 ) { log ( 'r' , v ) } function plain ( ) { } }",
        );

        let (dbg, info2) = strip(PAIR, Flavor::Debug).unwrap();
        assert_eq!(
            info2.debug_only_funcs,
            vec![("C".to_string(), "only".to_string())]
        );
        assert_tokens_eq(
            &dbg,
            "pragma fitsh 1.0.0 contract C { function external tag ( v : u64 ) { log ( 'd' , v ) } function only ( ) { } function plain ( ) { } }",
        );
    }

    #[test]
    fn pair_signature_mismatch_is_an_error() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function debug tag(v: u64) { }\n    function release tag(v: u32) { }\n}\n";
        for flavor in [Flavor::Debug, Flavor::Release] {
            let err = match strip(src, flavor) {
                Ok(_) => panic!("expected pair mismatch ({flavor:?})"),
                Err(e) => e.to_string(),
            };
            assert!(err.contains("signatures differ"), "{err}");
            assert!(err.contains("'tag'"), "{err}");
        }
    }

    #[test]
    fn variables_named_debug_still_work() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function f() -> u64 {\n        var debug = 3\n        debug = debug + 1\n        return debug(debug)\n    }\n}\n";
        for flavor in [Flavor::Debug, Flavor::Release] {
            let (out, info) = strip(src, flavor).unwrap();
            assert!(!info.markers_present, "{flavor:?}");
            assert_eq!(out, tokenize(src), "{flavor:?}");
        }
    }

    #[test]
    fn markers_inside_if_and_while_blocks() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function f(x: u64) {\n        if x > 0 {\n            debug log(\"pos\", x)\n        } else if x < 0 {\n            release log(\"neg\", x)\n        } else {\n            log(\"zero\", x)\n        }\n        while x > 0 { debug x = x - 1 }\n    }\n}\n";
        let (rel, _) = strip(src, Flavor::Release).unwrap();
        assert_tokens_eq(
            &rel,
            "pragma fitsh 1.0.0 contract C { function f ( x : u64 ) { if x > 0 { } else if x < 0 { log ( \"neg\" , x ) } else { log ( \"zero\" , x ) } while x > 0 { } } }",
        );
        let (dbg, _) = strip(src, Flavor::Debug).unwrap();
        assert_tokens_eq(
            &dbg,
            "pragma fitsh 1.0.0 contract C { function f ( x : u64 ) { if x > 0 { log ( \"pos\" , x ) } else if x < 0 { } else { log ( \"zero\" , x ) } while x > 0 { x = x - 1 } } }",
        );
    }

    /// WA defect 1: a BARE type test in front of a block — `if a is u8 {` —
    /// must end its condition at the type name. The scanner used to keep
    /// waiting for an operand after `is`, so the block's `{` was read as a
    /// MAP LITERAL: the function body drifted and the whole file failed with
    /// `if statement missing '{' block`. `is`, `is not` and `as` all take a
    /// type name, so all three end the operand here.
    #[test]
    fn bare_is_type_condition_keeps_the_block_brace() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function external ircode t(a: u64) -> u64 {\n        if a is u8 {\n            return 1\n        }\n        return 0\n    }\n}\n";
        for flavor in [Flavor::Debug, Flavor::Release] {
            let (out, _) = strip(src, flavor).unwrap();
            // No markers: the artifact is the input token stream verbatim.
            assert_eq!(out, tokenize(src), "{flavor:?}");
        }
    }

    /// The `is not <type>` short form and a cast condition (`as <type>`)
    /// carry the same operator/type tail — pin both spellings.
    #[test]
    fn bare_is_not_type_and_as_cast_conditions_keep_the_block_brace() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function external ircode t(a: u64) -> u64 {\n        if a is not u8 {\n            return 1\n        }\n        if a as u8 == 1 {\n            return 2\n        }\n        while a as u8 > 0 {\n            a = a - 1\n        }\n        return 0\n    }\n}\n";
        for flavor in [Flavor::Debug, Flavor::Release] {
            let (out, _) = strip(src, flavor).unwrap();
            assert_eq!(out, tokenize(src), "{flavor:?}");
        }
    }

    /// The composite spellings (`is list`/`is map`/`is nil`, and the
    /// identifier-shaped `is compo`) and a test inside a marked statement
    /// keep working — the type-name fix must not regress the operand
    /// keywords that were already complete.
    #[test]
    fn is_composite_types_still_end_the_operand() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function external t(a: bytes, b: u64) -> u64 {\n        if a is bytes {\n            debug log('b', b)\n        }\n        if b is nil {\n            return 0\n        }\n        if b is not nil {\n            return 1\n        }\n        if a is compo {\n            return 3\n        }\n        return 2\n    }\n}\n";
        let (rel, _) = strip(src, Flavor::Release).unwrap();
        assert_tokens_eq(
            &rel,
            "pragma fitsh 1.0.0 contract C { function external t ( a : bytes , b : u64 ) -> u64 { if a is bytes { } if b is nil { return 0 } if b is not nil { return 1 } if a is compo { return 3 } return 2 } }",
        );
        let (dbg, _) = strip(src, Flavor::Debug).unwrap();
        assert_tokens_eq(
            &dbg,
            "pragma fitsh 1.0.0 contract C { function external t ( a : bytes , b : u64 ) -> u64 { if a is bytes { log ( 'b' , b ) } if b is nil { return 0 } if b is not nil { return 1 } if a is compo { return 3 } return 2 } }",
        );
    }

    /// The pinning acceptance: the bare form and the parenthesized form are
    /// the SAME program — the whole-file compile yields identical contract
    /// bytes (the corpus worked around the defect by adding the parens).
    #[test]
    fn bare_and_parenthesized_is_type_compile_identically() {
        let bare = "pragma fitsh 1.0.0\ncontract C {\n    function external ircode t(a: u64) -> u64 {\n        if a is u8 {\n            return 1\n        }\n        return 0\n    }\n}\n";
        let parenthesized = "pragma fitsh 1.0.0\ncontract C {\n    function external ircode t(a: u64) -> u64 {\n        if (a is u8) {\n            return 1\n        }\n        return 0\n    }\n}\n";
        let bare_out = crate::fitshc::compile(bare).expect("bare `is <type>` form compiles");
        let paren_out = crate::fitshc::compile(parenthesized).expect("parenthesized form compiles");
        assert_eq!(
            bare_out.0.into_sto(),
            paren_out.0.into_sto(),
            "bare and parenthesized `is <type>` must compile to the same bytes"
        );
    }

    #[test]
    fn debug_code_errors_surface_in_both_flavors() {
        // A syntax error inside debug code must fail the compile in every
        // mode: pass 1 is the full debug compile, and the release artifact is
        // only built after it succeeded (so release can never hide debug
        // errors).
        let unclosed =
            "pragma fitsh 1.0.0\ncontract C {\n    function f() { debug { log('x', 1) }\n}\n";
        let err = match crate::fitshc::compile_with_rv64im(unclosed, &[]) {
            Ok(_) => panic!("expected compile error for unclosed debug block"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("closed"), "{err}");
        let bad_stmt = "pragma fitsh 1.0.0\ncontract C {\n    function f() { debug var 3 }\n}\n";
        let err2 = match crate::fitshc::compile_with_rv64im(bad_stmt, &[]) {
            Ok(_) => panic!("expected compile error for broken debug statement"),
            Err(e) => e.to_string(),
        };
        assert!(err2.contains("format invalid"), "{err2}");
    }

    #[test]
    fn release_artifact_matches_handwritten_stripped_source() {
        let with_markers = r##"pragma fitsh 1.0.0
contract C {
    function load(k: bytes) -> u64 {
        var v = storage_load(k)
        if v is nil {
            debug log("miss", k)
            return 0
        }
        debug log('v', v)
        release v = v + 1
        return v
    }
}
"##;
        // Note: only the `debug log(..)` statements are debug-marked; the
        // `return 0` below it stays unmarked (both flavors).
        let handwritten_release = r#"pragma fitsh 1.0.0
contract C {
    function load(k: bytes) -> u64 {
        var v = storage_load(k)
        if v is nil {
            return 0
        }
        v = v + 1
        return v
    }
}
"#;
        let handwritten_debug = r##"pragma fitsh 1.0.0
contract C {
    function load(k: bytes) -> u64 {
        var v = storage_load(k)
        if v is nil {
            log("miss", k)
            return 0
        }
        log('v', v)
        return v
    }
}
"##;
        let (rel, _) = strip(with_markers, Flavor::Release).unwrap();
        assert_tokens_eq(&rel, handwritten_release);
        let (dbg, _) = strip(with_markers, Flavor::Debug).unwrap();
        assert_tokens_eq(&dbg, handwritten_debug);
    }

    /// T7 acceptance: the release artifact is byte-identical to compiling a
    /// source where debug statements/blocks, the debug-half function and the
    /// top-level debug section were deleted by hand (and the release-half
    /// bodies' markers removed).
    #[test]
    fn release_artifact_bytes_match_hand_stripped_compile() {
        let with_markers = r##"pragma fitsh 1.0.0
contract C {
    const RENT = 100

    function debug probe() { log('d', 1) }

    function external impl(n: u64) -> u64 {
        debug log("enter", n)
        var v = n
        debug {
            log("vv", [v, v * 2])
        }
        release v = v + 1
        release {
            v += 3
        }
        log('a', v)
        return v
    }

    function release probe() { log('r', 1) }
}

debug tests {
    test t { call { } }
}
"##;
        let hand_stripped = r#"pragma fitsh 1.0.0
contract C {
    const RENT = 100

    function external impl(n: u64) -> u64 {
        var v = n
        v = v + 1
        v += 3
        log('a', v)
        return v
    }

    function probe() { log('r', 1) }
}
"#;
        let a = crate::fitshc::compile_with_rv64im(with_markers, &[])
            .unwrap_or_else(|e| panic!("with markers: {e}"))
            .0
            .into_sto();
        let b = crate::fitshc::compile_with_rv64im(hand_stripped, &[])
            .unwrap_or_else(|e| panic!("hand stripped: {e}"))
            .0
            .into_sto();
        assert_eq!(
            field::Encode::encode(&a),
            field::Encode::encode(&b),
            "release artifact must equal the hand-stripped compile byte for byte"
        );
    }

    /// Function pairs: each artifact keeps exactly one half under the same
    /// selector, the debug-only function exists only in the debug artifact,
    /// and the two artifacts differ.
    #[test]
    fn pair_halves_index_per_artifact() {
        let src = r#"pragma fitsh 1.0.0
contract C {
    function external debug impl(n: u64) -> u64 { return n + 1 }
    function external release impl(n: u64) -> u64 { return n + 2 }
    function debug only() { log('d', 0) }
    function external stable() -> u64 { return 7 }
}
"#;
        let fc = super::super::compiler::compile_with_rv64im_flavor_at(
            Some("t.fitsh"),
            src,
            &[],
            &[],
            &[],
            false,
            &[],
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let debug_sto = fc.debug.0.into_sto();
        let release_sto = fc.release.0.into_sto();
        assert_ne!(
            field::Encode::encode(&debug_sto),
            field::Encode::encode(&release_sto)
        );
        let impl_sign = crate::rt::calc_func_sign("impl");
        let stable_sign = crate::rt::calc_func_sign("stable");
        let only_sign = crate::rt::calc_func_sign("only");
        let find = |sto: &crate::contract::ContractSto, sign: [u8; 4]| {
            sto.userfuncs
                .iter()
                .find(|f| f.sign.0 == sign)
                .map(|f| f.code_stuff.data.clone())
        };
        let d_impl = find(&debug_sto, impl_sign).expect("debug artifact keeps the debug half");
        let r_impl =
            find(&release_sto, impl_sign).expect("release artifact keeps the release half");
        assert!(find(&debug_sto, stable_sign).is_some());
        assert!(find(&release_sto, stable_sign).is_some());
        // The debug-only function exists only in the debug artifact.
        assert!(find(&debug_sto, only_sign).is_some());
        assert!(find(&release_sto, only_sign).is_none());
        // The halves really are the two different bodies (n+1 vs n+2), seen
        // through the compiled bytecode, not just the table layout.
        assert_ne!(d_impl, r_impl);
        assert_eq!(
            fc.info.debug_only_funcs,
            vec![("C".to_string(), "only".to_string())]
        );
    }

    /// A debug/release marker inside an external (`.fi`) body file is
    /// stripped with the compile's flavor; the signature comparison sees the
    /// marker-free form on both sides, and a marked bodyless declaration
    /// pairs with a marked body file.
    #[test]
    fn external_body_file_carries_markers() {
        use super::super::state::{ExternalBody, ExternalHeader};
        let entry = r#"pragma fitsh 1.0.0
contract C {
    function debug probe()
    function external impl(n: u64) -> u64
}
"#;
        let probe_body = r#"function probe() {
    log('d', 0)
}
"#;
        let impl_body = r##"function external impl(n: u64) -> u64 {
    debug log("dbg", n)
    release log("rel", n)
    return n
}
"##;
        let bodies = [
            ExternalBody {
                name: "probe".to_string(),
                file: "probe.fi".to_string(),
                text: probe_body.to_string(),
            },
            ExternalBody {
                name: "impl".to_string(),
                file: "impl.fi".to_string(),
                text: impl_body.to_string(),
            },
        ];
        let fc = super::super::compiler::compile_with_rv64im_flavor_at(
            Some("t.fitsh"),
            entry,
            &[],
            &bodies,
            &[] as &[ExternalHeader],
            false,
            &[],
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let debug_sto = fc.debug.0.into_sto();
        let release_sto = fc.release.0.into_sto();
        let sign = crate::rt::calc_func_sign("impl");
        let d = debug_sto
            .userfuncs
            .iter()
            .find(|f| f.sign.0 == sign)
            .expect("debug half");
        let r = release_sto
            .userfuncs
            .iter()
            .find(|f| f.sign.0 == sign)
            .expect("release half");
        assert_ne!(d.code_stuff.data, r.code_stuff.data);
    }

    // Regression (audit): statement-level markers carried ONLY by a .fi body
    // — the entry token stream reports `markers_present == false`, and the
    // two-pass shortcut must not reuse pass 1 (debug statements) as the
    // release artifact.
    #[test]
    fn external_body_markers_force_release_pass() {
        use super::super::state::{ExternalBody, ExternalHeader};
        use field::Encode as _;
        let entry = r#"pragma fitsh 1.0.0
contract C {
    function external check() -> u64
}
"#;
        let body = r##"function external check() -> u64 {
    debug log("dbg", 1)
    return 7
}
"##;
        let stripped = r#"function external check() -> u64 {
    return 7
}
"#;
        let mk = |file: &str, text: &str| {
            vec![ExternalBody {
                name: "check".to_string(),
                file: file.to_string(),
                text: text.to_string(),
            }]
        };
        let fc = super::super::compiler::compile_with_rv64im_flavor_at(
            Some("t.fitsh"),
            entry,
            &[],
            &mk("check.fi", body),
            &[] as &[ExternalHeader],
            false,
            &[],
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            fc.info.markers_present,
            "body-only markers must surface in FlavorInfo"
        );
        // The release artifact compiles the hand-stripped body: the debug
        // statement must be gone (byte-identical sto).
        let fc_ref = super::super::compiler::compile_with_rv64im_flavor_at(
            Some("t.fitsh"),
            entry,
            &[],
            &mk("check.fi", stripped),
            &[] as &[ExternalHeader],
            false,
            &[],
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let rel = fc.release.0.into_sto().encode();
        let rel_ref = fc_ref.release.0.into_sto().encode();
        assert_eq!(rel, rel_ref, "release must match the hand-stripped body");
        // The debug artifact keeps the debug statement (differs from release).
        let dbg = fc.debug.0.into_sto().encode();
        assert_ne!(dbg, rel, "debug artifact must keep the debug statement");
    }

    // ---------------- HVM: multi-argument abstract hooks ----------------

    /// A multi-argument hook must not interrupt the scan: marked functions
    /// *after* the hook keep their contract attribution (the pair works and
    /// the debug-only half is reported under "C"), and the hook bodies'
    /// markers are stripped like any function body's. Hooks both before and
    /// after the marked functions are covered (the pre-fix workaround
    /// layout — every marker before any hook — must stay green too).
    const MULTI_HOOK: &str = r##"pragma fitsh 1.0.0
contract C {
    abstract PermitHACD(to: address, count: u32, names: bytes) {
        debug log("permit", count)
        release {
            log("permit-rel", count)
        }
        if count > 0 {
            debug log("small", count)
        }
        require 1501, count > 0
    }
    function external debug impl(n: u64) -> u64 { return n + 1 }
    function external release impl(n: u64) -> u64 { return n + 2 }
    function debug only() { log('d', 0) }
    abstract PayableAsset(from: address, serial: u64, units: u64) {
        debug log("pay", serial)
        release log("pay-rel", units)
    }
}
"##;

    #[test]
    fn multi_arg_hook_keeps_scope_and_strips_body_markers() {
        let (rel, info) = strip(MULTI_HOOK, Flavor::Release).unwrap();
        assert!(info.markers_present);
        assert_eq!(
            info.debug_only_funcs,
            vec![("C".to_string(), "only".to_string())],
            "the debug-only half after the hook must carry the contract name"
        );
        assert!(info.release_only_funcs.is_empty());
        assert_tokens_eq(
            &rel,
            "pragma fitsh 1.0.0 contract C { abstract PermitHACD ( to : address , count : u32 , names : bytes ) { log ( \"permit-rel\" , count ) if count > 0 { } require 1501 , count > 0 } function external impl ( n : u64 ) -> u64 { return n + 2 } abstract PayableAsset ( from : address , serial : u64 , units : u64 ) { log ( \"pay-rel\" , units ) } }",
        );

        let (dbg, info2) = strip(MULTI_HOOK, Flavor::Debug).unwrap();
        assert_eq!(
            info2.debug_only_funcs,
            vec![("C".to_string(), "only".to_string())]
        );
        assert_tokens_eq(
            &dbg,
            "pragma fitsh 1.0.0 contract C { abstract PermitHACD ( to : address , count : u32 , names : bytes ) { log ( \"permit\" , count ) if count > 0 { log ( \"small\" , count ) } require 1501 , count > 0 } function external impl ( n : u64 ) -> u64 { return n + 1 } function only ( ) { log ( 'd' , 0 ) } abstract PayableAsset ( from : address , serial : u64 , units : u64 ) { log ( \"pay\" , serial ) } }",
        );
    }

    /// End to end: marked halves around multi-argument hooks compile per
    /// artifact — each keeps exactly one `impl` half under the same selector
    /// with different bodies, the debug-only function exists only in the
    /// debug artifact, and the info carries the real contract name.
    #[test]
    fn multi_arg_hook_pair_halves_compile_per_artifact() {
        let src = r##"pragma fitsh 1.0.0
contract C {
    abstract PermitHACD(to: address, count: u32, names: bytes) {
        debug log("permit-dbg", count)
        require 1501, count > 0
    }
    function external debug impl(n: u64) -> u64 { return n + 1 }
    function external release impl(n: u64) -> u64 { return n + 2 }
    function debug only() { log('d', 0) }
    function external stable() -> u64 { return 7 }
    abstract Construct(data: bytes) {
        debug log("ctor", data)
        release log("ctor-rel", data)
    }
}
"##;
        let fc = super::super::compiler::compile_with_rv64im_flavor_at(
            Some("t.fitsh"),
            src,
            &[],
            &[],
            &[],
            false,
            &[],
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            fc.info.debug_only_funcs,
            vec![("C".to_string(), "only".to_string())]
        );
        let debug_sto = fc.debug.0.into_sto();
        let release_sto = fc.release.0.into_sto();
        let impl_sign = crate::rt::calc_func_sign("impl");
        let stable_sign = crate::rt::calc_func_sign("stable");
        let only_sign = crate::rt::calc_func_sign("only");
        let find = |sto: &crate::contract::ContractSto, sign: [u8; 4]| {
            sto.userfuncs
                .iter()
                .find(|f| f.sign.0 == sign)
                .map(|f| f.code_stuff.data.clone())
        };
        let d_impl = find(&debug_sto, impl_sign).expect("debug artifact keeps the debug half");
        let r_impl =
            find(&release_sto, impl_sign).expect("release artifact keeps the release half");
        assert_ne!(d_impl, r_impl);
        assert!(find(&debug_sto, stable_sign).is_some());
        assert!(find(&release_sto, stable_sign).is_some());
        assert!(find(&debug_sto, only_sign).is_some());
        assert!(find(&release_sto, only_sign).is_none());
        // The hook bodies really were flavor-processed: the Construct hook's
        // compiled code differs between the artifacts (debug log kept vs the
        // release log kept).
        let hook_of = |sto: &crate::contract::ContractSto| {
            sto.abstcalls
                .as_list()
                .iter()
                .find(|a| a.sign[0] == crate::rt::AbstCall::Construct.uint())
                .map(|a| a.code_stuff.data.clone())
        };
        let d_hook = hook_of(&debug_sto).expect("Construct hook in debug artifact");
        let r_hook = hook_of(&release_sto).expect("Construct hook in release artifact");
        assert_ne!(d_hook, r_hook);
    }

    /// T7 acceptance for the hook path: the release artifact is byte-for-byte
    /// the compile of the hand-stripped source (hook-body markers deleted or
    /// unmarked, marked halves resolved, debug-only half and its section gone
    /// is *not* required here — the top-level debug section stays in both).
    #[test]
    fn multi_arg_hook_release_bytes_match_hand_stripped_compile() {
        let with_markers = r##"pragma fitsh 1.0.0
contract C {
    abstract PermitHACD(to: address, count: u32, names: bytes) {
        debug log("permit", count)
        release log("permit-rel", count)
        require 1501, count > 0
    }
    function external debug probe() { log('d', 1) }
    function external impl(n: u64) -> u64 {
        debug log("enter", n)
        var v = n
        release v = v + 1
        log('a', v)
        return v
    }
    function external release probe() { log('r', 1) }
    abstract Construct(data: bytes) {
        debug log("ctor", data)
        release log("ctor-rel", data)
    }
}

debug tests {
    test t { call { } }
}
"##;
        let hand_stripped = r##"pragma fitsh 1.0.0
contract C {
    abstract PermitHACD(to: address, count: u32, names: bytes) {
        log("permit-rel", count)
        require 1501, count > 0
    }
    function external impl(n: u64) -> u64 {
        var v = n
        v = v + 1
        log('a', v)
        return v
    }
    function external probe() { log('r', 1) }
    abstract Construct(data: bytes) {
        log("ctor-rel", data)
    }
}

debug tests {
    test t { call { } }
}
"##;
        let a = super::super::compiler::compile_with_rv64im(with_markers, &[])
            .unwrap_or_else(|e| panic!("with markers: {e}"))
            .0
            .into_sto();
        let b = super::super::compiler::compile_with_rv64im(hand_stripped, &[])
            .unwrap_or_else(|e| panic!("hand stripped: {e}"))
            .0
            .into_sto();
        assert_eq!(
            field::Encode::encode(&a),
            field::Encode::encode(&b),
            "release artifact must equal the hand-stripped compile byte for byte"
        );
    }

    /// A bodyless multi-argument hook (T2 external body) must not break the
    /// scan either: the marked functions after it keep their contract scope.
    #[test]
    fn multi_arg_bodyless_hook_keeps_pair_scope() {
        let src = r#"pragma fitsh 1.0.0
contract C {
    abstract PermitHACD(to: address, count: u32, names: bytes)
    function external debug probe() { log('d', 0) }
    function external release probe() { log('r', 0) }
    function debug only() { log('d', 1) }
}
"#;
        let (rel, info) = strip(src, Flavor::Release).unwrap();
        assert_eq!(
            info.debug_only_funcs,
            vec![("C".to_string(), "only".to_string())],
            "the debug-only half after the bodyless hook must carry the contract name"
        );
        assert!(info.release_only_funcs.is_empty());
        assert_tokens_eq(
            &rel,
            "pragma fitsh 1.0.0 contract C { abstract PermitHACD ( to : address , count : u32 , names : bytes ) function external probe ( ) { log ( 'r' , 0 ) } }",
        );
        let (dbg, _) = strip(src, Flavor::Debug).unwrap();
        assert_tokens_eq(
            &dbg,
            "pragma fitsh 1.0.0 contract C { abstract PermitHACD ( to : address , count : u32 , names : bytes ) function external probe ( ) { log ( 'd' , 0 ) } function only ( ) { log ( 'd' , 1 ) } }",
        );
    }

    // ---------- R4 / §8.6.5: depth-0 composite literals (plan D7/C) ----------

    /// Depth-0 struct composite literals as full statements: `var p = Point
    /// { x: 1 }` and the reference form `var q = ref Point { .. }` (the
    /// `ref`-prefixed head is recognized because the token before the `{` is
    /// the struct NAME). The marked pair exercises BOTH the keep side (the
    /// literal must scan as one statement) and the drop side — before the
    /// fix the dropped half ended its extent at the literal's `{` and the
    /// `{ x: 3, y: 4 }` tail leaked into the other artifact as stray
    /// statements.
    #[test]
    fn depth0_composite_literals_split_by_flavor() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function f() -> u64 {\n        var p = Point { x: 1, y: 2 }\n        debug var q = ref Point { x: p.x, y: 2 }\n        release var q = ref Point { x: 3, y: 4 }\n        log('p', p)\n        return p.x\n    }\n}\n";
        let (rel, info) = strip(src, Flavor::Release).unwrap();
        assert!(info.markers_present);
        assert_tokens_eq(
            &rel,
            "pragma fitsh 1.0.0 contract C { function f ( ) -> u64 { var p = Point { x : 1 , y : 2 } var q = ref Point { x : 3 , y : 4 } log ( 'p' , p ) return p . x } }",
        );
        let (dbg, _) = strip(src, Flavor::Debug).unwrap();
        assert_tokens_eq(
            &dbg,
            "pragma fitsh 1.0.0 contract C { function f ( ) -> u64 { var p = Point { x : 1 , y : 2 } var q = ref Point { x : p . x , y : 2 } log ( 'p' , p ) return p . x } }",
        );
    }

    /// Unmarked depth-0 literals in every statement head position keep
    /// passing through token-identically in both flavors (the extent fix
    /// must not rewrite anything on its own): plain `var`, re-assignment,
    /// `return`, and a literal nested in a call (`depth > 0`, pre-existing).
    #[test]
    fn depth0_composite_literal_statement_forms_pass_through() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function f() -> u64 {\n        var p = Point { x: 1, y: 2 }\n        p = Point { x: 3, y: 4 }\n        var r = wrap(ref Point { x: 5, y: 6 })\n        return dist(Point { x: 7, y: 8 })\n    }\n}\n";
        for flavor in [Flavor::Debug, Flavor::Release] {
            let (out, info) = strip(src, flavor).unwrap();
            assert!(!info.markers_present, "{flavor:?}");
            assert_eq!(out, tokenize(src), "{flavor:?}");
        }
    }

    /// The plan's tie-break for the genuine lexical ambiguity: `if x {` /
    /// `while x {` with a bare-identifier condition keep the BLOCK reading
    /// because the if/while-head context routes the post-operand `{` to the
    /// block, while the very same token shape in a plain statement is the
    /// literal. Before the fix the statement context did not exist and the
    /// literal form broke instead; after it both spellings hold.
    #[test]
    fn if_head_bare_identifier_condition_keeps_block_reading() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function f(flag: bool) -> u64 {\n        if flag { return 1 }\n        while flag { return 2 }\n        if flag { debug log('d', 1) } else { release log('r', 2) }\n        var p = Point { x: 1, y: 2 }\n        return p.x\n    }\n}\n";
        let (rel, _) = strip(src, Flavor::Release).unwrap();
        assert_tokens_eq(
            &rel,
            "pragma fitsh 1.0.0 contract C { function f ( flag : bool ) -> u64 { if flag { return 1 } while flag { return 2 } if flag { } else { log ( 'r' , 2 ) } var p = Point { x : 1 , y : 2 } return p . x } }",
        );
        let (dbg, _) = strip(src, Flavor::Debug).unwrap();
        assert_tokens_eq(
            &dbg,
            "pragma fitsh 1.0.0 contract C { function f ( flag : bool ) -> u64 { if flag { return 1 } while flag { return 2 } if flag { log ( 'd' , 1 ) } else { } var p = Point { x : 1 , y : 2 } return p . x } }",
        );
    }

    // ---------- R4: `as` / `is` consume the double token `ref Name` ----------

    /// `l as ref Point` / `l as ref Token` (plan D7) — the reference-form
    /// conversion tail is TWO tokens. Before the fix only `ref` could end
    /// the extent: the dropped half leaked the stray `Token` name into the
    /// other artifact, and the if/while-head form `if l as ref Point is not
    /// nil {` failed outright with `if statement missing '{' block` (the
    /// condition ended at the unconsumed `ref`).
    #[test]
    fn as_ref_struct_conversion_scans_whole() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function g(l: list) -> u64 {\n        var q = l as ref Point\n        debug log('q', q)\n        if l as ref Point is not nil { return 1 }\n        while l as ref Token is nil { return 2 }\n        release log('r', q)\n        return keep(l as ref Point, 1)\n    }\n}\n";
        let (rel, info) = strip(src, Flavor::Release).unwrap();
        assert!(info.markers_present);
        assert_tokens_eq(
            &rel,
            "pragma fitsh 1.0.0 contract C { function g ( l : list ) -> u64 { var q = l as ref Point if l as ref Point is not nil { return 1 } while l as ref Token is nil { return 2 } log ( 'r' , q ) return keep ( l as ref Point , 1 ) } }",
        );
        let (dbg, _) = strip(src, Flavor::Debug).unwrap();
        assert_tokens_eq(
            &dbg,
            "pragma fitsh 1.0.0 contract C { function g ( l : list ) -> u64 { var q = l as ref Point log ( 'q' , q ) if l as ref Point is not nil { return 1 } while l as ref Token is nil { return 2 } return keep ( l as ref Point , 1 ) } }",
        );
    }

    /// The dropped-flavor marker statement holding an `as ref` conversion
    /// (plan R4's truncation case): the extent must cover `l as ref Token`
    /// WHOLE so nothing leaks. Raw (escaped) struct names count too
    /// (§7.3.1).
    #[test]
    fn dropped_as_ref_marker_statement_leaves_nothing_behind() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function g(l: list) {\n        release var t = l as ref Token\n        release var u = l as ref `Point`\n        return\n    }\n}\n";
        let (dbg, _) = strip(src, Flavor::Debug).unwrap();
        assert_tokens_eq(
            &dbg,
            "pragma fitsh 1.0.0 contract C { function g ( l : list ) { return } }",
        );
        let (rel, _) = strip(src, Flavor::Release).unwrap();
        assert_tokens_eq(
            &rel,
            "pragma fitsh 1.0.0 contract C { function g ( l : list ) { var t = l as ref Token var u = l as ref `Point` return } }",
        );
    }

    // ---------- R4: `upper` joins the complete-value keyword list ----------

    /// `upper` is a complete value (the parser builds an identifier
    /// expression from it — `lang/syntax/expr.rs`). Before it joined the
    /// list, the flavor scan kept waiting for an operand after it and
    /// swallowed the FOLLOWING marker statement into the `var` extent — the
    /// debug statement survived the release artifact untouched.
    #[test]
    fn upper_value_keyword_keeps_marker_bounds() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function f() -> u64 {\n        var r = upper\n        debug log('d', r)\n        release log('r', r)\n        return r\n    }\n}\n";
        let (rel, info) = strip(src, Flavor::Release).unwrap();
        assert!(info.markers_present);
        assert_tokens_eq(
            &rel,
            "pragma fitsh 1.0.0 contract C { function f ( ) -> u64 { var r = upper log ( 'r' , r ) return r } }",
        );
        let (dbg, _) = strip(src, Flavor::Debug).unwrap();
        assert_tokens_eq(
            &dbg,
            "pragma fitsh 1.0.0 contract C { function f ( ) -> u64 { var r = upper log ( 'd' , r ) return r } }",
        );
    }

    // ---------- cast/is tails: comparison `<` is not an annotation ----------

    /// Regression (the defi flashloan/cpmm deploy-time compile hang): a
    /// scalar cast followed by a comparison (`assert 1 as u64 < 2`) used to
    /// read the `<` as a container-annotation tail. skip_angle_group then
    /// swallowed ahead for a `>` that never comes, stranded the NEXT
    /// statement's `)` as a zero-extent statement, and the body loop spun
    /// forever. The parse (`lang/syntax/expr.rs` cast arm) takes a `<...>`
    /// tail only for list/map/tuple heads; this source must strip to itself
    /// in both flavors, and fast — a gate regression now trips the
    /// zero-extent guard below instead of hanging.
    #[test]
    fn cast_scalar_comparison_keeps_statement_bounds() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function g() -> u64 { return 7 }\n    function f() {\n        assert 1 as u64 < 2\n        var y = g()\n        assert y > 0\n    }\n}\n";
        for flavor in [Flavor::Debug, Flavor::Release] {
            let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
            let (out, out_spans, info) = strip_for_flavor(tokens, spans, flavor, None).unwrap();
            let (want, want_spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
            assert_eq!(out, want, "{flavor:?}");
            assert_eq!(out_spans, want_spans, "{flavor:?}");
            assert!(!info.markers_present);
        }
    }

    /// Same shape at the `is` tail: `x is u64 < 3` — the parse's `is` arm
    /// never accepts a parameterized container at all (plan §3.6 D9, directed
    /// error), so the flavor scan must never consume a `<...>` group there
    /// either. The comparison stays inside the statement extent and the
    /// following marker statements keep their exact bounds.
    #[test]
    fn is_type_comparison_keeps_marker_bounds() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function f(x: u64) {\n        assert x is u64 < 3\n        debug log('d', x)\n        release log('r', x)\n        return x\n    }\n}\n";
        let (rel, info) = strip(src, Flavor::Release).unwrap();
        assert!(info.markers_present);
        assert_tokens_eq(
            &rel,
            "pragma fitsh 1.0.0 contract C { function f ( x : u64 ) { assert x is u64 < 3 log ( 'r' , x ) return x } }",
        );
        let (dbg, _) = strip(src, Flavor::Debug).unwrap();
        assert_tokens_eq(
            &dbg,
            "pragma fitsh 1.0.0 contract C { function f ( x : u64 ) { assert x is u64 < 3 log ( 'd' , x ) return x } }",
        );
    }

    /// The legal container cast keeps consuming its annotation tail
    /// (`xs as list<u64>` — the compile-side retype of plan §3.7): the extent
    /// must stay WHOLE so the marker statements after it keep their bounds
    /// (the painpoints g11a / guard-matrix matrix2 corpus shape).
    #[test]
    fn container_cast_tail_still_consumed_before_markers() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function f(xs: list) {\n        var v = xs as list<u64>\n        debug log('d', v)\n        release log('r', v)\n        return v\n    }\n}\n";
        let (rel, info) = strip(src, Flavor::Release).unwrap();
        assert!(info.markers_present);
        assert_tokens_eq(
            &rel,
            "pragma fitsh 1.0.0 contract C { function f ( xs : list ) { var v = xs as list < u64 > log ( 'r' , v ) return v } }",
        );
        let (dbg, _) = strip(src, Flavor::Debug).unwrap();
        assert_tokens_eq(
            &dbg,
            "pragma fitsh 1.0.0 contract C { function f ( xs : list ) { var v = xs as list < u64 > log ( 'd' , v ) return v } }",
        );
    }

    /// The zero-extent belt: a boundary partition at statement position (the
    /// stranded-`)` shape any future extent desync would produce) must fail
    /// the strip with a directed error instead of spinning the body loop
    /// forever.
    #[test]
    fn zero_extent_statement_is_a_directed_error_not_a_hang() {
        let src = "pragma fitsh 1.0.0\ncontract C {\n    function f() {\n        )\n    }\n}\n";
        let err = strip(src, Flavor::Release).unwrap_err();
        assert!(err.contains("did not advance"), "unexpected error: {err}");
    }
}
