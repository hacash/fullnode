//! Pipeline stage 2 of the test frontend: token scans and role checks, the
//! `PreludeCtx` prelude planner and the deploy-source compile helpers (the
//! driver interface and stage seam are documented in the parent module).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use field::{Address, Decode, Encode};
use vm::fitshc::call_body::{CallBodyLib, compile_call_body_unit_structs, rewrite_asserts};
use vm::fitshc::compile_body::StructEnv;
use vm::fitshc::{CompiledCode, compile_unit_body};
use vm::lang::{SpliceFn, TokenSpan};
use vm::{IRNode, KwTy, Token, ValueTy};

use crate::fitshcfg::{self, TomlFlavor};
use crate::plan::DEFAULT_GAS_MAX;
use crate::runner::AssertSite;
use crate::txbuild::{self, Names};

use super::{
    DeployCounters, DeployRt, FuncRt, MAIN_LIB_SLOT, MainPointRef, Overlay, PlannedRt, PreludeCtx,
    PreparedDeploy, SectionRt, StepRt, TEST_LIB_SLOT, debug_toml, test_cfg,
};

// ---------------------------------------------------------------------------
// Token scans (main references, call targets, assert lines)
// ---------------------------------------------------------------------------

/// Every `main . <ident> (` reference in a token stream (first-seen order) —
/// REFACTOR §1.A.3: the maincall surface is the injected `main` binding, the
/// name an identifier literal (static and permanent — decision 7). The scan's
/// object is the SOURCE tokens; macro-expanded call sites are not protected
/// (§0.3, runtime errors naturally).
pub(super) fn collect_main_refs(tokens: &[Token]) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..tokens.len() {
        if is_main_open(tokens, i)
            && let Some(name) = tokens.get(i + 2).and_then(vm::lang::selector_name_text)
            && !out.contains(&name)
        {
            out.push(name);
        }
    }
    out
}

/// `main . <ident> (` at `tokens[i]` (source-token scan, REFACTOR §1.A.3).
fn is_main_open(tokens: &[Token], i: usize) -> bool {
    matches!(&tokens[i], Token::Identifier(w) if w == "main")
        && matches!(tokens.get(i + 1), Some(Token::Keyword(KwTy::Dot)))
        // §9.13① selector position: a bare keyword (the `test.*` hook
        // spellings) or a raw identifier names the selector like an
        // identifier.
        && matches!(
            tokens.get(i + 2),
            Some(Token::Identifier(_))
                | Some(Token::RawIdentifier(_))
                | Some(Token::Keyword(_))
        )
        && matches!(tokens.get(i + 3), Some(Token::Partition('(')))
}

/// `test . <ident> (` at `tokens[i]` (F8.3/F8.10 scan: hook calls and the
/// inline `submit` primitive share the `test` lib slot).
fn is_test_open(tokens: &[Token], i: usize) -> bool {
    matches!(&tokens[i], Token::Identifier(w) if w == "test")
        && matches!(tokens.get(i + 1), Some(Token::Keyword(KwTy::Dot)))
        // §9.13① selector position: keyword pass-through (test.view /
        // test.deploy / test.log) and raw identifiers name hooks too.
        && matches!(
            tokens.get(i + 2),
            Some(Token::Identifier(_))
                | Some(Token::RawIdentifier(_))
                | Some(Token::Keyword(_))
        )
        && matches!(tokens.get(i + 3), Some(Token::Partition('(')))
}

/// Whether the token stream calls any `test.*` hook. plan §domain-table: this is
/// now the missing-declaration scan's detector — a segment whose functions
/// call `test.*` must declare `lib test = 254` (the pair law); the old
/// main-call binding provision is retired (a `test.*` call inside a
/// main-call unit is the natural `no lib binding 'test'` compile error).
pub(super) fn uses_test_hooks(tokens: &[Token]) -> bool {
    (0..tokens.len()).any(|i| is_test_open(tokens, i))
}

/// F8.3: every `test.<ident>(…)` call must name a hook of the one hook
/// table (`testrt::HOOK_NAMES`). An unknown name was previously an opaque
/// runtime fault (`unknown test hook 0x…`); it is now a compile error
/// (T9 D7: the nearest-term hint suffix is retired). Valid programs are
/// unaffected.
pub(super) fn check_hook_names(
    tokens: &[Token],
    spans: &[TokenSpan],
    file: &str,
) -> Result<(), String> {
    for i in 0..tokens.len() {
        if !is_test_open(tokens, i) {
            continue;
        }
        // §9.13①: the hook NAME resolves from identifier / raw identifier /
        // bare keyword alike (the runtime selector already accepts all
        // three; `submit` is always an identifier here).
        let name = match tokens.get(i + 2).and_then(vm::lang::selector_name_text) {
            Some(n) => n,
            None => continue,
        };
        if crate::testrt::HOOK_NAMES.contains(&name.as_str()) {
            continue;
        }
        let line = spans.get(i).map(|s| s.line).unwrap_or(0);
        return Err(format!("{file}:{line}: test.{name} is not a test hook"));
    }
    Ok(())
}

/// F8.10: the maincall names referenced through the inline `test.submit`
/// primitive. The role classification (maincall vs root) is a compile-time
/// decision driven by `main.<name>` references; a submit-only maincall must
/// join the same set. T5 (retirement completed): the runtime hook takes
/// zero arguments (envelope-only) or ONE map literal — every positional
/// spelling (`"<name>"`, `"<name>", args…`) is a directed compile error
/// pointing at the three legal shapes. The named map form statically
/// extracts the `"call"` key's string-literal value, so the name must be
/// statically known here: a variable argument or a computed `call` value is
/// a directed compile error (F8.10 cannot classify a runtime-only name). A
/// map WITHOUT a `call` key is envelope-only-with-overrides at runtime, so
/// it passes like bare `test.submit()` (no name collected).
pub(super) fn collect_submit_refs(
    tokens: &[Token],
    spans: &[TokenSpan],
    file: &str,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for i in 0..tokens.len() {
        if !is_test_open(tokens, i) {
            continue;
        }
        if !matches!(tokens.get(i + 2), Some(Token::Identifier(n)) if n == "submit") {
            continue;
        }
        let line = spans.get(i).map(|s| s.line).unwrap_or(0);
        match tokens.get(i + 4) {
            Some(Token::Bytes(_)) => {
                // T5 retirement completed: the runtime hook only accepts
                // zero args or one map — a positional string here compiled
                // green and faulted at run time, the worst retirement UX.
                return Err(format!(
                    "{file}:{line}: positional test.submit(\"<name>\", …) is retired — \
                     submit a draft with main.<name>(..), name the maincall with \
                     test.submit(map {{ \"call\": \"<name>\" }}), or submit envelope-only \
                     with test.submit()"
                ));
            }
            Some(Token::Partition(')')) => {
                // `test.submit()` — envelope-only, no user-written maincall.
            }
            // T5 map form: `test.submit(map { "call": "name", … })` — the
            // one named spelling the runtime hook accepts. The `"call"`
            // value must be a plain string literal for the compile-time
            // role classification; a map without `"call"` rides the
            // envelope-only track (runtime: overrides on the draft).
            Some(Token::Keyword(KwTy::Map)) => {
                if let Some(name) = static_submit_call_name(tokens, i + 5, file, line)? {
                    if !out.contains(&name) {
                        out.push(name);
                    }
                }
            }
            Some(Token::Identifier(_) | Token::RawIdentifier(_)) => {
                return Err(format!(
                    "{file}:{line}: test.submit's maincall name must be statically known — \
                     pass an inline map literal (e.g. test.submit(map {{ \"call\": \
                     \"add_ok_tx\" }})), not a variable"
                ));
            }
            _ => {
                return Err(format!(
                    "{file}:{line}: test.submit takes either no arguments (envelope-only \
                     submit) or one map literal naming the maincall \
                     (e.g. test.submit(map {{ \"call\": \"add_ok_tx\" }}))"
                ));
            }
        }
    }
    Ok(out)
}

/// The statically known maincall name of a `map { … }` literal whose `{`
/// opens at `tokens[open]` (T5 submit map form): the value of the top-level
/// `"call"` key when it is a plain string literal (`"call": "<bytes>"` as a
/// whole value — a computed value like `"call": name ~ "_tx"` is not
/// statically known, and is a directed error). `None` = no top-level
/// `"call"` key (envelope-only-with-overrides: passes, no name collected)
/// or an unbalanced literal (the body compiler reports the shape).
fn static_submit_call_name(
    tokens: &[Token],
    open: usize,
    file: &str,
    line: u32,
) -> Result<Option<String>, String> {
    if !matches!(tokens.get(open), Some(Token::Partition('{'))) {
        // `map` not followed by its literal braces — leave the shape to the
        // expression compiler; the classification sees no static name.
        return Err(format!(
            "{file}:{line}: test.submit's maincall name must be statically known — \
             pass an inline map literal (e.g. test.submit(map {{ \"call\": \
             \"add_ok_tx\" }})), not a variable"
        ));
    }
    let mut depth = 0usize;
    let mut j = open;
    while j < tokens.len() {
        match &tokens[j] {
            Token::Partition('{') => depth += 1,
            Token::Partition('}') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    // The literal closed without a static `"call"` value.
                    return Ok(None);
                }
            }
            _ => {}
        }
        // Top level of the literal only: the key expression must be exactly
        // the `"call"` string literal, and the value exactly one string
        // literal (a trailing `,` or `}` pins the end of the value expr).
        if depth == 1
            && matches!(&tokens[j], Token::Bytes(k) if k.as_slice() == b"call")
            && matches!(tokens.get(j + 1), Some(Token::Keyword(KwTy::Colon)))
        {
            return match (tokens.get(j + 2), tokens.get(j + 3)) {
                (Some(Token::Bytes(v)), Some(Token::Partition(',' | '}'))) => {
                    String::from_utf8(v.clone())
                        .map(Some)
                        .map_err(|_| format!("{file}:{line}: test.submit name must be UTF-8"))
                }
                _ => Err(format!(
                    "{file}:{line}: test.submit's map key \"call\" must be a plain string \
                     literal (e.g. \"call\": \"add_ok_tx\") — the maincall name must be \
                     statically known at compile time"
                )),
            };
        }
        j += 1;
    }
    // Unbalanced literal: the body compiler reports the shape error; the
    // classification sees no static name.
    Ok(None)
}

/// Collect the main points of a token stream (statement order).
pub(super) fn collect_main_points(
    tokens: &[Token],
    spans: &[TokenSpan],
) -> Result<Vec<MainPointRef>, String> {
    let mut out = Vec::new();
    for i in 0..tokens.len() {
        if !is_main_open(tokens, i) {
            continue;
        }
        let line = spans.get(i).map(|s| s.line).unwrap_or(0);
        let name = match tokens.get(i + 2) {
            Some(Token::Identifier(n)) => n.clone(),
            _ => continue, // unreachable: is_main_open pinned an identifier
        };
        let mut args: Vec<Vec<Token>> = Vec::new();
        let mut cur: Vec<Token> = Vec::new();
        let mut j = i + 4;
        // `main.tx()` — no arguments at all.
        if matches!(tokens.get(j), Some(Token::Partition(')'))) {
            out.push(MainPointRef { name, args, line });
            continue;
        }
        let mut depth = 1usize;
        let mut closed = false;
        while let Some(t) = tokens.get(j) {
            match t {
                Token::Partition('(') => {
                    depth += 1;
                    cur.push(t.clone());
                }
                Token::Partition(')') => {
                    depth -= 1;
                    if depth == 0 {
                        closed = true;
                        break;
                    }
                    cur.push(t.clone());
                }
                Token::Partition(',') if depth == 1 => {
                    args.push(std::mem::take(&mut cur));
                }
                _ => cur.push(t.clone()),
            }
            j += 1;
        }
        if !closed {
            return Err(format!("line {line}: main.{name}(…) is not closed"));
        }
        if !cur.is_empty() || !args.is_empty() {
            args.push(cur);
        }
        out.push(MainPointRef { name, args, line });
    }
    Ok(out)
}

/// REFACTOR §2 (the site pre-check): `test.deploy` takes at most 2 arguments
/// — `deploy(name, construct?)`. A third top-level argument is a directed
/// compile error with the same text as the runtime dispatch arm (the same
/// wording as the main-call argument check). Scans root bodies (v1 narrow
/// face, the run-point
/// precedent); helper-spliced sites fall to the dispatch-level backstop.
pub(super) fn check_deploy_site_arity(tokens: &[Token], spans: &[TokenSpan]) -> Result<(), String> {
    for i in 0..tokens.len() {
        if !is_hook_open(tokens, i, "deploy") {
            continue;
        }
        let line = spans.get(i).map(|s| s.line).unwrap_or(0);
        let mut depth = 0usize;
        let mut args = 0usize;
        let mut cur_nonempty = false;
        let mut j = i + 3; // sitting on the hook's '('
        while let Some(t) = tokens.get(j) {
            match t {
                Token::Partition('(') => {
                    depth += 1;
                    if depth > 1 {
                        cur_nonempty = true;
                    }
                }
                Token::Partition(')') => {
                    depth -= 1;
                    if depth == 0 {
                        if cur_nonempty {
                            args += 1;
                        }
                        break;
                    }
                    cur_nonempty = true;
                }
                Token::Partition(',') if depth == 1 => {
                    if cur_nonempty {
                        args += 1;
                    }
                    cur_nonempty = false;
                }
                _ => cur_nonempty = true,
            }
            j += 1;
        }
        if args > 2 {
            return Err(format!(
                "line {line}: test.deploy takes at most 2 arguments"
            ));
        }
    }
    Ok(())
}

/// REFACTOR §1.A.5: the first pair of (name, selector) entries that share a
/// selector — the main slot's reverse lookup demands uniqueness. `None` when
/// every selector is distinct.
pub(super) fn selector_collisions(
    pairs: impl Iterator<Item = (String, [u8; 4])>,
) -> Option<(String, String, [u8; 4])> {
    let mut seen: HashMap<[u8; 4], String> = HashMap::new();
    for (name, sign) in pairs {
        match seen.get(&sign) {
            Some(prev) => return Some((prev.clone(), name, sign)),
            None => {
                seen.insert(sign, name);
            }
        }
    }
    None
}

/// Contract names referenced through the selector spellings
/// (`X.f()` / `X:f()` / `X::f()`), first-appearance order.
pub(super) fn collect_call_contracts(tokens: &[Token]) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..tokens.len() {
        let Token::Identifier(name) = &tokens[i] else {
            continue;
        };
        let Some(Token::Keyword(k)) = tokens.get(i + 1) else {
            continue;
        };
        if !matches!(k, KwTy::Dot | KwTy::Colon | KwTy::DColon) {
            continue;
        }
        match tokens.get(i + 2) {
            Some(Token::Identifier(_)) => {}
            Some(Token::Bytes(b)) if b.len() == 4 => {}
            _ => continue,
        }
        if !out.contains(name) {
            out.push(name.clone());
        }
    }
    out
}

/// Bare-name call targets inside a main-call body: `name(` where `name` is a
/// declared main-call and the previous token is not a selector marker.
pub(super) fn bare_maincall_calls(tokens: &[Token], maincalls: &BTreeSet<String>) -> Vec<String> {
    let mut out = bare_calls(tokens);
    out.retain(|n| maincalls.contains(n));
    out
}

/// Assert line → source site (require-fault rendering, old pinned law).
/// Include fragments carry their loader file id in `TokenSpan::file`, so an
/// assert spliced from a fragment resolves through `files` / `file_lines` to
/// the fragment's own path and real line (plan §preprocess: one loader, no
/// shifted line spaces). A span with no file table entry (the section's own
/// body re-tokenized locally) resolves through the body text + line offset.
///
/// WP2 F2.5: the scan covers every function body of the section (roots,
/// main-call templates and inline helpers) — a spliced helper's assert now
/// carries a biased require value too, so its line must be in the mapping
/// table for the failure report to find the helper's source text.
pub(super) fn collect_assert_lines<'a>(
    bodies: impl IntoIterator<Item = (&'a [Token], &'a [TokenSpan])>,
    body_text: &str,
    body_line_off: u32,
    files: &[String],
    file_lines: &[Vec<String>],
) -> BTreeMap<u32, AssertSite> {
    let lines: Vec<&str> = body_text.lines().collect();
    let mut out = BTreeMap::new();
    for (tokens, spans) in bodies {
        for (i, token) in tokens.iter().enumerate() {
            if matches!(token, Token::Keyword(KwTy::Assert))
                && let Some(span) = spans.get(i)
                && span.line != 0
            {
                let site = if let Some(src_lines) = file_lines.get(span.file as usize) {
                    let text = src_lines
                        .get(span.line.saturating_sub(1) as usize)
                        .map(|l| l.trim().to_string())
                        .unwrap_or_default();
                    let file = files.get(span.file as usize).cloned();
                    AssertSite {
                        text,
                        file,
                        line: span.line,
                    }
                } else {
                    AssertSite {
                        text: lines
                            .get(span.line.saturating_sub(body_line_off + 1) as usize)
                            .map(|l| l.trim().to_string())
                            .unwrap_or_default(),
                        file: None,
                        line: span.line,
                    }
                };
                out.entry(span.line).or_insert(site);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Preparation
// ---------------------------------------------------------------------------

/// Resolve a deploy's contract source — the FULL PLAN §deploy-and-world order
/// (high → low):
/// 1. explicit `src` in the deploy statement — C6's three spellings (the
///    `--deploy Name=path` CLI extras ride the same law): a stem (`"c"`
///    tries `c.fitsh`, then `c.code`), an exact `c.fitsh` source, an exact
///    `c.code` artifact. Any other extension is a directed error; the old
///    "exact existing spelling wins, any extension" law (BTP T6) is
///    retired;
/// 2. a same-file contract block of the ENTRY file (`entry` + `entry_
///    contracts`);
/// 3. the fitsh.toml `[src]` table (`src_map`);
/// 4. the same-directory `<name>.fitsh`, else `<name>.code`.
fn resolve_deploy_path_rt(
    name: &str,
    lib_path: Option<&str>,
    dir: &Path,
    line: u32,
    src_map: &BTreeMap<String, PathBuf>,
    entry: Option<&Path>,
    entry_contracts: &[String],
) -> Result<PathBuf, String> {
    if let Some(p) = lib_path {
        // The name may carry a relative directory; an absolute name lands
        // verbatim through Path::join's replace semantics.
        let base = dir.join(p);
        // C6: classify by the LAST component's extension — exactly three
        // spellings are legal. An empty extension (no dot, or a trailing
        // dot) is a stem.
        let ext = base
            .extension()
            .map(|e| e.to_string_lossy().to_string())
            .unwrap_or_default();
        if ext == "fitsh" || ext == "code" {
            if base.exists() {
                return Ok(base);
            }
            let kind = if ext == "fitsh" {
                "source file"
            } else {
                "precompiled artifact"
            };
            return Err(format!(
                "line {line}: deploy '{name}': no {kind} '{}'",
                base.display()
            ));
        }
        if !ext.is_empty() {
            return Err(format!(
                "line {line}: deploy '{name}': source '{p}' has extension '.{ext}' — \
                 write a stem ('{{stem}}.fitsh' / '{{stem}}.code' is tried), \
                 a '.fitsh' source or a '.code' artifact"
            ));
        }
        // Stem: `{stem}.fitsh` (compile from source) first, `{stem}.code`
        // (load the precompiled artifact) second. Not found: the error
        // lists every path searched.
        let fitsh = PathBuf::from(format!("{}.fitsh", base.display()));
        if fitsh.exists() {
            return Ok(fitsh);
        }
        let code = PathBuf::from(format!("{}.code", base.display()));
        if code.exists() {
            return Ok(code);
        }
        return Err(format!(
            "line {line}: deploy '{name}': no '{}' and no '{}' \
             (a stem tries '{{stem}}.fitsh', then '{{stem}}.code')",
            fitsh.display(),
            code.display()
        ));
    }
    // F8.11 (the old track's law, kept at priority 2): a deploy named after
    // a contract block of the ENTRY file deploys the entry file itself,
    // before `[src]` and the sibling fallback.
    if let Some(entry) = entry
        && entry_contracts.iter().any(|c| c == name)
    {
        return Ok(entry.to_path_buf());
    }
    if let Some(p) = src_map.get(name)
        && p.exists()
    {
        return Ok(p.clone());
    }
    let fitsh = dir.join(format!("{name}.fitsh"));
    if fitsh.exists() {
        return Ok(fitsh);
    }
    let code = dir.join(format!("{name}.code"));
    if code.exists() {
        return Ok(code);
    }
    Err(format!(
        "line {line}: deploy '{name}': no same-file contract, no '{}/{name}.fitsh' and no '{name}.code'",
        dir.display()
    ))
}

// ---------------------------------------------------------------------------
// Prelude planner (§3.4.3): ONE planning context + ONE deploy planner,
// dependency-first planning + the pass-2 bare-name address backfill
// (DEF-TESTRT-1). BTP T6: the same context plans one section's steps for
// `test` and every section's steps in file order for `call`/`gas`.
// ---------------------------------------------------------------------------

impl PreludeCtx {
    /// Build the context over the world-layer base (state.json `addr`,
    /// JSON order — REFACTOR-LIST §4.2: pass entries → accounts, fixed
    /// anchors by address version).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        entry: &Path,
        entry_contracts: &[String],
        world_names: &[crate::teststate::WorldAddrEntry],
        debug_mode: bool,
        assert_lines: bool,
        require_as_assert: bool,
        guard_level: vm::lang::syntax::GuardLevel,
        overlay: Overlay,
        dedupe_deploys: bool,
        addr_cli: BTreeMap<String, Address>,
        consts: Vec<(String, vm::fitshc::ConstOverride)>,
    ) -> Result<Self, String> {
        let dir = entry
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let toml = overlay.toml(entry)?;
        let mut names =
            Names::with_caller().map_err(|e| with_prefix(&entry.display().to_string(), e))?;
        let world_forms: HashMap<String, crate::teststate::WorldAddrForm> = world_names
            .iter()
            .map(|w| (w.name.clone(), w.form.clone()))
            .collect();
        let world_order: Vec<String> = world_names.iter().map(|w| w.name.clone()).collect();
        for w in world_names {
            let line = w.line as u32;
            match &w.form {
                crate::teststate::WorldAddrForm::Pass(pass) => {
                    names
                        .add_account(&w.name, pass.as_bytes().to_vec(), line)
                        .map_err(|e| {
                            format!("{}: state.json addr.{}: {e}", entry.display(), w.name)
                        })?;
                }
                crate::teststate::WorldAddrForm::Anchor(addr) => {
                    if vm::ContractAddress::from_addr(*addr).is_ok() {
                        names.set_contract(&w.name, *addr, line).map_err(|e| {
                            format!("{}: state.json addr.{}: {e}", entry.display(), w.name)
                        })?;
                    } else {
                        names.add_passless(&w.name, *addr, line).map_err(|e| {
                            format!("{}: state.json addr.{}: {e}", entry.display(), w.name)
                        })?;
                    }
                }
            }
        }
        Ok(PreludeCtx {
            entry: entry.to_path_buf(),
            entry_contracts: entry_contracts.to_vec(),
            dir,
            debug_mode,
            assert_lines,
            require_as_assert,
            guard_level,
            src_map: toml.src.clone(),
            addr_fallback: toml.addr.clone(),
            addr_cli,
            runtime_bound: BTreeSet::new(),
            consts,
            overlay,
            names,
            contract_order: Vec::new(),
            counters: DeployCounters::default(),
            default_by: txbuild::CALLER_NAME.to_string(),
            section_default_bys: Vec::new(),
            section_has_accounts: false,
            steps: Vec::new(),
            stos: BTreeMap::new(),
            planned: BTreeMap::new(),
            dedupe_deploys,
            lockscripts: std::collections::HashMap::new(),
            world_forms,
            world_order,
            plan_sink: Vec::new(),
            kernel_ids: BTreeSet::new(),
        })
    }

    /// The §3.5 default-`by` three-level fallback for a section's accounts
    /// (① the first key-carrying binding in source order → ② the world
    /// layer's first passphrase entry → ③ the system `caller`).
    pub(super) fn section_default_by(
        accounts: &[(String, Option<Vec<u8>>, u32)],
        world_forms: &HashMap<String, crate::teststate::WorldAddrForm>,
        world_order: &[String],
    ) -> String {
        accounts
            .iter()
            .find(|(name, pass, _)| {
                pass.is_some()
                    || matches!(
                        world_forms.get(name.as_str()),
                        Some(crate::teststate::WorldAddrForm::Pass(_))
                    )
            })
            .map(|(name, _, _)| name.clone())
            .or_else(|| {
                // Level 2: the world layer's FIRST passphrase entry in JSON
                // order (the HashMap's own order is unspecified — iterate
                // the recorded order instead).
                world_order
                    .iter()
                    .find(|n| {
                        matches!(
                            world_forms.get(n.as_str()),
                            Some(crate::teststate::WorldAddrForm::Pass(_))
                        )
                    })
                    .cloned()
            })
            .unwrap_or_else(|| txbuild::CALLER_NAME.to_string())
    }

    /// Bind one section's declaration layer onto the shared table: the RHS
    /// `account` forms override in place, a bare import requires
    /// the world layer to carry the name (REFACTOR-LIST §5.1), and the
    /// §3.5 default-`by` three-level fallback resolves (in-section
    /// key-carrying binding → world layer → caller).
    pub(crate) fn absorb_section(&mut self, rt: &SectionRt, file: &str) -> Result<String, String> {
        for (name, pass, line) in &rt.accounts {
            match pass {
                Some(p) => {
                    self.names
                        .override_account(name, p.clone(), *line)
                        .map_err(|e| with_prefix(file, e))?;
                }
                None => {
                    if !self.world_forms.contains_key(name.as_str()) {
                        return Err(format!(
                            "{file}: line {line}: account '{name}': the world layer (state.json \
                             names) has no identity '{name}' to import"
                        ));
                    }
                }
            }
        }
        let default_by =
            Self::section_default_by(&rt.accounts, &self.world_forms, &self.world_order);
        self.section_has_accounts = !rt.accounts.is_empty();
        self.section_default_bys.push(default_by.clone());
        self.default_by = default_by.clone();
        Ok(default_by)
    }

    /// Plan one section's ordered prelude steps onto this context (BTP T6,
    /// GP-B1 T2: deploys are the ONLY steps): ① deploys plan dependency-first
    /// (each PreparedDeploy lands in the ordered steps at its SOURCE
    /// position, implicit dependencies immediately ahead of their dependent);
    /// ② lockscript instances bind (a `library [SigLib]` address exists by
    /// then).
    pub(crate) fn run_section(&mut self, rt: &SectionRt, file: &str) -> Result<(), String> {
        self.absorb_section(rt, file)?;
        // ① deploys (planner output drains into a local sink first — the
        // sink's EXISTING entries (call-mode --deploy extras planned ahead
        // of the sections so their addresses backfill) stay put).
        let sink_base = self.plan_sink.len();
        for step in &rt.steps {
            let StepRt::Deploy(spec) = step;
            if self.dedupe_deploys && self.planned.contains_key(&spec.name) {
                continue; // call mode: the first plan stands (old dedup law)
            }
            self.plan_explicit(spec).map_err(|e| with_prefix(file, e))?;
        }
        let ordered = self.plan_sink.split_off(sink_base);
        // ② lockscript instances: NAME BINDINGS, applied after the deploys
        // so `library [SigLib]` addresses exist in the name table. No
        // deploy transaction.
        for ls in &rt.lockscripts {
            let compiled = crate::lockscript::instantiate_lockscript(
                &ls.script,
                &self.dir,
                &self.names,
                &ls.consts,
                self.require_as_assert,
                self.debug_mode,
                self.assert_lines,
                ls.line,
            )
            .map_err(|e| with_prefix(file, e))?;
            let addr = compiled.address;
            self.names
                .set_contract(&ls.name, addr, ls.line)
                .map_err(|e| with_prefix(file, e))?;
            self.runtime_bound.insert(ls.name.clone());
            if !self.contract_order.iter().any(|n| n == &ls.name) {
                self.contract_order.push(ls.name.clone());
            }
            self.lockscripts.insert(addr, compiled);
        }
        // IA-TESTFR-05: each explicit deploy's slot is an existence check
        // only. The sink already holds every explicit deploy — with the
        // implicit dependencies that planned ahead of it (their compile
        // backfill ran inside `plan_one`) — at its SOURCE position, so
        // `ordered` IS source order and no rotation happens here. (The old
        // `split_off(idx + 1)` + `append` pair was an identity operation,
        // kept from an earlier draft of the slot move; deleting it changes
        // no behavior.) Call mode's cross-section dedupe skips the planning
        // of a name an earlier section already deployed — those steps have
        // no sink entry of their own, so the check skips them too.
        for step in &rt.steps {
            let StepRt::Deploy(spec) = step;
            if self.dedupe_deploys && self.planned.contains_key(&spec.name) {
                continue;
            }
            ordered
                .iter()
                .position(|s| s.name == spec.name)
                .ok_or_else(|| {
                    format!(
                        "{file}: internal: deploy '{}' planned but missing from the sink",
                        spec.name
                    )
                })?;
        }
        self.steps.extend(ordered);
        Ok(())
    }

    /// Plan one user-written deploy statement. A second explicit deploy of
    /// one name is an error (test mode): the cached plan would silently drop
    /// the new statement's modifiers (`by` / `gas` / `construct`), and
    /// re-sending the cached transaction collides with the first one (same
    /// nonce, same hash) — the frozen track's duplicate-deploy law. Call
    /// mode (`dedupe_deploys`) reuses the first plan instead.
    pub(super) fn plan_explicit(&mut self, spec: &DeployRt) -> Result<(), String> {
        if let Some(prev) = self.planned.get(&spec.name) {
            if self.dedupe_deploys {
                return Ok(());
            }
            return Err(format!(
                "line {}: contract '{}' is already {} (line {})",
                spec.line,
                spec.name,
                if prev.explicit {
                    "deployed".to_string()
                } else {
                    "planned as an implicit dependency of an earlier deploy — \
                     write its explicit deploy first"
                        .to_string()
                },
                prev.line
            ));
        }
        // C9 wire-B (plan task 9): the deploy map's brace bindings resolve
        // to values here — `Account` faces through the name table (the
        // account must exist), the scalar faces ride unchanged. Slot
        // matching happens against the template's tables inside the burn
        // path (an unknown name is the directed error there).
        let explicit = self.resolve_binding_values(&spec.bindings, spec.line, &spec.name)?;
        self.plan_one(
            spec.name.clone(),
            spec.lib_path.clone(),
            spec.by.clone(),
            spec.gas,
            spec.construct.clone(),
            spec.line,
            true,
            0,
            explicit,
        )?;
        Ok(())
    }

    /// C9 wire-B (plan task 9): deploy-map / account-instance brace values
    /// → binding values. `Account(name)` resolves through the name table
    /// (the same law the lockscript instance map applies); a missing name
    /// is a directed error at the declaring line.
    pub(super) fn resolve_binding_values(
        &self,
        bindings: &[(String, crate::lockscript::InstanceConst)],
        line: u32,
        unit: &str,
    ) -> Result<Vec<(String, vm::fitshc::ConstOverride)>, String> {
        let mut out = Vec::new();
        for (n, b) in bindings {
            let over = match b {
                crate::lockscript::InstanceConst::Account(acct) => {
                    let addr = self.names.addr_of(acct).ok_or_else(|| {
                        format!("line {line}: deploy '{unit}' binding '{n}': unknown name '{acct}'")
                    })?;
                    vm::fitshc::ConstOverride::Address(addr)
                }
                crate::lockscript::InstanceConst::Bool(b) => vm::fitshc::ConstOverride::Bool(*b),
                crate::lockscript::InstanceConst::Int(n) => vm::fitshc::ConstOverride::Int(*n),
                crate::lockscript::InstanceConst::Address(a) => {
                    vm::fitshc::ConstOverride::Address(*a)
                }
            };
            out.push((n.clone(), over));
        }
        Ok(out)
    }

    /// Resolve one unresolved bare-name dependency (`inherit [n]` /
    /// `library [n]` placeholder). Delegates rungs 1–5 to
    /// [`resolve_addr_chain`] (shared with the runtime `test.deploy` /
    /// `test.update` backfill), then falls back to an implicit sibling
    /// The priority chain's rung-1 lookup, shared by every prepare-phase
    /// address resolution ([`Self::resolve_dep`], the pass-2 table assembly
    /// and the burn-path closure): a deploy planned THIS RUN (explicit or
    /// implicit — an actual deploy beats every configured or pinned
    /// address), then a prelude binding (lockscript instance / runtime
    /// backfill) by its name-table address.
    fn this_run_addr(&self, name: &str) -> Option<Address> {
        self.planned.get(name).map(|p| p.addr).or_else(|| {
            self.runtime_bound
                .contains(name)
                .then(|| self.names.contracts.get(name).copied())
                .flatten()
        })
    }

    /// deploy/load planned under the referencing deploy's deployer (its
    /// transaction precedes the contract that links it).
    fn resolve_dep(
        &mut self,
        name: &str,
        by: &str,
        line: u32,
        depth: u32,
    ) -> Result<Address, String> {
        let this_run = self.this_run_addr(name);
        let prefix = format!("line {line}: ");
        if let Some(addr) = resolve_addr_chain(
            name,
            this_run,
            &self.addr_cli,
            &self.world_forms,
            &self.addr_fallback,
            &prefix,
        )? {
            return Ok(addr);
        }
        self.plan_one(
            name.to_string(),
            None,
            Some(by.to_string()),
            None,
            None,
            line,
            false,
            depth.saturating_add(1),
            Vec::new(),
        )
    }

    // P1 exception (clippy::too_many_arguments): fitshc tx-construction / test-front parameter table (toolchain)
    #[allow(clippy::too_many_arguments)]
    fn plan_one(
        &mut self,
        name: String,
        lib_path: Option<String>,
        by: Option<String>,
        gas: Option<u64>,
        construct: Option<Vec<u8>>,
        line: u32,
        explicit: bool,
        depth: u32,
        // C9 wire-B (plan tasks 8/9): this deploy's brace bindings resolved
        // to values (empty for implicit dependency plans).
        braces: Vec<(String, vm::fitshc::ConstOverride)>,
    ) -> Result<Address, String> {
        // Implicit re-request: reuse the cached plan (only user-written
        // duplicate deploys are errors — see `plan_explicit`).
        if let Some(prev) = self.planned.get(&name) {
            return Ok(prev.addr);
        }
        if depth > 32 {
            return Err(format!(
                "line {line}: deploy dependency chain too deep (cycle through '{name}'?)"
            ));
        }
        let by = by.unwrap_or_else(|| self.default_by.clone());
        let by_addr = match self.names.addr_of(&by) {
            Some(a) => a,
            None => {
                return Err(format!(
                    "line {line}: unknown account '{by}' for deploy '{name}'"
                ));
            }
        };
        // F8.11 (the old track's `resolve_deploy_path` law) folded into the
        // full PLAN §deploy-and-world order: explicit src (C6: stem, exact
        // `.fitsh`, exact `.code`) > same-file contract > `[src]` >
        // sibling `<name>.fitsh` / `<name>.code`.
        let path = resolve_deploy_path_rt(
            &name,
            lib_path.as_deref(),
            &self.dir,
            line,
            &self.src_map,
            Some(&self.entry),
            &self.entry_contracts,
        )?;
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_string())
            .unwrap_or_default();
        // F8.11: a same-file deploy compiles the entry file and picks the
        // NAMED contract block (one file may carry several).
        let same_file = path == self.entry;
        // The payload: a `.code` source loads raw bytes (no compile, no
        // transaction), everything else compiles through the pass-2
        // backfill — dependency planning happens inside the compile, so
        // dependency addresses (and their submission positions) precede
        // this deploy's.
        let (sto, code) = if ext == "code" {
            // C9 wire-B (plan task 8): a precompiled `.code` source has no
            // burn logic — bindings on it are a directed failure (the bytes
            // are fixed; nothing can re-encode them).
            if !braces.is_empty() {
                let names: Vec<&String> = braces.iter().map(|(n, _)| n).collect();
                return Err(format!(
                    "line {line}: deploy '{name}': a precompiled .code source takes no \
                     bindings ({}) — burn needs the template source; deploy from the \
                     .fitsh or drop the braces",
                    names
                        .iter()
                        .map(|n| n.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            let bytes = std::fs::read(&path)
                .map_err(|e| format!("line {line}: reading {}: {e}", path.display()))?;
            // U2: when the bytes are a real ContractSto, keep the function
            // table in `stos` so callplan can choose edit vs view. Opaque /
            // fixture placeholders still silent-load with an empty sto
            // (previous behavior).
            let sto = match vm::contract::ContractSto::decode(&bytes) {
                Ok((sto, used)) if used == bytes.len() => {
                    self.stos.insert(name.clone(), sto.clone());
                    sto
                }
                _ => vm::contract::ContractSto::default(),
            };
            (sto, Some(bytes))
        } else {
            let sto = self.compile_with_backfill(
                &path,
                &by,
                line,
                depth,
                self.debug_mode,
                same_file.then_some(name.as_str()),
                self.assert_lines,
                self.require_as_assert,
                braces.clone(),
            )?;
            self.stos.insert(name.clone(), sto.clone());
            (sto, None)
        };

        // Address AFTER the dependency planning: the nonce order is the
        // submission order (§3.4.3 — the dependency transactions land
        // first).
        let addr = self.counters.next_deploy_addr(&by_addr);
        let nonce = self.counters.nonce_value(&by_addr);
        self.names
            .override_contract(&name, addr, line)
            .map_err(|e| format!("line {line}: {e}"))?;
        self.runtime_bound.insert(name.clone());
        self.contract_order.push(name.clone());
        let prepared = PreparedDeploy {
            name: name.clone(),
            by,
            gas_max: gas.unwrap_or(u64::from(DEFAULT_GAS_MAX)),
            construct: construct.unwrap_or_default(),
            addr,
            nonce,
            sto,
            code,
            source_path: (ext != "code").then_some(path),
            // C9 wire-B (plan task 10): the effective binding table this
            // unit compiled with (chain + braces) — a later `test.update`
            // of this name reuses it.
            bindings: merge_bindings(&self.consts, &braces),
            line,
        };
        self.planned.insert(
            name.clone(),
            PlannedRt {
                addr,
                explicit,
                line,
            },
        );
        // Submission-order buffer: `run_section` pulls these into the
        // ordered steps at the deploys' source positions (implicit
        // dependencies sit ahead of their dependent here).
        self.plan_sink.push(prepared);
        Ok(addr)
    }

    /// Compile one contract source through the pass-2 bare-name backfill
    /// (the frozen track's `compile_contract` law): pass 1 collects the
    /// unresolved `inherit [n]` / `library [n]` placeholders, every name
    /// resolves through [`Self::resolve_dep`], pass 2 recompiles with the
    /// real addresses.
    ///
    /// C9 wire-B (plan task 8): when the unit carries bindings (braces or
    /// the folded run chain), the burn law runs FIRST — template compile
    /// (empty chain, placeholder consts) → relocation table → burn; any
    /// binding the slots decline falls back to the full recompile below,
    /// with a warning (explicit burn included). No bindings → the plain
    /// path, byte-identical to the pre-wire-B behavior.
    // P1 exception (clippy::too_many_arguments): fitshc tx-construction / test-front parameter table (toolchain)
    #[allow(clippy::too_many_arguments)]
    fn compile_with_backfill(
        &mut self,
        path: &Path,
        by: &str,
        line: u32,
        depth: u32,
        debug_mode: bool,
        // F8.11: same-file deploy — pick this contract block by name
        // instead of the file's single/legacy contract.
        contract: Option<&str>,
        assert_lines: bool,
        require_as_assert: bool,
        // C9 wire-B: this deploy's brace bindings, resolved to values — the
        // TOP layer of the binding chain (`self.consts` folds below it).
        explicit: Vec<(String, vm::fitshc::ConstOverride)>,
    ) -> Result<vm::contract::ContractSto, String> {
        let source = std::fs::read_to_string(path)
            .map_err(|e| format!("line {line}: reading {}: {e}", path.display()))?;
        let toml = self.overlay.toml(path)?;
        let effective = merge_bindings(&self.consts, &explicit);
        // The burn law (plan task 8). `Fallback` carries the brace address
        // bindings (compile-time backfill in this batch) and the task-10
        // record skeleton (the output hash fills after the real compile).
        let mut fallback: Option<(
            Vec<(String, Address)>,
            Option<crate::burn_wire::BurnRecord>,
            String,
        )> = None;
        if !effective.is_empty() {
            match self.burn_path(
                &source,
                path,
                &toml,
                by,
                line,
                depth,
                debug_mode,
                contract,
                assert_lines,
                require_as_assert,
                &effective,
                &explicit,
            )? {
                BurnPathDecision::Burned(sto) => return Ok(sto),
                BurnPathDecision::Fallback(addrs, record, reason) => {
                    let unit_label = contract.map(|s| s.to_string()).unwrap_or_else(|| {
                        path.file_stem()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .to_string()
                    });
                    eprintln!(
                        "fitshc: warning: deploy '{unit_label}' at line {line}: the bindings \
                         did not burn — serving a full recompile ({reason})"
                    );
                    fallback = Some((addrs, record, reason));
                }
            }
        }
        let cfg = test_cfg(
            &toml,
            debug_mode,
            assert_lines,
            require_as_assert,
            // CHANGES C4 / C7: the planner's run level (every deploy compile
            // matches the run; the memoization keys it).
            self.guard_level,
            // C9 wire-B: the EFFECTIVE table (chain + braces) — the
            // recompile bakes the same values the burn would have.
            effective.clone(),
        )?;
        // BUILD-TEST-PLAN T7 (§10.9): memoized compile — the same source
        // with the same flags and address overrides compiles once.
        let tc1 =
            crate::testrt::compile_fitsh_tests_cached(&source, path, &cfg, &[]).map_err(|e| {
                format!(
                    "line {line}: {}",
                    with_prefix(&path.display().to_string(), e)
                )
            })?;
        // WP3 F3.5 (C-12): `--debug` deploys the debug artifact (the
        // debug-only function halves exist there). The
        // unresolved placeholder table rides the same flavor's tests material.
        let (tests1, out1, bs1) = flavor_material(&tc1, debug_mode);
        let unresolved = tests1.unresolved_addrs.clone();
        // C9 wire-C: the fallback's brace address-slot bindings join the
        // pass-2 overrides (plan task 9's top layer) and EXEMPT their names
        // from the dependency resolution — a brace-bound slot never draws an
        // implicit deploy.
        let fb_addrs: Vec<(String, Address)> = fallback
            .as_ref()
            .map(|(a, _, _)| a.clone())
            .unwrap_or_default();
        let name_only = unit_name_only_slots(bs1, tests1, contract);
        // D4/D2 rulings: the pass-2 table assembly is the named phase below.
        let overrides = self.assemble_pass2_overrides(Pass2Assembly {
            unresolved,
            name_only,
            effective,
            fb_addrs: &fb_addrs,
            by,
            line,
            depth,
            path,
        })?;
        if overrides.is_empty() {
            // GP-B1 T8 ②: this deployed source's kernel artifacts join the
            // lock-header `kernels` fingerprint (sorted dedup in `self`.
            // `kernel_ids`; pass 1 and pass 2 compile the same kernels, so
            // recording the used pass's artifacts is the law).
            self.kernel_ids
                .extend(tc1.artifacts.iter().map(|a| a.image_id.clone()));
            let sto = pick_contract(tests1, out1, contract, path, line)?;
            if let Some((_, Some(mut record), _)) = fallback {
                record.output_sha256 = crate::burn_wire::sha256_hex(&sto.encode());
                record.recompiled = true;
                burn_record_sink(record);
            }
            return Ok(sto);
        }
        let tc2 = crate::testrt::compile_fitsh_tests_cached(&source, path, &cfg, &overrides)
            .map_err(|e| {
                format!(
                    "line {line}: {}",
                    with_prefix(&path.display().to_string(), e)
                )
            })?;
        self.kernel_ids
            .extend(tc2.artifacts.iter().map(|a| a.image_id.clone()));
        let sto = if debug_mode {
            pick_contract(&tc2.tests_debug, &tc2.debug.0, contract, path, line)?
        } else {
            pick_contract(&tc2.tests_release, &tc2.release.0, contract, path, line)?
        };
        if let Some((_, Some(mut record), _)) = fallback {
            record.output_sha256 = crate::burn_wire::sha256_hex(&sto.encode());
            record.recompiled = true;
            burn_record_sink(record);
        }
        Ok(sto)
    }

    /// D4 ruling: scope the file-wide unresolved list to this unit's
    /// name-only address slots. D2: value-road Address values bind below
    /// any address-specific layer and seed the pass-2 table (a value-bound
    /// name never draws an implicit deploy / fresh counter). The assembled
    /// table, low → high: (1) the value road, (2) address-specific
    /// resolution — an implicit sibling deploy via [`Self::resolve_dep`]
    /// when no rung answers — and (3) the fallback's brace bindings.
    fn assemble_pass2_overrides(
        &mut self,
        assembly: Pass2Assembly<'_>,
    ) -> Result<Vec<(String, Address)>, String> {
        let Pass2Assembly {
            unresolved,
            name_only,
            effective,
            fb_addrs,
            by,
            line,
            depth,
            path,
        } = assembly;
        let in_unit = |n: &str| match &name_only {
            Some(set) => set.contains(n),
            None => true,
        };
        let unit_unresolved: Vec<(String, String)> =
            unresolved.into_iter().filter(|(_, n)| in_unit(n)).collect();
        let value_bound: BTreeSet<String> = effective
            .iter()
            .filter(|(n, v)| in_unit(n) && matches!(v, vm::fitshc::ConstOverride::Address(_)))
            .map(|(n, _)| n.clone())
            .collect();
        let mut overrides: Vec<(String, Address)> = Vec::new();
        // 1) value road (lowest).
        for (n, v) in effective {
            if let vm::fitshc::ConstOverride::Address(a) = v
                && in_unit(&n)
            {
                overrides.push((n.clone(), a));
            }
        }
        // 2) address-specific resolution / implicit deploy.
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for (kind, name) in unit_unresolved {
            if fb_addrs.iter().any(|(n, _)| n == &name) || !seen.insert(name.clone()) {
                continue;
            }
            if value_bound.contains(&name) {
                let this_run = self.this_run_addr(&name);
                if let Some(addr) = resolve_addr_chain(
                    &name,
                    this_run,
                    &self.addr_cli,
                    &self.world_forms,
                    &self.addr_fallback,
                    &format!("line {line}: "),
                )
                .map_err(|e| with_prefix(&path.display().to_string(), e))?
                {
                    overrides.push((name, addr));
                }
                continue; // no address-specific layer: the value-road seed stays
            }
            let addr = self.resolve_dep(&name, by, line, depth).map_err(|e| {
                format!(
                    "line {line}: {}: bare {kind} '{name}' unresolved: {e}",
                    path.display()
                )
            })?;
            overrides.push((name, addr));
        }
        // 3) braces (highest).
        overrides.extend(fb_addrs.iter().cloned());
        Ok(overrides)
    }

    /// C9 wire-B (plan task 8): the burn path for one deploy source —
    /// template compile (empty chain, value-less consts on their burn
    /// placeholders; the CompileKey template face) → relocation table →
    /// brace classification (unknown brace name = hard error) →
    /// [`burn_wire::burn_contract_bindings`]. The decision's doc comments
    /// carry the per-arm law. Delegates to [`burn_law_flow`] (the one flow
    /// behind the planner and the runtime hook) with the planner's own
    /// address-backfill closure ([`Self::resolve_dep`] — idempotent through
    /// `planned`).
    // P1 exception (clippy::too_many_arguments): fitshc tx-construction / test-front parameter table (toolchain)
    #[allow(clippy::too_many_arguments)]
    fn burn_path(
        &mut self,
        source: &str,
        path: &Path,
        toml: &crate::fitshcfg::FitshToml,
        by: &str,
        line: u32,
        depth: u32,
        debug_mode: bool,
        contract: Option<&str>,
        assert_lines: bool,
        require_as_assert: bool,
        effective: &[(String, vm::fitshc::ConstOverride)],
        explicit: &[(String, vm::fitshc::ConstOverride)],
    ) -> Result<BurnPathDecision, String> {
        let mut cfg_t = test_cfg(
            toml,
            debug_mode,
            assert_lines,
            require_as_assert,
            self.guard_level,
            Vec::new(),
        )?;
        cfg_t.placeholder_missing_consts = true;
        let unit_label = contract.map(|s| s.to_string()).unwrap_or_else(|| {
            path.file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string()
        });
        let mut resolve_unresolved = |unresolved: &[(String, String)],
                                      value_bound: &BTreeSet<String>|
         -> Result<Vec<(String, Address)>, String> {
            let mut overrides: Vec<(String, Address)> = Vec::new();
            for (kind, name) in unresolved {
                if value_bound.contains(name) {
                    // D2: the value road already binds this slot. Only an
                    // address-specific layer may outrank it; never plan an
                    // implicit dependency here.
                    let this_run = self.this_run_addr(name);
                    if let Some(addr) = resolve_addr_chain(
                        name,
                        this_run,
                        &self.addr_cli,
                        &self.world_forms,
                        &self.addr_fallback,
                        &format!("line {line}: "),
                    )
                    .map_err(|e| with_prefix(&path.display().to_string(), e))?
                    {
                        overrides.push((name.clone(), addr));
                    }
                    continue;
                }
                match self.resolve_dep(name, by, line, depth) {
                    Ok(addr) => overrides.push((name.clone(), addr)),
                    Err(e) => {
                        return Err(format!(
                            "line {line}: {}: bare {kind} '{name}' unresolved: {e}",
                            path.display()
                        ));
                    }
                }
            }
            Ok(overrides)
        };
        let (decision, kernel_ids) = burn_law_flow(
            source,
            path,
            &cfg_t,
            debug_mode,
            contract,
            effective,
            explicit,
            &mut resolve_unresolved,
            &unit_label,
            &format!("line {line}: "),
        )?;
        self.kernel_ids.extend(kernel_ids);
        Ok(decision)
    }
}

/// The flavor-picked contract of one tests compile (the shared `pick` of
/// `compile_with_backfill` / `burn_path` / `compile_deploy_source`).
fn pick_contract(
    tests: &vm::fitshc::TopLevelTests,
    legacy: &vm::contract::Contract,
    contract: Option<&str>,
    path: &Path,
    line: u32,
) -> Result<vm::contract::ContractSto, String> {
    match contract {
        None => Ok(legacy.clone().into_sto()),
        Some(want) => tests
            .contracts
            .iter()
            .find(|(n, _)| n == want)
            .map(|(_, c)| c.clone().into_sto())
            .ok_or_else(|| {
                format!(
                    "line {line}: {}: contract block '{want}' not found",
                    path.display()
                )
            }),
    }
}

/// The flavor-picked tests / legacy-contract / burn material of one tests
/// compile (WP3 F3.5, C-12: `--debug` rides the debug artifacts, release
/// otherwise). The one flavor pick shared by the prepare planner, the
/// runtime deploy backfill and the burn-law flow.
fn flavor_material(
    tc: &crate::TestsCompile,
    debug_mode: bool,
) -> (
    &vm::fitshc::TopLevelTests,
    &vm::contract::Contract,
    &vm::fitshc::state::BurnSources,
) {
    if debug_mode {
        (&tc.tests_debug, &tc.debug.0, &tc.burn_debug)
    } else {
        (&tc.tests_release, &tc.release.0, &tc.burn_release)
    }
}

/// D4 ruling (2026-12-07): the pass-level unresolved list is file-wide;
/// a deploy owns only ITS unit's name-only address slots (`library [X]` /
/// `inherit [X]` without an inline address). Returns `None` when the unit
/// cannot be identified (keep the historical whole-list behavior then).
fn unit_name_only_slots(
    bs: &vm::fitshc::state::BurnSources,
    tests: &vm::fitshc::TopLevelTests,
    contract: Option<&str>,
) -> Option<BTreeSet<String>> {
    let unit = match contract {
        Some(want) => tests
            .contracts
            .iter()
            .find(|(n, _)| n == want)
            .map(|(n, _)| n.clone())?,
        None => tests.contracts.last().map(|(n, _)| n.clone())?,
    };
    Some(
        bs.unit_libs(&unit)
            .iter()
            .chain(bs.unit_inherits(&unit))
            .filter(|(n, _)| !bs.slot_is_inline(&unit, n))
            .map(|(n, _)| n.clone())
            .collect(),
    )
}

/// The burn path's decision (C9 wire-B, plan task 8).
enum BurnPathDecision {
    /// The bindings burned into the template — the artifact is final.
    Burned(vm::contract::ContractSto),
    /// The full recompile serves the artifact. `addrs` joins the pass-2
    /// overrides (brace address-slot bindings); the record's output hash
    /// fills after the real compile (`reason` carries the warning text).
    Fallback(
        Vec<(String, Address)>,
        Option<crate::burn_wire::BurnRecord>,
        String,
    ),
}

/// The prepare-phase pass-2 assembly's input bundle (D4/D2 rulings): the
/// pass-1 unresolved table, the unit's name-only slot scope, the effective
/// binding chain and the per-deploy scalars the phase forwards to
/// [`PreludeCtx::resolve_dep`] and the error texts.
struct Pass2Assembly<'a> {
    unresolved: Vec<(String, String)>,
    name_only: Option<BTreeSet<String>>,
    effective: Vec<(String, vm::fitshc::ConstOverride)>,
    fb_addrs: &'a [(String, Address)],
    by: &'a str,
    line: u32,
    depth: u32,
    path: &'a Path,
}

// ---------------------------------------------------------------------------
// DEF-TESTRT-4 is retired (BTP T3): there is ONE address law — every test
// root seeds its counter stream from the post-prelude state
// (`PreparedSection.deploy_nonces`) and consumes in execution order. The
// runtime hook resolves sources by name and draws its nonce/address at
// submit time; fork isolation per root makes the addresses independent of
// which roots run alongside.
// ---------------------------------------------------------------------------

/// Token shape of a `test.<hook>(` occurrence (the `is_run_open` family).
/// `deploy` lexes as a keyword (`KwTy::Deploy` — the prelude production's
/// keyword, spelled through the dot-grammar since the H1 keyword-selector
/// commit); the other hooks lex as plain identifiers.
fn is_hook_open(tokens: &[Token], i: usize, hook: &str) -> bool {
    if !matches!(&tokens[i], Token::Identifier(w) if w == "test") {
        return false;
    }
    if !matches!(tokens.get(i + 1), Some(Token::Keyword(KwTy::Dot))) {
        return false;
    }
    let spelled = match tokens.get(i + 2) {
        Some(Token::Identifier(f)) => f == hook,
        Some(Token::Keyword(KwTy::Deploy)) => hook == "deploy",
        _ => false,
    };
    spelled && matches!(tokens.get(i + 3), Some(Token::Partition('(')))
}

/// Resolve a deploy's contract source by name: sibling `<name>.fitsh`, else
/// `<name>.code` (the prelude production's by-name resolution). Shared by
/// the runtime hook and the compile-with-backfill paths.
pub(crate) fn resolve_deploy_source(name: &str, dir: &Path) -> Result<PathBuf, String> {
    let toml = fitshcfg::load_flavored(dir, TomlFlavor::Debug)?;
    if let Some(p) = toml.src.get(name)
        && p.exists()
    {
        return Ok(p.clone());
    }
    let fitsh = dir.join(format!("{name}.fitsh"));
    if fitsh.exists() {
        return Ok(fitsh);
    }
    let code = dir.join(format!("{name}.code"));
    if code.exists() {
        return Ok(code);
    }
    Err(format!(
        "deploy '{}': no '{}/{}.fitsh' and no '{}.code'",
        name,
        dir.display(),
        name,
        name
    ))
}

/// F8.11 — the same-file-aware resolution (the prelude planner, the site
/// planner and the runtime hook share one law): a name matching a contract
/// block of the ENTRY file deploys the entry file itself; everything else
/// goes through the sibling by-name fallback.
pub(crate) fn resolve_deploy_source_in(
    name: &str,
    dir: &Path,
    entry: &Path,
    entry_contracts: &[String],
) -> Result<PathBuf, String> {
    if entry_contracts.iter().any(|c| c == name) {
        return Ok(entry.to_path_buf());
    }
    resolve_deploy_source(name, dir)
}

/// Unified address-resolution priority chain (PLAN §value / §deploy-and-world),
/// high → low — shared by BOTH the prepare phase (`PreludeCtx::resolve_dep`)
/// and the runtime `test.deploy` / `test.update` backfill
/// (`compile_deploy_source`):
///
/// 1. `this_run_addr` — a deploy or binding produced THIS RUN (explicit or
///    implicit prelude deploy, prelude lockscript, or earlier successful
///    runtime `test.deploy` in this root); an actual deploy ALWAYS beats
///    every configured or pinned address;
/// 2. `addr_cli` — CLI `--addr` pin (priority level 4);
/// 3. `world_forms` — `state.json addr` entry (priority level 3): a
///    CONTRACT-version anchor resolves; a `{"pass": ..}` account or a
///    NON-contract anchor is a directed non-contract-address error (never
///    falls through to `[addr]` or an implicit/fresh-counter deploy);
/// 4. `addr_toml` — `fitsh.toml [addr]` (priority level 2).
///
/// Returns `Ok(Some(addr))` when one of rungs 1–4 answers, `Ok(None)` when
/// none answers (the caller then applies its terminal fallback: implicit
/// dependency deploy in prepare, fresh nonce counter in runtime backfill),
/// or `Err` on a non-contract `state.json addr` hit.
fn resolve_addr_chain(
    name: &str,
    this_run_addr: Option<Address>,
    addr_cli: &BTreeMap<String, Address>,
    world_forms: &HashMap<String, crate::teststate::WorldAddrForm>,
    addr_toml: &BTreeMap<String, Address>,
    line_prefix: &str,
) -> Result<Option<Address>, String> {
    if let Some(addr) = this_run_addr {
        return Ok(Some(addr));
    }
    if let Some(addr) = addr_cli.get(name) {
        return Ok(Some(*addr));
    }
    match world_forms.get(name) {
        Some(crate::teststate::WorldAddrForm::Anchor(addr)) => {
            if vm::ContractAddress::from_addr(*addr).is_ok() {
                return Ok(Some(*addr));
            }
            return Err(format!(
                "{line_prefix}library/inherit '{name}' resolves to the state.json \
                 addr entry {}, which is not a CONTRACT address (only contract-version \
                 anchors are linkable)",
                addr.to_readable()
            ));
        }
        Some(crate::teststate::WorldAddrForm::Pass(_)) => {
            return Err(format!(
                "{line_prefix}library/inherit '{name}' resolves to the state.json \
                 addr pass entry, which is not a contract address"
            ));
        }
        None => {}
    }
    if let Some(addr) = addr_toml.get(name) {
        return Ok(Some(*addr));
    }
    Ok(None)
}

/// Borrowed address-resolution layers for runtime `test.deploy` / `test.update`
/// backfill (`compile_deploy_source`), matching `PreludeCtx::resolve_dep`'s
/// exact priority chain.
pub(crate) struct BackfillScope<'a> {
    /// Names bound by THIS RUN in the prelude (explicit/implicit deploys and
    /// lockscript instances).
    pub prelude_bound: &'a BTreeSet<String>,
    /// Prelude name table (supplies addresses for `prelude_bound`).
    pub names: &'a Names,
    /// Contracts deployed at runtime earlier in this root (successful
    /// `test.deploy` or `.code` loads).
    pub runtime_deploys: &'a BTreeMap<String, Address>,
    /// CLI `--addr` overrides (PLAN §value level 4).
    pub addr_cli: &'a BTreeMap<String, Address>,
    /// World-layer `state.json addr` entries (PLAN §value level 3).
    pub world_forms: &'a HashMap<String, crate::teststate::WorldAddrForm>,
}

impl BackfillScope<'_> {
    /// The priority chain's rung-1 lookup of the runtime backfill (the
    /// borrowed twin of [`PreludeCtx::this_run_addr`]): a runtime
    /// `test.deploy` / `.code` load earlier in this root wins, then a
    /// prelude-bound name's address.
    fn this_run_addr(&self, name: &str) -> Option<Address> {
        self.runtime_deploys.get(name).copied().or_else(|| {
            self.prelude_bound
                .contains(name)
                .then(|| self.names.contracts.get(name).copied())
                .flatten()
        })
    }
}

/// The runtime pass-2 assembly's borrowed layer bundle: the resolution
/// scope ([`BackfillScope`]), the deployer's fresh-counter stream (the
/// terminal fallback), the deployer address, the `fitsh.toml [addr]`
/// layer and the source path for the error prefixes.
struct RuntimeBackfillCtx<'a> {
    scope: &'a BackfillScope<'a>,
    counters: &'a mut DeployCounters,
    by_addr: &'a Address,
    addr_toml: &'a BTreeMap<String, Address>,
    path: &'a Path,
}

// ---------------------------------------------------------------------------
// C9 wire-B (plan tasks 9/10): the file-level binding sweep + the burn
// record sink. Every burn-law compile records (a) the chain binding names
// that matched a slot of its unit and (b) each burn / recompile-fallback
// record. The driver brackets a file (or a build) with
// `binding_sweep_begin` … `binding_sweep_report` and warns for chain names
// that matched no unit anywhere ("warn when a name matches no unit in this build"); the
// burn records land in the lock header / build.json. Thread-locals because
// files run serially per thread.
// ---------------------------------------------------------------------------

thread_local! {
    static BINDING_HITS: std::cell::RefCell<BTreeSet<String>> =
        std::cell::RefCell::new(BTreeSet::new());
    static BURN_RECORDS: std::cell::RefCell<Vec<crate::burn_wire::BurnRecord>> =
        std::cell::RefCell::new(Vec::new());
}

/// Clear the sweep state (the driver calls this before preparing a file /
/// starting a build loop).
pub(crate) fn binding_sweep_begin() {
    BINDING_HITS.with(|h| h.borrow_mut().clear());
    BURN_RECORDS.with(|r| r.borrow_mut().clear());
}

/// Record one chain binding name that matched a slot (the burn law calls
/// this through the scratch-set fold).
pub(crate) fn binding_hit(name: &str) {
    BINDING_HITS.with(|h| {
        h.borrow_mut().insert(name.to_string());
    });
}

/// Fold a burn-law scratch hit set into the sweep (one call per compile).
pub(crate) fn binding_hits_fold(scratch: &BTreeSet<String>) {
    BINDING_HITS.with(|h| {
        h.borrow_mut().extend(scratch.iter().cloned());
    });
}

/// The unmatched chain names (the driver renders one warning per name).
pub(crate) fn binding_sweep_report(chain_names: &[String]) -> Vec<String> {
    BINDING_HITS.with(|h| {
        let hits = h.borrow();
        chain_names
            .iter()
            .filter(|n| !hits.contains(*n))
            .cloned()
            .collect()
    })
}

/// Sink one plan-task-10 burn record (burned or recompile-fallback).
pub(crate) fn burn_record_sink(record: crate::burn_wire::BurnRecord) {
    BURN_RECORDS.with(|r| r.borrow_mut().push(record));
}

/// Drain the accumulated burn records (the lock header / report face).
pub(crate) fn burn_records_drain() -> Vec<crate::burn_wire::BurnRecord> {
    BURN_RECORDS.with(|r| std::mem::take(&mut *r.borrow_mut()))
}

/// Fold the binding layers low → high (chain first, explicit wins) — the
/// effective table one unit compiles with (plan task 9 priority: braces >
/// the folded fitsh.toml < state.json < CLI chain > the source defaults).
pub(crate) fn merge_bindings(
    chain: &[(String, vm::fitshc::ConstOverride)],
    explicit: &[(String, vm::fitshc::ConstOverride)],
) -> Vec<(String, vm::fitshc::ConstOverride)> {
    let mut merged: BTreeMap<String, vm::fitshc::ConstOverride> = chain.iter().cloned().collect();
    for (n, v) in explicit {
        merged.insert(n.clone(), v.clone());
    }
    merged.into_iter().collect()
}

/// Compile one deploy source through the pass-2 bare-name backfill (the
/// frozen track's runtime law, DEF-TESTRT-1, unified with PLAN §value): pass 1
/// collects the unresolved `inherit [n]` / `library [n]` placeholders, every
/// name resolves through the ONE [`resolve_addr_chain`] law (this-run runtime
/// deploy / prelude binding > CLI `--addr` pin > state.json contract anchor >
/// `fitsh.toml [addr]`), and pass 2 recompiles with the real addresses. A name
/// resolved by none of those rungs gets a deterministic fresh-counter address
/// from the deployer's nonce counters — the deploy transaction then surfaces
/// the chain's link-check failure exactly like the unplanned-dependency shape.
///
/// C9 wire-B (plan tasks 8/10): `recorded` is the TOP binding layer (the
/// bindings recorded for this unit's earlier prepare-phase deploy — a
/// `test.update` reuses them; a fresh `test.deploy` passes none). Bindings
/// present → the burn law first (template compile → table → burn), any miss
/// falls back to the recompile below with a warning; the plan-task-10 record
/// sinks either way.
// P1 exception (clippy::too_many_arguments): fitshc tx-construction / test-front parameter table (toolchain)
#[allow(clippy::too_many_arguments)]
pub(crate) fn compile_deploy_source(
    path: &Path,
    by_addr: &Address,
    counters: &mut DeployCounters,
    scope: &BackfillScope<'_>,
    debug_mode: bool,
    // F8.11: same-file deploy — the contract block to pick by name; `None`
    // keeps the file's legacy single-contract output.
    contract: Option<&str>,
    // WP5 (C-2): contract assert/abort source-line receipts (default off).
    assert_lines: bool,
    require_as_assert: bool,
    // CHANGES C4 / C7: the run's guard level — the runtime deploy compiles
    // at the same level the prepare-phase compiles and the lock header
    // pinned.
    guard_level: vm::lang::syntax::GuardLevel,
    // PLAN §value: the EFFECTIVE const override chain (merged levels 2–4) —
    // the same list the prepare-phase compiles ran with.
    const_overrides: Vec<(String, vm::fitshc::ConstOverride)>,
    // C9 wire-B: the recorded bindings reused on top of the chain (task 10).
    recorded: Vec<(String, vm::fitshc::ConstOverride)>,
) -> Result<vm::contract::ContractSto, String> {
    let source =
        std::fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let toml = debug_toml(path)?;
    let effective = merge_bindings(&const_overrides, &recorded);
    // The burn law (plan task 8): template passes with the chain emptied
    // and value-less consts on their burn placeholders.
    let mut fallback: Option<crate::burn_wire::BurnRecord> = None;
    let mut fb_addrs: Vec<(String, Address)> = Vec::new();
    if !effective.is_empty() {
        let mut cfg_t = test_cfg(
            &toml,
            debug_mode,
            assert_lines,
            require_as_assert,
            guard_level,
            Vec::new(),
        )?;
        cfg_t.placeholder_missing_consts = true;
        let mut resolve_unresolved = |unresolved: &[(String, String)],
                                      value_bound: &BTreeSet<String>|
         -> Result<Vec<(String, Address)>, String> {
            let mut overrides: Vec<(String, Address)> = Vec::new();
            for (_kind, name) in unresolved {
                if let Some((_, existing)) = overrides.iter().find(|(n, _)| n == name) {
                    overrides.push((name.clone(), *existing));
                    continue;
                }
                let this_run = scope.this_run_addr(name);
                if value_bound.contains(name) {
                    // D2: the value road already binds this slot. Only an
                    // address-specific layer may outrank it; never draw a
                    // fresh-counter address here.
                    if let Some(addr) = resolve_addr_chain(
                        name,
                        this_run,
                        scope.addr_cli,
                        scope.world_forms,
                        &toml.addr,
                        "",
                    )
                    .map_err(|e| with_prefix(&path.display().to_string(), e))?
                    {
                        overrides.push((name.clone(), addr));
                    }
                    continue;
                }
                let addr = match resolve_addr_chain(
                    name,
                    this_run,
                    scope.addr_cli,
                    scope.world_forms,
                    &toml.addr,
                    "",
                )
                .map_err(|e| with_prefix(&path.display().to_string(), e))?
                {
                    Some(a) => a,
                    None => counters.next_deploy_addr(by_addr),
                };
                overrides.push((name.clone(), addr));
            }
            Ok(overrides)
        };
        let unit_label = contract.map(|s| s.to_string()).unwrap_or_else(|| {
            path.file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string()
        });
        match burn_law_flow(
            &source,
            path,
            &cfg_t,
            debug_mode,
            contract,
            &effective,
            &recorded,
            &mut resolve_unresolved,
            &unit_label,
            "",
        )? {
            (BurnPathDecision::Burned(sto), _) => return Ok(sto),
            (BurnPathDecision::Fallback(addrs, record, reason), _) => {
                eprintln!(
                    "fitshc: warning: runtime deploy '{unit_label}': the bindings did not \
                     burn — serving a full recompile ({reason})"
                );
                fb_addrs = addrs;
                fallback = record;
            }
        }
    }
    let cfg = test_cfg(
        &toml,
        debug_mode,
        assert_lines,
        require_as_assert,
        guard_level,
        effective.clone(),
    )?;
    // BUILD-TEST-PLAN T7 (§10.9): memoized compile — the runtime deploy
    // hook and the prepare-phase planners share one result per (source,
    // flags, overrides), so redeploys across roots stop recompiling.
    let tc1 = crate::testrt::compile_fitsh_tests_cached(&source, path, &cfg, &[])
        .map_err(|e| with_prefix(&path.display().to_string(), e))?;
    // WP3 F3.5 (C-12): the runtime `test.deploy` payload follows the run's
    // flavor — debug artifact under `--debug`, release artifact otherwise.
    let (tests1, out1, bs1) = flavor_material(&tc1, debug_mode);
    let unresolved = tests1.unresolved_addrs.clone();
    let name_only = unit_name_only_slots(bs1, tests1, contract);
    // D4/D2 rulings: the pass-2 table assembly is the named phase below.
    let overrides = assemble_runtime_pass2_overrides(
        unresolved,
        name_only,
        &effective,
        &fb_addrs,
        RuntimeBackfillCtx {
            scope,
            counters,
            by_addr,
            addr_toml: &toml.addr,
            path,
        },
    )?;
    if overrides.is_empty() {
        let sto = pick_contract(tests1, out1, contract, path, 0)?;
        if let Some(mut record) = fallback {
            record.output_sha256 = crate::burn_wire::sha256_hex(&sto.encode());
            record.recompiled = true;
            burn_record_sink(record);
        }
        return Ok(sto);
    }
    let tc2 = crate::testrt::compile_fitsh_tests_cached(&source, path, &cfg, &overrides)
        .map_err(|e| with_prefix(&path.display().to_string(), e))?;
    let sto = if debug_mode {
        pick_contract(&tc2.tests_debug, &tc2.debug.0, contract, path, 0)?
    } else {
        pick_contract(&tc2.tests_release, &tc2.release.0, contract, path, 0)?
    };
    if let Some(mut record) = fallback {
        record.output_sha256 = crate::burn_wire::sha256_hex(&sto.encode());
        record.recompiled = true;
        burn_record_sink(record);
    }
    Ok(sto)
}

/// D4 ruling: this unit owns only its own name-only address slots.
/// D2 ruling: value-road Address values bind their slot below any
/// address-specific layer; they seed the pass-2 table so the fallback
/// never re-simulates a placeholder for a value-bound name. The assembled
/// table, low → high: (1) the value road (`[const]`/state/`--const`
/// Address values), (2) address-specific resolution (this-run > CLI
/// `--addr` > state anchor > `[addr]`; a value-bound name takes only an
/// address-specific hit, never a fresh-counter address — the terminal
/// fallback draws from `counters`), (3) the fallback's recorded/brace
/// bindings (a brace-bound slot never draws a fresh-counter address).
fn assemble_runtime_pass2_overrides(
    unresolved: Vec<(String, String)>,
    name_only: Option<BTreeSet<String>>,
    effective: &[(String, vm::fitshc::ConstOverride)],
    fb_addrs: &[(String, Address)],
    ctx: RuntimeBackfillCtx<'_>,
) -> Result<Vec<(String, Address)>, String> {
    let RuntimeBackfillCtx {
        scope,
        counters,
        by_addr,
        addr_toml,
        path,
    } = ctx;
    let in_unit = |n: &str| match &name_only {
        Some(set) => set.contains(n),
        None => true,
    };
    let unit_unresolved: Vec<(String, String)> =
        unresolved.into_iter().filter(|(_, n)| in_unit(n)).collect();
    let value_bound: BTreeSet<String> = effective
        .iter()
        .filter(|(n, v)| in_unit(n) && matches!(v, vm::fitshc::ConstOverride::Address(_)))
        .map(|(n, _)| n.clone())
        .collect();
    let mut overrides: Vec<(String, Address)> = Vec::new();
    // 1) value road (lowest): `[const]`/state/`--const` Address values.
    for (n, v) in effective {
        if let vm::fitshc::ConstOverride::Address(a) = v
            && in_unit(n)
        {
            overrides.push((n.clone(), *a));
        }
    }
    // 2) address-specific resolution (this-run > CLI --addr > state anchor >
    // [addr]); a value-bound name takes only an address-specific hit, never
    // a fresh-counter address.
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (_kind, name) in unit_unresolved {
        if fb_addrs.iter().any(|(n, _)| n == &name) || !seen.insert(name.clone()) {
            continue;
        }
        let this_run = scope.this_run_addr(&name);
        let resolved = resolve_addr_chain(
            &name,
            this_run,
            scope.addr_cli,
            scope.world_forms,
            addr_toml,
            "",
        )
        .map_err(|e| with_prefix(&path.display().to_string(), e))?;
        if value_bound.contains(&name) {
            if let Some(addr) = resolved {
                overrides.push((name, addr));
            }
            continue; // no address-specific layer: the value-road seed stays
        }
        let addr = match resolved {
            Some(a) => a,
            None => counters.next_deploy_addr(by_addr),
        };
        overrides.push((name, addr));
    }
    // 3) braces (highest).
    overrides.extend(fb_addrs.iter().cloned());
    Ok(overrides)
}

/// The shared burn-law flow (C9 wire-B/C): the template compiles ONCE (the
/// given TEMPLATE config: empty chain + placeholder consts + placeholder
/// addresses for bare names) → flavor-picked template sto + relocation
/// table → brace classification → [`burn_wire::burn_contract_bindings`]
/// with the VALUE bindings and the ADDRESS bindings (plan task 11: the
/// unresolved bare names resolve through the caller's address law —
/// `resolve_dep` in the planner, [`resolve_addr_chain`] + counters at the
/// runtime hook — and burn into the template's library/inherit tables; the
/// wire-B pass-2 recompile that backfilled them is retired). Any burn miss
/// falls back to the full recompile, which keeps its own pass-2 (plan task
/// 8's "non-burnable falls back to the recompile" law — the retained
/// second-compile face).
fn burn_law_flow(
    source: &str,
    path: &Path,
    cfg_t: &crate::BuildConfig,
    debug_mode: bool,
    contract: Option<&str>,
    effective: &[(String, vm::fitshc::ConstOverride)],
    explicit: &[(String, vm::fitshc::ConstOverride)],
    // Second argument: names already covered by a value-road Address
    // binding (D2 ruling). The closure must only let an address-specific
    // layer win over them — never an implicit deploy / fresh counter.
    resolve_unresolved: &mut dyn FnMut(
        &[(String, String)],
        &BTreeSet<String>,
    ) -> Result<Vec<(String, Address)>, String>,
    unit_label: &str,
    // Error prefix of the calling lane ("line N: " in the planner, empty at
    // the runtime hook — `with_prefix` labels those errors by path).
    err_prefix: &str,
) -> Result<(BurnPathDecision, Vec<String>), String> {
    let tc1 = crate::testrt::compile_fitsh_tests_cached(source, path, cfg_t, &[]).map_err(|e| {
        format!(
            "{err_prefix}{}",
            with_prefix(&path.display().to_string(), e)
        )
    })?;
    let (tests1, out1, burn1) = flavor_material(&tc1, debug_mode);
    // C9 wire-C (plan task 11): the template keeps PLACEHOLDER addresses for
    // its bare names; the resolved table burns in below (one compile, no
    // pass-2 on the burned path). The braces classify FIRST (a bound name is
    // exempt from the chain resolution — an address slot takes its brace
    // value, never an implicit dependency deploy), then only the names no
    // brace covers resolve through the caller's address law (implicit
    // dependency deploys must plan before this deploy's address draws).
    let sto_t = pick_contract(tests1, out1, contract, path, 0)?;
    // C9 unit bucketing: the table describes THIS contract only. `contract`
    // names it when the caller picked one; the legacy face (None) implies a
    // single-contract file, so the file's only contract is the unit.
    let unit_name = match contract {
        Some(c) => c.to_string(),
        None => tests1
            .contracts
            .last()
            .map(|(n, _)| n.clone())
            .ok_or_else(|| format!("{}: no contract to burn", path.display()))?,
    };
    let bs_t = burn1.clone();
    let kernel_ids = tc1.artifacts.iter().map(|a| a.image_id.clone()).collect();
    let rel = crate::burn_wire::build_burn_relocation(&unit_name, &sto_t, &bs_t, &bs_t.unclaimed)
        .map_err(|e| format!("{err_prefix}{}: burn relocation table: {e}", path.display()))?;
    // The unbound-placeholder gate (plan task 12's law preserved): a
    // value-less const no binding covers compiles to its placeholder — a
    // burned artifact would bake it. The real compile answers the directed
    // "no override provides one" error instead.
    let unbound: Vec<&String> = bs_t
        .placeholder_consts
        .iter()
        .filter(|n| !effective.iter().any(|(bn, _)| bn == *n))
        .collect();
    if !unbound.is_empty() {
        let names = unbound
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Ok((
            BurnPathDecision::Fallback(
                Vec::new(),
                None,
                format!(
                    "value-less const(s) [{names}] carry no binding — the unit must take \
                     real values, not the template placeholders"
                ),
            ),
            kernel_ids,
        ));
    }
    let (exp_values, exp_addrs) =
        crate::burn_wire::classify_explicit_bindings(&rel, explicit, unit_label)
            .map_err(|e| format!("{err_prefix}deploy '{unit_label}': {e}"))?;
    let unresolved = tests1.unresolved_addrs.clone();
    let brace_bound: BTreeSet<&str> = exp_addrs.iter().map(|(n, _)| n.as_str()).collect();
    // D4 ruling (2026-12-07): the unresolved list is file-wide; this deploy
    // owns only ITS unit's name-only address slots. Another block's bare
    // names are not this unit's dependencies.
    let name_only: BTreeSet<&str> = rel
        .template
        .addrs
        .iter()
        .filter(|a| a.default_addr.is_none())
        .map(|a| a.name.as_str())
        .collect();
    // D2 ruling: a value-road Address binding covers its slot; only an
    // address-specific layer (this-run / CLI --addr / state anchor /
    // [addr]) may outrank it. The closure treats these names as
    // lookup-only (no implicit deploy, no fresh counter).
    let value_bound: BTreeSet<String> = effective
        .iter()
        .filter(|(n, v)| {
            name_only.contains(n.as_str()) && matches!(v, vm::fitshc::ConstOverride::Address(_))
        })
        .map(|(n, _)| n.clone())
        .collect();
    let need: Vec<(String, String)> = unresolved
        .into_iter()
        .filter(|(_, n)| name_only.contains(n.as_str()) && !brace_bound.contains(n.as_str()))
        .collect();
    let chain_addrs = (resolve_unresolved)(&need, &value_bound)?;
    let mut scratch = BTreeSet::new();
    let outcome = crate::burn_wire::burn_contract_bindings(
        unit_label,
        &sto_t,
        &rel,
        &exp_values,
        &exp_addrs,
        effective,
        &chain_addrs,
        &mut scratch,
    );
    binding_hits_fold(&scratch);
    match outcome {
        crate::burn_wire::BurnOutcome::Burned { artifact, record } => {
            if let Some(mut r) = record {
                r.source_sha256 = crate::burn_wire::sha256_hex(source.as_bytes());
                burn_record_sink(r);
            }
            Ok((BurnPathDecision::Burned(artifact), kernel_ids))
        }
        crate::burn_wire::BurnOutcome::Recompile { reason, mut record } => {
            record.source_sha256 = crate::burn_wire::sha256_hex(source.as_bytes());
            Ok((
                BurnPathDecision::Fallback(exp_addrs, Some(record), reason),
                kernel_ids,
            ))
        }
        crate::burn_wire::BurnOutcome::Invalid { reason } => Err(format!(
            "{err_prefix}deploy '{unit_label}': invalid binding: {reason}"
        )),
    }
}

/// The addrlist law for main-call template lib tables (plan §domain-table, unit
/// projection of the segment's domain table). Slot 0 is fixed = the signer
/// (the `__main__` addressless dummy keeps CALLEXT slots aligned with the
/// submitter's `[by] + contracts + signers` addrlist). ONLY callable
/// contracts ACTUALLY REFERENCED by the maincall (its body plus its splice
/// closure) project as callable libs, appended after the signer in
/// first-appearance order, same-address names collapsing to the first (the
/// frozen track's `call_addrlist` law). `main` and `test` are NOT projected
/// into a main-call unit: a `main.*` / `test.*` call inside one is the
/// resolution order's natural `no lib binding` compile error (the GP-T456
/// T4 chain-side retirement shape is itself retired — the misuse fails at
/// compile time again). Undeclared contract names stay unbound and answer
/// the same natural error. The user-slot band tops at 200 projected slots
/// (plan §domain-table compiler cap) — exceeding it is a compile error.
pub(super) fn maincall_libs(
    names: &Names,
    used: &[String],
) -> Result<(Vec<CallBodyLib>, Vec<Address>), String> {
    let mut libs = vec![CallBodyLib {
        name: "__main__".to_string(),
        slot: 0,
        addr: None,
    }];
    let mut addrlist: Vec<Address> = Vec::new();
    let mut seen: Vec<Address> = Vec::new();
    for name in used {
        let Some(addr) = names.addr_of(name) else {
            continue; // undeclared: compile reports `no lib binding '<name>'`
        };
        if seen.contains(&addr) {
            continue;
        }
        if libs.len() > usize::from(super::USER_SLOT_MAX) {
            return Err(format!(
                "main-call projects more than {} lib slots (user slots 0..={} are the \
                 compiler cap; the signer holds slot 0)",
                usize::from(super::USER_SLOT_MAX) + 1,
                super::USER_SLOT_MAX
            ));
        }
        seen.push(addr);
        libs.push(CallBodyLib {
            name: name.clone(),
            slot: libs.len() as u8,
            addr: Some(addr),
        });
        addrlist.push(addr);
    }
    Ok((libs, addrlist))
}

/// Bare-name call targets of any kind (main-calls, inline helpers): the
/// splice-reachability graph for transitive lib-table computation.
pub(super) fn bare_calls(tokens: &[Token]) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..tokens.len() {
        let Token::Identifier(name) = &tokens[i] else {
            continue;
        };
        if !matches!(tokens.get(i + 1), Some(Token::Partition('('))) {
            continue;
        }
        if i > 0
            && matches!(
                tokens[i - 1],
                Token::Keyword(KwTy::Dot | KwTy::Colon | KwTy::DColon)
            )
        {
            continue; // a selector, not a bare call
        }
        if !out.contains(name) {
            out.push(name.clone());
        }
    }
    out
}

/// Compile one main-call template (parameterized form).
///
/// Zero parameters → plain call-body law (no param prelude; the codes submit
/// as-is — BTP T4's one materialization path leaves no folded payload).
/// Parameters → the same call-body law plus a
/// param prelude via [`compile_unit_body`], so the burned argv tuple unpacks
/// into the parameter slots (§3.2.6 materialization).
///
/// §function-body-ending: no `return nil` synthesis and no hand-written `return`
/// prohibition — the body keeps only the shared function-body rule (the
/// compiler appends the terminal `end`); a non-zero return value is rejected
/// by the on-chain main-call entry, not by the test compiler.
pub(super) fn compile_maincall_template(
    f: &FuncRt,
    libs: &[CallBodyLib],
    consts: &[(String, Box<dyn IRNode>)],
    file: &str,
    unit: Vec<SpliceFn>,
    structs: &StructEnv,
) -> Result<Vec<u8>, String> {
    let at = |e: sys::Error| format!("{file}:{}: main-call '{}': {e}", f.line, f.name);
    if f.params.is_empty() {
        return compile_call_body_unit_structs(
            &f.body_tokens,
            &f.body_spans,
            libs,
            consts,
            Some(file),
            unit,
            structs,
        )
        .map_err(at);
    }
    let (tokens, spans) = rewrite_asserts(&f.body_tokens, &f.body_spans).map_err(&at)?;
    let lib_pairs: Vec<vm::fitshc::LibSlotEntry> = libs
        .iter()
        .map(|l| (l.name.clone(), l.slot, l.addr))
        .collect();
    let args: Vec<(String, ValueTy)> = f.params.clone();
    match compile_unit_body(
        tokens,
        &spans,
        args,
        &lib_pairs,
        consts,
        false,
        // C7: the segment's macros expanded at parse (compose.rs's role scan
        // saw the expanded bodies) — the compile paths carry no macro table.
        &[],
        Some(file),
        &Default::default(),
        unit,
        // M2-core: the section's struct table feeds here (slice 5 wiring;
        // empty keeps the pre-struct bytes).
        structs,
    ) {
        Ok((_, CompiledCode::Bytecode(codes), _)) => Ok(codes),
        Ok((_, CompiledCode::IrCode(_), _)) => Err(at(sys::Error::normal(
            "main-call template compiled to IR (internal: bytecode expected)",
        ))),
        Err(e) => Err(at(e)),
    }
}

/// The lib projection of a test-root unit (plan §domain-table: the unit projects the
/// segment's domain table). The root's callable libs are EXACTLY the
/// injected `main` (slot 255) and `test` (slot 254) bindings — declared by
/// the segment's `lib main = 255` / `lib test = 254` rows (the parse layer
/// guarantees they exist whenever the source calls `main.`/`test.`; slots
/// ride [`MAIN_LIB_SLOT`] / [`TEST_LIB_SLOT`]). Link rows (`deploy`, imported
/// contract-version anchors) and `account` rows are ADDRESS VALUES only —
/// they ride the value-position consts (`compose.rs`), never a callable lib
/// binding: calling any other name as a lib from a root is the natural
/// `no lib binding '<name>'` compile error. The `__main__` dummy holds slot
/// 0 (the main-call signer slot a body-local `lib` line may not take).
/// The bindings carry NO address: the host redirect answers both slots
/// before any lib_table lookup (plan §domain-table — injected slots never enter an
/// on-chain lib/addr table).
pub(super) fn root_libs(rt: &SectionRt, names: &Names) -> Vec<CallBodyLib> {
    let mut libs = vec![CallBodyLib {
        name: "__main__".to_string(),
        slot: 0,
        addr: None,
    }];
    for l in &rt.libs {
        let slot = l.slot;
        // main/test stay on the external seam (addr None). User slots
        // project with a resolved address when known; unresolved still
        // enter the table (T3) and fault at call time.
        let addr = if l.is_main() || l.is_test() {
            debug_assert!(
                slot == MAIN_LIB_SLOT || slot == TEST_LIB_SLOT,
                "the reserved pair carries the injected slots"
            );
            None
        } else {
            names.addr_of(&l.name)
        };
        libs.push(CallBodyLib {
            name: l.name.clone(),
            slot,
            addr,
        });
    }
    libs
}

/// Join `prefix` and `msg` unless `msg` already carries the prefix (a plain
/// `prefix: msg` or the `prefix:<line>: msg` compiler shape). Idempotent, so
/// nested call sites (this frontend and the `testrt` run backend) can all
/// apply it. Error texts are built up across layers (`prepare_file_in_flavor`
/// → `prepare_section` → the DSL cursor → the compiler); several layers
/// already carry the file label in their own message, so a plain
/// `format!("{file}: {e}")` produced the old `f: f: line N: …` shape.
/// (T9 D7: relocated here from the retired `dslhint` module — this module
/// and `testrt` were its only consumers; the module's other half, the
/// Levenshtein spelling suggestions, is retired.)
pub fn with_prefix(prefix: &str, msg: impl Into<String>) -> String {
    let msg = msg.into();
    if prefix.is_empty() {
        return msg;
    }
    match msg.strip_prefix(prefix) {
        Some(rest) if rest.is_empty() || rest.starts_with(':') => msg,
        _ => format!("{prefix}: {msg}"),
    }
}

/// REFACTOR-LIST entry 5.2 (WP-R35): a bare name that resolves nowhere while
/// the world layer (state.json `names`) carries it is a BLIND USE — the
/// natural resolution-order miss (`not found: <name>`) is post-processed
/// into the spec's teaching text. The one permitted diagnostic of this
/// kind (an explicitly permitted diagnostic, not a §0.1 role-mismatch check):
/// the three-segment
/// parse order stays untouched (the hint fires at the natural ② unit-scope
/// miss point) and state.json's own key resolution stays unchecked
/// (world-internal references need no import). Errors without the miss
/// shape — the isolation wall's `no lib binding`, macro-parameter
/// `'$x'` misses, any name the world layer does not carry — pass through
/// verbatim.
pub(super) fn blind_use_hint(
    err: String,
    world_names: &[crate::teststate::WorldAddrEntry],
) -> String {
    const NEEDLE: &str = "not found: ";
    let Some(pos) = err.find(NEEDLE) else {
        return err;
    };
    // The miss message is line-tail anchored: the name runs to the end of
    // its line. Anything else (wrapped traces, suffixed shapes) passes
    // through untouched.
    let tail = &err[pos + NEEDLE.len()..];
    let name = tail.lines().next().unwrap_or(tail).trim_end();
    if name.is_empty() || name.contains(' ') || !world_names.iter().any(|w| w.name == name) {
        return err;
    }
    format!(
        "{}not found: {name} — world layer (state.json names) has identity \
         '{name}'; import it with 'account {name}' or declare it locally",
        &err[..pos]
    )
}

// ---------------------------------------------------------------------------
// PLAN §deploy-and-world (B2) tests: the full deploy-source resolution order and
// the bare-name (library/inherit) address priority chain.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod b2_deploy_order_tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fitshc-b2-deploy-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }

    fn contract_addr(seed: u8) -> Address {
        let mut b = [0u8; Address::SIZE];
        b[0] = field::Address::VERSION_CONTRACT;
        b[1] = seed;
        Address::from(b)
    }

    /// Explicit `src` beats everything (C6: through the three legal
    /// spellings — the old "exact existing spelling wins, any extension"
    /// law is retired, so a `.txt` spelling is a directed error even when
    /// the file exists).
    #[test]
    fn explicit_src_wins_over_same_file_src_table_and_siblings() {
        let dir = tmp("order1");
        let _exact_txt = write(&dir, "C.txt", "x");
        let stem_fitsh = write(&dir, "C.fitsh", "x");
        let entry = write(&dir, "entry.test.fitsh", "x");
        let mut src_map = BTreeMap::new();
        src_map.insert("C".to_string(), stem_fitsh.clone());
        // 1. C6: a non-.fitsh/.code extension is a directed error — even
        //    when that exact file exists (the retired exact-path law).
        let err = resolve_deploy_path_rt(
            "C",
            Some("C.txt"),
            &dir,
            1,
            &src_map,
            Some(&entry),
            &["C".to_string()],
        )
        .unwrap_err();
        assert!(
            err.contains("line 1") && err.contains("'.txt'") && err.contains("stem"),
            "{err}"
        );
        // 2. the explicit stem falls to `{stem}.fitsh` — still above the
        //    same-file contract and the `[src]` table.
        let got = resolve_deploy_path_rt(
            "C",
            Some("C"),
            &dir,
            1,
            &src_map,
            Some(&entry),
            &["C".to_string()],
        )
        .unwrap();
        assert_eq!(got, stem_fitsh);
    }

    /// C6: the three legal `src` spellings and the directed not-found
    /// errors — an exact `.fitsh` compiles from source, an exact `.code`
    /// loads the artifact, a stem tries `{stem}.fitsh` then `{stem}.code`;
    /// a missing exact spelling names its single path, a missing stem
    /// lists both searched paths.
    #[test]
    fn src_three_spellings_and_directed_not_found_errors() {
        let dir = tmp("order1b");
        let stem_fitsh = write(&dir, "S.fitsh", "x");
        let stem_code = write(&dir, "S.code", "x");
        let entry = write(&dir, "entry.test.fitsh", "x");
        // Exact `.fitsh` spelling: the source file, verbatim.
        let got = resolve_deploy_path_rt(
            "S",
            Some("S.fitsh"),
            &dir,
            1,
            &BTreeMap::new(),
            Some(&entry),
            &[],
        )
        .unwrap();
        assert_eq!(got, stem_fitsh);
        // Exact `.code` spelling: the artifact, verbatim (even though the
        // sibling `.fitsh` exists — no fallback inside an exact spelling).
        let got = resolve_deploy_path_rt(
            "S",
            Some("S.code"),
            &dir,
            1,
            &BTreeMap::new(),
            Some(&entry),
            &[],
        )
        .unwrap();
        assert_eq!(got, stem_code);
        // Stem: `.fitsh` wins while both spellings exist.
        let got =
            resolve_deploy_path_rt("S", Some("S"), &dir, 1, &BTreeMap::new(), Some(&entry), &[])
                .unwrap();
        assert_eq!(got, stem_fitsh);
        // Stem with only the artifact left: falls to `.code`.
        std::fs::remove_file(&stem_fitsh).unwrap();
        let got =
            resolve_deploy_path_rt("S", Some("S"), &dir, 1, &BTreeMap::new(), Some(&entry), &[])
                .unwrap();
        assert_eq!(got, stem_code);
        // Missing exact `.fitsh`: the error names the single searched path.
        let err = resolve_deploy_path_rt(
            "S",
            Some("Missing.fitsh"),
            &dir,
            2,
            &BTreeMap::new(),
            Some(&entry),
            &[],
        )
        .unwrap_err();
        assert!(
            err.contains("line 2")
                && err.contains("no source file")
                && err.contains("Missing.fitsh"),
            "{err}"
        );
        // Missing exact `.code`: named as the precompiled artifact.
        let err = resolve_deploy_path_rt(
            "S",
            Some("Missing.code"),
            &dir,
            3,
            &BTreeMap::new(),
            Some(&entry),
            &[],
        )
        .unwrap_err();
        assert!(
            err.contains("line 3")
                && err.contains("no precompiled artifact")
                && err.contains("Missing.code"),
            "{err}"
        );
        // Missing stem: the error lists BOTH searched paths.
        let err = resolve_deploy_path_rt(
            "S",
            Some("Nope"),
            &dir,
            4,
            &BTreeMap::new(),
            Some(&entry),
            &[],
        )
        .unwrap_err();
        assert!(
            err.contains("line 4") && err.contains("Nope.fitsh") && err.contains("Nope.code"),
            "{err}"
        );
    }

    /// Same-file contract block (priority 2) outranks the `[src]` table (3)
    /// and the same-directory siblings (4).
    #[test]
    fn same_file_contract_beats_src_table_and_siblings() {
        let dir = tmp("order2");
        let sibling = write(&dir, "C.fitsh", "x");
        let entry = write(&dir, "entry.test.fitsh", "x");
        let mut src_map = BTreeMap::new();
        src_map.insert("C".to_string(), sibling.clone());
        let got = resolve_deploy_path_rt(
            "C",
            None,
            &dir,
            1,
            &src_map,
            Some(&entry),
            &["C".to_string()],
        )
        .unwrap();
        assert_eq!(
            got, entry,
            "same-file contract block outranks [src] and siblings"
        );
    }

    /// `[src]` (existing path) outranks the sibling `<Name>.fitsh`, which
    /// outranks `<Name>.code`; a NON-existing `[src]` path falls through.
    #[test]
    fn src_table_beats_sibling_fitsh_which_beats_code() {
        let dir = tmp("order3");
        let sibling_fitsh = write(&dir, "C.fitsh", "x");
        let sibling_code = write(&dir, "C.code", "x");
        let entry = write(&dir, "entry.test.fitsh", "x");
        // No [src], no same-file: the sibling .fitsh wins over .code.
        let got = resolve_deploy_path_rt("C", None, &dir, 1, &BTreeMap::new(), Some(&entry), &[])
            .unwrap();
        assert_eq!(got, sibling_fitsh);
        // .code when no .fitsh exists.
        std::fs::remove_file(&sibling_fitsh).unwrap();
        let got = resolve_deploy_path_rt("C", None, &dir, 1, &BTreeMap::new(), Some(&entry), &[])
            .unwrap();
        assert_eq!(got, sibling_code);
        // A NON-existing [src] path is skipped (falls back to the sibling).
        let mut broken = BTreeMap::new();
        broken.insert("C".to_string(), dir.join("missing.fitsh"));
        std::fs::write(&sibling_fitsh, b"x").unwrap();
        let got = resolve_deploy_path_rt("C", None, &dir, 1, &broken, Some(&entry), &[]).unwrap();
        assert_eq!(got, sibling_fitsh);
        // An existing [src] path beats both siblings.
        let src_path = write(&dir, "elsewhere.fitsh", "x");
        let mut src_map = BTreeMap::new();
        src_map.insert("C".to_string(), src_path.clone());
        let got = resolve_deploy_path_rt("C", None, &dir, 1, &src_map, Some(&entry), &[]).unwrap();
        assert_eq!(got, src_path);
    }

    /// No source at all: the error names the line and the searched shapes.
    #[test]
    fn no_source_at_all_errors_with_candidates() {
        let dir = tmp("order4");
        let entry = write(&dir, "entry.test.fitsh", "x");
        let err =
            resolve_deploy_path_rt("Nope", None, &dir, 3, &BTreeMap::new(), Some(&entry), &[])
                .unwrap_err();
        assert!(
            err.contains("line 3") && err.contains("Nope") && err.contains("Nope.fitsh"),
            "{err}"
        );
    }

    /// The bare-name (library/inherit) address priority chain (PLAN §value):
    /// this-run bindings > CLI --addr > state.json `addr` contract anchor >
    /// fitsh.toml `[addr]`; a state.json `{"pass": ..}` entry or a
    /// NON-contract anchor is a directed non-contract-address error.
    #[test]
    fn resolve_dep_priority_cli_over_state_over_toml_with_non_contract_errors() {
        let dir = tmp("depprio");
        let toml_addr = contract_addr(9);
        write(
            &dir,
            "fitsh.toml",
            &format!("[addr]\nTo = \"{}\"\n", toml_addr.to_readable()),
        );
        let entry = write(
            &dir,
            "e.test.fitsh",
            "pragma fitsh 1.0.0\ncontract Q {\n    function external noop() {\n    }\n}\n",
        );
        let cli_addr = contract_addr(1);
        let state_addr = contract_addr(2);
        let non_contract = {
            let mut b = [0u8; Address::SIZE];
            b[0] = field::Address::VERSION_PRIVAKEY;
            b[1] = 3;
            Address::from(b)
        };
        let world = vec![
            crate::teststate::WorldAddrEntry {
                name: "X".to_string(),
                line: 1,
                form: crate::teststate::WorldAddrForm::Anchor(state_addr),
            },
            crate::teststate::WorldAddrEntry {
                name: "P".to_string(),
                line: 2,
                form: crate::teststate::WorldAddrForm::Pass("p".to_string()),
            },
            crate::teststate::WorldAddrEntry {
                name: "N".to_string(),
                line: 3,
                form: crate::teststate::WorldAddrForm::Anchor(non_contract),
            },
        ];
        let mut ctx = PreludeCtx::new(
            &entry,
            &[],
            &world,
            false,
            false,
            false,
            vm::lang::syntax::GuardLevel::L2,
            Overlay::Debug,
            false,
            BTreeMap::from([("X".to_string(), cli_addr)]),
            Vec::new(),
        )
        .unwrap();
        // CLI (4) beats the state.json contract anchor (3).
        assert_eq!(ctx.resolve_dep("X", "caller", 1, 0).unwrap(), cli_addr);
        // Without the CLI entry, the state anchor (3) beats the toml [addr]
        // — and note X never reached the toml layer even though [addr] could
        // have carried it.
        ctx.addr_cli.remove("X");
        assert_eq!(ctx.resolve_dep("X", "caller", 1, 0).unwrap(), state_addr);
        // The toml layer answers a name neither CLI nor state carries.
        assert_eq!(ctx.resolve_dep("To", "caller", 2, 0).unwrap(), toml_addr);
        // A pass entry is a directed non-contract error — never an implicit
        // deploy of a same-named source.
        let err = ctx.resolve_dep("P", "caller", 6, 0).unwrap_err();
        assert!(
            err.contains("pass entry") && err.contains("not a contract address"),
            "{err}"
        );
        // A non-contract anchor ditto.
        let err = ctx.resolve_dep("N", "caller", 7, 0).unwrap_err();
        assert!(err.contains("not a CONTRACT address"), "{err}");
    }
}
