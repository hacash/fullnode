//! Pipeline stage 2 of the test frontend: token scans and role checks, the
//! `PreludeCtx` prelude planner and the deploy-source compile helpers (the
//! driver interface and stage seam are documented in the parent module).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use field::Address;
use vm::fitshc::call_body::{CallBodyLib, compile_call_body_unit_with_macros, rewrite_asserts};
use vm::fitshc::state::MacroDef;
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
            && let Some(Token::Identifier(name)) = tokens.get(i + 2)
            && !out.contains(name)
        {
            out.push(name.clone());
        }
    }
    out
}

/// `main . <ident> (` at `tokens[i]` (source-token scan, REFACTOR §1.A.3).
fn is_main_open(tokens: &[Token], i: usize) -> bool {
    matches!(&tokens[i], Token::Identifier(w) if w == "main")
        && matches!(tokens.get(i + 1), Some(Token::Keyword(KwTy::Dot)))
        && matches!(tokens.get(i + 2), Some(Token::Identifier(_)))
        && matches!(tokens.get(i + 3), Some(Token::Partition('(')))
}

/// `test . <ident> (` at `tokens[i]` (F8.3/F8.10 scan: hook calls and the
/// inline `submit` primitive share the `test` lib slot).
fn is_test_open(tokens: &[Token], i: usize) -> bool {
    matches!(&tokens[i], Token::Identifier(w) if w == "test")
        && matches!(tokens.get(i + 1), Some(Token::Keyword(KwTy::Dot)))
        && matches!(tokens.get(i + 2), Some(Token::Identifier(_)))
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
        let Some(Token::Identifier(name)) = tokens.get(i + 2) else {
            continue;
        };
        if crate::testrt::HOOK_NAMES.contains(&name.as_str()) {
            continue;
        }
        let line = spans.get(i).map(|s| s.line).unwrap_or(0);
        return Err(format!("{file}:{line}: test.{name} is not a test hook"));
    }
    Ok(())
}

/// F8.10: the maincall names referenced through the inline
/// `test.submit("<name>", …)` primitive. The role classification (maincall
/// vs root) is a compile-time decision driven by `main.<name>` references;
/// a submit-only maincall must join the same set. The name must be a string
/// literal (the runtime hook resolves it against the section's maincall
/// table), so anything else is a directed compile error here.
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
            Some(Token::Bytes(b)) => {
                let name = String::from_utf8(b.clone())
                    .map_err(|_| format!("{file}:{line}: test.submit name must be UTF-8"))?;
                if !out.contains(&name) {
                    out.push(name);
                }
            }
            Some(Token::Partition(')')) => {
                // `test.submit()` — envelope-only, no user-written maincall.
            }
            _ => {
                return Err(format!(
                    "{file}:{line}: test.submit's first argument must be the maincall \
                     name as a string literal (e.g. test.submit(\"add_ok_tx\", [])), \
                     or omitted for an envelope-only submit"
                ));
            }
        }
    }
    Ok(out)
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
/// 1. explicit `src` in the deploy statement (exact existing spelling
///    first — the `--deploy Name=path` extras' old law — then the
///    `{stem}.fitsh` → `{stem}.code` fallback);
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
        // The stem may carry a relative directory; an absolute stem lands
        // verbatim through Path::join's replace semantics.
        let base = dir.join(p);
        // BTP T6: the `--deploy Name=path` extras pass an exact path (the
        // old call law) — it wins when it exists, any extension included.
        if base.exists() {
            return Ok(base);
        }
        let fitsh = PathBuf::from(format!("{}.fitsh", base.display()));
        if fitsh.exists() {
            return Ok(fitsh);
        }
        let code = PathBuf::from(format!("{}.code", base.display()));
        if code.exists() {
            return Ok(code);
        }
        return Err(format!(
            "line {line}: deploy '{name}': no '{}', no '{}/{}.fitsh' and no '{}.code'",
            base.display(),
            base.parent()
                .map(|d| d.display().to_string())
                .unwrap_or_default(),
            base.file_name()
                .map(|f| f.to_string_lossy().to_string())
                .unwrap_or_default(),
            base.display()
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
        // no behavior.)
        for step in &rt.steps {
            let StepRt::Deploy(spec) = step;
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
        self.plan_one(
            spec.name.clone(),
            spec.lib_path.clone(),
            spec.by.clone(),
            spec.gas,
            spec.construct.clone(),
            spec.line,
            true,
            0,
        )?;
        Ok(())
    }

    /// Resolve one unresolved bare-name dependency (`inherit [n]` /
    /// `library [n]` placeholder). Delegates rungs 1–5 to
    /// [`resolve_addr_chain`] (shared with the runtime `test.deploy` /
    /// `test.update` backfill), then falls back to an implicit sibling
    /// deploy/load planned under the referencing deploy's deployer (its
    /// transaction precedes the contract that links it).
    fn resolve_dep(
        &mut self,
        name: &str,
        by: &str,
        line: u32,
        depth: u32,
    ) -> Result<Address, String> {
        let this_run = self.planned.get(name).map(|p| p.addr).or_else(|| {
            self.runtime_bound
                .contains(name)
                .then(|| self.names.contracts.get(name).copied())
                .flatten()
        });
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
        // full PLAN §deploy-and-world order: explicit src > same-file contract >
        // `[src]` > sibling `<name>.fitsh` / `<name>.code`.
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
            let bytes = std::fs::read(&path)
                .map_err(|e| format!("line {line}: reading {}: {e}", path.display()))?;
            (vm::contract::ContractSto::default(), Some(bytes))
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
    ) -> Result<vm::contract::ContractSto, String> {
        let source = std::fs::read_to_string(path)
            .map_err(|e| format!("line {line}: reading {}: {e}", path.display()))?;
        let toml = self.overlay.toml(path)?;
        let cfg = test_cfg(
            &toml,
            debug_mode,
            assert_lines,
            require_as_assert,
            self.consts.clone(),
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
        let (tests1, out1) = if debug_mode {
            (&tc1.tests_debug, &tc1.debug.0)
        } else {
            (&tc1.tests_release, &tc1.release.0)
        };
        let unresolved = tests1.unresolved_addrs.clone();
        let pick = |tests: &vm::fitshc::TopLevelTests,
                    legacy: &vm::contract::Contract|
         -> Result<vm::contract::ContractSto, String> {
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
        };
        if unresolved.is_empty() {
            // GP-B1 T8 ②: this deployed source's kernel artifacts join the
            // lock-header `kernels` fingerprint (sorted dedup in `self`.
            // `kernel_ids`; pass 1 and pass 2 compile the same kernels, so
            // recording the used pass's artifacts is the law).
            self.kernel_ids
                .extend(tc1.artifacts.iter().map(|a| a.image_id.clone()));
            return pick(tests1, out1);
        }
        let mut overrides = Vec::new();
        for (kind, name) in unresolved {
            let addr = self.resolve_dep(&name, by, line, depth).map_err(|e| {
                format!(
                    "line {line}: {}: bare {kind} '{name}' unresolved: {e}",
                    path.display()
                )
            })?;
            overrides.push((name, addr));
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
        if debug_mode {
            pick(&tc2.tests_debug, &tc2.debug.0)
        } else {
            pick(&tc2.tests_release, &tc2.release.0)
        }
    }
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

/// Compile one deploy source through the pass-2 bare-name backfill (the
/// frozen track's runtime law, DEF-TESTRT-1, unified with PLAN §value): pass 1
/// collects the unresolved `inherit [n]` / `library [n]` placeholders, every
/// name resolves through the ONE [`resolve_addr_chain`] law (this-run runtime
/// deploy / prelude binding > CLI `--addr` pin > state.json contract anchor >
/// `fitsh.toml [addr]`), and pass 2 recompiles with the real addresses. A name
/// resolved by none of those rungs gets a deterministic fresh-counter address
/// from the deployer's nonce counters — the deploy transaction then surfaces
/// the chain's link-check failure exactly like the unplanned-dependency shape.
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
    // PLAN §value: the EFFECTIVE const override chain (merged levels 2–4) —
    // the same list the prepare-phase compiles ran with.
    const_overrides: Vec<(String, vm::fitshc::ConstOverride)>,
) -> Result<vm::contract::ContractSto, String> {
    let source =
        std::fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let toml = debug_toml(path)?;
    let cfg = test_cfg(
        &toml,
        debug_mode,
        assert_lines,
        require_as_assert,
        const_overrides,
    )?;
    // BUILD-TEST-PLAN T7 (§10.9): memoized compile — the runtime deploy
    // hook and the prepare-phase planners share one result per (source,
    // flags, overrides), so redeploys across roots stop recompiling.
    let tc1 = crate::testrt::compile_fitsh_tests_cached(&source, path, &cfg, &[])
        .map_err(|e| with_prefix(&path.display().to_string(), e))?;
    // WP3 F3.5 (C-12): the runtime `test.deploy` payload follows the run's
    // flavor — debug artifact under `--debug`, release artifact otherwise.
    let (tests1, out1) = if debug_mode {
        (&tc1.tests_debug, &tc1.debug.0)
    } else {
        (&tc1.tests_release, &tc1.release.0)
    };
    let pick = |tests: &vm::fitshc::TopLevelTests,
                legacy: &vm::contract::Contract|
     -> Result<vm::contract::ContractSto, String> {
        match contract {
            None => Ok(legacy.clone().into_sto()),
            Some(want) => tests
                .contracts
                .iter()
                .find(|(n, _)| n == want)
                .map(|(_, c)| c.clone().into_sto())
                .ok_or_else(|| format!("{}: contract block '{want}' not found", path.display())),
        }
    };
    let unresolved = tests1.unresolved_addrs.clone();
    if unresolved.is_empty() {
        return pick(tests1, out1);
    }
    let mut overrides: Vec<(String, Address)> = Vec::new();
    for (_kind, name) in unresolved {
        if let Some((_, existing)) = overrides.iter().find(|(n, _)| n == &name) {
            overrides.push((name, *existing));
            continue;
        }
        let this_run = scope.runtime_deploys.get(&name).copied().or_else(|| {
            scope
                .prelude_bound
                .contains(&name)
                .then(|| scope.names.contracts.get(&name).copied())
                .flatten()
        });
        let addr = match resolve_addr_chain(
            &name,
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
        overrides.push((name, addr));
    }
    let tc2 = crate::testrt::compile_fitsh_tests_cached(&source, path, &cfg, &overrides)
        .map_err(|e| with_prefix(&path.display().to_string(), e))?;
    if debug_mode {
        pick(&tc2.tests_debug, &tc2.debug.0)
    } else {
        pick(&tc2.tests_release, &tc2.release.0)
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
    macros: &[MacroDef],
) -> Result<Vec<u8>, String> {
    let at = |e: sys::Error| format!("{file}:{}: main-call '{}': {e}", f.line, f.name);
    if f.params.is_empty() {
        return compile_call_body_unit_with_macros(
            &f.body_tokens,
            &f.body_spans,
            libs,
            consts,
            Some(file),
            unit,
            macros,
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
        macros,
        Some(file),
        &Default::default(),
        unit,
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
pub(super) fn root_libs(rt: &SectionRt) -> Vec<CallBodyLib> {
    let mut libs = vec![CallBodyLib {
        name: "__main__".to_string(),
        slot: 0,
        addr: None,
    }];
    for l in &rt.libs {
        if !l.is_main() && !l.is_test() {
            continue; // other lib rows are table entries only — nothing projects them
        }
        // The parse layer validated main == 255 / test == 254 exactly; the
        // projection reads the TABLE's slot (plan §domain-table — the declaration
        // stores, the projection fixes the call index).
        let slot = l.slot;
        debug_assert!(
            slot == MAIN_LIB_SLOT || slot == TEST_LIB_SLOT,
            "the reserved pair carries the injected slots"
        );
        libs.push(CallBodyLib {
            name: l.name.clone(),
            slot,
            addr: None,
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
/// natural resolution-order miss (`not find: <name>`) is post-processed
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
    const NEEDLE: &str = "not find: ";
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
        "{}not find: {name} — world layer (state.json names) has identity \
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
        let dir = std::env::temp_dir().join(format!("fitshc-b2-deploy-{tag}"));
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

    /// Explicit `src` beats everything; its exact existing spelling wins
    /// before the `{stem}.fitsh` / `{stem}.code` fallback.
    #[test]
    fn explicit_src_wins_over_same_file_src_table_and_siblings() {
        let dir = tmp("order1");
        let exact = write(&dir, "C.txt", "x");
        let stem_fitsh = write(&dir, "C.fitsh", "x");
        let entry = write(&dir, "entry.test.fitsh", "x");
        let mut src_map = BTreeMap::new();
        src_map.insert("C".to_string(), stem_fitsh.clone());
        // 1. the exact existing spelling of the explicit src (any extension).
        let got = resolve_deploy_path_rt(
            "C",
            Some("C.txt"),
            &dir,
            1,
            &src_map,
            Some(&entry),
            &["C".to_string()],
        )
        .unwrap();
        assert_eq!(got, exact);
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
