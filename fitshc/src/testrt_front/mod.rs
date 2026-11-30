//! TESTRT WP-H H1 — the production **frontend driver** for
//! `fitshc test *.test.fitsh` (TESTRT-PLAN §3.4.1–3.4.2, §3.2 rules 2/3/6/7).
//!
//! # Driver interface (the §3.1 frontend/backend seam)
//!
//! The frontend is domain-blind: it parses, names, resolves roles, composes
//! compilation units and emits prepared artifacts. Two backends drive the
//! same frontend — the contract backend (the existing per-contract `fitshc
//! build` path) and this test backend. The backend-facing contract of this
//! module is:
//!
//! ```text
//! prepare_file(entry, state_text)
//!   -> PreparedFile
//!        .sections[i]                 one per debug section (includes merged)
//!          .names                     identity table (accounts + contract addrs)
//!          .state_names               name->addr map for state.json key
//!                                     resolution (asset_metas: old-backend law)
//!          .prelude_steps             the ordered setup INPUT the backend
//!                                     executes on the base state (§3.4.3,
//!                                     BTP T6, GP-B1 T2): deploy transactions
//!                                     and .code loads in source order — the
//!                                     world writes retired from the
//!                                     declaration area (the roots' test.*
//!                                     hooks own them now); dependency-
//!                                     first planning: bare-name inherit/
//!                                     library members of a deploy source
//!                                     backfill through a pass-2 recompile
//!                                     (DEF-TESTRT-1), implicit dependency
//!                                     deploys precede the contract that
//!                                     links them
//!          .deploy_nonces             final prepare-phase deploy-nonce counters
//!                                     (prelude only — BTP T3); every test
//!                                     root seeds its counter stream from
//!                                     this and consumes in execution order
//!          .maincalls[name]           MaincallTemplate { codes, contracts, params }
//!                                     param prelude + body; the submitter
//!                                     burns the argv tuple in front (the one
//!                                     path — BTP T4 removed folding)
//!          .roots[j]                  test-root bytecode + its lib table +
//!                                     assert lines (failure rendering)
//!          .default_by                §3.5 default-`by` (three-level
//!                                     fallback, terminal value incl. caller)
//!          .lints                     cross-old-step splice lint reports
//!        .state / .state_text         parsed + raw state.json
//!        .fee / .base_timestamp       envelope defaults (plan.rs constants)
//!        .kernel_ids                  lock-header kernel list
//! ```
//!
//! The backend submits `main.<name>(…)` calls through ONE materialization
//! path (§3.2.6; REFACTOR §1.A — the `main` binding replaced the retired
//! `test.run` hook; BTP T4 removed the constant-folding second path): the
//! runtime burns the argv value in front of the template's param prelude
//! (zero-parameter templates carry no prelude — their codes submit as-is).
//!
//! # Compilation units (§3.2.6 — the WP-C interface)
//!
//! - **Main-call template ×N**: the unit scope is *all* main-call functions
//!   ∪ *all* inline helpers (mutual bare-name calls splice → self-contained
//!   template; test roots are NOT in scope). Compiled through the call-body
//!   law (assert→require rewrite, no `return`, trailing `return nil`) —
//!   zero-param templates via [`vm::fitshc::call_body::compile_call_body_unit`],
//!   parameterized templates via [`vm::fitshc::compile_unit_body`] with the
//!   declared params (their param prelogue unpacks the one burned argv value).
//! - **Test-body unit** (one per root): the root itself ∪ all inline helpers
//!   (main-calls are NOT in scope — bare-name unreachable; `main.<name>(…)` is
//!   the only bridge). Same call-body law.
//!
//! # Symbol injection (§3.2.4, probe P5; REFACTOR §1.A; GP-T456 T4)
//!
//! Accounts inject as address consts only; contract names inject doubly
//! (address const + lib callable) in every unit kind; the `test` hook binding
//! and the `main` submit binding ride the `with_libs` channel into
//! **test-body units** (lib indexes 1 and 2 — the main binding injects
//! NO T3 signature header: the call-body path carries no header checks and
//! the argument-count check is the driver's, not a header's). Main-call
//! units bind `main` never: a nested `main.*` stays the natural `no lib
//! binding 'main'` compile error. The `test` binding joins a main-call unit
//! only when its splice closure actually calls a `test.*` hook — the old
//! blanket source-level rejection is retired (GP-T456 T4): the misuse now
//! compiles and fails at chain-side execution, where the hook's slot address
//! has no contract (deterministic `cannot find contract edition` on the
//! synthetic slot).
//!
//! # Roles (§3.2.7 — call-graph derived, no keywords; REFACTOR §1.A)
//!
//! `main.<name>(…)` references a main-call (identifier-literal name, static
//! and permanent — decision 7; static resolution + argument-count check +
//! selector-collision check within the main-call set; referencing an
//! `inline` function is a compile error). A bare-name call from the
//! orchestration domain must hit an `inline` helper (anything else is
//! outside the root unit — `not find`). An unreferenced non-inline function
//! is a test root and must take zero parameters. Error shapes fall out of
//! the resolution order naturally; v1 adds no hardening diagnostics beyond
//! these grammar-owned checks.

// Pipeline-stage submodules: parse -> resolve -> compose (the stage seams
// follow the file's own section banners; `mod.rs` keeps the shared model
// types, the config plumbing and the module docs).
mod compose;
mod parse;
mod resolve;

#[cfg(test)]
mod amount_literal_tests;
#[cfg(test)]
mod parse_tests;
#[cfg(test)]
mod tests;

// Public surface — the paths the pre-split file exposed stay identical
// (`callplan.rs`, `txbuild.rs`, `testrt/*` and `bin/fitshc.rs` link through
// here; the impls live in the stage submodules).
pub use compose::{
    CallPrelude, execute_prelude, prepare_call_prelude, prepare_file, prepare_file_in_flavor,
};
pub use resolve::with_prefix;
pub(crate) use resolve::{compile_deploy_source, resolve_deploy_source, resolve_deploy_source_in};

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use field::{Address, Amount};
use vm::fitshc::call_body::rewrite_asserts;
use vm::fitshc::state::MacroDef;
use vm::lang::{SpliceFn, TokenSpan};
use vm::{IRNode, Token, Value, ValueTy};

use crate::fitshcfg::{self, TomlFlavor};
use crate::runner::AssertSite;
use crate::teststate::StateJson;
use crate::txbuild::Names;

fn debug_toml(path: &Path) -> Result<fitshcfg::FitshToml, String> {
    fitshcfg::load_for_entry_flavor(path, TomlFlavor::Debug)
}

fn release_toml(path: &Path) -> Result<fitshcfg::FitshToml, String> {
    fitshcfg::load_for_entry_flavor(path, TomlFlavor::Release)
}

/// The toml overlay a preparation reads (`fitsh.debug.toml` vs
/// `fitsh.release.toml` overlay — src maps, addr tables, const overrides).
/// The test track compiles under the Debug overlay; `call`/`gas` (BTP T6)
/// run the Release overlay with release artifacts.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Overlay {
    Debug,
    Release,
}

impl Overlay {
    fn toml(self, path: &Path) -> Result<fitshcfg::FitshToml, String> {
        match self {
            Overlay::Debug => debug_toml(path),
            Overlay::Release => release_toml(path),
        }
    }
}

fn test_cfg(
    toml: &fitshcfg::FitshToml,
    debug_flavor: bool,
    assert_lines: bool,
    require_as_assert: bool,
) -> Result<crate::BuildConfig, String> {
    Ok(crate::BuildConfig {
        emit_artifacts: false,
        assert_lines,
        require_as_assert,
        debug_flavor,
        src_map: toml.src.clone(),
        const_overrides: fitshcfg::const_scalar_overrides(toml)?,
        ..Default::default()
    })
}

/// Lib index of the `test` binding inside a compiled test-body unit
/// (index 0 is the addrlist `by` dummy, mirroring the call-addrlist law).
pub const TEST_LIB_IDX: u8 = 1;

/// Lib index of the `main` binding inside a compiled test-body unit
/// (REFACTOR §1.A: the injected client submit face — after `test`, before
/// every contract name).
pub const MAIN_LIB_IDX: u8 = 2;

/// Placeholder address for the `test` lib binding (probe P2: version-1 form,
/// never read — the redirect answers before lib_table lookups).
fn test_slot_address() -> Address {
    let mut bytes = [1u8; Address::SIZE];
    bytes[20] = 0x7e;
    Address::from(bytes)
}

/// Placeholder address for the `main` lib binding (REFACTOR §1.A): its own
/// synthetic slot address, distinct from the `test` slot's — same probe-P2
/// family (version-1 form, never read by the redirect path).
fn main_slot_address() -> Address {
    let mut bytes = [1u8; Address::SIZE];
    bytes[20] = 0x7d;
    Address::from(bytes)
}

// ---------------------------------------------------------------------------
// Parsed section model (production closed set + function area)
// ---------------------------------------------------------------------------

/// One `deploy <name> = { by: …, gas: …, construct: … }` production (§3.2.2);
/// the fused source-name form slots the stem as `src:` — `deploy <name> =
/// { src: "stem", by: …, … }` (REFACTOR-LIST §3.2, GP-B1 T3 map form). The
/// map carries each key at most once, in any order. (The old positional
/// tuple `(by, gas, construct)` / `("stem", by, …)` is retired.)
#[derive(Debug, Clone)]
struct LockscriptAccountRt {
    name: String,
    script: String,
    consts: Vec<(String, crate::lockscript::InstanceConst)>,
    line: u32,
}

#[derive(Debug)]
struct DeployRt {
    name: String,
    /// The fused form's source **stem** (REFACTOR-LIST §3.2/§3.4): no file
    /// extension, may carry a relative directory; resolved through the
    /// `{stem}.fitsh` → `{stem}.code` fallback.
    lib_path: Option<String>,
    by: Option<String>,
    /// Golden T7 C6: any integer width rides here; the u8 ceiling failure
    /// happens when the deploy transaction encodes its 1-byte gas field.
    gas: Option<u64>,
    construct: Option<Vec<u8>>,
    line: u32,
}

/// One `const <name> = <literal>` production. v1 RHS = address / bytes /
/// integer literal; the value rides the IRNode const injection and feeds
/// the section's const-value table (name → concrete `Value`).
struct ConstRt {
    name: String,
    node: Box<dyn IRNode>,
    value: Value,
    line: u32,
}

/// One `function [inline] name(params) [-> T] { .. }` declaration, extracted
/// through the WP-C scanner (single source of truth with the splice engine).
struct FuncRt {
    name: String,
    inline: bool,
    params: Vec<(String, ValueTy)>,
    ret_ty: Option<ValueTy>,
    body_tokens: Vec<Token>,
    body_spans: Vec<TokenSpan>,
    line: u32,
}

impl FuncRt {
    /// The WP-C unit-composition record for this function.
    ///
    /// WP2 F2.5: the body's asserts ride the same rewrite the top-level
    /// body law applies ([`rewrite_asserts`] → `require <line + bias>`), so
    /// a failing assert inside a spliced inline helper reports its
    /// `file:line: assert failed: <text>` instead of a bare `VM return
    /// failed: nil` (the plain AST abort has no error value).  Idempotent:
    /// bodies that were already rewritten contain no `assert` tokens left.
    fn to_splice_fn(&self, file: &str) -> Result<SpliceFn, String> {
        let (tokens, spans) = rewrite_asserts(&self.body_tokens, &self.body_spans)
            .map_err(|e| format!("{file}:{}: function '{}': {e}", self.line, self.name))?;
        Ok(SpliceFn {
            name: self.name.clone(),
            params: self
                .params
                .iter()
                .map(|(n, t)| (n.clone(), Some(*t)))
                .collect(),
            ret_ty: self.ret_ty,
            is_inline: self.inline,
            tokens,
            spans,
            file: Some(file.to_string()),
        })
    }
}

/// The advance block-count cap (IA-TESTRT-02, guard-not-truncation like
/// every §3.4.8 guard): the `test.advance` / `test.advance_to` hooks accept
/// at most this many empty blocks. The old surface took any `n > 0` up to
/// u64::MAX, which overflowed the driver's `k + 1` height-base arithmetic
/// (debug panic / release abort) or looped gigantic empty-block chains.
/// GP-B1 T2: the prelude `advance` spelling is retired — this cap now lives
/// only on the hook surface, stated verbatim in its error text.
pub const ADVANCE_BLOCKS_MAX: u64 = 1_000_000;

/// One ordered prelude step (BTP T6, GP-B1 T2): the ONLY step is the deploy
/// (a deploy transaction or a silent `.code` load). `account` / `const` are
/// prepare-time name bindings, not steps; the world writes (balance /
/// storage / advance) retired from the declaration area — they ride the
/// `test.*` hooks inside the roots.
#[derive(Debug)]
enum StepRt {
    Deploy(DeployRt),
}

/// One parsed debug section (the closed production set + function area).
pub(crate) struct SectionRt {
    name: String,
    /// File label for diagnostics (the section's own origin path).
    file_label: String,
    /// `account` declarations in source order. `pass = None` marks a bare
    /// import (`account X`, REFACTOR-LIST §5.1) — the world-layer identity
    /// under that name; `Some` is the RHS declaration/override form.
    accounts: Vec<(String, Option<Vec<u8>>, u32)>,
    lockscripts: Vec<LockscriptAccountRt>,
    /// The ordered prelude steps (deploys only — GP-B1 T2), in source order.
    steps: Vec<StepRt>,
    consts: Vec<ConstRt>,
    functions: Vec<FuncRt>,
    /// Test-domain `define` macro declarations (REFACTOR-LIST §0.3 decision 2),
    /// in declaration order. One namespace with everything else; the table
    /// rides body compilation (`compile_call_body_unit_with_macros`) — the
    /// driver's scans stay source-token based by design (known boundary:
    /// macro-expanded call points get no static protection).
    macros: Vec<MacroDef>,
    /// Declaration lines of `macros` (parallel, for namespace diagnostics).
    macro_lines: Vec<u32>,
    /// Declaration-layer names in source order (WP-R4: the merged render
    /// table's second half — REFACTOR-LIST §4.3/§4.5 merge order).
    decl_order: Vec<String>,
    /// Section body text and its line offset — assert-line text lookup.
    body_text: String,
    body_line_off: u32,
    files: Vec<String>,
    file_lines: Vec<Vec<String>>,
    /// Include fragments merged into this section (WP2 F2.8): one entry per
    /// `include "path"` in declaration order. A fragment's tokens carry
    /// merge-unique shifted line numbers (`base + fragment line - 1`), so
    /// its assert sites resolve to the fragment's own text, file label and
    /// real line instead of colliding with the entry file's early lines.
    frag_sources: Vec<FragSource>,
}

/// One merged include fragment's line table (WP2 F2.8).
#[derive(Debug, Clone)]
struct FragSource {
    /// Shift base: fragment line `L` (1-based) carries span line
    /// `base + L - 1`.
    base: u32,
    /// The fragment's source lines (for assert-text lookup).
    lines: Vec<String>,
    /// The path as written in the `include "path"` directive — the report
    /// label for the fragment's assert sites.
    label: String,
}

impl FragSource {
    /// Map a shifted span line back to (fragment line, source text).
    fn resolve(&self, line: u32) -> Option<(u32, String)> {
        let idx = line.checked_sub(self.base)?;
        let text = self.lines.get(idx as usize)?;
        Some((idx + 1, text.clone()))
    }
}

// ---------------------------------------------------------------------------
// Prepared artifacts (the backend-facing contract)
// ---------------------------------------------------------------------------

/// One compiled main-call template (§3.2.6). `codes` is the param prelude
/// (unpacks the one burned argv value) + body with unit splicing already
/// applied. `contracts` is the resolved addrlist order its CALLEXT indices
/// imply (index 0 = the `by` account, appended by the submitter; GP-T456
/// T4: a leading test-slot entry rides here exactly when the template's
/// splice closure calls a `test.*` hook).
pub struct MaincallTemplate {
    pub codes: Vec<u8>,
    pub contracts: Vec<Address>,
    /// Signature header: declared (name, type) parameters.
    pub params: Vec<(String, ValueTy)>,
    pub line: u32,
}

/// One compiled test root: bytecode + the unit's lib table + assert lines.
pub struct PreparedRoot {
    pub name: String,
    pub codes: Vec<u8>,
    /// This unit's lib bindings (name, idx) — `test` sits at idx 1, `main`
    /// at idx 2 (REFACTOR §1.A).
    pub libs: Vec<(String, u8)>,
    /// Assert line → source text (require-fault rendering, old pinned law).
    pub assert_lines: BTreeMap<u32, AssertSite>,
    pub file: String,
    pub line: u32,
}

/// One prelude deploy, ready for the backend's setup phase (§3.4.3): the
/// address is derived deterministically (deploy order × per-deployer nonce),
/// the contract is compiled, the envelope fields resolved.
#[derive(Clone)]
pub struct PreparedDeploy {
    pub name: String,
    pub by: String,
    /// Golden T7 C6: the raw declared ceiling (any integer width); the u8
    /// protocol ceiling rejects it when the deploy tx is built.
    pub gas_max: u64,
    pub construct: Vec<u8>,
    pub addr: Address,
    pub nonce: u32,
    /// The compiled contract (deploy transaction payload).
    pub sto: vm::contract::ContractSto,
    /// Raw `.code` bytes: a silent load instead of a deploy transaction (the
    /// frozen track's `DeployTarget::Code` law — no Construct, no receipt).
    /// `Some` only for `<name>.code` sources; the `sto` is then empty.
    pub code: Option<Vec<u8>>,
    pub line: u32,
}

impl PreparedDeploy {
    /// The contract storage of a transaction payload (None for `.code`
    /// loads).
    pub fn sto(&self) -> Option<&vm::contract::ContractSto> {
        self.code.is_none().then_some(&self.sto)
    }
}

impl PreparedSection {
    /// The section's deploy steps in prelude order (`.code` loads included;
    /// the only step kind — GP-B1 T2).
    pub fn deploy_steps(&self) -> impl Iterator<Item = &PreparedDeploy> {
        self.prelude_steps.iter()
    }
}

/// One executable prelude step (BTP T6, GP-B1 T2): the ordered setup input
/// the shared executor runs on the base chain — a deploy transaction or a
/// silent `.code` load (test and call/gas share one law). The world writes
/// (balance / storage / advance) retired from the declaration area; the
/// roots' `test.*` hooks own them.
pub type PreparedStep = PreparedDeploy;

/// Per-deployer deploy-nonce counters (§3.4.3 deterministic addresses,
/// `ContractAddress::calculate(by, nonce)`). The prelude planner owns one
/// instance; its final state rides the [`PreparedSection`]. BTP T3 (the one
/// address law): every test root seeds a FRESH stream from this post-prelude
/// state and consumes it in execution order — roots are fork-isolated, so
/// re-seeding per root keeps `test.deploy` addresses identical whether a
/// root runs alone or in a full pass.
#[derive(Default, Clone)]
pub struct DeployCounters {
    nonces: BTreeMap<Address, u32>,
}

impl DeployCounters {
    /// Current nonce counter for a deployer (0 = none yet).
    pub fn nonce_value(&self, by: &Address) -> u32 {
        self.nonces.get(by).copied().unwrap_or(0)
    }

    /// Consume the next nonce for a deployer and derive its address.
    pub fn next_deploy_addr(&mut self, by: &Address) -> Address {
        let n = self.nonces.entry(*by).or_insert(0);
        *n += 1;
        vm::ContractAddress::calculate(by, &field::Uint4::from(*n)).to_addr()
    }
}

/// A cross-old-step splice lint (RULES-MAPPING §5.3). Reports, never gates.
pub struct LintReport {
    pub root: String,
    pub caller: String,
    pub callee: String,
    pub message: String,
}

pub struct PreparedSection {
    pub section: String,
    /// Identity table: accounts + contract names → addresses, carrying the
    /// world-layer base merged under the declaration layer (WP-R4).
    pub names: Names,
    /// Name → address map for state.json key resolution (balances,
    /// asset_metas issuers, storage contracts — the old backend law), now
    /// over the full merged table (world base + declarations, §4.3).
    pub state_names: HashMap<String, Address>,
    /// The render projection's lookup table (REFACTOR-LIST §4.5 case B):
    /// `(name, address)` in merge order — `caller` (system base) → world
    /// layer JSON order → declaration-layer new names in source order;
    /// same-name overrides replace in place. The rendered name of an
    /// address = the FIRST hit in this order (testrt-side lookup; the
    /// frozen track keeps its own two-segment dict-order law).
    pub render_names: Vec<(String, Address)>,
    /// The ordered prelude steps (BTP T6): deploys / `.code` loads /
    /// balances / storages / advances in source order — the setup input the
    /// shared executor ([`execute_prelude`]) runs on the base chain.
    pub prelude_steps: Vec<PreparedStep>,
    /// Final deploy-nonce counter state of the prepare phase (BTP T3: the
    /// prelude planning only). The run backend seeds EVERY root's counter
    /// stream from this — consumption happens in execution order, per root
    /// (fork isolation makes re-seeding the determinism guarantee).
    pub deploy_nonces: DeployCounters,
    pub maincalls: BTreeMap<String, MaincallTemplate>,
    pub roots: Vec<PreparedRoot>,
    /// The default-`by` three-level fallback's resolved name (REFACTOR-LIST
    /// §3.5): the section's first identity binding with a private key in
    /// source order (bare imports and RHS declarations share the pool) →
    /// the world layer's first `names` entry with a passphrase (JSON
    /// order) → the system `caller`. This value is terminal — `caller` is
    /// already the third level's answer.
    pub default_by: String,
    pub lints: Vec<LintReport>,
    /// F8.11: the entry file's own contract names. A deploy statement whose
    /// name matches one of these (and carries no explicit source stem)
    /// deploys the ENTRY FILE itself — the retired track's same-file deploy
    /// law. Empty for tests-only entries.
    pub entry_contracts: Vec<String>,
    /// WP5 (C-2): the run's contract assert/abort source-line switch. The
    /// runtime `test.deploy` hook compiles with it, so in-test deploys carry
    /// the same receipt options as the run itself.
    pub assert_lines: bool,
    pub require_as_assert: bool,
    /// Instantiated lockscripts keyed by scriptmh address.
    pub lockscripts: std::collections::HashMap<Address, vm::fitshc::CompiledLockscript>,
    /// GP-B1 T8 ②: this section's deployed contracts' kernel image ids
    /// (sorted, deduped — the section slice of the lock header's `kernels`).
    pub kernel_ids: Vec<String>,
}

/// The whole prepared file — everything the run backend needs.
pub struct PreparedFile {
    pub file: String,
    pub sections: Vec<PreparedSection>,
    pub state: StateJson,
    /// Raw state.json text (the chain builder consumes the text, old law).
    pub state_text: String,
    pub fee: Amount,
    pub base_timestamp: u64,
    /// GP-B1 T8 ②: the lock-header `kernels` — the ENTRY file's kernel
    /// artifacts PLUS every deployed contract's kernel image ids (prelude
    /// deploys included), sorted and deduped. Before T8 this listed the
    /// entry file's own artifacts only, so a kernel contract deployed from
    /// the prelude left the field empty.
    pub kernel_ids: Vec<String>,
}

/// One `main.<name>(args…)` occurrence inside a root body.
struct MainPointRef {
    name: String,
    /// Comma-split top-level argument token slices (may be empty).
    args: Vec<Vec<Token>>,
    line: u32,
}

/// One planned deploy in the planner's cache: its address plus whether a
/// user-written deploy statement produced it. The finished
/// [`PreparedDeploy`] rides the planner's `plan_sink` (source-order
/// placement happens in [`PreludeCtx::run_section`]).
struct PlannedRt {
    addr: Address,
    explicit: bool,
    line: u32,
}

/// The shared prelude planning context (BTP T6): the identity table (world
/// base + declaration layer), the deploy planner state (dependency-first,
/// deterministic per-deployer nonces, pass-2 bare-name backfill) and the
/// ordered [`PreparedStep`] output. `test` builds one per section;
/// `call`/`gas` build ONE and run every section through it in file order
/// (union name table, continuous counters, cross-section duplicate deploys
/// reuse the first plan — the old flattened-planner dedup law).
pub(crate) struct PreludeCtx {
    /// F8.11: the entry file (same-file deploy source) + its contract names.
    entry: PathBuf,
    entry_contracts: Vec<String>,
    /// The section source directory (deploy source resolution).
    dir: PathBuf,
    /// WP3 F3.5 (C-12): the run's flavor — deploys carry the debug artifact
    /// under `--debug`, the release artifact otherwise.
    debug_mode: bool,
    /// WP5 (C-2): compile deployed contracts with `--assert-lines`.
    assert_lines: bool,
    require_as_assert: bool,
    src_map: BTreeMap<String, PathBuf>,
    /// fitsh.toml `[addr]` — used only when Names has no deploy for the name.
    addr_fallback: BTreeMap<String, Address>,
    /// The toml overlay this preparation reads (Debug for `test`, Release
    /// for `call`/`gas`).
    overlay: Overlay,
    /// Identity table: caller + world base, then each section's declaration
    /// layer in file order (union across sections in call mode).
    pub names: Names,
    /// Deployed/bound contract names in planning order (lib tables, consts).
    pub contract_order: Vec<String>,
    /// Per-deployer deploy-nonce counters (continuous across sections in
    /// call mode).
    pub counters: DeployCounters,
    /// The default `by` of the section being planned (§3.5 three-level
    /// fallback). In call mode the DRIVER's `by` is the first section's
    /// value that has account bindings (`section_default_bys`).
    default_by: String,
    /// Per-section default-`by` values in file order (call driver's pick).
    pub section_default_bys: Vec<String>,
    /// Whether the section just absorbed declared any account binding.
    section_has_accounts: bool,
    /// Ordered prelude steps (deploys planned inline; balances / storages /
    /// advances resolved at prepare).
    pub steps: Vec<PreparedStep>,
    /// Every planned deploy's compiled contract, by name (`.code` loads
    /// absent) — the call/gas driver's function-table lookup.
    pub stos: BTreeMap<String, vm::contract::ContractSto>,
    /// Planned deploys by name (explicit statements + implicit dependency
    /// plans); implicit re-requests reuse the cached address.
    planned: BTreeMap<String, PlannedRt>,
    /// call mode: a duplicate cross-section deploy reuses the first plan
    /// instead of erroring (the old call prelude's flatten+dedup law).
    dedupe_deploys: bool,
    /// Instantiated lockscripts keyed by scriptmh address.
    pub lockscripts: std::collections::HashMap<Address, vm::fitshc::CompiledLockscript>,
    /// The world layer's name forms (bare `account X` import checks and the
    /// §3.5 default-`by` fallback read it).
    world_forms: HashMap<String, crate::teststate::WorldNameForm>,
    /// The same names in state.json JSON order — the §3.5 level-2 fallback
    /// ("the world layer's first passphrase entry, JSON order") iterates
    /// THIS, not the HashMap (whose order is unspecified). T8 fix: the T6
    /// rewrite iterated the HashMap, which made level 2 nondeterministic
    /// whenever the world layer carries more than one passphrase entry.
    world_order: Vec<String>,
    /// The planner's submission-order output buffer: each `plan_one`
    /// appends its [`PreparedDeploy`] here (implicit dependencies land
    /// before their dependent). `run_section` drains it into the ordered
    /// steps at the deploys' SOURCE positions once the lockscript bindings
    /// exist.
    plan_sink: Vec<PreparedStep>,
    /// GP-B1 T8 ②: kernel image ids seen at every DEPLOYED contract's
    /// compile (the plan-one backfill compiles) — the lock header's
    /// `kernels` collects these alongside the entry file's own artifacts,
    /// sorted + deduped (a kernel contract deployed by the prelude must
    /// turn the lock's kernel fingerprint non-empty).
    pub kernel_ids: BTreeSet<String>,
}

impl PreparedFile {
    /// Selector lookup `section::root` (the run driver's filter helper).
    pub fn find_root(&self, id: &str) -> Option<(&PreparedSection, &PreparedRoot)> {
        self.sections.iter().find_map(|s| {
            s.roots
                .iter()
                .find(|r| format!("{}::{}", s.section, r.name) == id)
                .map(|r| (s, r))
        })
    }
}
