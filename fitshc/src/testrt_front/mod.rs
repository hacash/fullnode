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
//!   law (assert→require rewrite; §function-body-ending: bodies end under the shared
//!   `end` completion rule — no synthesized `return nil`, no `return`
//!   prohibition, a non-zero return value is rejected by the on-chain entry) —
//!   zero-param templates via [`vm::fitshc::call_body::compile_call_body_unit`],
//!   parameterized templates via [`vm::fitshc::compile_unit_body`] with the
//!   declared params (their param prelogue unpacks the one burned argv value).
//! - **Test-body unit** (one per root): the root itself ∪ all inline helpers
//!   (main-calls are NOT in scope — bare-name unreachable; `main.<name>(…)` is
//!   the only bridge). Same call-body law.
//!
//! # Symbol injection (§3.2.4 as revised by plan §domain-table; REFACTOR §1.A)
//!
//! Accounts inject as address consts only. Contract names inject as address
//! consts in every unit kind; the CALLABLE lib projection is per-unit:
//! - **test-body units** (roots) project EXACTLY the injected pair — the
//!   `test` hook binding at slot 254 and the `main` submit binding at slot
//!   255 (the segment's `lib main = 255` / `lib test = 254` declarations;
//!   the parse layer guarantees the pair whenever the source calls
//!   `main.`/`test.`). The slots ride the bytecode's CALLEXT immediates and
//!   the host redirect answers them BEFORE any lib_table lookup — they
//!   never enter an addr table. Link rows (`deploy`, imported contract
//!   anchors) and `account` rows are ADDRESS VALUES only: calling a
//!   contract directly from a root is the natural `no lib binding '<name>'`
//!   compile error. The main binding injects NO T3 signature header: the
//!   call-body path carries no header checks and the argument-count check
//!   is the driver's, not a header's.
//! - **main-call units** project NEITHER `main` NOR `test`: their addr
//!   table slot 0 is the submitter (the `__main__` dummy), and only the
//!   callable contracts ACTUALLY REFERENCED by the maincall (its body plus
//!   its splice closure) append at slots 1.. in first-use order, dedup by
//!   address. A `main.*` / `test.*` call inside a main-call unit is the
//!   natural `no lib binding` compile error (the GP-T456 T4 chain-side
//!   retirement shape is itself retired).
//!
//! # Roles (§3.2.7 — call-graph derived, no keywords; REFACTOR §1.A)
//!
//! `main.<name>(…)` references a main-call (identifier-literal name, static
//! and permanent — decision 7; static resolution + argument-count check +
//! selector-collision check within the main-call set; referencing an
//! `inline` function is a compile error). A bare-name call from the
//! orchestration domain must hit an `inline` helper (anything else is
//! outside the root unit — `not found`). An unreferenced non-inline function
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
mod c8_section_const_tests;
#[cfg(test)]
mod parse_tests;
#[cfg(test)]
mod tests;

// Public surface — the paths the pre-split file exposed stay identical
// (`callplan.rs`, `txbuild.rs`, `testrt/*` and `bin/fitshc.rs` link through
// here; the impls live in the stage submodules).
pub use compose::{
    CallPrelude, CallRunPolicy, execute_prelude, prepare_call_prelude, prepare_call_prelude_ex,
    prepare_file, prepare_file_in_flavor,
};
pub use resolve::with_prefix;
pub(crate) use resolve::{
    BackfillScope, compile_deploy_source, resolve_deploy_source, resolve_deploy_source_in,
};

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use field::{Address, Amount};
use vm::fitshc::call_body::rewrite_asserts;
use vm::fitshc::compile_body::StructEnv;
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
    // CHANGES C4 / C7: the run's guard level — EVERY compile the track does
    // (entry file, deployed sources, runtime `test.deploy`) shares it, and
    // the compile memoization keys it (levels are policy: the same source
    // at different levels is a different artifact).
    guard_level: vm::lang::syntax::GuardLevel,
    // The EFFECTIVE const override chain (PLAN §value): already merged low →
    // high (fitsh.toml < state.json < CLI) by [`merge_const_overrides`] —
    // not the toml layer alone.
    const_overrides: Vec<(String, vm::fitshc::ConstOverride)>,
) -> Result<crate::BuildConfig, String> {
    Ok(crate::BuildConfig {
        assert_lines,
        require_as_assert,
        guard_level,
        debug_flavor,
        src_map: toml.src.clone(),
        const_overrides,
        ..Default::default()
    })
}

/// CLI-provided run overrides (PLAN §value priority level 4, the highest):
/// `fitshc test|call|gas --addr Name=address` / `--const NAME=VAL`.
#[derive(Default, Clone, Debug)]
pub struct RunOverrides {
    pub addrs: BTreeMap<String, Address>,
    pub consts: Vec<(String, vm::fitshc::ConstOverride)>,
}

impl RunOverrides {
    pub fn is_empty(&self) -> bool {
        self.addrs.is_empty() && self.consts.is_empty()
    }

    /// Parse one `--addr Name=address` CLI argument into this override layer
    /// (CONTRACT addresses only; repeated name replaces).
    pub fn parse_addr_arg(&mut self, raw: &str) -> Result<(), String> {
        let (name, addr) = raw
            .split_once('=')
            .ok_or("--addr expects Name=address (e.g. --addr LibMath=d6x…)")?;
        let adr = Address::from_readable(addr.trim())
            .map_err(|e| format!("--addr {name}: invalid address '{addr}': {e}"))?;
        if !adr.is_contract() {
            return Err(format!(
                "--addr {}: address {} must be CONTRACT type",
                name.trim(),
                addr.trim()
            ));
        }
        self.addrs.insert(name.trim().to_string(), adr);
        Ok(())
    }

    /// Parse one `--const NAME=VAL` CLI argument into this override layer
    /// through the unified literal grammar (repeated name replaces).
    pub fn parse_const_arg(&mut self, raw: &str) -> Result<(), String> {
        let (name, val) = raw
            .split_once('=')
            .ok_or("--const expects NAME=VAL (e.g. --const FLAG=true, --const K=0x0a0b)")?;
        let key = name.trim();
        let over =
            fitshcfg::parse_const_scalar(key, val.trim()).map_err(|e| format!("--const: {e}"))?;
        if let Some(slot) = self.consts.iter_mut().find(|(n, _)| n == key) {
            slot.1 = over;
        } else {
            self.consts.push((key.to_string(), over));
        }
        Ok(())
    }
}

/// Fold the const override chain low → high (PLAN §value): the compiler keeps
/// the source initial value as the lowest rung; this merges levels 2–4
/// (layered fitsh.toml < state.json `const`/`addr` contract entries < CLI).
/// Same-name later entries replace earlier ones, so the first-match lookup
/// in the compiler sees exactly one entry per name.
pub(crate) fn merge_const_overrides(
    layers: &[Vec<(String, vm::fitshc::ConstOverride)>],
) -> Vec<(String, vm::fitshc::ConstOverride)> {
    let mut merged: BTreeMap<String, vm::fitshc::ConstOverride> = BTreeMap::new();
    for layer in layers {
        for (n, v) in layer {
            merged.insert(n.clone(), v.clone());
        }
    }
    merged.into_iter().collect()
}

/// The level-3 const values carried by state.json (PLAN §value): every
/// CONTRACT-version `addr` entry is a value for a same-name const, and each
/// `const` entry carries its parsed literal (later in the list = wins).
/// C9 wire-C: `pub` — `fitshc burn` folds the same state layer into its
/// binding chain (the unified table's level-3 face).
pub fn state_const_layer(
    state: &crate::teststate::StateJson,
) -> Vec<(String, vm::fitshc::ConstOverride)> {
    let mut out: Vec<(String, vm::fitshc::ConstOverride)> = state
        .addr
        .iter()
        .filter_map(|w| match &w.form {
            crate::teststate::WorldAddrForm::Anchor(a)
                if vm::ContractAddress::from_addr(*a).is_ok() =>
            {
                Some((w.name.clone(), vm::fitshc::ConstOverride::Address(*a)))
            }
            _ => None,
        })
        .collect();
    for c in &state.consts {
        out.push((c.name.clone(), c.value.clone()));
    }
    out
}

// plan §domain-table — the slot bands live on the compiler core (`vm::fitshc`);
// this module re-exports them for the test frontend's parse/resolve layers
// and the run backend's redirect mirror.
pub use vm::fitshc::{INJECTED_SLOT_MIN, MAIN_LIB_SLOT, TEST_LIB_SLOT, USER_SLOT_MAX};

// C9 wire-B: the binding-layer merge is part of the front's public-in-crate
// surface (the run backend records the same tables the planner uses; the
// lockscript lane sinks its burn records into the same run-wide pool).
pub(crate) use resolve::{
    binding_sweep_begin, binding_sweep_report, burn_record_sink, burn_records_drain, merge_bindings,
};
// `binding_hits_fold` has no release-face consumer (only the burn_wire_tests
// pin reaches it through this path), so it re-exports under `cfg(test)` only.
#[cfg(test)]
pub(crate) use resolve::binding_hits_fold;

// ---------------------------------------------------------------------------
// Parsed section model (production closed set + function area)
// ---------------------------------------------------------------------------

/// One `deploy <name> = { src: …, by: …, gas_max: …, construct: … }`
/// production (§3.2.2; C6 renamed the gas key to `gas_max` — the bare
/// `gas` spelling is a directed error). The `src` value takes three
/// spellings resolved by resolve.rs' `resolve_deploy_path_rt`: a stem
/// (`"c"` tries `c.fitsh`, then `c.code`), an exact `.fitsh` source, or
/// an exact `.code` artifact (REFACTOR-LIST §3.2, GP-B1 T3 map form). The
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
    /// The `src` slot's source name (C6: a stem — no extension, may carry
    /// a relative directory — or an exact `.fitsh` source / `.code`
    /// artifact; `resolve_deploy_path_rt` classifies by extension).
    lib_path: Option<String>,
    by: Option<String>,
    /// Golden T7 C6: any integer width rides here; the u8 ceiling failure
    /// happens when the deploy transaction encodes its 1-byte gas field.
    /// (C6: the map key spelling is `gas_max`.)
    gas: Option<u64>,
    construct: Option<Vec<u8>>,
    /// C9 wire-B (plan tasks 8/9): the map's NON-built-in keys are this
    /// unit's brace bindings — the same `KEY: value` grammar as the
    /// lockscript instance map (`account X = Script { .. }`), value faces
    /// account-name / integer / bool / address. Built-in keys (`src` / `by`
    /// / `gas_max` / `construct`) win by match order, so a binding cannot
    /// shadow one; binding names keep their spelling (no case rules). Slot
    /// matching happens at plan time against the template's slot tables: a
    /// name with no slot in the unit is a hard error there (plan task 9).
    bindings: Vec<(String, crate::lockscript::InstanceConst)>,
    line: u32,
}

/// One `lib <name> = <slot>` row of a debug segment's domain table
/// (plan §domain-table: the top-level `lib name = slot` syntax exists ONLY in debug
/// segments). The slot is stored VERBATIM — call indexes are fixed when a
/// compile unit PROJECTS the table, never at declaration time. The reserved
/// pair is validated at parse: `main` must declare 255, `test` must declare
/// 254, no other name may take 254/255. Other names (user slots 0..=199 or
/// injected 200..=253) are legal table rows that project into the root lib
/// table (T3); unresolved addresses still enter and fault at call time.
#[derive(Debug, Clone)]
struct SectionLibSlot {
    name: String,
    slot: u8,
    line: u32,
}

impl SectionLibSlot {
    /// Whether this row is the segment's `main` binding declaration
    /// (`lib main = 255`).
    fn is_main(&self) -> bool {
        self.name == "main"
    }

    /// Whether this row is the segment's `test` binding declaration
    /// (`lib test = 254`).
    fn is_test(&self) -> bool {
        self.name == "test"
    }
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
    /// M2-core sidebands (plan §8.2/D-S20): the struct names behind the
    /// wire types (value form → Bytes, reference form → Compo), parallel
    /// to `params` / `ret_ty`.
    param_structs: Vec<Option<vm::ir::StructRefShape>>,
    ret_struct: Option<vm::ir::StructRefShape>,
    param_containers: Vec<Option<vm::ir::ContainerTypeShape>>,
    ret_container: Option<vm::ir::ContainerTypeShape>,
    /// CHANGES C7: the EXPANDED body tokens — the segment expansion pass
    /// (parse.rs) ran the section's macro table over them and applied the
    /// uniform `rewrite_asserts` pass before this struct ever leaves the
    /// parser. Every consumer (role scans, splice records, compiles) sees
    /// the expanded, assert-rewritten stream.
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
            ret_struct: self.ret_struct.clone(),
            param_structs: self.param_structs.clone(),
            ret_container: self.ret_container.clone(),
            param_containers: self.param_containers.clone(),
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

/// One field type of a section `struct` declaration, as written (plan
/// §8.6.5). The parse layer records the SHAPE; the nominal struct identity
/// (schema table, `Point` vs `ref Point` forms) is M2-core wiring:
/// TODO(M2-core): resolve `Named`/`RefNamed` against the segment's struct
/// registry (`scan_unit_structs`), enforce D-S7 field legality (no
/// container/`ref`/tuple fields) at the same point — the parse layer
/// accepts the spellings generically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SectionFieldTy {
    /// A scalar/wire keyword spelling (`u64`, `bytes`, `list`, ..).
    Scalar(ValueTy),
    /// A value-form struct name (identifier-shaped; §7.3.1 raw escapes
    /// included) — wire base `bytes` (plan §8.2/D-S1).
    Named(String),
    /// The reference-form `ref <Name>` type — wire base `list`
    /// (`ValueTy::Compo`).
    RefNamed(String),
}

/// One parsed `struct Name { field: type, .. }` declaration of a debug
/// section (plan §8.6.5), in declaration order. M2-core wiring consumed:
/// [`SectionRt::struct_env_for`] resolves the whole section table (value
/// form; a `ref <Name>` field is a directed error — the reference form is
/// the successor phase) and feeds the unit projections' compile state
/// (alongside `consts` in `resolve.rs::compile_maincall_template`
/// / `compose.rs`) so section function bodies can construct and decode the
/// struct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SectionStructRt {
    pub(crate) name: String,
    pub(crate) fields: Vec<(String, SectionFieldTy)>,
    pub(crate) line: u32,
}

/// One parsed debug section (the closed production set + function area).
///
/// This struct IS the segment's domain table (plan §domain-table): top-level
/// functions, `const`, `deploy`, `account` and `lib` rows all land here in
/// source order; `include` completed before the table was built (A1), and
/// `define` macros are collected after include without occupying rows.
/// Call slot indexes are determined when a compile unit projects this table
/// (`compose.rs` / `resolve.rs`), never at declaration time.
pub(crate) struct SectionRt {
    name: String,
    /// File label for diagnostics (the section's own origin path).
    file_label: String,
    /// `struct Name { .. }` declarations (plan §8.6.5) in source order.
    structs: Vec<SectionStructRt>,
    /// `account` declarations in source order. `pass = None` marks a bare
    /// import (`account X`, REFACTOR-LIST §5.1) — the world-layer identity
    /// under that name; `Some` is the RHS declaration/override form.
    accounts: Vec<(String, Option<Vec<u8>>, u32)>,
    /// `lib <name> = <slot>` rows in source order (the segment's slot
    /// declarations; see [`SectionLibSlot`]).
    libs: Vec<SectionLibSlot>,
    lockscripts: Vec<LockscriptAccountRt>,
    /// The ordered prelude steps (deploys only — GP-B1 T2), in source order.
    steps: Vec<StepRt>,
    consts: Vec<ConstRt>,
    functions: Vec<FuncRt>,
    /// Test-domain `define` macro declarations (REFACTOR-LIST §0.3 decision 2),
    /// in declaration order. One namespace with everything else. CHANGES C7:
    /// the table rode body compilation until C7 — now the parse layer
    /// expands every function body ONCE through it (before compose.rs's
    /// role scan, reserved-name set = the whole section), and the compile
    /// paths carry no macro table (`compile_body_with_macros` keeps
    /// expansion for the contract domain). The former known boundary
    /// ("macro-expanded call points get no static protection") is retired:
    /// the scans see the expanded tokens.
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
}

impl SectionRt {
    /// M2-core (plan §8.2 value form): this section's struct table as the
    /// compile [`StructEnv`] for one function — the resolved schemas plus
    /// the function's param/return struct shapes as the L1 sideband (the
    /// names `parse_struct_field_ty` / the signature parser recorded behind
    /// the wire types). Framed entry guards stay off: the unit projections
    /// are test-driver entries (the driver enumerates callers and supplies
    /// the argv bytes); the always-on on-chain framing lives on the contract
    /// side (`parse_function` / the abstract hook arm).
    /// The section's struct declarations lowered to the resolver's wire
    /// form (G-13: extracted so the advisory pass below shares it — the
    /// exact same table [`Self::struct_env_for`] resolves).
    fn struct_decls(&self) -> Result<Vec<(String, Vec<vm::ir::StructField>)>, String> {
        let mut decls: Vec<(String, Vec<vm::ir::StructField>)> =
            Vec::with_capacity(self.structs.len());
        for s in &self.structs {
            let mut fields = Vec::with_capacity(s.fields.len());
            for (fname, ty) in &s.fields {
                fields.push(vm::ir::StructField {
                    name: fname.clone(),
                    ty: match ty {
                        SectionFieldTy::Scalar(vt) => vm::ir::StructFieldTy::Scalar(*vt),
                        SectionFieldTy::Named(n) => vm::ir::StructFieldTy::Nested(n.clone()),
                        SectionFieldTy::RefNamed(n) => {
                            return Err(format!(
                                "{}:{}: struct '{}': field '{}': reference-form struct \
                                 types (ref {}) cannot be nested as struct fields \
                                 (plan §8.3 D-S7 / §9.7)",
                                self.file_label, s.line, s.name, fname, n
                            ));
                        }
                    },
                });
            }
            decls.push((s.name.clone(), fields));
        }
        Ok(decls)
    }

    /// G-13 (CHANGES: test-track warning parity with the build path): the
    /// struct-schema advisories for this section's table — the varlen
    /// fixed-head-over-envelope advisory included (`head > 255`, CHANGES
    /// C1/D2-a note). The main compile path surfaces these through
    /// `ParseState::warnings` (`resolve_struct_group_with_warnings` in
    /// parse_top); the test track used to drop them because this side
    /// table resolved through the no-warning wrapper. Advisory-only: a
    /// resolution failure yields no warnings here (the compile error
    /// surfaces unchanged from [`Self::struct_env_for`]).
    pub(crate) fn struct_warnings(&self) -> Vec<String> {
        let Ok(decls) = self.struct_decls() else {
            return Vec::new();
        };
        if decls.is_empty() {
            return Vec::new();
        }
        match vm::ir::struct_schema::resolve_struct_group_with_warnings(&decls, &HashMap::new()) {
            Ok((_, warnings)) => warnings,
            Err(_) => Vec::new(),
        }
    }

    pub(crate) fn struct_env_for(
        &self,
        param_structs: &[Option<vm::ir::StructRefShape>],
        ret_struct: &Option<vm::ir::StructRefShape>,
        param_containers: &[Option<vm::ir::ContainerTypeShape>],
        ret_container: &Option<vm::ir::ContainerTypeShape>,
    ) -> Result<StructEnv, String> {
        let decls = self.struct_decls()?;
        // The group resolver carries D-S7/D-S8 (recursion, varlen nesting,
        // container fields, dup names — the parse layer validated shape
        // basics only) and forward references within the section table.
        let schemas = vm::ir::struct_schema::resolve_struct_group(&decls, &HashMap::new())
            .map_err(|e| format!("{}: {}", self.file_label, e))?;
        let mut env = StructEnv::default();
        env.schemas = schemas;
        let nargs = param_structs.len().max(param_containers.len());
        for i in 0..nargs {
            let shape = param_structs.get(i).and_then(|s| s.as_ref());
            let cshape = param_containers.get(i).and_then(|c| c.as_ref());
            let l1 = if let Some(s) = shape {
                match env.schemas.get(s.name()) {
                    Some(schema) => s.to_l1(schema.clone()),
                    None => vm::ir::L1Ty::Unknown,
                }
            } else if let Some(c) = cshape {
                c.resolve_l1(|n| env.schemas.get(n).cloned())
                    .unwrap_or(vm::ir::L1Ty::Unknown)
            } else {
                vm::ir::L1Ty::Unknown
            };
            env.param_l1.push(l1);
        }
        env.ret_l1 = ret_struct
            .as_ref()
            .and_then(|s| {
                env.schemas
                    .get(s.name())
                    .map(|schema| s.to_l1(schema.clone()))
            })
            .or_else(|| {
                ret_container
                    .as_ref()
                    .and_then(|c| c.resolve_l1(|n| env.schemas.get(n).cloned()))
            });
        Ok(env)
    }
}

// ---------------------------------------------------------------------------
// Prepared artifacts (the backend-facing contract)
// ---------------------------------------------------------------------------

/// One compiled main-call template (§3.2.6). `codes` is the param prelude
/// (unpacks the one burned argv value) + body with unit splicing already
/// applied. `contracts` is the resolved addrlist order its CALLEXT slots
/// imply (plan §domain-table: slot 0 = the submitter's `by` account, appended by
/// the submitter; slots 1.. = the referenced callable contracts in
/// first-use order, dedup by address — `main`/`test` never project here).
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
    /// This unit's lib bindings (name, slot) — plan §domain-table: EXACTLY the
    /// injected pair when the segment declares it (`test` = 254, `main` =
    /// 255, redirect-answered; never an addr-table entry) plus the slot-0
    /// `__main__` dummy that keeps the signer slot taken. Nothing else
    /// projects: link/account rows are address values only.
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
    /// Compiled source-file path (`None` when loaded from `.code`); when the failure report builds the sourcemap
    /// it collects function names directly by this path (covering aliased `deploy Alias = Other.fitsh`).
    pub source_path: Option<PathBuf>,
    /// C9 wire-B (plan task 10): the effective binding table this unit
    /// compiled with (the folded chain with the deploy braces on top —
    /// `merge_bindings`). A later `test.update` of this name reuses the
    /// recorded bindings ("the bindings recorded for contract-upgrade reuse").
    pub bindings: Vec<(String, vm::fitshc::ConstOverride)>,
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
    /// G-13 (CHANGES: test-track warning parity with the build path): this
    /// section's struct-schema advisories ([`SectionRt::struct_warnings`]).
    /// Presented as `Warning:` lines (the build path's line shape) next to
    /// the per-section lints; advisory-only — never fails the run, never
    /// enters the lock format or any bytecode.
    pub warnings: Vec<String>,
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
    /// CHANGES C4 / C7: the run's guard level. The runtime `test.deploy` /
    /// `test.update` compiles share it (same law as the flags above — the
    /// deployed bytes must match what the prepare-phase compiles and the
    /// lock header's `guard L<N>` claim).
    pub guard_level: vm::lang::syntax::GuardLevel,
    /// Instantiated lockscripts keyed by scriptmh address.
    pub lockscripts: std::collections::HashMap<Address, vm::fitshc::CompiledLockscript>,
    /// GP-B1 T8 ②: this section's deployed contracts' kernel image ids
    /// (sorted, deduped — the section slice of the lock header's `kernels`).
    pub kernel_ids: Vec<String>,
    /// The EFFECTIVE const override chain (PLAN §value, levels 2–4 folded low →
    /// high by [`merge_const_overrides`]). Rides the section so the runtime
    /// `test.deploy` / `test.update` compiles see the same chain the
    /// prepare-phase compiles saw (and the compile cache keys it).
    pub const_overrides: Vec<(String, vm::fitshc::ConstOverride)>,
    /// Names bound by THIS RUN during prelude planning (explicit/implicit
    /// deploys and lockscript instances) — separates this-run bindings from
    /// `state.json addr` contract anchors inside `names.contracts` so runtime
    /// `test.deploy` / `test.update` backfill applies the exact same priority
    /// chain as `PreludeCtx::resolve_dep`.
    pub runtime_bound: BTreeSet<String>,
    /// CLI `--addr` overrides (PLAN §value level 4) — carried into the runtime
    /// `test.deploy` / `test.update` backfill (below this-run deploys/bindings,
    /// above `state.json addr` and `fitsh.toml [addr]`).
    pub addr_cli: BTreeMap<String, Address>,
    /// World-layer `state.json addr` entries (PLAN §value level 3) — carried into
    /// runtime backfill so contract anchors sit below CLI `--addr` and
    /// non-contract / pass entries produce the same directed error as prepare.
    pub world_forms: HashMap<String, crate::teststate::WorldAddrForm>,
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
    /// CHANGES C4 / C7: the run's guard level — every compile this planner
    /// runs (deploy backfills) carries it.
    guard_level: vm::lang::syntax::GuardLevel,
    src_map: BTreeMap<String, PathBuf>,
    /// fitsh.toml `[addr]` — used only when Names has no deploy for the name.
    addr_fallback: BTreeMap<String, Address>,
    /// CLI `--addr` (PLAN §value level 4): above state.json `addr` contract
    /// entries and `[addr]`, below THIS RUN's deploys / bindings.
    addr_cli: BTreeMap<String, Address>,
    /// Names bound BY THIS RUN after the world base loaded (planned deploys,
    /// lockscript instances) — they outrank the CLI layer in `resolve_dep`.
    runtime_bound: BTreeSet<String>,
    /// The EFFECTIVE const override chain (merged levels 2–4; see
    /// [`merge_const_overrides`]) — every compile this planner runs
    /// (pass-2 deploy backfills) carries it.
    consts: Vec<(String, vm::fitshc::ConstOverride)>,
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
    world_forms: HashMap<String, crate::teststate::WorldAddrForm>,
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
