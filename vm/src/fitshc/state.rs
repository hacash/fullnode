//! Shared parse state and the parse-pass data records.
//!
//! [`ParseState`] is the mutable carrier the top-level parser drives: the
//! token cursor plus every sidecar the parse accumulates (contracts, consts,
//! macros, per-unit address tables, C9 burn relocation records, flavor /
//! guard switches). Its position helpers ([`ParseState::pos_prefix`],
//! [`ParseState::err_here`], …) are one source of the `{file}:{line}:{col}: `
//! prefixes for parse-phase diagnostics; the sibling `debug_flavor` strip
//! reuses [`span_pos_prefix`] for the same shape.
//!
//! The rest of the module holds the pass's value types: the const overlay
//! grammar ([`ConstOverride`]), the source-order principal record
//! ([`Principal`]), the externally supplied body/header texts
//! ([`ExternalBody`] / [`ExternalHeader`]), macro / version records, and
//! [`BurnSources`] — the relocation material one compile pass hands to the
//! burn-table builder (`compiler.rs::build_burn_relocation`).
//!
//! Dependency direction: this module depends on `crate::rt` / `crate::ir` /
//! `crate::contract` and the sibling `debug_flavor` / `lockscript` types;
//! the parser modules (`parse_top` / `parse_func` / `compile_body`) depend
//! on it, never the reverse.

use std::collections::{HashMap, HashSet};

use crate::IRNode;
use crate::Token::*;
use crate::contract::Contract;
use crate::rt::SourceMap;
use crate::rt::*;
use field::Address;
use sys::Ret;

pub struct ParseState {
    pub tokens: Vec<Token>,
    pub idx: usize,
    pub max: usize,
    /// Parallel to `tokens` (P2-D03 T1 sidecar). Empty (or per-entry
    /// `TokenSpan::NONE`) when built through the spanless path.
    pub spans: Vec<TokenSpan>,
    /// Source file name for `{file}:{line}:{col}` error prefixes; `None` in
    /// the library path (errors then carry `{line}:{col}: ` only).
    /// When `files` is non-empty, `TokenSpan::file` selects the entry.
    pub file: Option<String>,
    /// Loader file table, parallel to `file_lines`. Empty on the single-file path.
    pub files: Vec<String>,
    /// Source lines of `files`, for debug-section assert text.
    pub file_lines: Vec<Vec<String>>,
    pub contract: Contract,
    pub contract_name: String,
    pub libs: Vec<(String, Address)>,
    pub source_maps: Vec<(String, SourceMap)>,
    /// Top-level constants injected into each compiled body.
    pub consts: Vec<(String, Box<dyn IRNode>)>,
    pub macros: Vec<MacroDef>,
    pub warnings: Vec<String>,
    pub version: Option<FitshVersion>,
    pub userfunc_signs: HashSet<[u8; 4]>,
    /// Container or ELF bytes supplied by `compile_with_rv64im`.
    pub external_rv64im: HashMap<String, Vec<u8>>,
    pub abst_signs: HashSet<u8>,
    pub library_addrs: HashSet<Address>,
    pub inherit_addrs: HashSet<Address>,
    /// T2: bodies of bodyless entry declarations (`function foo(...) -> T`
    /// without `{ ... }`), supplied by the build tool as plain text keyed by
    /// function name. The vm never touches the file system: reading the
    /// `.fi` files (and `--body name=path` overrides) is the CLI's job, so
    /// wasm/SDK callers stay usable.
    pub external_bodies: HashMap<String, ExternalBody>,
    /// T6: top-level `debug <name> { .. }` test sections, in source order.
    pub debug_sections: Vec<DebugSectionRecord>,
    /// T6: top-level `include "path"` lines, in source order.
    pub includes: Vec<IncludeRecord>,
    /// T6: permit files that carry only debug sections (no contract). The
    /// legacy entry points keep requiring one.
    pub allow_tests_only: bool,
    /// T6: every contract block in file order (`contract A { .. } contract
    /// B { .. }`). The legacy single-contract output `contract`/
    /// `contract_name` keeps the **last** block (last-wins, decision C-9):
    /// each block reassigns those fields while it is parsed and nothing
    /// restores earlier ones, so after a multi-block file the fields hold
    /// the final block. Pinned by `contract_multi_block_legacy_output_is_last_wins`.
    pub all_contracts: Vec<(String, crate::contract::Contract)>,
    /// T6 simulation path: `library [<name>]` / `inherit [<name>]` without addresses
    /// are accepted; addresses come from `addr_overrides` or placeholders.
    pub sim_addrlist: bool,
    /// T6: runner-supplied name → address table for the simulation path.
    pub addr_overrides: Vec<(String, Address)>,
    /// T6: names that resolved to placeholder addresses this pass, in source
    /// order: `(kind, name)` with kind `"library"` / `"inherit"`.
    pub unresolved_addr_names: Vec<(String, String)>,
    /// T3: parsed signature tables of the external header files
    /// (`<Name>.fitsh`) the CLI loaded for the entry's inherit / library
    /// references. Built once from `external_headers` at the compile entry;
    /// `parse_top_level` turns them into the call-check table below.
    pub header_tables: HashMap<String, crate::rt::HeaderSigTable>,
    /// Audit A1 IA-BUILD-04: master switch for the header-derived call
    /// checks. `false` (`fitshc build --no-header-check`) keeps the
    /// parent/library NAME checks silent (a missing header must not
    /// fabricate "not found"). C2/G3 narrows the switch's reach: the
    /// ARGUMENT checks (framed call types + arity) follow the signature
    /// table itself — own-function signatures are scanned from the source
    /// either way, so a contract with typed functions gets its call sites
    /// checked with the switch off too (check when a signature table exists,
    /// skip when it does not). Header
    /// LOADING is still decided by `--header-check` / `--header-path`.
    /// Defaults to `true`, so every entry that does not thread the flag
    /// compiles exactly as before.
    pub header_checks_enabled: bool,
    /// T3: what a call site checks a named selector against — this
    /// contract's own functions (rv64im included), the direct parents and
    /// the direct libraries that have headers. Empty (disabled) on every
    /// path that does not go through `parse_top_level`.
    pub call_table: crate::rt::HeaderCallTable,
    /// T5 inspection mode: when set, only the named function's body is
    /// compiled. Every other `function`/`abstract`/rv64im declaration is
    /// skipped whole (its signature is already registered by the T3
    /// pre-scan tables), so a contract with errors elsewhere still compiles
    /// for `fitshc fn`. Set through `compile_only_fn_at`.
    pub only_fn: Option<String>,
    /// T5: once the only_fn target has been parsed, the 1-based inclusive
    /// line range of its declaration in the entry file (first token of
    /// `function ...` through the closing `}` of the body; for a bodyless
    /// declaration the range of the declaration itself). None without
    /// spans or before the target is reached.
    pub only_fn_lines: Option<(u32, u32)>,
    /// T7: which artifact this parse builds. The token stream arriving here
    /// is already stripped for that flavor (`debug_flavor::strip_for_flavor`);
    /// externally supplied body texts (`.fi` files) are raw, so they are
    /// stripped with the same flavor before their signature is compared and
    /// their body compiled. Default `Debug` (pass 1 semantics: debug code
    /// stays).
    pub flavor: super::debug_flavor::Flavor,
    /// T7: an external body (.fi text) carried `debug`/`release` markers when
    /// it was stripped during this pass. The two-pass flavor compile must not
    /// reuse pass 1 as the release artifact when only the bodies carry the
    /// markers — the entry token stream alone cannot see them.
    pub external_body_markers: bool,
    /// WP-C (TESTRT §3.2.6): the current compilation unit's spliceable
    /// functions — every plain `function` of the contract block plus its
    /// `function inline` helpers (`function external` / `function rv64im` /
    /// bodyless declarations excluded: they have no spliceable statement
    /// body here). Filled by a block pre-scan when the contract block opens,
    /// so forward references splice; each function-body compile injects the
    /// same list (unit composition decided by the driver, §3.2.6).
    pub unit_fns: Vec<crate::lang::SpliceFn>,
    /// WP5 (C-2): opt-in `assert`/`abort` source-line receipts. False on
    /// every build/legacy entry (byte-identical output); the fitshc test
    /// path sets it from `BuildConfig::assert_lines` (`--assert-lines` /
    /// `[test] assert_lines`).
    pub assert_lines: bool,
    /// CHANGES C4: the build's runtime guard level (plan §2.4 — levels are
    /// policy, compiler default L2). Declared per build (`--guard-level`);
    /// every body compile reads it through `struct_env_for_sig` →
    /// `StructEnv::guard_level`, and the declaration parsers use it to arm
    /// framed entry boundaries. Default L2 keeps the compiler's shipped
    /// posture (boundary hardening).
    pub guard_level: crate::lang::syntax::GuardLevel,
    /// Size switch: compile `require <code>, cond` as `assert cond`.
    pub require_as_assert: bool,
    /// Const name → fixed-length scalar override (`[const]`, lockscript instantiation).
    pub const_overrides: Vec<(String, ConstOverride)>,
    /// Parsing a `lockscript` block (leaves, not contract userfuncs).
    pub in_lockscript: bool,
    pub lockscript_name: String,
    pub lockscript_leaves: Vec<super::lockscript::PendingLockscriptLeaf>,
    /// Libraries referenced by the leaf currently being compiled (trimmed).
    pub lockscript_last_libs: Vec<Address>,
    pub all_lockscripts: Vec<super::lockscript::CompiledLockscript>,
    /// Source-order `contract` / `lockscript` principals (build emits the
    /// last one unless `--unit` / toml names another).
    pub units_order: Vec<Principal>,
    /// Per-contract source maps, captured when each contract block closes.
    pub all_source_maps: Vec<(String, Vec<(String, SourceMap)>)>,
    /// D-S20 (plan §8.11) file-level struct schemas: shared across every
    /// contract/lockscript block of the file. Built up front from the
    /// `scan_unit_structs` pre-scan so declarations after a block still
    /// resolve (forward references).
    pub struct_schemas_file: HashMap<String, std::rc::Rc<crate::ir::StructSchema>>,
    /// D-S20 block-level struct schemas: reset on every `saw_block` switch
    /// (each contract/lockscript block owns its table; same-name file-level
    /// declarations are a redeclaration error, never shadowed).
    pub struct_schemas_block: HashMap<String, std::rc::Rc<crate::ir::StructSchema>>,
    /// Scratch output of the last `parse_func_sig`: the struct names that
    /// appeared in parameter/return type positions (wire stays `Bytes` /
    /// `Compo`; the nominal identity rides this sideband). Cleared by the
    /// consuming declaration parser.
    pub sig_structs: super::parse_func::SigStructShapes,
    /// C9 wire-A (plan task 2): per-body relocation records claimed from the
    /// emission window (`crate::ir::c9_take_body_record`), paired with the
    /// code-container target the claiming parser knows (`UserFunc` sign /
    /// `Abst` hook id). Contract-lane records only: lockscript-leaf bodies
    /// (a later batch's `LockscriptBurnPlan` face) and records nobody claims
    /// (kernel bodies, call bodies) never enter here.
    /// C9 unit bucketing: relocation records claimed from the emission
    /// window, keyed by the OWNING unit's name (`contract_name` at the
    /// claim). The file compiles in one pass, so records of every contract
    /// block land in this one list — the unit key is what keeps
    /// `build_burn_relocation` from pairing another block's regions with
    /// this unit's code containers.
    pub burn_records: Vec<(
        String,
        crate::fitshc::burn::FuncCodeTarget,
        crate::ir::C9BodyRecord,
    )>,
    /// C9 wire-B (plan task 8, lockscript path): per-leaf relocation records
    /// claimed from the emission window of a lockscript leaf body, keyed by
    /// the owning script's name plus the leaf's source-order index
    /// (`lockscript_leaves.len()` at the claim — the leaf is pushed right
    /// after its function parses; the index resets per script block). The
    /// lockscript is its own unit: its leaves' references never enter
    /// `burn_records` (contract lane) nor the unclaimed bucket.
    pub lockscript_burn_records: Vec<(String, usize, crate::ir::C9BodyRecord)>,
    /// C9 unit bucketing: per-unit ordered `library` tables, flushed at each
    /// block switch (`libs` is per-block state; this sidecar keeps every
    /// finished block's list so a unit's relocation table indexes its OWN
    /// table, not the last block's).
    pub unit_libs: Vec<(String, Vec<(String, Address)>)>,
    /// C9 unit bucketing: per-unit ordered `inherit` tables (same flush law
    /// as [`Self::unit_libs`; `inherit_slots` used to accumulate file-wide,
    /// which misindexed every multi-unit file's address slots]).
    pub unit_inherits: Vec<(String, Vec<(String, Address)>)>,
    /// C9 definition-dependency gate: names referenced inside ANY constant
    /// definition expression (`const B = A + 1` records A). A constant with
    /// dependents folds into another const's compile-time value, so a burn
    /// binding of it cannot reach the dependent — the slot gate refuses it
    /// and the binding falls back to a full recompile (the differential
    /// law). Collected at the const-expression parser's single const-name
    /// resolution point; `++` bytes-chain terms ride the same path.
    pub const_def_dep_names: std::collections::BTreeSet<String>,
    /// D5 ruling (2026-12-07): constants consumed at compile time by a
    /// construct a burn cannot patch — today `rv64im function ... bytes =
    /// CONST` bakes the value into the kernel container. Such a constant is
    /// never burnable (a binding falls back to the full recompile, which
    /// bakes the real value).
    pub const_compile_time_faces: std::collections::BTreeSet<String>,
    /// C9 wire-B (plan task 8): consts that took their burn placeholder face
    /// in this pass (value-less typed consts under `placeholder_missing_
    /// consts`) — the unbound-placeholder gate's input (see BurnSources.
    /// placeholder_consts).
    pub placeholder_consts: Vec<String>,
    /// C9 wire-A: declared type of each top-level const, parallel to
    /// `consts`. `Some(ty)` = `: T` annotation or literal suffix (the
    /// burnable value-slot face, plan C9 task 6); `None` = untyped default
    /// (whole-uint-cluster override semantics — no single width, not
    /// burnable).
    pub const_declared_tys: Vec<(String, Option<crate::value::ValueTy>)>,
    /// C9 wire-A: name→address sidecar of the inherit address table in
    /// declaration order (parallel to the `inherit` list positions). The
    /// address-slot half of the relocation table (`AddrSlotInfo`); `library`
    /// slots ride the pre-existing ordered `libs` list.
    pub inherit_slots: Vec<(String, Address)>,
    /// C9 wire-B (plan C9 task 9): every `library [X]` / `inherit [X]` slot
    /// name declared anywhere in the FILE, in declaration order — the
    /// address-slot namespace a later `const X` collides with (a value slot
    /// and an address slot may not share a name: redeclaration error). The
    /// per-block `libs` list resets at each block switch; consts and this
    /// sidecar are file-level, so the check holds across blocks too.
    pub addr_slot_names: Vec<String>,
    /// C9 wire-C (plan task 11's record face): per slot name of the CURRENT
    /// block, whether the SOURCE spelling carried an inline address
    /// (`library [X: <addr>]` / `inherit [X: <addr>]` → `true`; name-only
    /// `library [X]` → `false`). The `AddrSlotInfo` / `LockscriptLibSlot`
    /// `default_addr` face feeds off it: an inline address IS the source
    /// default (`Some`), a name-only slot has none (`None`) — an `[addr]` /
    /// `--addr` override is a binding, not a default, so it never turns the
    /// face `Some`. PER-BLOCK scope: `flush_unit_addr_tables` takes the map
    /// into the per-unit sidecar at each block's completion, so a name
    /// re-declared by a LATER block with a different spelling never bleeds
    /// into an earlier unit's `default_addr` face (fsr/c9d review D6: the
    /// sidecar used to be file-level last-wins, which let a multi-unit file
    /// fake a source default from another block's spelling — or erase one).
    pub inline_addr_slots: std::collections::BTreeMap<String, bool>,
    /// C9 unit bucketing (fsr/c9d review D6): per-unit inline-spelling maps,
    /// flushed at each block switch (the same flush law as
    /// [`Self::unit_libs`] / [`Self::unit_inherits`]). A unit's relocation
    /// table reads ITS OWN spellings, never another block's.
    pub unit_inline_addrs: Vec<(String, std::collections::BTreeMap<String, bool>)>,
    /// C9 wire-B (plan task 8): TEMPLATE-compile mode. A value-less const
    /// (C8: it must declare its type) takes its burn placeholder face
    /// (`burn::placeholder_const_override`) instead of failing when no
    /// override layer provides a value. The burn wiring compiles the
    /// TEMPLATE with this flag on and the binding chain empty; the burned
    /// artifact must equal a full recompile carrying the real bindings
    /// (the differential law). Off everywhere else, so `fitshc build`'s
    /// "unbound value-less const is an error" behavior is unchanged.
    pub placeholder_missing_consts: bool,
}

/// C9 wire-A: the relocation-relevant material one compile pass produces,
/// bundled for the burn-table builder (`compiler.rs::build_burn_relocation`).
#[derive(Clone, Default)]
pub struct BurnSources {
    /// Unit-keyed (see [`ParseState::burn_records`]); the table builder
    /// consumes only the records of the unit being burned.
    pub burn_records: Vec<(
        String,
        crate::fitshc::burn::FuncCodeTarget,
        crate::ir::C9BodyRecord,
    )>,
    /// C9 wire-B: lockscript leaf records (script name, leaf index, record)
    /// — the raw material of `compiler::build_lockscript_burn_plan`, scoped
    /// to one script by the name key.
    pub lockscript_records: Vec<(String, usize, crate::ir::C9BodyRecord)>,
    /// Per-unit ordered `library` tables (see [`ParseState::unit_libs`]).
    pub unit_libs: Vec<(String, Vec<(String, Address)>)>,
    /// Per-unit ordered `inherit` tables (see [`ParseState::unit_inherits`]).
    pub unit_inherits: Vec<(String, Vec<(String, Address)>)>,
    /// Definition-dependency names (see [`ParseState::const_def_dep_names`]).
    pub const_def_dep_names: std::collections::BTreeSet<String>,
    /// Compile-time consumer names (see
    /// [`ParseState::const_compile_time_faces`]): a burn cannot reach the
    /// baked value, so the slot gate refuses bindings.
    pub const_compile_time_faces: std::collections::BTreeSet<String>,
    /// C9 wire-B (plan task 8): the consts that took their burn placeholder
    /// face in this pass (value-less typed consts compiled with
    /// `placeholder_missing_consts`). A placeholder const NOT covered by any
    /// binding makes the template unshippable — the burn law falls back to
    /// the real compile, which fails with the directed "no override provides
    /// one" error (the pre-wire-B behavior; `fitshc build` keeps its
    /// "unbound value-less const is an error" law).
    pub placeholder_consts: Vec<String>,
    pub const_declared_tys: Vec<(String, Option<crate::value::ValueTy>)>,
    /// C9 wire-C (plan task 11's record face): per-unit inline-spelling maps
    /// (see `ParseState.unit_inline_addrs`) — the `default_addr`
    /// `Some`/`None` face of `AddrSlotInfo` / `LockscriptLibSlot`, read
    /// through [`BurnSources::slot_is_inline`] so a unit's face comes from
    /// its OWN block's spelling.
    pub unit_inline_addrs: Vec<(String, std::collections::BTreeMap<String, bool>)>,
    /// Reference tallies of bodies with no relocation target on this lane
    /// (rv64im kernel bodies, runner call bodies, lockscript leaves): such
    /// a reference makes the named constant non-burnable (conservative).
    pub unclaimed: std::collections::BTreeMap<String, usize>,
}

impl BurnSources {
    /// The named unit's ordered `library` table (empty when the unit
    /// declared none). The relocation builder indexes a unit's address slots
    /// against THIS list, never another block's.
    pub fn unit_libs(&self, unit: &str) -> &[(String, Address)] {
        self.unit_libs
            .iter()
            .find(|(u, _)| u == unit)
            .map(|(_, l)| l.as_slice())
            .unwrap_or(&[])
    }

    /// The named unit's ordered `inherit` table (empty when undeclared).
    pub fn unit_inherits(&self, unit: &str) -> &[(String, Address)] {
        self.unit_inherits
            .iter()
            .find(|(u, _)| u == unit)
            .map(|(_, l)| l.as_slice())
            .unwrap_or(&[])
    }

    /// Whether the named unit's OWN source spelling wrote slot `name` inline
    /// (`library [X: <addr>]` / `inherit [X: <addr>]`). The `default_addr`
    /// face's law source — a unit's face never comes from another block's
    /// spelling (fsr/c9d review D6: the file-level last-wins map used to
    /// bleed across blocks, faking a source default from a placeholder or
    /// erasing a real one).
    pub fn slot_is_inline(&self, unit: &str, name: &str) -> bool {
        self.unit_inline_addrs
            .iter()
            .find(|(u, _)| u == unit)
            .and_then(|(_, m)| m.get(name))
            .copied()
            .unwrap_or(false)
    }
}

/// `{file}:{line}:{col}: ` prefix for a KNOWN span: the file name comes from
/// the loader table (`TokenSpan::file` indexes it) with the single-file name
/// as the fallback, and the span renders as `{line}:{col}`. Shared by
/// [`ParseState::pos_prefix`] (parse-phase diagnostics) and the
/// `debug_flavor` strip's position prefixes.
pub(crate) fn span_pos_prefix(span: TokenSpan, files: &[String], file: Option<&str>) -> String {
    let named = files
        .get(span.file as usize)
        .cloned()
        .or_else(|| file.map(|f| f.to_string()));
    match named {
        Some(f) => format!("{f}:{span}: "),
        None => format!("{span}: "),
    }
}

impl ParseState {
    /// C9 unit bucketing: flush the FINISHED block's `library` / `inherit`
    /// tables into the per-unit sidecars under its unit's name. Called at
    /// each block's completion — the ONE site where the finishing block's
    /// kind is still known (`in_lockscript` resets right after the block
    /// closes, and the stale name fields cannot identify the block).
    pub fn flush_unit_addr_tables(&mut self, is_lockscript: bool) {
        let unit = if is_lockscript {
            self.lockscript_name.clone()
        } else {
            self.contract_name.clone()
        };
        if unit.is_empty() {
            return;
        }
        self.unit_libs
            .push((unit.clone(), std::mem::take(&mut self.libs)));
        self.unit_inherits
            .push((unit.clone(), std::mem::take(&mut self.inherit_slots)));
        // fsr/c9d review D6: the inline-spelling map rides the same flush —
        // a unit's default_addr face reads its OWN block's spellings.
        self.unit_inline_addrs
            .push((unit, std::mem::take(&mut self.inline_addr_slots)));
    }

    /// The struct schema visible in the current scope: the block-level table
    /// first (names are disjoint from the file-level table by the no-shadow
    /// law), then the file-level table.
    pub fn struct_schema(&self, name: &str) -> Option<std::rc::Rc<crate::ir::StructSchema>> {
        self.struct_schemas_block
            .get(name)
            .or_else(|| self.struct_schemas_file.get(name))
            .cloned()
    }

    /// The body-compile struct environment for a declaration whose signature
    /// was just parsed by `parse_func_sig`: the scope's merged schema table
    /// plus this signature's param/return struct shapes resolved against it
    /// (plan §8.6 items 2/3). `nargs` sizes the L1 sideband so it stays
    /// parallel to the compile args even when shapes are missing.
    pub fn struct_env_for_sig(&self, nargs: usize) -> super::compile_body::StructEnv {
        let mut env = self.scope_struct_env();
        for i in 0..nargs {
            let shape = self.sig_structs.params.get(i).cloned().flatten();
            // M3-container (cross-zone seam with M3-pin): propagate flat
            // container parameter annotations (`list<T>` / `map<K, V>`) into
            // the L1 sideband (wire stays `Compo`, zero runtime guard).
            let cshape = self.sig_structs.params_container.get(i).cloned().flatten();
            let l1 = if let Some(ref s) = shape {
                match self.struct_schema(s.name()) {
                    Some(schema) => s.to_l1(schema),
                    None => crate::ir::L1Ty::Unknown,
                }
            } else if let Some(ref c) = cshape {
                c.resolve_l1(|n| self.struct_schema(n))
                    .unwrap_or(crate::ir::L1Ty::Unknown)
            } else {
                crate::ir::L1Ty::Unknown
            };
            env.param_l1.push(l1);
        }
        env.ret_l1 = self
            .sig_structs
            .ret
            .as_ref()
            .and_then(|s| self.struct_schema(s.name()).map(|schema| s.to_l1(schema)))
            .or_else(|| {
                self.sig_structs
                    .ret_container
                    .as_ref()
                    .and_then(|c| c.resolve_l1(|n| self.struct_schema(n)))
            })
            // C2/G1: a declared scalar return type (`-> u64`, `-> bytes`, …)
            // rides into `ret_l1` too, so the `return` exit check
            // (`apply_fn_exit_guard`) sees it at every guard level and every
            // function kind — `-> u64 { return "x" }` is a compile error and
            // emits no bytes. Priority: struct shape > container shape >
            // scalar wire type (a return position holds exactly one of them).
            .or_else(|| self.sig_structs.ret_scalar.map(crate::ir::L1Ty::Scalar));
        env
    }

    /// C3-R2 (CHANGES C3): the struct environment for a native rv64im kernel
    /// body — the scope's schema table with no param/ret L1 shapes (kernel
    /// params are `bytes` by law; the prelude types them at the lowering).
    /// The file-level and block-level tables are DISJOINT by the D-S20
    /// no-shadow law, so the extend merge is lossless (identical shape to
    /// [`Self::struct_env_for_sig`]'s table half). This is the wiring the
    /// mainline lacked (kernel.rs hard-coded an empty table — C3 root
    /// cause ①): with it, struct grammar becomes visible inside kernel
    /// bodies and the rv64 backend's real accepts/rejects decide.
    pub fn struct_env_for_kernel(&self) -> super::compile_body::StructEnv {
        // C3-B3 R5/IV-1: the kernel body's guard level rides the build's
        // level (the A-family ladder follows the contract with no special
        // rule; the param-entry arming stays L3-only)
        self.scope_struct_env()
    }

    /// The scope's base struct environment, shared by
    /// [`Self::struct_env_for_sig`] and [`Self::struct_env_for_kernel`]:
    /// the build's guard level (CHANGES C4: it rides into every body compile
    /// through the struct environment — single channel, the same env already
    /// carries the framed/param/ret shapes) plus the merged file-level +
    /// block-level schema table. The two tables are DISJOINT by the D-S20
    /// no-shadow law, so the extend merge is lossless.
    fn scope_struct_env(&self) -> super::compile_body::StructEnv {
        let mut env = super::compile_body::StructEnv::default();
        env.guard_level = self.guard_level;
        let mut schemas = self.struct_schemas_file.clone();
        schemas.extend(self.struct_schemas_block.clone());
        env.schemas = schemas;
        env
    }
}

/// A const overlay value (PLAN §value): the fixed-length scalars bool /
/// integer / address plus `bytes`. Every override source (`fitsh.toml
/// [const]`, `state.json` `const` / `addr` contract entries, CLI
/// `--const NAME=VAL`) parses its raw text through ONE literal-form
/// grammar (the `ArgLiteral` / `construct_argv` law) into this shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConstOverride {
    Bool(bool),
    Int(u128),
    Address(Address),
    /// `0x`-prefixed hex (bare `0x` = the empty byte string).
    Bytes(Vec<u8>),
}

impl ConstOverride {
    /// Canonical, hashable byte form (cache keys, lock fingerprints):
    /// tag byte + payload.
    pub fn key_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            ConstOverride::Bool(b) => {
                out.push(1);
                out.push(*b as u8);
            }
            ConstOverride::Int(n) => {
                out.push(2);
                out.extend_from_slice(&n.to_be_bytes());
            }
            ConstOverride::Address(a) => {
                out.push(3);
                out.extend_from_slice(a.as_bytes());
            }
            ConstOverride::Bytes(b) => {
                out.push(4);
                out.extend_from_slice(&(b.len() as u64).to_be_bytes());
                out.extend_from_slice(b);
            }
        }
        out
    }
}

/// One top-level `contract` or `lockscript` in a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Principal {
    Contract(String),
    Lockscript(String),
}

impl Principal {
    pub fn name(&self) -> &str {
        match self {
            Self::Contract(n) | Self::Lockscript(n) => n,
        }
    }

    pub fn is_lockscript(&self) -> bool {
        matches!(self, Self::Lockscript(_))
    }
}

/// T6: a top-level `debug <name> { .. }` section as raw token-range record;
/// `compiler::extract_top_level_tests` turns these into source slices.
#[derive(Debug, Clone)]
pub struct DebugSectionRecord {
    pub name: String,
    /// Token index of the first token inside the section body.
    pub body_start: usize,
    /// Token index of the section's closing `}`.
    pub body_end: usize,
    /// Line of the section header (`debug` keyword line).
    pub header_line: u32,
}

/// T6: one top-level `include "path"` line.
#[derive(Debug, Clone)]
pub struct IncludeRecord {
    pub path: String,
    pub line: u32,
}

/// One externally supplied function body (T2). `file` is only the display
/// name used for `{file}:{line}:{col}` error prefixes; the vm reads nothing.
#[derive(Debug, Clone)]
pub struct ExternalBody {
    /// Function name the entry declaration must have for this body to apply.
    pub name: String,
    /// Display path of the body source (typically the `.fi` file).
    pub file: String,
    /// Full text of the body source: `function foo(...) -> T { ... }`.
    pub text: String,
}

/// One externally supplied header file (T3): the sibling `<Name>.fitsh` of
/// the entry for an inherit / library reference, as plain text. Same layering
/// as [`ExternalBody`] — the CLI finds and reads the files, the vm only
/// scans signatures (contract name, function shapes, library references) and
/// never compiles the header's bodies.
#[derive(Debug, Clone)]
pub struct ExternalHeader {
    /// The name the entry references (`inherit [X]` / `library [X]`);
    /// the header's `contract` declaration must match it.
    pub name: String,
    /// Display path of the header (typically `<Name>.fitsh`).
    pub file: String,
    /// Full text of the header source.
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct MacroDef {
    pub name: String,
    pub params: Vec<String>,
    pub body: Vec<Token>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FitshVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

impl FitshVersion {
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl std::fmt::Display for FitshVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

pub const FITSH_CURRENT_VERSION: FitshVersion = FitshVersion::new(1, 0, 0);

impl ParseState {
    pub fn new(tokens: Vec<Token>) -> Self {
        Self::with_spans(tokens, Vec::new(), None)
    }

    /// P2-D03 T1: build with the tokenizer's parallel span table and an
    /// optional source-file name for error prefixes. Tokens and their
    /// behavior are identical to [`ParseState::new`].
    pub fn with_spans(tokens: Vec<Token>, spans: Vec<TokenSpan>, file: Option<String>) -> Self {
        let max = tokens.len();
        Self {
            tokens,
            idx: 0,
            max,
            spans,
            file,
            files: Vec::new(),
            file_lines: Vec::new(),
            contract: Contract::new(),
            contract_name: String::new(),
            libs: Vec::new(),
            source_maps: Vec::new(),
            consts: Vec::new(),
            burn_records: Vec::new(),
            lockscript_burn_records: Vec::new(),
            addr_slot_names: Vec::new(),
            inline_addr_slots: std::collections::BTreeMap::new(),
            unit_libs: Vec::new(),
            unit_inherits: Vec::new(),
            unit_inline_addrs: Vec::new(),
            const_def_dep_names: std::collections::BTreeSet::new(),
            const_compile_time_faces: std::collections::BTreeSet::new(),
            placeholder_consts: Vec::new(),
            placeholder_missing_consts: false,
            const_declared_tys: Vec::new(),
            inherit_slots: Vec::new(),
            macros: Vec::new(),
            warnings: Vec::new(),
            version: None,
            userfunc_signs: HashSet::new(),
            external_rv64im: HashMap::new(),
            abst_signs: HashSet::new(),
            library_addrs: HashSet::new(),
            inherit_addrs: HashSet::new(),
            external_bodies: HashMap::new(),
            debug_sections: Vec::new(),
            includes: Vec::new(),
            allow_tests_only: false,
            all_contracts: Vec::new(),
            sim_addrlist: false,
            addr_overrides: Vec::new(),
            unresolved_addr_names: Vec::new(),
            header_tables: HashMap::new(),
            header_checks_enabled: true,
            call_table: Default::default(),
            only_fn: None,
            only_fn_lines: None,
            flavor: super::debug_flavor::Flavor::Debug,
            external_body_markers: false,
            unit_fns: Vec::new(),
            assert_lines: false,
            guard_level: crate::lang::syntax::GuardLevel::L2,
            require_as_assert: false,
            const_overrides: Vec::new(),
            in_lockscript: false,
            lockscript_name: String::new(),
            lockscript_leaves: Vec::new(),
            lockscript_last_libs: Vec::new(),
            all_lockscripts: Vec::new(),
            units_order: Vec::new(),
            all_source_maps: Vec::new(),
            struct_schemas_file: HashMap::new(),
            struct_schemas_block: HashMap::new(),
            sig_structs: Default::default(),
        }
    }

    pub fn current(&self) -> Option<&Token> {
        if self.idx >= self.max {
            None
        } else {
            Some(&self.tokens[self.idx])
        }
    }

    pub fn advance(&mut self) {
        self.idx += 1;
    }

    pub fn skip_soft_separators(&mut self) {
        while matches!(self.current(), Some(Partition(','))) {
            self.advance();
        }
    }

    // ---------- P2-D03 T1: position-aware error construction ----------

    /// Span of token `idx` from the sidecar table; `None` when the table is
    /// absent, the index is out of range, or the token is synthesized
    /// (line 0). Falls back to the last known span so EOF errors still point
    /// at the end of the last real token.
    pub fn span_at(&self, idx: usize) -> Option<TokenSpan> {
        if idx < self.spans.len() && self.spans[idx].known() {
            return Some(self.spans[idx]);
        }
        self.spans.iter().rev().find(|s| s.known()).copied()
    }

    /// `{file}:{line}:{col}: ` (or `{line}:{col}: ` without a file, or empty
    /// when no span is known) prefix for error messages.
    pub fn pos_prefix(&self, idx: usize) -> String {
        match self.span_at(idx) {
            Some(span) => span_pos_prefix(span, &self.files, self.file.as_deref()),
            None => String::new(),
        }
    }

    /// Build a position-prefixed fault error (the `errf_at!` helper).
    pub fn errf_at(&self, idx: usize, msg: impl std::fmt::Display) -> sys::Error {
        sys::Error::fault(format!("{}{}", self.pos_prefix(idx), msg))
    }

    /// Position prefix at the current lookahead token.
    pub fn pos_here(&self) -> String {
        self.pos_prefix(self.idx)
    }

    /// Error anchored at the current lookahead token.
    pub fn err_here(&self, msg: impl std::fmt::Display) -> sys::Error {
        self.errf_at(self.idx, msg)
    }

    /// §7.3.1 identifier-position consumption: the NAME TEXT of the current
    /// token when it is an `Identifier` or a `RawIdentifier` (backticks
    /// stripped), advancing past it. `None` leaves the cursor untouched —
    /// the caller answers [`Self::expected_ident_error`].
    pub fn take_ident_name(&mut self) -> Option<String> {
        let text = self.current()?.ident_text()?.to_string();
        self.advance();
        Some(text)
    }

    /// §7.3.1 K8 directed error for an identifier position that did not hold
    /// a (raw) identifier. A bare keyword answers the migration hint with the
    /// backtick escape spelling; every other token gets the plain shape
    /// error.
    pub fn expected_ident_error(&self, what: &str) -> sys::Error {
        match self.current() {
            Some(Keyword(kw)) => {
                let kw_text = crate::lang::token_desc(&Keyword(*kw));
                let kw_text = kw_text.trim_matches('\'');
                self.err_here(format!(
                    "expected {what} but got the reserved keyword '{kw_text}' — keywords \
                     cannot be used as names unescaped; write the name as `{kw_text}` \
                     (backtick raw identifier, plan §7.3.1) or rename it"
                ))
            }
            other => self.err_here(format!(
                "expected {what} but got {}",
                crate::lang::token_desc_opt(other)
            )),
        }
    }

    pub fn eat_partition(&mut self, char: char) -> Ret<()> {
        if self.idx >= self.max {
            return Err(self.err_here(format!("expected '{char}' but got EOF")));
        }
        if let Partition(c) = self.tokens[self.idx]
            && c == char
        {
            self.idx += 1;
            return Ok(());
        }
        Err(self.err_here(format!(
            "expected '{}' but got {}",
            char,
            crate::lang::token_desc_opt(self.tokens.get(self.idx))
        )))
    }
}

/// Count `'{'` vs `'}'` partition tokens over a token stream (P2-D03 T7:
/// brace-balance diagnostics for EOF-class errors).
pub fn brace_balance(tokens: &[Token]) -> (usize, usize) {
    let mut open = 0usize;
    let mut close = 0usize;
    for t in tokens {
        match t {
            Partition('{') => open += 1,
            Partition('}') => close += 1,
            _ => {}
        }
    }
    (open, close)
}

#[cfg(test)]
mod contract_last_wins_tests {
    /// Decision C-9: a source with several `contract` blocks keeps the
    /// **last** block in the legacy single-contract output
    /// (`contract` / `contract_name`). Each block reassigns those fields
    /// while it is parsed and nothing restores earlier ones. Pinned so the
    /// last-wins semantics cannot drift silently.
    #[test]
    fn contract_multi_block_legacy_output_is_last_wins() {
        let src = "pragma fitsh 1.0.0\n\
                   contract Alpha {\n\
                       function external alpha_fn() -> u8 {\n\
                           return 1\n\
                       }\n\
                   }\n\
                   contract Beta {\n\
                       function external beta_fn() -> u8 {\n\
                           return 2\n\
                       }\n\
                   }\n";
        let (contract, _, contract_name) = crate::fitshc::compile(src).expect("compile");
        assert_eq!(contract_name, "Beta", "legacy name must be the last block");
        let sto = contract.into_sto();
        let beta = crate::rt::calc_func_sign("beta_fn");
        let alpha = crate::rt::calc_func_sign("alpha_fn");
        assert!(
            sto.userfuncs.iter().any(|f| f.sign.0 == beta),
            "legacy output must carry the last block's function"
        );
        assert!(
            !sto.userfuncs.iter().any(|f| f.sign.0 == alpha),
            "legacy output must not carry an earlier block's function"
        );
    }
}
