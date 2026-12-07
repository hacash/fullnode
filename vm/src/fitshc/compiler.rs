use sys::*;

use super::debug_flavor::{self, Flavor};
use super::parse_top::parse_top_level;
use super::state::{ConstOverride, ExternalBody, ExternalHeader, ParseState};
use crate::contract::Contract;
use crate::lang::Tokenizer;
use crate::rt::SourceMap;

/// Annotated compile outcome: output, warnings, optional (min,max) span.
type CompileAnnotateOut = (FitshCompileOutput, Vec<String>, Option<(u32, u32)>);

pub type FitshCompileOutput = (Contract, Vec<(String, SourceMap)>, String);

/// T7: both artifacts of one source. Pass 1 (the debug flavor) always runs
/// and carries every debug statement, block and debug-half function — a
/// syntax error inside debug code fails every mode, release included. The
/// release artifact comes from a second parse of the token-stripped stream
/// (skipped entirely for sources without markers: the strip is
/// token-identical there, so pass 1 already *is* the release artifact).
/// `tests_*` carry the top-level test material of each flavor; the sections
/// themselves stay in both streams (the parser records and skips them), so
/// `tests_debug` and `tests_release` differ only in `contracts`.
pub struct FlavorCompile {
    pub debug: FitshCompileOutput,
    pub release: FitshCompileOutput,
    pub tests_debug: super::debug_section::TopLevelTests,
    pub tests_release: super::debug_section::TopLevelTests,
    /// T7 marker scan of the source (debug-only / release-only function
    /// halves, marker presence). Sources without markers carry the default.
    pub info: debug_flavor::FlavorInfo,
    pub warnings: Vec<String>,
    /// C9 wire-A (plan task 2): relocation sources per flavor pass, so the
    /// table always describes the artifact it ships with. Feed the pass
    /// matching the shipped artifact to `build_burn_relocation` alongside
    /// that pass's `ContractSto`. The two fields are the same set when the
    /// source carries no flavor markers (pass 1 IS the release artifact
    /// there) and on single-flavor compiles.
    pub burn_sources_release: super::state::BurnSources,
    pub burn_sources_debug: super::state::BurnSources,
}

pub fn compile_with_rv64im_and_warnings(
    code: &str,
    external_rv64im: &[(&str, Vec<u8>)],
) -> Ret<(FitshCompileOutput, Vec<String>)> {
    compile_with_rv64im_and_warnings_at(None, code, external_rv64im, &[], &[])
}

/// P2-D03 T1: same compile with a source-file name for `{file}:{line}:{col}`
/// error prefixes. Token stream and compiled output are identical to
/// [`compile_with_rv64im_and_warnings`].
/// T2: `external_bodies` carries the texts of bodyless declarations'
/// `.fi` body files (name → file+text); the vm reads no file system.
/// T3: `external_headers` carries the sibling `<Name>.fitsh` header texts
/// of the entry's inherit / library references (name → file+text). They are
/// scanned for signatures only (contract name, function shapes, library
/// refs) — never compiled — and feed the cross-contract call checks.
pub fn compile_with_rv64im_and_warnings_at(
    file: Option<&str>,
    code: &str,
    external_rv64im: &[(&str, Vec<u8>)],
    external_bodies: &[ExternalBody],
    external_headers: &[ExternalHeader],
) -> Ret<(FitshCompileOutput, Vec<String>)> {
    compile_inner(
        file,
        code,
        external_rv64im,
        external_bodies,
        external_headers,
        false,
        &[],
    )
    .map(|(out, _, warnings)| (out, warnings))
}

/// T6: compile plus the top-level test material — `debug <name> { .. }`
/// sections cut byte-exact from the source, `include` lines, and the contract
/// name (`None` for tests-only files). The compiled contract itself is
/// identical to [`compile_with_rv64im_and_warnings_at`]: debug sections are
/// skipped, so release artifacts never depend on test code.
///
/// The simulation path is on: `library [<name>]` / `inherit [<name>]` without
/// addresses compile against placeholder addresses (listed in
/// `TopLevelTests::unresolved_addrs`); pass `addr_overrides` (from a prior
/// pass plus the runner's deployed addresses) to fill them in.
/// T2: `external_bodies` carries the texts of bodyless declarations' `.fi`
/// body files, same as [`compile_with_rv64im_and_warnings_at`].
/// T3: `external_headers` carries the sibling `<Name>.fitsh` header texts,
/// same as [`compile_with_rv64im_and_warnings_at`].
pub fn compile_with_rv64im_and_tests_at(
    file: Option<&str>,
    code: &str,
    external_rv64im: &[(&str, Vec<u8>)],
    external_bodies: &[ExternalBody],
    external_headers: &[ExternalHeader],
    addr_overrides: &[(String, field::Address)],
) -> Ret<(
    FitshCompileOutput,
    super::debug_section::TopLevelTests,
    Vec<String>,
)> {
    compile_inner(
        file,
        code,
        external_rv64im,
        external_bodies,
        external_headers,
        true,
        addr_overrides,
    )
}

fn compile_inner(
    file: Option<&str>,
    code: &str,
    external_rv64im: &[(&str, Vec<u8>)],
    external_bodies: &[ExternalBody],
    external_headers: &[ExternalHeader],
    allow_tests_only: bool,
    addr_overrides: &[(String, field::Address)],
) -> Ret<(
    FitshCompileOutput,
    super::debug_section::TopLevelTests,
    Vec<String>,
)> {
    let fc = compile_flavor_inner(
        file,
        code,
        external_rv64im,
        external_bodies,
        external_headers,
        allow_tests_only,
        // Legacy entries: sim always followed the tests mode.
        allow_tests_only,
        addr_overrides,
        // WP5 (C-2): the legacy tests/warnings entries keep the switch off.
        false,
        // CHANGES C4: legacy vm entries keep the compiler default level.
        crate::lang::syntax::GuardLevel::L2,
        false,
        &[],
        // Not a template compile (legacy entry).
        false,
        None,
    )?;
    Ok((fc.release, fc.tests_debug, fc.warnings))
}

/// T7: flavor-aware compile entry. Compiles the debug artifact (pass 1, all
/// debug code) and the release artifact (pass 2, debug code stripped at the
/// token layer) of one source, plus the top-level test material of each.
/// `allow_tests_only` opens the T6 simulation path (tests-only files,
/// placeholder addresses for `library [<name>]` / `inherit [<name>]`).
pub fn compile_with_rv64im_flavor_at(
    file: Option<&str>,
    code: &str,
    external_rv64im: &[(&str, Vec<u8>)],
    external_bodies: &[ExternalBody],
    external_headers: &[ExternalHeader],
    allow_tests_only: bool,
    addr_overrides: &[(String, field::Address)],
) -> Ret<FlavorCompile> {
    compile_with_rv64im_flavor_at_opts(
        file,
        code,
        external_rv64im,
        external_bodies,
        external_headers,
        allow_tests_only,
        addr_overrides,
        false,
        crate::lang::syntax::GuardLevel::L2,
        false,
        &[],
    )
}

/// WP5 (C-2): [`compile_with_rv64im_flavor_at`] with the opt-in
/// `assert_lines` compile option. `false` is bit-for-bit the pre-WP5 entry
/// (the wrapper above delegates here); `true` makes contract `assert`/`abort`
/// statements compile to `REQ <source line>, ..` so a failure receipt names
/// the contract's source line. Never armed by the build path.
/// Pretokenized input from the fitshc loader (`include` already spliced,
/// `TokenSpan::file` indexes `files`). `only` compiles that flavor alone;
/// `None` keeps both passes.
pub struct LoadedCompile {
    pub files: Vec<String>,
    pub file_lines: Vec<Vec<String>>,
    pub tokens: Vec<crate::rt::Token>,
    pub spans: Vec<crate::rt::TokenSpan>,
    pub only: Option<debug_flavor::Flavor>,
    /// Audit A1 IA-BUILD-04: the header/call-check master switch. `false`
    /// (`fitshc build --no-header-check`) disables the whole feature — the
    /// cross-contract header checks *and* the own-function / parent /
    /// library name & shape checks. `true` keeps the historical behavior;
    /// the non-loaded entries imply `true`.
    pub header_checks_enabled: bool,
}

// P1 exception (clippy::too_many_arguments): internal fitshc→vm compile-pipeline channel (tokens/spans/cap/audit bits); a local refactor would ripple across the whole compile chain
#[allow(clippy::too_many_arguments)]
pub fn compile_with_rv64im_flavor_loaded(
    file: Option<&str>,
    code: &str,
    loaded: LoadedCompile,
    external_rv64im: &[(&str, Vec<u8>)],
    external_bodies: &[ExternalBody],
    external_headers: &[ExternalHeader],
    allow_tests_only: bool,
    addr_overrides: &[(String, field::Address)],
    assert_lines: bool,
    // CHANGES C4: runtime guard level (plan §2.4 — default L2 at the
    // `GuardLevel` default; this parameter is the single channel from the
    // fitshc build/test configuration into the compiler).
    guard_level: crate::lang::syntax::GuardLevel,
    require_as_assert: bool,
    const_overrides: &[(String, ConstOverride)],
) -> Ret<FlavorCompile> {
    compile_with_rv64im_flavor_loaded_template(
        file,
        code,
        loaded,
        external_rv64im,
        external_bodies,
        external_headers,
        allow_tests_only,
        // Legacy wrapper: sim always followed the tests mode.
        allow_tests_only,
        addr_overrides,
        assert_lines,
        guard_level,
        require_as_assert,
        const_overrides,
        // Not a template compile: a value-less const with no override stays
        // the directed error (the `fitshc build` behavior).
        false,
    )
}

/// C9 wire-B (plan task 8): [`compile_with_rv64im_flavor_loaded`] plus the
/// TEMPLATE-compile switch. `placeholder_missing_consts = true` lets a
/// value-less typed const bake its burn placeholder face instead of failing
/// on the missing override; the burn wiring compiles the template with the
/// flag on and an EMPTY binding chain, then burns the real bindings into the
/// relocation slots. The test-track compile cache keys the flag, so a
/// template entry never serves a binding-carrying compile (the CompileKey
/// template/instance split, plan task 8).
// P1 exception (clippy::too_many_arguments): internal fitshc→vm compile-pipeline channel (tokens/spans/cap/audit bits); a local refactor would ripple across the whole compile chain
#[allow(clippy::too_many_arguments)]
pub fn compile_with_rv64im_flavor_loaded_template(
    file: Option<&str>,
    code: &str,
    loaded: LoadedCompile,
    external_rv64im: &[(&str, Vec<u8>)],
    external_bodies: &[ExternalBody],
    external_headers: &[ExternalHeader],
    allow_tests_only: bool,
    // fsr/c9d review D3: the burn wiring's build-lane template pass arms
    // this to bake the placeholder-address face (bare `library [<name>]`
    // names) while the flavor selection, the kernel scan and the tests-only
    // file law stay the plain build's. Legacy callers pass
    // `allow_tests_only` here (sim always followed the tests mode).
    sim_addrlist: bool,
    addr_overrides: &[(String, field::Address)],
    assert_lines: bool,
    // CHANGES C4: runtime guard level (plan §2.4 — default L2 at the
    // `GuardLevel` default; this parameter is the single channel from the
    // fitshc build/test configuration into the compiler).
    guard_level: crate::lang::syntax::GuardLevel,
    require_as_assert: bool,
    const_overrides: &[(String, ConstOverride)],
    placeholder_missing_consts: bool,
) -> Ret<FlavorCompile> {
    compile_flavor_inner(
        file,
        code,
        external_rv64im,
        external_bodies,
        external_headers,
        allow_tests_only,
        sim_addrlist,
        addr_overrides,
        assert_lines,
        guard_level,
        require_as_assert,
        const_overrides,
        placeholder_missing_consts,
        Some(loaded),
    )
}

// P1 exception (clippy::too_many_arguments): internal fitshc→vm compile-pipeline channel (tokens/spans/cap/audit bits); a local refactor would ripple across the whole compile chain
#[allow(clippy::too_many_arguments)]
pub fn compile_with_rv64im_flavor_at_opts(
    file: Option<&str>,
    code: &str,
    external_rv64im: &[(&str, Vec<u8>)],
    external_bodies: &[ExternalBody],
    external_headers: &[ExternalHeader],
    allow_tests_only: bool,
    addr_overrides: &[(String, field::Address)],
    assert_lines: bool,
    // CHANGES C4: runtime guard level (plan §2.4); vm-internal callers pass
    // `GuardLevel::L2` unless they specifically test another level.
    guard_level: crate::lang::syntax::GuardLevel,
    require_as_assert: bool,
    const_overrides: &[(String, field::Address)],
) -> Ret<FlavorCompile> {
    let mapped: Vec<(String, ConstOverride)> = const_overrides
        .iter()
        .map(|(n, a)| (n.clone(), ConstOverride::Address(*a)))
        .collect();
    compile_flavor_inner(
        file,
        code,
        external_rv64im,
        external_bodies,
        external_headers,
        allow_tests_only,
        // Legacy entry: sim always followed the tests mode.
        allow_tests_only,
        addr_overrides,
        assert_lines,
        guard_level,
        require_as_assert,
        &mapped,
        // Not a template compile (legacy entry).
        false,
        None,
    )
}

/// One full parse of an already-stripped token stream.
#[allow(clippy::type_complexity)]
// P1 exception (clippy::too_many_arguments): internal fitshc→vm compile-pipeline channel (tokens/spans/cap/audit bits); a local refactor would ripple across the whole compile chain
#[allow(clippy::too_many_arguments)]
fn compile_stream(
    file: Option<&str>,
    tokens: Vec<Token2>,
    spans: Vec<crate::lang::TokenSpan>,
    code: &str,
    external_rv64im: &[(&str, Vec<u8>)],
    external_bodies: &[ExternalBody],
    external_headers: &[ExternalHeader],
    allow_tests_only: bool,
    // fsr/c9d review D3: the placeholder-address face WITHOUT the rest of
    // the T6 tests mode — the burn wiring's template pass arms this so bare
    // `library [<name>]` / `inherit [<name>]` compile against deterministic
    // placeholders while the flavor selection, the kernel scan and the
    // tests-only file law stay exactly the plain build's. Legacy entries
    // pass `allow_tests_only` here (sim always followed the tests mode).
    sim_addrlist: bool,
    addr_overrides: &[(String, field::Address)],
    flavor: Flavor,
    // WP5 (C-2): opt-in `assert`/`abort` line receipts (default false —
    // token stream and output byte-identical).
    assert_lines: bool,
    // CHANGES C4: runtime guard level (plan §2.4).
    guard_level: crate::lang::syntax::GuardLevel,
    require_as_assert: bool,
    const_overrides: &[(String, ConstOverride)],
    // C9 wire-B (plan task 8): template-compile switch (value-less consts
    // bake their burn placeholder face).
    placeholder_missing_consts: bool,
    files: &[String],
    file_lines: &[Vec<String>],
    // Audit A1 IA-BUILD-04: `--no-header-check` master switch (false =
    // whole feature off, see ParseState::header_checks_enabled).
    header_checks_enabled: bool,
) -> Ret<(
    FitshCompileOutput,
    super::debug_section::TopLevelTests,
    Vec<String>,
    // T7: an external body (.fi text) carried debug/release markers while it
    // was stripped during this pass (the entry token stream cannot see them).
    bool,
    // C9 wire-A (plan task 2): claimed per-body relocation records, the
    // consts' declared-type sidecar, the ordered library slots and the
    // inherit slots — the raw material of the burn relocation table.
    super::state::BurnSources,
)> {
    let mut state = ParseState::with_spans(tokens, spans, file.map(|f| f.to_string()));
    state.files = files.to_vec();
    state.file_lines = file_lines.to_vec();
    state.header_checks_enabled = header_checks_enabled;
    state.assert_lines = assert_lines;
    state.guard_level = guard_level;
    state.require_as_assert = require_as_assert;
    state.const_overrides = const_overrides.to_vec();
    state.placeholder_missing_consts = placeholder_missing_consts;
    state.allow_tests_only = allow_tests_only;
    state.sim_addrlist = allow_tests_only || sim_addrlist;
    state.addr_overrides = addr_overrides.to_vec();
    state.flavor = flavor;
    for (name, bytes) in external_rv64im {
        state
            .external_rv64im
            .insert((*name).to_string(), bytes.clone());
    }
    for body in external_bodies {
        state
            .external_bodies
            .insert(body.name.clone(), body.clone());
    }
    // T3: header reject rules (contract name mismatch, inherit inside a
    // header, cycles) run before anything else, so a bad header never
    // reaches the contract parse.
    state.header_tables = super::collect::build_header_tables(external_headers)?;

    parse_top_level(&mut state)?;
    if state.idx != state.max {
        return Err(state.err_here(format!(
            "unexpected token {} after contract end",
            crate::lang::token_desc_opt(state.current())
        )));
    }
    let tests = super::debug_section::extract_top_level_tests(code, &state)?;

    let warnings = std::mem::take(&mut state.warnings);
    // C9 wire-A: close the pass's tally session — anything left unclaimed
    // (the last body's slot, the accumulated unclaimed bucket) joins the
    // conservative non-burnable tally of this pass.
    let mut unclaimed = crate::ir::c9_drain_unclaimed();
    if let Some(left) = crate::ir::c9_take_body_record() {
        for (name, n) in &left.ref_counts {
            *unclaimed.entry(name.clone()).or_insert(0) += n;
        }
    }
    // C9 unit bucketing: every block flushed its address tables into the
    // per-unit sidecars at its own completion (parse_top's block loop) —
    // the sidecars are complete here.
    let burn_sources = super::state::BurnSources {
        burn_records: std::mem::take(&mut state.burn_records),
        const_declared_tys: std::mem::take(&mut state.const_declared_tys),
        unit_libs: std::mem::take(&mut state.unit_libs),
        unit_inherits: std::mem::take(&mut state.unit_inherits),
        const_def_dep_names: std::mem::take(&mut state.const_def_dep_names),
        unit_inline_addrs: std::mem::take(&mut state.unit_inline_addrs),
        const_compile_time_faces: std::mem::take(&mut state.const_compile_time_faces),
        lockscript_records: std::mem::take(&mut state.lockscript_burn_records),
        placeholder_consts: std::mem::take(&mut state.placeholder_consts),
        unclaimed,
    };
    Ok((
        (state.contract, state.source_maps, state.contract_name),
        tests,
        warnings,
        state.external_body_markers,
        burn_sources,
    ))
}

/// The raw token type alias — kept local so the signature above stays
/// readable (the vm exports several `Token`-ish names).
type Token2 = crate::rt::Token;

// P1 exception (clippy::too_many_arguments): internal fitshc→vm compile-pipeline channel (tokens/spans/cap/audit bits); a local refactor would ripple across the whole compile chain
#[allow(clippy::too_many_arguments)]
fn compile_flavor_inner(
    file: Option<&str>,
    code: &str,
    external_rv64im: &[(&str, Vec<u8>)],
    external_bodies: &[ExternalBody],
    external_headers: &[ExternalHeader],
    allow_tests_only: bool,
    // fsr/c9d review D3: placeholder-address face without the tests mode
    // (see `compile_stream`).
    sim_addrlist: bool,
    addr_overrides: &[(String, field::Address)],
    // WP5 (C-2): opt-in contract `assert`/`abort` line receipts.
    assert_lines: bool,
    // CHANGES C4: runtime guard level (plan §2.4).
    guard_level: crate::lang::syntax::GuardLevel,
    require_as_assert: bool,
    const_overrides: &[(String, ConstOverride)],
    // C9 wire-B (plan task 8): template-compile switch — see
    // `compile_with_rv64im_flavor_loaded_template`.
    placeholder_missing_consts: bool,
    loaded: Option<LoadedCompile>,
) -> Ret<FlavorCompile> {
    // fsr/c9d review P5: every compile session starts from a clean burn
    // tally — leftovers from an earlier compile on this thread (an
    // inspection path, a previous unit in a build loop) must never
    // contaminate this pass's relocation tallies. The per-pass tail drain in
    // `compile_stream` stays the closer; this is the opener, and it is what
    // makes the tallies session-local instead of thread-lifetime-accumulated.
    crate::ir::c9_reset_session();
    // Audit A1 IA-BUILD-04: the loaded entry carries the feature master
    // switch; every non-loaded entry implies the historical `true`.
    let (tokens, spans, files, file_lines, only, header_checks_enabled) = match loaded {
        Some(l) => (
            l.tokens,
            l.spans,
            l.files,
            l.file_lines,
            l.only,
            l.header_checks_enabled,
        ),
        None => {
            let tkr = Tokenizer::new(code.as_bytes());
            let (tokens, spans) = tkr.parse_with_spans().map_err(|e| e.to_string())?;
            (tokens, spans, Vec::new(), Vec::new(), None, true)
        }
    };
    let files_ref = files.clone();
    let lines_ref = file_lines.clone();

    let run = |flavor: Flavor,
               tokens: Vec<Token2>,
               spans: Vec<crate::lang::TokenSpan>|
     -> Ret<(
        FitshCompileOutput,
        super::debug_section::TopLevelTests,
        Vec<String>,
        bool,
        debug_flavor::FlavorInfo,
        super::state::BurnSources,
    )> {
        let (toks, spans, info) =
            debug_flavor::strip_for_flavor_files(tokens, spans, flavor, file, &files_ref)?;
        let (out, tests, warnings, markers, _burn_sources) = compile_stream(
            file,
            toks,
            spans,
            code,
            external_rv64im,
            external_bodies,
            external_headers,
            allow_tests_only,
            sim_addrlist,
            addr_overrides,
            flavor,
            assert_lines,
            guard_level,
            require_as_assert,
            const_overrides,
            placeholder_missing_consts,
            &files_ref,
            &lines_ref,
            header_checks_enabled,
        )?;
        Ok((out, tests, warnings, markers, info, _burn_sources))
    };

    // A selected flavor compiles once. Both passes stay for the test runner,
    // which needs the debug and release artifacts together.
    if let Some(flavor) = only {
        let (out, tests, warnings, markers, mut info, burn) = run(flavor, tokens, spans)?;
        info.markers_present = info.markers_present || markers;
        return Ok(FlavorCompile {
            release: out.clone(),
            debug: out,
            tests_release: tests.clone(),
            tests_debug: tests,
            info,
            warnings,
            burn_sources_release: burn.clone(),
            burn_sources_debug: burn,
        });
    }

    let (debug_out, tests_debug, warnings, body_markers, info, dbg_burn) =
        run(Flavor::Debug, tokens.clone(), spans.clone())?;
    let markers_present = info.markers_present || body_markers;

    if !markers_present {
        return Ok(FlavorCompile {
            release: debug_out.clone(),
            debug: debug_out,
            tests_release: tests_debug.clone(),
            tests_debug,
            info,
            warnings,
            // Pass 1 IS the release artifact here.
            burn_sources_release: dbg_burn.clone(),
            burn_sources_debug: dbg_burn,
        });
    }

    let (release_out, tests_release, warnings2, _, _, rel_burn) =
        run(Flavor::Release, tokens, spans)?;

    let mut warnings = warnings;
    warnings.extend(warnings2);
    // WP2 F2.11: the two flavor passes scan the same file, so a warning
    // raised by a region both artifacts carry (pragma patch mismatch,
    // same-name parents in an unmarked block) used to appear twice.  Order-
    // preserving dedup.
    let mut seen = std::collections::HashSet::new();
    warnings.retain(|w| seen.insert(w.clone()));
    let mut info = info;
    info.markers_present = markers_present;
    Ok(FlavorCompile {
        debug: debug_out,
        release: release_out,
        tests_debug,
        tests_release,
        info,
        warnings,
        // The official artifact is the release one.
        burn_sources_release: rel_burn,
        burn_sources_debug: dbg_burn,
    })
}

// ---------------------------------------------------------------------------
// C9 task 2 (wire-A): burn relocation table construction
// ---------------------------------------------------------------------------
//
// The template compiles once; THIS is where the plan C9 task 2 relocation
// table materializes: the emission-time region records (`crate::ir`'s
// C9BodyRecords, claimed by the parse layer) are classified per function
// (decode + whitelist + geometry), jump entries ride the coefficient law,
// the front-end reference counts reconcile against the table, and the whole
// table is self-checked with `burn::validate_template` before it leaves.

/// Per-value-slot burnability report for the build manifest (the plan C9
/// task 6 binary verdict plus the numbers behind it).
#[derive(Debug, Clone)]
pub struct SlotBurnReport {
    pub name: String,
    pub declared_ty: Option<crate::value::ValueTy>,
    pub burnable: bool,
    /// Diagnostic only — the verdict is always binary (burnable / recompile).
    pub refusal: Option<String>,
    pub refs_in_burnable_fns: usize,
    pub regions: usize,
    /// The definition-dependency gate face (fsr/c9d): the constant folds
    /// into another const's definition, so bindings fall back to recompile.
    pub has_definition_dependents: bool,
    /// D5 ruling (2026-12-07): a compile-time consumer bakes the value
    /// outside the patchable regions (`rv64im ... = CONST` kernel data).
    pub has_compile_time_face: bool,
}

/// Per-function relocation verdict for the build manifest.
#[derive(Debug, Clone)]
pub struct FuncBurnReport {
    /// `FuncCodeTarget::describe()` form (user function 0x… / abstract hook N).
    pub target: String,
    pub patchable: bool,
    /// Diagnostic only.
    pub refusal: Option<String>,
    pub regions: usize,
    pub jumps: usize,
}

/// The relocation table + burnability reports of one template compile
/// (plan C9 task 2: the table and the burnable list written into build.json).
#[derive(Debug, Clone)]
pub struct BurnRelocation {
    pub template: super::burn::BurnTemplate,
    pub slots: Vec<SlotBurnReport>,
    pub funcs: Vec<FuncBurnReport>,
}

/// Names a body record references (tally keys ∪ region names).
fn record_ref_names(record: &crate::ir::C9BodyRecord) -> Vec<String> {
    let mut names: std::collections::BTreeSet<String> = record.ref_counts.keys().cloned().collect();
    for r in &record.regions {
        names.insert(r.name.to_string());
    }
    names.into_iter().collect()
}

/// Outcome of building one body record's relocation entry — the ONE
/// entry builder behind the contract table (`build_burn_relocation`) and the
/// lockscript plan (`build_lockscript_burn_plan`), so both lanes classify a
/// body by the same whitelist / coefficient law / geometry self-check.
enum RecordEntry {
    /// The record carries no region (nothing to patch, nothing to decode).
    NoRegions,
    /// Passes the whitelist + the geometry laws: `regions` / `jumps` form the
    /// function's relocation entry.
    Patchable {
        regions: Vec<super::burn::BurnRegion>,
        jumps: Vec<super::burn::BurnJump>,
    },
    /// A legitimate non-burnable face (plan C9 task 2): its body never enters
    /// the table; the reason is diagnostic only.
    Refused {
        reason: String,
        regions: usize,
        jumps: usize,
    },
}

/// Build one body record's regions + jump entries against its template code
/// (`codes` / `conf` of the record's code container). Geometry bugs of the
/// emitter (undecodable stream, short jump slot, bounds/coefficient/boundary
/// mismatches) are hard errors (`compiler bug`), exactly as before the
/// extraction — the two callers only differ in where the entry lands.
fn build_record_entry(
    codes: &[u8],
    conf: Option<crate::rt::CodeConf>,
    record: &crate::ir::C9BodyRecord,
    target_desc: &str,
) -> Ret<RecordEntry> {
    use super::burn::{BurnJump, BurnRegion, EntryGeometryError, validate_func_entry};
    use crate::rt::{CodeType, decode_bytecode, is_burnable_jump, jump_disp_width};

    if record.regions.is_empty() {
        return Ok(RecordEntry::NoRegions);
    }
    let code_type = conf.map(|c| c.code_type());
    if code_type != Some(CodeType::Bytecode) {
        return Ok(RecordEntry::Refused {
            reason: "function is not bytecode-encoded (IR/kernel)".to_string(),
            regions: record.regions.len(),
            jumps: 0,
        });
    }
    let insts = match decode_bytecode(codes) {
        Ok(v) => v,
        Err(e) => {
            // The compiler produced an undecodable stream — emitter bug.
            return errf!(
                "C9 relocation: {} bytecode does not decode: {} (compiler bug)",
                target_desc,
                e.msg
            );
        }
    };
    // Whitelist (plan C9 task 2): absolute and short jump forms make the
    // function non-burnable.
    let forbidden = insts
        .iter()
        .find(|i| !is_burnable_jump(i.op) && jump_disp_width(i.op).is_some())
        .map(|i| i.op);
    if let Some(op) = forbidden {
        return Ok(RecordEntry::Refused {
            reason: format!(
                "contains the forbidden jump form {:?} (absolute or short displacement)",
                op
            ),
            regions: record.regions.len(),
            jumps: 0,
        });
    }
    // Jump entries with the coefficient law (same law
    // `validate_func_entry` recomputes; D-C9-3).
    let regions: Vec<BurnRegion> = record
        .regions
        .iter()
        .map(|r| BurnRegion {
            name: r.name.to_string(),
            start: r.start as u16,
            end: r.end as u16,
        })
        .collect();
    let mut jumps: Vec<BurnJump> = Vec::new();
    for inst in &insts {
        if !is_burnable_jump(inst.op) {
            continue;
        }
        let disp_off = inst.offset + 1; // i16 high byte slot
        if inst.imm.len() < 2 {
            return errf!(
                "C9 relocation: {} jump at {} has no 2-byte displacement (compiler bug)",
                target_desc,
                inst.offset
            );
        }
        let disp = i16::from_be_bytes([inst.imm[0], inst.imm[1]]);
        let pc_after = disp_off as i64 + 2;
        let jump_target = pc_after + disp as i64;
        let coefs = regions
            .iter()
            .map(|r| {
                let b = r.end as i64;
                if b <= jump_target && b > pc_after {
                    1i8
                } else if b <= pc_after && b > jump_target {
                    -1i8
                } else {
                    0i8
                }
            })
            .collect();
        jumps.push(BurnJump {
            disp_off: disp_off as u16,
            disp,
            coefs,
        });
    }
    // Geometry gate: the inside-region refusal is a legitimate
    // non-burnable face (plan C9 task 2); bounds/coefficient/boundary
    // mismatches are emitter bugs and fail the compile (D-C9-3).
    let probe = super::burn::FuncBurnEntry {
        target: super::burn::FuncCodeTarget::UserFunc([0; 4]),
        regions,
        jumps,
    };
    match validate_func_entry(codes, &insts, &probe) {
        Ok(()) => Ok(RecordEntry::Patchable {
            regions: probe.regions,
            jumps: probe.jumps,
        }),
        Err(EntryGeometryError::JumpTargetInsideRegion { .. }) => Ok(RecordEntry::Refused {
            reason: "a jump target falls strictly inside a region".to_string(),
            regions: probe.regions.len(),
            jumps: probe.jumps.len(),
        }),
        Err(e) => errf!(
            "C9 relocation: {} table geometry invalid: {:?} (compiler bug)",
            target_desc,
            e
        ),
    }
}

/// Build the burn relocation tables from one compile pass (plan C9 task 2).
///
/// Per body record with regions: decode the function's template bytes, run
/// the jump whitelist (`JMPSL`/`BRSL`/`BRSLN` only), fill the jump entries
/// with the coefficient law, and let `validate_func_entry` self-check the
/// geometry. A function that fails the whitelist or carries a jump target
/// inside a region is NOT burnable — its references make every constant they
/// name non-burnable. The three geometry-error kinds are emitter bugs and
/// fail the compile outright. Records without regions (IR-encoded bodies)
/// contribute their reference tally to the non-burnable bucket without being
/// decoded (plan C9 task 2: functions without regions are not decoded).
///
/// The reference-count reconciliation (plan C9 task 2) is a compile error:
/// per constant, the tally of its burnable-function references minus the
/// immediate retires must equal the number of table regions carrying the
/// name.
///
/// C9 unit bucketing: `unit` selects whose records enter the table. The file
/// compiles in one pass and `BurnSources` carries every block's records, so
/// a multi-unit file NEEDS this key — without it, another contract's
/// functions (same bare-name sign or not present at all) either fail the
/// container lookup or pair their regions with this unit's code.
pub fn build_burn_relocation(
    unit: &str,
    sto: &crate::contract::ContractSto,
    sources: &super::state::BurnSources,
    unclaimed: &std::collections::BTreeMap<String, usize>,
) -> Ret<BurnRelocation> {
    use super::burn::{
        AddrSlotInfo, AddrTableKind, BurnTemplate, ConstSlotInfo, FuncBurnEntry, region_count_for,
        validate_template,
    };

    // fsr/c9d review P7 ruling: the compiler layer carries NO chain caps —
    // chains (and sidechains) relax them at will, and judging the target
    // cap is the contract author's job. The post-burn capacity law is the
    // CONTAINER FORMAT ceiling (`CodeStuff.data` is a `BytesW2`: u16 length
    // prefix); the chain's own `SpaceCap::function_size` answers at its
    // deploy/load admission (`vm/src/contract/mod.rs::verify_code_stuff`).
    let function_size = u16::MAX as usize;

    // C9 unit bucketing: only the named unit's records enter this table.
    let unit_records: Vec<&(String, super::burn::FuncCodeTarget, crate::ir::C9BodyRecord)> =
        sources
            .burn_records
            .iter()
            .filter(|(u, _, _)| u.as_str() == unit)
            .collect();

    // Names referenced from a face that cannot be patched (non-bytecode
    // body, forbidden jump form, jump target inside a region, kernel/call
    // body without a relocation target, lockscript leaf). Any such
    // reference makes the named constant non-burnable (plan C9 task 6).
    let mut non_burnable_refs: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    for name in unclaimed.keys() {
        non_burnable_refs.insert(name.clone());
    }

    let mut entries: Vec<FuncBurnEntry> = Vec::new();
    let mut func_reports: Vec<FuncBurnReport> = Vec::new();

    for (record_unit, target, record) in unit_records.iter().map(|r| &**r) {
        debug_assert_eq!(record_unit.as_str(), unit);
        let target_desc = target_describe(target);
        if record.regions.is_empty() {
            // Nothing emitted to patch (IR-serialized body, or no reference
            // at all). Not decoded (plan C9 task 2); references here are
            // non-burnable faces.
            if !record.ref_counts.is_empty() {
                for name in record.ref_counts.keys() {
                    non_burnable_refs.insert(name.clone());
                }
                func_reports.push(FuncBurnReport {
                    target: target_desc,
                    patchable: false,
                    refusal: Some("body is not bytecode-encoded (IR payload)".to_string()),
                    regions: 0,
                    jumps: 0,
                });
            }
            continue;
        }
        let Some((codes, conf)) = super::burn::resolve_func_codes(sto, target) else {
            // The parse layer claimed a record for a function the sto does
            // not carry — an emitter bookkeeping bug, not a user-facing
            // refusal.
            return errf!(
                "C9 relocation: record for {} has no code container in the template (compiler bug)",
                target_desc
            );
        };
        match build_record_entry(codes, conf, record, &target_desc)? {
            RecordEntry::NoRegions => unreachable!("guard above"),
            RecordEntry::Patchable { regions, jumps } => {
                func_reports.push(FuncBurnReport {
                    target: target_desc,
                    patchable: true,
                    refusal: None,
                    regions: regions.len(),
                    jumps: jumps.len(),
                });
                entries.push(FuncBurnEntry {
                    target: target.clone(),
                    regions,
                    jumps,
                });
            }
            RecordEntry::Refused {
                reason,
                regions,
                jumps,
            } => {
                for name in record_ref_names(record) {
                    non_burnable_refs.insert(name);
                }
                func_reports.push(FuncBurnReport {
                    target: target_desc,
                    patchable: false,
                    refusal: Some(reason),
                    regions,
                    jumps,
                });
            }
        }
    }

    // Second pass over the non-empty-region records with the FINAL patchable
    // set: a record whose entry was refused contributes its tally to the
    // non-burnable bucket (its regions never enter the table).
    for (record_unit, target, record) in unit_records.iter().map(|r| &**r) {
        debug_assert_eq!(record_unit.as_str(), unit);
        if record.regions.is_empty() || entries.iter().any(|e| &e.target == target) {
            continue;
        }
        for name in record.ref_counts.keys() {
            non_burnable_refs.insert(name.clone());
        }
        for r in &record.regions {
            non_burnable_refs.insert(r.name.to_string());
        }
    }

    // Value slots (plan C9 tasks 2/5/6). Tallies ride the UNIT's records
    // (C9 unit bucketing): another block's references never make this
    // unit's slot faces, and a const this unit never references is not a
    // slot OF this unit at all (a chain name for another unit skips here
    // instead of disguising as a non-burnable slot). Two keep-outs: the
    // unclaimed bucket (a non-patchable face this unit DOES carry) and the
    // definition-dependency set (an unreferenced fold source must still
    // refuse bindings — dropping it would let a binding silently serve a
    // template the recompile would refute).
    let mut slot_infos: Vec<ConstSlotInfo> = Vec::new();
    let mut slot_reports: Vec<SlotBurnReport> = Vec::new();
    for (name, declared) in &sources.const_declared_tys {
        let total_refs: usize = unit_records
            .iter()
            .map(|(_, _, r)| r.ref_counts.get(name).copied().unwrap_or(0))
            .sum::<usize>()
            + unclaimed.get(name).copied().unwrap_or(0);
        if total_refs == 0
            && !sources.const_def_dep_names.contains(name)
            && !sources.const_compile_time_faces.contains(name)
        {
            continue;
        }
        let refs_in_burnable = region_count_for(&entries, name);
        // Immediate-operand faces (plan C9 task 5's reserved slot kind) are
        // NOT modeled in the table yet: a burn would rewrite the const's
        // regions but never the bytes baked into an IR-call immediate, so
        // the artifact would drift from a full recompile. Conservative and
        // correct: such a constant is not burnable until the wiring batch
        // registers `ImmSlot` entries (D-C9-10's premise predates C8's
        // immediate-operand transparency; this is the safe reading).
        let has_immediate_face = unit_records
            .iter()
            .any(|(_, _, r)| r.imm_retires.contains_key(name));
        // C9 definition-dependency gate (fsr/c9d): a constant folded into
        // another const's definition never reaches that dependent through a
        // burn — the slot refuses bindings and the wire falls back to a
        // full recompile, which refolds the dependent.
        let has_definition_dependents = sources.const_def_dep_names.contains(name);
        let has_compile_time_face = sources.const_compile_time_faces.contains(name);
        let has_non_burnable = non_burnable_refs.contains(name) || has_immediate_face;
        let info = ConstSlotInfo {
            name: name.clone(),
            declared_ty: *declared,
            referenced: total_refs > 0,
            refs_in_burnable_fns: refs_in_burnable,
            has_ref_in_non_burnable_fn: has_non_burnable,
            has_definition_dependents,
            has_compile_time_face,
        };
        // Reference-count reconciliation (plan C9 task 2): the burnable-side
        // tally minus immediate retires must equal the table's region count
        // for this name. A mismatch means a reference never produced the
        // region its marker owes — compile error.
        let expected: i64 = unit_records
            .iter()
            .filter(|(_, t, _)| entries.iter().any(|e| &e.target == t))
            .map(|(_, _, r)| {
                r.ref_counts.get(name).copied().unwrap_or(0) as i64
                    - r.imm_retires.get(name).copied().unwrap_or(0) as i64
            })
            .sum();
        if expected != refs_in_burnable as i64 {
            return errf!(
                "C9 relocation: const '{}' reference-count reconciliation failed: {} \
                 burnable-function references (minus immediate retires) but {} table regions \
                 (plan C9 task 2)",
                name,
                expected,
                refs_in_burnable
            );
        }
        let burnable = super::burn::const_slot_burnability(&info).is_ok();
        slot_reports.push(SlotBurnReport {
            name: name.clone(),
            declared_ty: *declared,
            burnable,
            refusal: super::burn::const_slot_burnability(&info)
                .err()
                .map(|r| format!("{r:?}")),
            refs_in_burnable_fns: refs_in_burnable,
            regions: refs_in_burnable,
            has_definition_dependents,
            has_compile_time_face,
        });
        slot_infos.push(info);
    }

    // Address slots (plan C9 tasks 2/6/11): every library / inherit item of
    // THIS unit in declaration order (C9 unit bucketing — a multi-unit file
    // indexes its own tables, never another block's). C9 wire-C's record
    // face (plan task 11): an INLINE address is the source default
    // (`default_addr: Some`); a name-only slot has none (`None`) — the
    // `[addr]` / `--addr` / placeholder value that resolved it is a
    // binding, never a default.
    let mut addrs: Vec<AddrSlotInfo> = Vec::new();
    for (i, (name, addr)) in sources.unit_libs(unit).iter().enumerate() {
        addrs.push(AddrSlotInfo {
            name: name.clone(),
            table: AddrTableKind::Library,
            index: i as u16,
            // fsr/c9d review D6: the face reads THIS unit's spelling
            // (per-unit flush), never another block's last-wins entry.
            default_addr: sources.slot_is_inline(unit, name).then_some(*addr),
        });
    }
    for (i, (name, addr)) in sources.unit_inherits(unit).iter().enumerate() {
        addrs.push(AddrSlotInfo {
            name: name.clone(),
            table: AddrTableKind::Inherit,
            index: i as u16,
            default_addr: sources.slot_is_inline(unit, name).then_some(*addr),
        });
    }

    let template = BurnTemplate {
        sto: sto.clone(),
        funcs: entries,
        consts: slot_infos,
        addrs,
        function_size,
    };
    // Final self-check of the whole table (geometry + reconciliation +
    // namespace laws) before it leaves the compiler (D-C9-3 gate).
    if let Err(e) = validate_template(&template) {
        return errf!(
            "C9 relocation: template table invalid: {} (compiler bug)",
            e.message
        );
    }
    let funcs = func_reports;
    Ok(BurnRelocation {
        template,
        slots: slot_reports,
        funcs,
    })
}

/// Burn plan of one compiled `lockscript` unit (plan C9 tasks 2/4/8 — the
/// lockscript half of the relocation table, built from the SAME per-body
/// entry builder as the contract table).
///
/// Each leaf body's record pairs with its leaf's lockbox (`leaf_index` is the
/// source-order index the parse layer claimed under); a refused or
/// region-less leaf makes the constants it references non-burnable, the
/// same conservative law the contract lane applies. Value-slot metadata
/// (`consts`) is derived from the lockscript lane ONLY — a same-named const
/// referenced from a contract block of the file never leaks in — and the
/// reference-count reconciliation (plan C9 task 2) runs over the patchable
/// leaves. `lib_slots` lists every leaf's library entries by name (the
/// address-slot face `burn_lockscript` rewrites).
pub fn build_lockscript_burn_plan(
    script: &super::lockscript::CompiledLockscript,
    sources: &super::state::BurnSources,
) -> Ret<super::burn::LockscriptBurnPlan> {
    use super::burn::{
        ConstSlotInfo, FuncBurnEntry, LockscriptBurnPlan, LockscriptLeafBurnEntry,
        LockscriptLibSlot, region_count_for,
    };

    // C9 unit bucketing: only THIS script's leaf records enter the plan —
    // a multi-script file keeps its leaves from pairing across scripts.
    let script_records: Vec<&(String, usize, crate::ir::C9BodyRecord)> = sources
        .lockscript_records
        .iter()
        .filter(|(s, _, _)| s.as_str() == script.name.as_str())
        .collect();
    let mut non_burnable_refs: std::collections::BTreeSet<String> =
        sources.unclaimed.keys().cloned().collect();
    let mut leaves: Vec<LockscriptLeafBurnEntry> = Vec::new();
    for (record_script, leaf_index, record) in script_records.iter().map(|r| &**r) {
        debug_assert_eq!(record_script.as_str(), script.name.as_str());
        let Some(leaf) = script.leaves.get(*leaf_index) else {
            return errf!(
                "C9 relocation: lockscript leaf record {leaf_index} has no leaf in '{}'",
                script.name
            );
        };
        let desc = format!("lockscript '{}' leaf '{}'", script.name, leaf.name);
        if record.regions.is_empty() {
            for name in record.ref_counts.keys() {
                non_burnable_refs.insert(name.clone());
            }
            continue;
        }
        match build_record_entry(&leaf.lockbox, Some(leaf.codeconf), record, &desc)? {
            RecordEntry::NoRegions => {}
            RecordEntry::Patchable { regions, jumps } => {
                leaves.push(LockscriptLeafBurnEntry {
                    leaf_index: *leaf_index,
                    entry: FuncBurnEntry {
                        // Lockbox entries carry no code-container target
                        // (`burn_lockscript` patches `leaf.lockbox`
                        // directly); the placeholder is never resolved.
                        target: super::burn::FuncCodeTarget::UserFunc([0; 4]),
                        regions,
                        jumps,
                    },
                });
            }
            RecordEntry::Refused { .. } => {
                for name in record_ref_names(record) {
                    non_burnable_refs.insert(name);
                }
            }
        }
    }

    // Value slots over the lockscript lane (plan C9 tasks 2/5/6).
    let mut consts: Vec<ConstSlotInfo> = Vec::new();
    for (name, declared) in &sources.const_declared_tys {
        let total_refs: usize = script_records
            .iter()
            .map(|(_, _, r)| r.ref_counts.get(name).copied().unwrap_or(0))
            .sum::<usize>()
            + sources.unclaimed.get(name).copied().unwrap_or(0);
        // C9 unit bucketing: a const this script never references (and that
        // is not a definition-dependency source) is not a slot of this
        // script — same law as the contract lane.
        if total_refs == 0
            && !sources.const_def_dep_names.contains(name)
            && !sources.const_compile_time_faces.contains(name)
        {
            continue;
        }
        let refs_in_burnable = region_count_for(
            &leaves
                .iter()
                .map(|e| e.entry.clone())
                .collect::<Vec<FuncBurnEntry>>(),
            name,
        );
        let patchable_leaf = |idx: &usize| leaves.iter().any(|e| &e.leaf_index == idx);
        let has_immediate_face = script_records
            .iter()
            .any(|(_, _, r)| r.imm_retires.contains_key(name));
        // C9 definition-dependency gate (fsr/c9d) — the lockscript lane
        // inherits the contract lane's refusal verbatim.
        let has_definition_dependents = sources.const_def_dep_names.contains(name);
        let info = ConstSlotInfo {
            name: name.clone(),
            declared_ty: *declared,
            referenced: total_refs > 0,
            refs_in_burnable_fns: refs_in_burnable,
            has_ref_in_non_burnable_fn: non_burnable_refs.contains(name) || has_immediate_face,
            has_definition_dependents,
            has_compile_time_face: sources.const_compile_time_faces.contains(name),
        };
        let expected: i64 = script_records
            .iter()
            .filter(|(_, idx, _)| patchable_leaf(idx))
            .map(|(_, _, r)| {
                r.ref_counts.get(name).copied().unwrap_or(0) as i64
                    - r.imm_retires.get(name).copied().unwrap_or(0) as i64
            })
            .sum();
        if expected != refs_in_burnable as i64 {
            return errf!(
                "C9 relocation: lockscript '{}' const '{}' reference-count reconciliation \
                 failed: {} burnable-leaf references (minus immediate retires) but {} table \
                 regions (plan C9 task 2)",
                script.name,
                name,
                expected,
                refs_in_burnable
            );
        }
        consts.push(info);
    }

    // Library slots: every leaf's lib list, named through THIS script's
    // ordered `library [..]` table (C9 unit bucketing — a multi-unit file
    // never names one script's libs through another block's table;
    // addresses are unique per block). C9 wire-C's record face (plan task
    // 11): the default_addr is `Some` only for a source-inline address; a
    // name-only slot resolves to `None`.
    let mut lib_slots: Vec<LockscriptLibSlot> = Vec::new();
    for leaf in &script.leaves {
        for (lib_index, addr) in leaf.libs.iter().enumerate() {
            let name = sources
                .unit_libs(&script.name)
                .iter()
                .find(|(_, a)| a == addr)
                .map(|(n, _)| n.clone())
                .unwrap_or_default();
            // fsr/c9d review D6: THIS script's spelling decides the face.
            let default_addr = sources.slot_is_inline(&script.name, &name).then_some(*addr);
            lib_slots.push(LockscriptLibSlot {
                leaf_index: leaf.index,
                lib_index: lib_index as u16,
                name,
                default_addr,
            });
        }
    }

    Ok(LockscriptBurnPlan {
        leaves,
        lib_slots,
        consts,
        // The CONTAINER FORMAT ceiling (`finish_lockscript` re-wraps each
        // lockbox in a `BytesW2`) — NOT a chain cap. fsr/c9d review P7
        // ruling: chains and sidechains relax their caps at will, and
        // judging the target cap is the contract author's job; the chain's
        // own `SpaceCap::p2sh_lockbox_size_max` answers at its deploy
        // admission (`vm/src/action/p2sh.rs`).
        lockbox_size_cap: u16::MAX as usize,
    })
}

fn target_describe(target: &super::burn::FuncCodeTarget) -> String {
    match target {
        super::burn::FuncCodeTarget::UserFunc(sign) => {
            format!("user function 0x{}", hex::encode(sign))
        }
        super::burn::FuncCodeTarget::Abst(call) => format!("abstract hook {}", call.uint()),
    }
}

pub fn compile_with_warnings(code: &str) -> Ret<(FitshCompileOutput, Vec<String>)> {
    compile_with_rv64im_and_warnings(code, &[])
}

pub fn compile_with_rv64im(
    code: &str,
    external_rv64im: &[(&str, Vec<u8>)],
) -> Ret<FitshCompileOutput> {
    let (output, _) = compile_with_rv64im_and_warnings(code, external_rv64im)?;
    Ok(output)
}

/// Compile with inherit/library name → address bindings (fitsh.toml `[addr]`
/// / `--addr` / tests). `compile` is this with an empty table.
pub fn compile_with_names(
    code: &str,
    addrs: &[(String, field::Address)],
) -> Ret<FitshCompileOutput> {
    compile_with_rv64im_flavor_at_opts(
        None,
        code,
        &[],
        &[],
        &[],
        false,
        addrs,
        false,
        crate::lang::syntax::GuardLevel::L2,
        false,
        &[],
    )
    .map(|fc| fc.release)
}

/// P2-D03 T1: compile with a source-file name so errors carry
/// `{file}:{line}:{col}: ` prefixes (CLI entry).
/// T2: `external_bodies` supplies the texts of the contract's bodyless
/// declarations (`.fi` files); the vm reads no file system.
/// T3: `external_headers` supplies the sibling `<Name>.fitsh` header texts
/// of the entry's inherit / library references (same layering).
pub fn compile_with_rv64im_at(
    file: &str,
    code: &str,
    external_rv64im: &[(&str, Vec<u8>)],
    external_bodies: &[ExternalBody],
    external_headers: &[ExternalHeader],
) -> Ret<FitshCompileOutput> {
    let (output, _) = compile_with_rv64im_and_warnings_at(
        Some(file),
        code,
        external_rv64im,
        external_bodies,
        external_headers,
    )?;
    Ok(output)
}

/// T5 inspection mode (`fitshc fn`): like
/// [`compile_with_rv64im_and_warnings_at`] but with `ParseState::only_fn`
/// armed — only the named function's body is compiled; every other
/// `function` / `abstract` / rv64im declaration is skipped whole (their
/// signatures stay available to call-site checks through the T3 pre-scan
/// tables), so a contract with errors elsewhere still compiles for
/// inspection. The third return element is the target's 1-based inclusive
/// declaration line range in `code` (None without spans).
pub fn compile_only_fn_at(
    file: &str,
    code: &str,
    only_fn: &str,
    external_rv64im: &[(&str, Vec<u8>)],
    external_bodies: &[ExternalBody],
    external_headers: &[ExternalHeader],
) -> Ret<CompileAnnotateOut> {
    let tkr = Tokenizer::new(code.as_bytes());
    let (tokens, spans) = tkr.parse_with_spans().map_err(|e| e.to_string())?;
    // T5/T7: `fn` inspects the release artifact — strip debug statements,
    // blocks and debug-half functions from the token stream (and let the
    // .fi body splice strip with the same flavor) before parsing.
    let (tokens, spans, _) =
        super::debug_flavor::strip_for_flavor(tokens, spans, Flavor::Release, Some(file))
            .map_err(|e| e.to_string())?;
    let mut state = ParseState::with_spans(tokens, spans, Some(file.to_string()));
    state.flavor = Flavor::Release;
    for (name, bytes) in external_rv64im {
        state
            .external_rv64im
            .insert((*name).to_string(), bytes.clone());
    }
    for body in external_bodies {
        state
            .external_bodies
            .insert(body.name.clone(), body.clone());
    }
    state.header_tables = super::collect::build_header_tables(external_headers)?;
    state.only_fn = Some(only_fn.to_string());
    // Inspection does not emit on-chain artifacts; placeholders are enough
    // so `inherit [P]` / `library [L]` compile without `[addr]`.
    state.sim_addrlist = true;

    parse_top_level(&mut state)?;
    if state.idx != state.max {
        return Err(state.err_here(format!(
            "unexpected token {} after contract end",
            crate::lang::token_desc_opt(state.current())
        )));
    }
    let lines = state.only_fn_lines;
    let warnings = std::mem::take(&mut state.warnings);
    Ok((
        (state.contract, state.source_maps, state.contract_name),
        warnings,
        lines,
    ))
}

pub fn compile(code: &str) -> Ret<FitshCompileOutput> {
    let (output, _) = compile_with_warnings(code)?;
    Ok(output)
}

#[cfg(test)]
mod compiler_tests {
    fn function_code(src: &str, name: &str) -> Vec<u8> {
        let (contract, ..) = crate::fitshc::compile(src).unwrap();
        let sto = contract.into_sto();
        let func = sto
            .userfuncs
            .iter()
            .find(|f| f.sign.0 == crate::rt::calc_func_sign(name))
            .expect("compiled function");
        func.code_stuff.data.to_vec()
    }

    #[test]
    fn statement_macro_is_hygienic_and_byte_identical() {
        let handwritten = r#"
pragma fitsh 1.0.0
contract MacroProbe {
    function external probe(a: u64, b: u64) -> u64 {
        var c = a + 1
        var balances = c + b
        var out = balances
        var c2 = a + 1
        var balances2 = c2 + b
        var out2 = balances2
        return out + out2
    }
}
"#;
        let expanded = r#"
pragma fitsh 1.0.0
contract MacroProbe {
    define liquidity($a, $b, $out) {
        var c = $a + 1
        var balances = c + $b
        var $out = balances
    }
    function external probe(a: u64, b: u64) -> u64 {
        macro liquidity(a, b, out)
        macro liquidity(a, b, out2)
        return out + out2
    }
}
"#;
        assert_eq!(
            function_code(handwritten, "probe"),
            function_code(expanded, "probe")
        );
    }

    #[test]
    fn statement_macro_private_name_avoids_caller_identifier_collision() {
        let handwritten = r#"
pragma fitsh 1.0.0
contract MacroProbe {
    function external probe(a: u64, b: u64) -> u64 {
        var c__macro_0 = a
        var c = a + 1
        var balances = c + b
        var out = balances
        return c__macro_0 + out
    }
}
"#;
        let expanded = r#"
pragma fitsh 1.0.0
contract MacroProbe {
    define liquidity($a, $b, $out) {
        var c = $a + 1
        var balances = c + $b
        var $out = balances
    }
    function external probe(a: u64, b: u64) -> u64 {
        var c__macro_0 = a
        macro liquidity(a, b, out)
        return c__macro_0 + out
    }
}
"#;
        assert_eq!(
            function_code(handwritten, "probe"),
            function_code(expanded, "probe")
        );
    }

    #[test]
    fn statement_macro_bind_name_avoids_parameter_and_const_collisions() {
        let handwritten = r#"
pragma fitsh 1.0.0
contract MacroProbe {
    const scratch__macro_0 = 99
    function external probe(scratch__macro_0_1: u64) -> u64 {
        var result = 7
        return result
    }
}
"#;
        let expanded = r#"
pragma fitsh 1.0.0
contract MacroProbe {
    const scratch__macro_0 = 99
    define read($out) {
        bind scratch = 7
        bind value = scratch
        var $out = value
    }
    function external probe(scratch__macro_0_1: u64) -> u64 {
        macro read(result)
        return result
    }
}
"#;
        assert_eq!(
            function_code(handwritten, "probe"),
            function_code(expanded, "probe")
        );
    }

    #[test]
    fn statement_macro_rejects_expression_arguments() {
        let src = r#"
pragma fitsh 1.0.0
contract MacroProbe {
    define identity($x) { var y = $x }
    function external probe(a: u64) { macro identity(a + 1) }
}
"#;
        let error = match crate::fitshc::compile(src) {
            Ok(_) => panic!("expected macro argument error"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("arguments must be variable names"),
            "{error}"
        );
    }

    #[test]
    fn statement_macro_recursion_is_bounded() {
        let src = r#"
pragma fitsh 1.0.0
contract MacroProbe {
    define recurse() { macro recurse() }
    function external probe() { macro recurse() }
}
"#;
        let error = match crate::fitshc::compile(src) {
            Ok(_) => panic!("expected recursion limit error"),
            Err(error) => error.to_string(),
        };
        // Plan §preprocess: recursive expansion is depth-bounded (32) — the
        // self-call re-introduces its own invocation at the same spot, so
        // the depth cap fires before the total-expansion cap.
        assert!(
            error.contains("macro expansion depth limit exceeded"),
            "{error}"
        );
    }

    #[test]
    fn ternary_external_function_compiles() {
        let src = r#"
pragma fitsh 1.0.0
contract TernaryProbe {
    function external pick(x: bool) -> u8 {
        return x ? 1 : 2
    }
}
"#;
        crate::fitshc::compile(src).expect("ternary contract should compile");
    }

    #[test]
    fn ternary_and_choose_both_compile_in_one_contract() {
        let src = r#"
pragma fitsh 1.0.0
contract TernaryChoose {
    function external pick_q(x: bool) -> u8 {
        return x ? 1 : 2
    }
    function external pick_c(x: bool) -> u8 {
        return choose(x, 1, 2)
    }
}
"#;
        crate::fitshc::compile(src).expect("ternary and choose in one contract");
    }

    #[test]
    fn sha2_prefix_u32_list_as_bytes_compiles() {
        let src = r#"
pragma fitsh 1.0.0
contract Check4Prefix {
    function ircode check4(
        dir: u8, asset: u8, token: u8, chain: u32, slot: u32,
        recipient: address, units: u64, names: bytes
    ) -> bytes {
        return sha2_prefix_u32(["HBX1", dir, asset, token, chain, slot, recipient, units, names]) as bytes
    }
}
"#;
        crate::fitshc::compile(src).expect("sha2_prefix_u32 list should compile");
    }

    /// The motivating case: abstract (and function) bodies may end without a
    /// hand-written `end`; the compiler appends the terminator implicitly.
    #[test]
    fn abstract_body_without_trailing_end_compiles() {
        let src = r#"
pragma fitsh 1.0.0
contract PermitProbe {
    function _check() {
        require 1001, true
    }
    abstract PermitHACD(to: address, count: u32, names: bytes) {
        self._check()
    }
}
"#;
        crate::fitshc::compile(src).expect("body without trailing end should compile");
    }

    /// Every "fall-off-end" shape the HVM terminal check (`CodeNotWithEnd`)
    /// rejected before must now compile via the auto-appended `end`.
    /// C2/G7 split: a DECLARED-return function may no longer fall off the
    /// end (the implicit `end` returns no value — compile error), so the
    /// fall-through shapes pin against the VOID signature while the
    /// terminating shapes keep `-> u32`. The auto-end absorption law itself
    /// is unchanged: none of the bodies carry a trailing `end`, and the
    /// appended one is never duplicated.
    #[test]
    fn auto_end_covers_all_statement_shapes() {
        // (body, declared_return, expect_ok).
        let cases: Vec<(&str, &str, bool)> = vec![
            ("self._check()", "", true),
            ("", "", true),
            ("var z = 1", "", true),
            ("1 + 2", "", true),
            ("require 1001, true", "", true),
            ("log(1, 2)", "", true),
            ("assert(x > 0)", "", true),
            // G7 negative control: the same fall-through shape under a
            // declared return type is now a compile error.
            ("var z = 1", "-> u32", false),
            ("abort", "-> u32", true),
            ("throw 1", "-> u32", true),
            ("return x", "-> u32", true),
            ("bind y = x + 1", "", true),
            ("if x > 0 { return 1 }", "", true),
            ("while x > 0 { x = x - 1 }", "", true),
            ("{ return x }", "-> u32", true),
            ("bytecode { NOP }", "", true),
            ("if x > 0 { return 1 } else { return 2 }", "-> u32", true),
        ];
        for (i, (body, ret, expect_ok)) in cases.iter().enumerate() {
            // `_check` is a real callee so the T3 self-call check passes —
            // this test is about the auto-appended `end`, not name lookup.
            let src = format!(
                "pragma fitsh 1.0.0\ncontract AutoEndProbe{i} {{\n    function _check() {{}}\n    function f(x: u32){ret} {{\n        {body}\n    }}\n}}\n"
            );
            match crate::fitshc::compile(&src) {
                Ok(_) => assert!(*expect_ok, "case {i} ({body}) should not have compiled"),
                Err(e) => {
                    assert!(!*expect_ok, "case {i} ({body}) failed to compile: {e}");
                    assert!(
                        e.to_string().contains("falls off the end"),
                        "case {i} ({body}) must fail with the G7 fall-through error: {e}"
                    );
                }
            }
        }
    }

    #[test]
    fn both_return_if_compiles_as_bytecode_and_irnode() {
        for modifier in ["", "ircode"] {
            let src = format!(
                "pragma fitsh 1.0.0\ncontract ExitProbe {{\n    function {modifier} f(x: u32) -> u32 {{\n        if x > 0 {{ return 1 }} else {{ return 2 }}\n    }}\n}}\n"
            );
            crate::fitshc::compile(&src).unwrap_or_else(|e| panic!("{modifier}: {e}"));
        }
    }

    fn echo8_container_bytes() -> Vec<u8> {
        use crate::calc::container::CalcContainer;
        let addi = |rd: u8, imm: i32| -> [u8; 4] {
            (0x13u32 | ((rd as u32) << 7) | (((imm as u32) & 0xFFF) << 20)).to_le_bytes()
        };
        let mut code = vec![0x83, 0x42, 0x05, 0x00, 0x23, 0x30, 0x56, 0x00];
        code.extend_from_slice(&addi(10, 0));
        code.extend_from_slice(&addi(11, 8));
        code.extend_from_slice(&addi(17, 0));
        code.extend_from_slice(&0x0000_0073u32.to_le_bytes());
        CalcContainer::from_code(
            crate::calc::CALC_PROFILE_RV64IM,
            8,
            crate::calc::CALC_CODE_BASE as u32,
            code,
            128,
            128,
        )
        .encode()
        .unwrap()
    }

    fn halt_text() -> Vec<u8> {
        let mut c = Vec::new();
        for w in [0x0000_0513u32, 0x0000_0593, 0x0000_0893, 0x0000_0073] {
            c.extend_from_slice(&w.to_le_bytes());
        }
        c
    }

    /// Minimal ELF64 LE RISC-V with `calc_entry` at `CODE_BASE` and one
    /// RX `PT_LOAD`. `pack_elf` projects program headers, not sections.
    fn synth_elf() -> Vec<u8> {
        let text = halt_text();
        let shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
        let strtab = b"\0calc_entry\0";
        let mut sym = vec![0u8; 24];
        sym.extend_from_slice(&1u32.to_le_bytes());
        sym.extend_from_slice(&[0x12, 0]);
        sym.extend_from_slice(&1u16.to_le_bytes());
        sym.extend_from_slice(&crate::calc::container::CODE_BASE.to_le_bytes());
        sym.extend_from_slice(&0u64.to_le_bytes());

        let mut body = vec![0u8; 64 + 56];
        let text_off = body.len() as u64;
        body.extend_from_slice(&text);
        let str_off = body.len() as u64;
        body.extend_from_slice(strtab);
        let sym_off = body.len() as u64;
        body.extend_from_slice(&sym);
        let shstr_off = body.len() as u64;
        body.extend_from_slice(shstr);
        let shoff = body.len() as u64;

        body[64..68].copy_from_slice(&1u32.to_le_bytes());
        body[68..72].copy_from_slice(&5u32.to_le_bytes());
        body[72..80].copy_from_slice(&text_off.to_le_bytes());
        body[80..88].copy_from_slice(&crate::calc::container::CODE_BASE.to_le_bytes());
        body[88..96].copy_from_slice(&crate::calc::container::CODE_BASE.to_le_bytes());
        body[96..104].copy_from_slice(&(text.len() as u64).to_le_bytes());
        body[104..112].copy_from_slice(&(text.len() as u64).to_le_bytes());
        body[112..120].copy_from_slice(&1u64.to_le_bytes());

        let mut sh = |name: u32,
                      typ: u32,
                      flags: u64,
                      addr: u64,
                      off: u64,
                      size: u64,
                      link: u32,
                      entsize: u64| {
            let mut h = Vec::new();
            h.extend_from_slice(&name.to_le_bytes());
            h.extend_from_slice(&typ.to_le_bytes());
            h.extend_from_slice(&flags.to_le_bytes());
            h.extend_from_slice(&addr.to_le_bytes());
            h.extend_from_slice(&off.to_le_bytes());
            h.extend_from_slice(&size.to_le_bytes());
            h.extend_from_slice(&link.to_le_bytes());
            h.extend_from_slice(&0u32.to_le_bytes());
            h.extend_from_slice(&4u64.to_le_bytes());
            h.extend_from_slice(&entsize.to_le_bytes());
            body.extend_from_slice(&h);
        };
        sh(0, 0, 0, 0, 0, 0, 0, 0);
        sh(
            1,
            1,
            6,
            crate::calc::container::CODE_BASE,
            text_off,
            text.len() as u64,
            0,
            0,
        );
        sh(7, 2, 0, 0, sym_off, sym.len() as u64, 3, 24);
        sh(15, 3, 0, 0, str_off, strtab.len() as u64, 0, 0);
        sh(23, 3, 0, 0, shstr_off, shstr.len() as u64, 0, 0);

        body[0..4].copy_from_slice(b"\x7fELF");
        body[4] = 2;
        body[5] = 1;
        body[6] = 1;
        body[16..18].copy_from_slice(&2u16.to_le_bytes());
        body[18..20].copy_from_slice(&243u16.to_le_bytes());
        body[20..24].copy_from_slice(&1u32.to_le_bytes());
        body[24..32].copy_from_slice(&0u64.to_le_bytes());
        body[32..40].copy_from_slice(&64u64.to_le_bytes());
        body[40..48].copy_from_slice(&shoff.to_le_bytes());
        body[52..54].copy_from_slice(&64u16.to_le_bytes());
        body[54..56].copy_from_slice(&56u16.to_le_bytes());
        body[56..58].copy_from_slice(&1u16.to_le_bytes());
        body[58..60].copy_from_slice(&64u16.to_le_bytes());
        body[60..62].copy_from_slice(&5u16.to_le_bytes());
        body[62..64].copy_from_slice(&4u16.to_le_bytes());
        body
    }

    fn user_code(sto: &crate::contract::ContractSto, name: &str) -> Vec<u8> {
        sto.userfuncs
            .iter()
            .find(|f| f.sign.0 == crate::rt::calc_func_sign(name))
            .unwrap_or_else(|| panic!("missing {name}"))
            .code_stuff
            .data
            .to_vec()
    }

    fn has_callselfpure(code: &[u8]) -> bool {
        let mut needle = vec![crate::rt::Bytecode::CALLSELFPURE as u8];
        needle.extend_from_slice(&crate::rt::calc_func_sign("echo8"));
        code.windows(needle.len()).any(|w| w == needle.as_slice())
    }

    fn roundtrip_lang(src: &str) {
        let ir = crate::lang::lang_to_irnode(src).unwrap_or_else(|e| panic!("{src}: {e}"));
        let back =
            crate::lang::irnode_to_lang(ir).unwrap_or_else(|e| panic!("decompile {src}: {e}"));
        let ir2 =
            crate::lang::lang_to_irnode(&back).unwrap_or_else(|e| panic!("recompile {back}: {e}"));
        let back2 =
            crate::lang::irnode_to_lang(ir2).unwrap_or_else(|e| panic!("decompile again: {e}"));
        assert_eq!(back, back2, "src={src}");
        assert!(
            back.contains("self::echo8")
                || back.contains("call pure self.echo8")
                || back.contains("call pure self.0x"),
            "decompiled: {back}"
        );
    }

    #[test]
    fn pure_calc_calls_compile_to_callselfpure_and_roundtrip() {
        let blob = format!("0x{}", hex::encode(echo8_container_bytes()));
        let src = format!(
            r#"
pragma fitsh 1.0.0
contract Echo {{
    const IMG = {blob}
    function rv64im echo8(data: bytes) -> bytes = IMG
    function external direct(x: bytes) -> bytes {{ return self::echo8(x) }}
    function external joined(a: bytes, b: bytes) -> bytes {{ return self::echo8(a ++ b) }}
    function external generic(x: bytes) -> bytes {{ return call pure self.echo8(x) }}
}}
"#
        );
        let (contract, ..) = crate::fitshc::compile(&src).expect("pure calc calls");
        let sto = contract.into_sto();
        assert_eq!(sto.calcfuncs.length(), 0);
        let echo = sto
            .userfuncs
            .iter()
            .find(|f| f.sign.0 == crate::rt::calc_func_sign("echo8"))
            .expect("echo8 userfunc");
        assert_eq!(
            echo.code_stuff.conf.uint(),
            crate::rt::CodeType::RV64IM as u8
        );
        let (c, _) = crate::calc::container::CalcContainer::decode(&echo.code_stuff.data)
            .expect("echo8 container");
        assert_eq!(c.profile, crate::calc::CALC_PROFILE_RV64IM);
        assert_eq!(
            c.layout().stack_bottom,
            c.guest_end() + crate::calc::CALC_STACK_GUARD
        );
        let direct = user_code(&sto, "direct");
        assert!(
            has_callselfpure(&direct),
            "missing CALLSELFPURE: {direct:?}"
        );
        assert_eq!(direct, user_code(&sto, "generic"));
        let joined = user_code(&sto, "joined");
        assert!(
            has_callselfpure(&joined),
            "missing CALLSELFPURE: {joined:?}"
        );
        assert!(
            joined
                .windows(1)
                .any(|w| w == [crate::rt::Bytecode::CAT as u8])
        );
        roundtrip_lang("return self::echo8(0x01)");
        // User calls never auto-CAT: a `++` argument is one CAT value and must
        // stay explicit, otherwise recompiling `f(a, b)` would pack a tuple
        // instead of the concatenation the kernel expects. The print must keep
        // `++` and stay IR-idempotent.
        {
            let src = "return self::echo8(0x01 ++ 0x02)";
            let ir = crate::lang::lang_to_irnode(src).unwrap_or_else(|e| panic!("{src}: {e}"));
            let back =
                crate::lang::irnode_to_lang(ir).unwrap_or_else(|e| panic!("decompile {src}: {e}"));
            assert!(
                back.contains("++"),
                "a user-call CAT argument must stay explicit: {back}"
            );
            roundtrip_lang(src);
        }
        // Packed argv is the other convention and still flattens: the same
        // tuple value is rebuilt from `f(a, b)` (both spellings compile to
        // one PACKTUPLE argument).
        roundtrip_lang("return self::echo8(tuple { 0x01, 0x02 })");
        roundtrip_lang("return call pure self.echo8(0x01)");

        let bare = format!(
            r#"
pragma fitsh 1.0.0
contract Echo {{
    function rv64im echo8(data: bytes) -> bytes = {blob}
    function external bare(x: bytes) -> bytes {{ return echo8(x) }}
}}
"#
        );
        let err = match crate::fitshc::compile(&bare) {
            Ok(_) => panic!("bare calc name must be rejected"),
            Err(err) => err.to_string(),
        };
        // WP-C (§3.2.3): the unified miss diagnostic is `not find: <name>`
        // with the position prefix.
        assert!(err.contains("not find: echo8"), "err={err}");
    }

    #[test]
    fn compile_with_rv64im_injects_container_and_elf() {
        let src = r#"
pragma fitsh 1.0.0
contract Ext {
    function rv64im echo8(data: bytes) -> bytes
    function rv64im haltkern()
    function external probe(x: bytes) -> bytes { return self::echo8(x) }
}
"#;
        let (contract, ..) = crate::fitshc::compile_with_rv64im(
            src,
            &[
                ("echo8", echo8_container_bytes()),
                ("haltkern", synth_elf()),
            ],
        )
        .expect("external calcs");
        let sto = contract.into_sto();
        assert_eq!(sto.calcfuncs.length(), 0);
        let echo = sto
            .userfuncs
            .iter()
            .find(|f| f.sign.0 == crate::rt::calc_func_sign("echo8"))
            .expect("echo8");
        let halt = sto
            .userfuncs
            .iter()
            .find(|f| f.sign.0 == crate::rt::calc_func_sign("haltkern"))
            .expect("haltkern");
        assert_eq!(
            echo.code_stuff.conf.uint(),
            crate::rt::CodeType::RV64IM as u8
        );
        assert_eq!(
            halt.code_stuff.conf.uint(),
            crate::rt::CodeType::RV64IM as u8
        );
        let (c, used) = crate::calc::container::CalcContainer::decode(&halt.code_stuff.data)
            .expect("elf packed");
        assert_eq!(used, halt.code_stuff.data.len());
        assert_eq!(c.entry, crate::calc::CALC_CODE_BASE as u32);
        assert_eq!(c.first_rx_data(), halt_text());
        // The compiler packs the *minimum* memory that fits the image, the
        // guard, the 2 KiB stack and the declared IO, not the chain maximum.
        assert!(c.mem_kib >= crate::calc::container::CALC_MEM_KIB_MIN);
        assert!(c.mem_kib < crate::calc::container::CALC_MEM_KIB_MAX);
        assert!(c.layout().fits());
        assert_eq!((c.input_max, c.output_max), (1024, 1024));
    }

    #[test]
    fn function_rv64im_compiles_container() {
        let blob = format!("0x{}", hex::encode(echo8_container_bytes()));
        let item = format!("function rv64im echo8(data: bytes) -> bytes = {blob}");
        let src = format!("pragma fitsh 1.0.0\ncontract Echo {{\n    {item}\n}}\n");
        let (contract, ..) = crate::fitshc::compile(&src).unwrap_or_else(|e| panic!("{item}: {e}"));
        let sto = contract.into_sto();
        let echo = sto
            .userfuncs
            .iter()
            .find(|f| f.sign.0 == crate::rt::calc_func_sign("echo8"))
            .expect("echo8");
        assert_eq!(
            echo.code_stuff.conf.uint(),
            crate::rt::CodeType::RV64IM as u8
        );
        assert_eq!(echo.code_stuff.conf.uint(), 2);
        assert_eq!(echo.code_stuff.data.to_vec(), echo8_container_bytes());
        for rejected in [
            format!("rv64im echo8(data: bytes) -> bytes = {blob}"),
            format!("function calc echo8(data: bytes) -> bytes = {blob}"),
            format!("calc echo8(data: bytes) -> bytes = {blob}"),
        ] {
            let src = format!("pragma fitsh 1.0.0\ncontract Echo {{\n    {rejected}\n}}\n");
            assert!(
                crate::fitshc::compile(&src).is_err(),
                "accepted shorthand: {rejected}"
            );
        }
    }

    #[test]
    fn fitsh_kernel_body_compiles_natively() {
        let src = "pragma fitsh 1.0.0\ncontract D {\n    function rv64im size8(data: bytes) -> bytes { var n = size(data)\nreturn n as bytes }\n    function external run(x: bytes) -> bytes { return self::size8(x) }\n}\n";
        let (contract, ..) = crate::fitshc::compile(src).unwrap();
        let sto = contract.into_sto();
        // the kernel landed as a userfunc with RV64IM code
        let code = user_code(&sto, "size8");
        assert!(code.starts_with(b"HCF1"), "kernel must be a container");
    }

    #[test]
    fn fitsh_kernel_body_rejects_outside_subset() {
        // `return kern(data)` is a self-call: outside the kernel subset
        let src = "pragma fitsh 1.0.0\ncontract D {\n    function rv64im kern(data: bytes) -> bytes { return kern(data) }\n}\n";
        let err = match crate::fitshc::compile(src) {
            Ok(_) => panic!("expected subset rejection"),
            Err(err) => err.to_string(),
        };
        assert!(
            err.contains("outside the translatable kernel subset")
                || err.contains("rv64im kernel 'kern'"),
            "{err}"
        );
    }

    #[test]
    fn fitsh_kernel_body_accepts_external_bytes_override() {
        let blob = echo8_container_bytes();
        let src = "pragma fitsh 1.0.0\ncontract D {\n    function rv64im echo8(data: bytes) -> bytes { var n = size(data)\nreturn n as bytes }\n}\n";
        let inject: Vec<(&str, Vec<u8>)> = vec![("echo8", blob)];
        let (contract, ..) = crate::fitshc::compile_with_rv64im(src, &inject).unwrap();
        let sto = contract.into_sto();
        let code = user_code(&sto, "echo8");
        assert_eq!(code, inject[0].1, "external bytes must win over the body");
    }

    #[test]
    fn calc_declaration_rejects_bad_signatures_and_payloads() {
        let blob = format!("0x{}", hex::encode(echo8_container_bytes()));
        let cases = [
            (
                format!(
                    "pragma fitsh 1.0.0\ncontract D {{\n    function rv64im echo8(data: bytes) -> bytes = {blob}\n    function rv64im echo8(data: bytes) -> bytes = {blob}\n}}\n"
                ),
                "duplicate rv64im function",
            ),
            (
                format!(
                    "pragma fitsh 1.0.0\ncontract D {{\n    function rv64im echo8(data: bytes) -> bytes = {blob}\n    function echo8() {{}}\n}}\n"
                ),
                    "duplicate function",
            ),
            (
                format!(
                    "pragma fitsh 1.0.0\ncontract D {{\n    function echo8() {{}}\n    function rv64im echo8(data: bytes) -> bytes = {blob}\n}}\n"
                ),
                "duplicate rv64im function",
            ),
            (
                format!(
                    "pragma fitsh 1.0.0\ncontract D {{\n    function rv64im bad(n: map) -> bytes = {blob}\n}}\n"
                ),
                "parameter type must be bytes",
            ),
            (
                format!(
                    "pragma fitsh 1.0.0\ncontract D {{\n    function rv64im bad(n: tuple) -> bytes = {blob}\n}}\n"
                ),
                "parameter type must be bytes",
            ),
            (
                format!(
                    "pragma fitsh 1.0.0\ncontract D {{\n    function rv64im ok(a: bytes, b: bytes) -> bytes = {blob}\n}}\n"
                ),
                "params must be empty or one bytes",
            ),
            (
                format!(
                    "pragma fitsh 1.0.0\ncontract D {{\n    function rv64im chunks(chunks: list) -> bytes = {blob}\n}}\n"
                ),
                "parameter type must be bytes",
            ),
            (
                format!(
                    "pragma fitsh 1.0.0\ncontract D {{\n    function rv64im wide(n: u64, a: bytes) -> bytes = {blob}\n}}\n"
                ),
                "parameter type must be bytes",
            ),
            (
                format!(
                    "pragma fitsh 1.0.0\ncontract D {{\n    function rv64im bad(n: bytes) -> u64 = {blob}\n}}\n"
                ),
                "return type must be bytes",
            ),
            (
                "pragma fitsh 1.0.0\ncontract D {\n    function rv64im bad(n: bytes) -> bytes = 0xff\n}\n"
                    .to_string(),
                "calc container",
            ),
            (
                "pragma fitsh 1.0.0\ncontract D {\n    function rv64im Echo(n: bytes) -> bytes = 0xff\n}\n"
                    .to_string(),
                "cannot start with uppercase",
            ),
            (
                "pragma fitsh 1.0.0\ncontract D {\n    function rv64im missing(n: bytes) -> bytes\n}\n"
                    .to_string(),
                "external_rv64im",
            ),
        ];
        for (src, needle) in cases {
            let err = match crate::fitshc::compile(&src) {
                Ok(_) => panic!("expected error containing {needle}: {src}"),
                Err(err) => err.to_string(),
            };
            assert!(err.contains(needle), "err={err} needle={needle} src={src}");
        }
    }
}

/// T2: function/abstract bodies in external `.fi` texts — splice semantics,
/// signature comparison and error positions.
#[cfg(test)]
mod t2_external_body_tests {
    use super::*;
    use crate::fitshc::ExternalBody;

    fn bodies(pairs: &[(&str, &str)]) -> Vec<ExternalBody> {
        pairs
            .iter()
            .map(|(name, text)| ExternalBody {
                name: (*name).to_string(),
                file: format!("{name}.fi"),
                text: text.to_string(),
            })
            .collect()
    }

    fn compile_split(entry: &str, ext: &[ExternalBody]) -> Ret<FitshCompileOutput> {
        compile_with_rv64im_and_warnings_at(Some("c.fitsh"), entry, &[], ext, &[]).map(|(o, _)| o)
    }

    fn sto_of(output: &FitshCompileOutput) -> crate::contract::ContractSto {
        output.0.clone().into_sto()
    }

    /// The core T2 guarantee: a split body splices into exactly the bytes the
    /// inline contract produces (single-file builds stay byte-identical).
    #[test]
    fn split_function_is_byte_identical_to_inline() {
        let inline = r#"
pragma fitsh 1.0.0
contract Split {
    function external ping(a: u64) -> u64 {
        var t = a + a
        return t + 1
    }
}
"#;
        let split = r#"
pragma fitsh 1.0.0
contract Split {
    function external ping(a: u64) -> u64
}
"#;
        let body =
            "function external ping(a: u64) -> u64 {\n    var t = a + a\n    return t + 1\n}\n";
        let inline_out = crate::fitshc::compile(inline).unwrap();
        let split_out = compile_split(split, &bodies(&[("ping", body)])).unwrap();
        assert_eq!(sto_of(&inline_out), sto_of(&split_out));
    }

    #[test]
    fn split_abstract_is_byte_identical_to_inline() {
        let inline = r#"
pragma fitsh 1.0.0
contract Split {
    abstract PermitHACD(to: address, count: u32, names: bytes) {
        require 1001, count > 0
    }
}
"#;
        let split = r#"
pragma fitsh 1.0.0
contract Split {
    abstract PermitHACD(to: address, count: u32, names: bytes)
}
"#;
        let body = "abstract PermitHACD(to: address, count: u32, names: bytes) {\n    require 1001, count > 0\n}\n";
        let inline_out = crate::fitshc::compile(inline).unwrap();
        let split_out = compile_split(split, &bodies(&[("PermitHACD", body)])).unwrap();
        assert_eq!(sto_of(&inline_out), sto_of(&split_out));
    }

    /// An inline body in the entry wins; the external text is never consulted
    /// (even when one is supplied).
    #[test]
    fn inline_body_wins_over_external_text() {
        let entry = r#"
pragma fitsh 1.0.0
contract Split {
    function external ping(a: u64) -> u64 { return a + 1 }
}
"#;
        let evil = "function external ping(a: u64) -> u64 { return 999 }\n";
        let inline_out = crate::fitshc::compile(entry).unwrap();
        let out = compile_split(entry, &bodies(&[("ping", evil)])).unwrap();
        assert_eq!(sto_of(&inline_out), sto_of(&out));
    }

    /// Signature mismatch reports the position on both sides
    /// (entry `file:line:col` and body file `file:line:col`).
    #[test]
    fn signature_mismatch_reports_both_positions() {
        let entry =
            "pragma fitsh 1.0.0\ncontract Split {\n    function external ping(a: u64) -> u64\n}\n";
        let body = "function external ping(a: u32) -> u64 { return a }\n";
        let err = match compile_split(entry, &bodies(&[("ping", body)])) {
            Ok(_) => panic!("expected signature mismatch"),
            Err(e) => e.to_string(),
        };
        // entry line 3: `function external ping(a: u64)` — `u64` at col 33
        assert!(err.contains("c.fitsh:3:"), "{err}");
        // body file line 1 — `u32` at col 33
        assert!(err.contains("ping.fi:1:"), "{err}");
        assert!(err.contains("'u64'"), "{err}");
        assert!(err.contains("'u32'"), "{err}");
    }

    /// Modifier mismatch (external dropped in the body file) is a mismatch.
    #[test]
    fn modifier_mismatch_is_reported_on_both_sides() {
        let entry =
            "pragma fitsh 1.0.0\ncontract Split {\n    function external ping(a: u64) -> u64\n}\n";
        let body = "function ping(a: u64) -> u64 { return a }\n";
        let err = match compile_split(entry, &bodies(&[("ping", body)])) {
            Ok(_) => panic!("expected signature mismatch"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("c.fitsh:3:14"), "{err}");
        assert!(err.contains("ping.fi:1:10"), "{err}");
    }

    /// Length mismatch (extra parameter) reports both ends.
    #[test]
    fn parameter_count_mismatch_is_reported() {
        let entry =
            "pragma fitsh 1.0.0\ncontract Split {\n    function external ping(a: u64) -> u64\n}\n";
        let body = "function external ping(a: u64, b: u64) -> u64 { return a + b }\n";
        let err = match compile_split(entry, &bodies(&[("ping", body)])) {
            Ok(_) => panic!("expected signature mismatch"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("signature differs"), "{err}");
        assert!(err.contains("ping.fi:1:"), "{err}");
        assert!(err.contains("c.fitsh:3:"), "{err}");
    }

    /// Errors inside a body use the body file's own line numbers.
    #[test]
    fn body_errors_carry_body_file_line_numbers() {
        let entry = "pragma fitsh 1.0.0\ncontract Split {\n    function ping(a: u64) -> u64\n}\n";
        // line 1: signature; line 2: statement; line 3: unknown symbol
        let body = "function ping(a: u64) -> u64 {\n    var t = 1\n    return missing_var\n}\n";
        let err = match compile_split(entry, &bodies(&[("ping", body)])) {
            Ok(_) => panic!("expected body error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("ping.fi:3:"), "{err}");
        assert!(!err.contains("c.fitsh:4"), "{err}");
    }

    #[test]
    fn missing_external_body_is_an_error() {
        let entry = "pragma fitsh 1.0.0\ncontract Split {\n    function ping(a: u64) -> u64\n}\n";
        let err = match compile_split(entry, &[]) {
            Ok(_) => panic!("expected missing-body error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("function 'ping'"), "{err}");
        assert!(err.contains("without a body"), "{err}");
    }

    #[test]
    fn body_file_must_hold_exactly_one_definition() {
        let entry = "pragma fitsh 1.0.0\ncontract Split {\n    function ping(a: u64) -> u64\n}\n";
        let body = "function ping(a: u64) -> u64 { return a }\nfunction pong(a: u64) -> u64 { return a }\n";
        let err = match compile_split(entry, &bodies(&[("ping", body)])) {
            Ok(_) => panic!("expected exactly-one error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("exactly one"), "{err}");
        assert!(err.contains("ping.fi:2:"), "{err}");
    }

    #[test]
    fn body_file_without_brace_is_rejected() {
        let entry = "pragma fitsh 1.0.0\ncontract Split {\n    function ping(a: u64) -> u64\n}\n";
        let err = match compile_split(entry, &bodies(&[("ping", "function ping(a: u64) -> u64")])) {
            Ok(_) => panic!("expected no-brace error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("contains no '{'"), "{err}");
    }

    /// `function rv64im` declarations never take a body file: the bodyless
    /// rv64im form still demands `external_rv64im` bytes.
    #[test]
    fn rv64im_declarations_do_not_take_body_files() {
        let entry = "pragma fitsh 1.0.0\ncontract Split {\n    function rv64im k(data: bytes) -> bytes\n}\n";
        let ext = bodies(&[(
            "k",
            "function rv64im k(data: bytes) -> bytes { return data }",
        )]);
        let err = match compile_split(entry, &ext) {
            Ok(_) => panic!("expected rv64im rejection"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("rv64im function 'k'"), "{err}");
    }

    /// const / define from the entry are visible in the body file. Consts
    /// keep declare-then-use (they ride the sequential parse); macros are
    /// collected block-wide BEFORE any body compiles (plan §preprocess), so a
    /// `define` anywhere in the block — before or after the bodyless
    /// declaration, in an included fragment — reaches the body file.
    #[test]
    fn consts_and_macros_flow_into_body_files() {
        let entry = r#"
pragma fitsh 1.0.0
contract Split {
    const BASE = 10
    define double($x, $out) {
        var t = $x + $x
        var $out = t
    }
    function external ping(a: u64) -> u64
}
"#;
        let body = "function external ping(a: u64) -> u64 {\n    macro double(a, out)\n    return out + BASE\n}\n";
        let out = compile_split(entry, &bodies(&[("ping", body)])).unwrap();
        let sto = sto_of(&out);
        let f = sto
            .userfuncs
            .iter()
            .find(|f| f.sign.0 == crate::rt::calc_func_sign("ping"))
            .expect("ping");
        assert!(!f.code_stuff.data.is_empty());
    }

    /// A missing-`{` typo keeps the pre-T2 diagnostic instead of being read
    /// as a bodyless declaration.
    #[test]
    fn missing_brace_typo_keeps_expected_diagnostic() {
        let src = "pragma fitsh 1.0.0\ncontract D {\n    function f() return 1 }\n}\n";
        let err = match crate::fitshc::compile(src) {
            Ok(_) => panic!("expected missing-brace error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("expected '{' but got 'return'"), "{err}");
    }

    /// Plan §preprocess: macros are collected per block AFTER include completes
    /// and BEFORE any function body compiles — a `define` declared AFTER the
    /// bodyless declaration (the old sequential law hid it) expands in the
    /// body file exactly like one declared before.
    #[test]
    fn macro_declared_after_use_is_visible_in_body_file() {
        let entry = r#"
pragma fitsh 1.0.0
contract Split {
    function external ping(a: u64) -> u64
    define double($x, $out) {
        var t = $x + $x
        var $out = t
    }
}
"#;
        let body = "function external ping(a: u64) -> u64 {\n    macro double(a, out)\n    return out\n}\n";
        let out = compile_split(entry, &bodies(&[("ping", body)])).unwrap();
        let sto = sto_of(&out);
        assert!(
            sto.userfuncs
                .iter()
                .any(|f| f.sign.0 == crate::rt::calc_func_sign("ping")),
            "the body file compiled against the block-wide macro table"
        );
    }

    /// Plan §preprocess (.fi law): a body file may hold a PAIRED double-half
    /// function (`function debug` / `function release`); after flavor
    /// trimming exactly one function remains and its word-for-word signature
    /// matches the declaration — each artifact keeps its own half.
    #[test]
    fn paired_flavor_halves_in_body_file_split_per_flavor() {
        use field::Encode as _;
        let entry = r#"
pragma fitsh 1.0.0
contract Split {
    function external probe(n: u64) -> u64
}
"#;
        let body = r#"function external debug probe(n: u64) -> u64 {
    log('d', n)
    return n + 1
}
function external release probe(n: u64) -> u64 {
    return n + 2
}
"#;
        let ext = bodies(&[("probe", body)]);
        let fc = compile_with_rv64im_flavor_at(
            Some("c.fitsh"),
            entry,
            &[],
            &ext,
            &[] as &[ExternalHeader],
            false,
            &[],
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let sign = crate::rt::calc_func_sign("probe");
        let code_of = |sto: &crate::contract::ContractSto| {
            sto.userfuncs
                .iter()
                .find(|f| f.sign.0 == sign)
                .map(|f| f.code_stuff.data.clone())
                .expect("probe in both artifacts")
        };
        let d_sto = fc.debug.0.into_sto();
        let r_sto = fc.release.0.into_sto();
        let d = code_of(&d_sto);
        let r = code_of(&r_sto);
        assert_ne!(d, r, "each flavor keeps its own half");
        // The debug half really carries the debug log (differs from the
        // release half's `n + 2`), not just a layout difference.
        assert_ne!(d_sto.encode(), r_sto.encode());
    }

    /// Plan §preprocess (.fi law): after flavor trimming exactly ONE function
    /// must remain — a body file carrying only the OTHER flavor's half
    /// leaves nothing and is rejected.
    #[test]
    fn body_file_with_only_the_wrong_flavor_half_is_rejected() {
        let entry = r#"
pragma fitsh 1.0.0
contract Split {
    function external probe(n: u64) -> u64
}
"#;
        let body = r#"function external release probe(n: u64) -> u64 {
    return n + 2
}
"#;
        let ext = bodies(&[("probe", body)]);
        let err = match compile_with_rv64im_flavor_at(
            Some("c.fitsh"),
            entry,
            &[],
            &ext,
            &[] as &[ExternalHeader],
            true, // debug flavor: the release-only half trims away whole
            &[],
        ) {
            Ok(_) => panic!("a release-only half must not fill a debug compile"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("contains no '{'"), "{err}");
    }

    /// A const declared *after* the bodyless declaration is not visible in
    /// its body file — declare-then-use, same as inline bodies.
    #[test]
    fn const_declared_after_use_is_not_visible() {
        let entry = "pragma fitsh 1.0.0\ncontract Split {\n    function ping(a: u64) -> u64\n    const BASE = 10\n}\n";
        let body = "function ping(a: u64) -> u64 { return BASE }\n";
        let err = match compile_split(entry, &bodies(&[("ping", body)])) {
            Ok(_) => panic!("expected unknown-symbol error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("BASE"), "{err}");
    }
}

/// T3: cross-contract call checks against sibling `<Name>.fitsh` header
/// files — parsing, reject rules and every call-target behavior (positive
/// and negative), through the same entry the CLI uses.
#[cfg(test)]
mod t3_header_call_tests {
    use super::*;
    use crate::fitshc::ExternalHeader;

    /// Readable CONTRACT-type addresses for `inherit` / `library` lines
    /// (distinct ones: the parser rejects duplicate inherit addresses).
    const CADDR: &str = "Qo9NqVzymnbkpEw2SwxEtmXbwrMYhbis9";
    const CADDR2: &str = "QRw55if6eNVXspcHiAsRuR9isuk2SmcTg";

    fn header(name: &str, text: &str) -> ExternalHeader {
        ExternalHeader {
            name: name.to_string(),
            file: format!("{name}.fitsh"),
            text: text.to_string(),
        }
    }

    pub(super) fn t3_addrs() -> Vec<(String, field::Address)> {
        let a = field::Address::from_readable(CADDR).expect("CADDR");
        let b = field::Address::from_readable(CADDR2).expect("CADDR2");
        ["P", "L", "B", "X", "M"]
            .into_iter()
            .map(|n| (n.to_string(), a))
            .chain(std::iter::once(("Q".to_string(), b)))
            .collect()
    }

    fn compile_with(
        entry: &str,
        headers: &[ExternalHeader],
    ) -> Ret<(FitshCompileOutput, Vec<String>)> {
        compile_with_rv64im_flavor_at_opts(
            Some("c.fitsh"),
            entry,
            &[],
            &[],
            headers,
            false,
            &t3_addrs(),
            false,
            crate::lang::syntax::GuardLevel::L2,
            false,
            &[],
        )
        .map(|fc| (fc.release, fc.warnings))
    }

    fn err_of(entry: &str, headers: &[ExternalHeader]) -> String {
        match compile_with(entry, headers) {
            Ok(_) => panic!("expected error:\n{entry}"),
            Err(e) => e.to_string(),
        }
    }

    fn warn_of(entry: &str, headers: &[ExternalHeader]) -> Vec<String> {
        match compile_with(entry, headers) {
            Ok((_, w)) => w,
            Err(e) => panic!("expected success, got: {e}\n{entry}"),
        }
    }

    /// A parent with typed, untyped and `()` functions plus an rv64im kernel.
    const PARENT: &str = r#"pragma fitsh 1.0.0
contract P {
    function balance(a: u64) -> u64 { return a }
    function setfee(a: u64, b: u64) { }
    function touch(x) { }
    function ping() { }
}
"#;

    /// A library header that also (legally) references another library.
    const LIB: &str = r#"pragma fitsh 1.0.0
contract L {
    function echo8(x: bytes) -> bytes { return x }
    function combine(a: u64, b: u64) -> bytes { return 0x }
}
"#;

    fn entry_with(body: &str) -> String {
        format!(
            "pragma fitsh 1.0.0\ncontract C {{\n    inherit [P]\n    library [L]\n    function external run(x: bytes) -> bytes {{\n        {body}\n        return x\n    }}\n}}\n"
        )
    }

    fn headers() -> Vec<ExternalHeader> {
        vec![header("P", PARENT), header("L", LIB)]
    }

    // ---------------- parsing / reject rules ----------------

    #[test]
    fn header_contract_name_must_match_reference() {
        let bad = header("P", LIB); // declares contract L, referenced as P
        let err = err_of(&entry_with("self.ping()"), &[bad]);
        assert!(err.contains("declares contract 'L'"), "{err}");
        assert!(err.contains("references it as 'P'"), "{err}");
    }

    #[test]
    fn header_must_not_declare_inherit() {
        let bad = header(
            "P",
            &format!(
                "pragma fitsh 1.0.0\ncontract P {{\n    inherit [Q]\n    function ping() {{ }}\n}}"
            ),
        );
        let err = err_of(&entry_with("super.ping()"), &[bad]);
        assert!(err.contains("must not declare inherit"), "{err}");
        assert!(err.contains("P.fitsh:3:"), "{err}");
    }

    #[test]
    fn header_cycle_is_rejected_with_the_cycle_path() {
        // L's header references library P, P's header references library L.
        let p = header(
            "P",
            &format!(
                "pragma fitsh 1.0.0\ncontract P {{\n    library [L]\n    function ping() {{ }}\n}}"
            ),
        );
        let l = header(
            "L",
            &format!(
                "pragma fitsh 1.0.0\ncontract L {{\n    library [P]\n    function echo8(x: bytes) -> bytes {{ return x }}\n}}"
            ),
        );
        let err = err_of(&entry_with("L.echo8(0x01)"), &[p, l]);
        assert!(err.contains("header files form a cycle"), "{err}");
        assert!(
            err.contains("L -> P -> L") || err.contains("P -> L -> P"),
            "{err}"
        );
    }

    #[test]
    fn header_reference_without_header_file_is_not_a_cycle() {
        // P references library X, but X has no header loaded: no edge, no
        // cycle, and everything still compiles.
        let p = header(
            "P",
            &format!(
                "pragma fitsh 1.0.0\ncontract P {{\n    library [X]\n    function ping() {{ }}\n}}"
            ),
        );
        let l = header("L", LIB);
        compile_with(&entry_with("super.ping()"), &[p, l]).expect("compiles");
    }

    // ---------------- call targets: positive ----------------

    #[test]
    fn every_target_on_existing_functions_compiles() {
        for body in [
            "super.balance(1)",
            "super.setfee(1, 2)",
            "super.touch(x)",
            "this.balance(3)",
            "upper.balance(4)",
            "L.echo8(0x01)",
            "L:echo8(0x02)",
            "L::combine(1, 2)",
        ] {
            compile_with(&entry_with(body), &headers()).unwrap_or_else(|e| panic!("{body}: {e}"));
        }
    }

    /// A reference whose sibling header does not exist compiles exactly as
    /// before — no signatures, no checks for that target.
    #[test]
    fn missing_header_compiles_as_before() {
        let entry = format!(
            "pragma fitsh 1.0.0\ncontract C {{\n    inherit [P]\n    library [L]\n    function external run(x: bytes) -> bytes {{\n        return super.anything_at_all(x)\n    }}\n}}\n"
        );
        compile_with(&entry, &[]).expect("headerless references are skipped");
    }

    /// rv64im kernels are own functions: `self::<kernel>` must resolve.
    #[test]
    fn rv64im_kernel_is_callable_through_self() {
        let entry = "pragma fitsh 1.0.0\ncontract D {\n    function rv64im hash(data: bytes) -> bytes { return data }\n    function external run(x: bytes) -> bytes { return self::hash(x) }\n}\n";
        crate::fitshc::compile(entry).expect("self::hash resolves");
        // and by dot form too
        let entry2 = "pragma fitsh 1.0.0\ncontract D {\n    function rv64im hash(data: bytes) -> bytes { return data }\n    function external run(x: bytes) -> bytes { return self.hash(x) }\n}\n";
        crate::fitshc::compile(entry2).expect("self.hash resolves");
    }

    // ---------------- call targets: negative ----------------

    #[test]
    fn self_unknown_function_is_an_error() {
        let err = err_of(&entry_with("self.nosuch(1)"), &headers());
        assert!(
            err.contains("function 'nosuch' not found in this contract"),
            "{err}"
        );
        assert!(err.contains("self.nosuch"), "{err}");
    }

    #[test]
    fn super_without_parents_is_an_error_outright() {
        let entry = "pragma fitsh 1.0.0\ncontract C {\n    function external run(x: bytes) -> bytes { return super.ping() }\n}\n";
        let err = err_of(entry, &[]);
        assert!(
            err.contains("super.ping() but the contract declares no parent"),
            "{err}"
        );
    }

    #[test]
    fn super_unknown_function_is_an_error() {
        let err = err_of(&entry_with("super.nosuch()"), &headers());
        assert!(
            err.contains("function 'nosuch' not found in parent contracts (P)"),
            "{err}"
        );
    }

    #[test]
    fn this_and_upper_unknown_function_is_an_error() {
        for body in ["this.nosuch(1)", "upper.nosuch(1)"] {
            let err = err_of(&entry_with(body), &headers());
            assert!(
                err.contains("function 'nosuch' not found in this contract or its parent"),
                "{body}: {err}"
            );
        }
    }

    #[test]
    fn lib_unknown_function_is_an_error() {
        let err = err_of(&entry_with("L.nosuch(1)"), &headers());
        assert!(
            err.contains("function 'nosuch' not found in library 'L'"),
            "{err}"
        );
        assert!(err.contains("L.fitsh"), "{err}");
    }

    // ---------------- argument-count rules ----------------

    #[test]
    fn typed_two_params_wrong_count_is_an_error() {
        let err = err_of(&entry_with("super.setfee(1)"), &headers());
        assert!(
            err.contains("declares 2 parameter(s) but is called with 1"),
            "{err}"
        );
        let err = err_of(&entry_with("L.combine(1)"), &headers());
        assert!(
            err.contains("declares 2 parameter(s) but is called with 1"),
            "{err}"
        );
    }

    #[test]
    fn untyped_multi_params_wrong_count_is_an_error() {
        // `touch(x)` declares one untyped parameter: not checked (any data).
        compile_with(&entry_with("super.touch(x, x)"), &headers())
            .expect("single untyped parameter accepts any call data");
        // two untyped parameters constrain the count — build one on the spot
        let parent2 = header(
            "P",
            "pragma fitsh 1.0.0\ncontract P {\n    function pair(a, b) { }\n}\n",
        );
        let err = err_of(&entry_with("super.pair(x)"), &[parent2]);
        assert!(
            err.contains("declares 2 parameter(s) but is called with 1"),
            "{err}"
        );
    }

    #[test]
    fn zero_param_function_called_with_args_warns() {
        let warnings = warn_of(&entry_with("super.ping(1)"), &headers());
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("'ping' is declared '()' but called with 1")),
            "{warnings:?}"
        );
        // A correct library call with the declared count stays warning-free.
        let warnings = warn_of(&entry_with("L.echo8(0x01)"), &headers());
        assert!(
            !warnings.iter().any(|w| w.contains("is declared '()'")),
            "{warnings:?}"
        );
    }

    #[test]
    fn zero_param_on_library_warns_too() {
        let lib2 = header(
            "L",
            "pragma fitsh 1.0.0\ncontract L {\n    function ping() { }\n}\n",
        );
        let warnings = warn_of(&entry_with("L.ping(0x01)"), &[lib2]);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("'ping' is declared '()' but called with 1")),
            "{warnings:?}"
        );
    }

    #[test]
    fn own_contract_arity_is_checked_too() {
        let entry = "pragma fitsh 1.0.0\ncontract C {\n    function helper(a: u64, b: u64) -> u64 { return a }\n    function external run(x: bytes) -> bytes { return self.helper(1) as bytes }\n}\n";
        let err = err_of(entry, &[]);
        assert!(
            err.contains("declares 2 parameter(s) but is called with 1"),
            "{err}"
        );
    }

    // ---------------- same-name parents ----------------

    #[test]
    fn same_name_in_two_parents_warns_once() {
        let p1 = header("P", PARENT);
        let p2 = header(
            "Q",
            "pragma fitsh 1.0.0\ncontract Q {\n    function balance(z: u32) -> u32 { return z }\n}\n",
        );
        let entry = format!(
            "pragma fitsh 1.0.0\ncontract C {{\n    inherit [P, Q]\n    function external run(x: bytes) -> bytes {{\n        return super.balance(1) as bytes\n    }}\n}}\n"
        );
        let (_, warnings) = compile_with(&entry, &[p1, p2]).expect("compiles with a warning");
        assert!(
            warnings.iter().any(|w| w
                .contains("'balance' is declared in more than one direct parent")
                && w.contains("P and Q")),
            "{warnings:?}"
        );
    }

    /// A parent of a parent is nobody's business: the header must not declare
    /// inherit (covered above), and the check set never extends beyond the
    /// direct references.
    #[test]
    fn only_direct_parents_are_consulted() {
        let err = err_of(&entry_with("super.echo8(0x01)"), &headers());
        // P does not declare echo8 (it belongs to the direct library L only)
        assert!(err.contains("not found in parent contracts"), "{err}");
    }
}

/// T5: `fitshc fn` inspection mode — only the target function's body is
/// compiled, everything else registers its signature; a contract with
/// errors elsewhere still compiles for the target.
#[cfg(test)]
mod t5_only_fn_tests {
    use super::*;

    const SRC: &str = "pragma fitsh 1.0.0\n\
contract Probe {\n\
    function good(a: u64) -> u64 { return a + 1 }\n\
    function broken(b: u64) -> u64 { return missing_name }\n\
    abstract PermitHACD(to: address, count: u32, names: bytes) { require 1001, true }\n\
    function external entry(x: bytes) -> bytes { return self.good(1) as bytes }\n\
}\n";

    fn sto_of(output: &FitshCompileOutput) -> crate::contract::ContractSto {
        output.0.clone().into_sto()
    }

    fn code_of(output: &FitshCompileOutput, name: &str) -> Option<Vec<u8>> {
        let sign = crate::rt::calc_func_sign(name);
        sto_of(output)
            .userfuncs
            .iter()
            .find(|f| f.sign.0 == sign)
            .map(|f| f.code_stuff.data.to_vec())
    }

    /// The full compile fails (broken function), the only_fn compile of
    /// `good` succeeds and yields its code — and only the target's code
    /// lands in the contract.
    #[test]
    fn only_fn_compiles_the_target_despite_errors_elsewhere() {
        assert!(compile(SRC).is_err(), "full compile must fail");
        let (out, _warnings, lines) =
            compile_only_fn_at("c.fitsh", SRC, "good", &[], &[], &[]).unwrap();
        let code = code_of(&out, "good").expect("good compiled");
        assert!(!code.is_empty());
        assert_eq!(code_of(&out, "broken"), None, "non-targets are skipped");
        assert_eq!(code_of(&out, "entry"), None);
        assert_eq!(
            sto_of(&out).abstcalls.as_list().len(),
            0,
            "abstracts skipped"
        );
        // line range covers `function good(...) -> u64 { ... }` = lines 3..3
        assert_eq!(lines, Some((3, 3)));
    }

    /// The target's own body error surfaces with its position; the target
    /// function's own compile is still the error authority.
    #[test]
    fn only_fn_reports_the_target_own_errors() {
        let err = match compile_only_fn_at("c.fitsh", SRC, "broken", &[], &[], &[]) {
            Ok(_) => panic!("target's own error must surface"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("missing_name"), "{err}");
        assert!(err.contains("c.fitsh:4:"), "{err}");
    }

    /// Line range spans a multi-line body (entry, lines 6..6 in SRC — single
    /// line each; build a multi-line one).
    #[test]
    fn only_fn_line_range_spans_the_body() {
        let src = "pragma fitsh 1.0.0\ncontract P {\n    function f(x: u64) -> u64 {\n        var t = x + 1\n        return t\n    }\n    function g() { return 1 }\n}\n";
        let (out, _, lines) = compile_only_fn_at("p.fitsh", src, "f", &[], &[], &[]).unwrap();
        assert!(code_of(&out, "f").is_some());
        assert_eq!(lines, Some((3, 6)));
    }

    /// A split (bodyless) target works through external_bodies exactly like
    /// the full compile; other bodyless declarations may stay unsupplied.
    #[test]
    fn only_fn_target_takes_its_external_body() {
        let entry = "pragma fitsh 1.0.0\ncontract S {\n    function ping(a: u64) -> u64\n    function other(b: u64) -> u64\n}\n";
        let ping_body = "function ping(a: u64) -> u64 {\n    return a + 1\n}\n".to_string();
        let bodies = vec![ExternalBody {
            name: "ping".to_string(),
            file: "ping.fi".to_string(),
            text: ping_body,
        }];
        let (out, _, lines) =
            compile_only_fn_at("s.fitsh", entry, "ping", &[], &bodies, &[]).unwrap();
        assert!(code_of(&out, "ping").is_some());
        assert_eq!(code_of(&out, "other"), None, "other stays uncompiled");
        assert_eq!(lines, Some((3, 3)));
    }

    /// Unknown target: nothing compiles, but the parse itself succeeds (the
    /// CLI reports "not found" against the declaration inventory).
    #[test]
    fn only_fn_unknown_target_compiles_nothing() {
        let (out, _, lines) = compile_only_fn_at("c.fitsh", SRC, "nosuch", &[], &[], &[]).unwrap();
        assert_eq!(sto_of(&out).userfuncs.as_list().len(), 0);
        assert_eq!(lines, None);
    }

    /// Body statistics from the decoded runtime stream: instructions counted,
    /// slot high-water mark derived (GET0..GET3, GET/PUT/ALLOC, XOP/XLG).
    #[test]
    fn runtime_bytecode_stats_counts_instructions_and_slots() {
        // hand-built: PUSH_U8 3, ALLOC 0, LOCAL_GET 0, LOCAL_GET 1, XOP ADD,0, RET
        use crate::rt::Bytecode::*;
        let mut codes = vec![PU8 as u8, 3, ALLOC as u8, 0, GET0 as u8, GET1 as u8];
        codes.push(XOP as u8);
        codes.push(crate::rt::encode_local_operand_mark(crate::rt::LxOp::Add, 0).unwrap());
        codes.push(RET as u8);
        let stats = crate::fitshc::runtime_bytecode_stats(&codes).unwrap();
        assert_eq!(stats.instructions, 6);
        assert_eq!(stats.slots, 2, "GET1 touches slot 1 -> slots = 2");
        // no slots at all
        let bare = vec![P0 as u8, RET as u8];
        let stats = crate::fitshc::runtime_bytecode_stats(&bare).unwrap();
        assert_eq!(stats.instructions, 2);
        assert_eq!(stats.slots, 0);
    }

    /// The declaration inventory used by `fn --all`: source order, rv64im
    /// marker, parameter shapes and rendered signature lines.
    #[test]
    fn collect_func_decls_lists_every_function_in_order() {
        let src = "pragma fitsh 1.0.0\ncontract D {\n    function external ping(a: u64) -> u64 { return a }\n    function pair(a, b) { }\n    function rv64im hash(data: bytes) -> bytes = 0x0102\n    function none() { }\n}\n";
        let decls = crate::fitshc::collect_func_decls(src).unwrap();
        let names: Vec<(&str, bool)> = decls
            .iter()
            .map(|d| (d.name.as_str(), d.is_rv64im))
            .collect();
        assert_eq!(
            names,
            vec![
                ("ping", false),
                ("pair", false),
                ("hash", true),
                ("none", false),
            ]
        );
        assert_eq!(decls[0].shape, crate::rt::FnParamShape::Typed(1));
        assert_eq!(decls[1].shape, crate::rt::FnParamShape::Untyped(2));
        assert_eq!(decls[3].shape, crate::rt::FnParamShape::Zero);
        assert_eq!(
            crate::fitshc::render_sig_tokens(&decls[0].sig_tokens),
            "function external ping(a: u64) -> u64"
        );
        assert_eq!(decls[0].line, 3);
    }
}

/// T6M (HVM): multi-contract files × T3 header checks. Each `contract`
/// block of one file checks against its own functions and its own direct
/// inherit / library references only — a sibling block's functions, parents
/// or libraries never leak into another block's check surface, while a
/// header referenced by either block (name mismatch included) is checked.
#[cfg(test)]
mod t6m_multi_contract_header_tests {
    use super::*;
    use crate::fitshc::ExternalHeader;

    fn header(name: &str, text: &str) -> ExternalHeader {
        ExternalHeader {
            name: name.to_string(),
            file: format!("{name}.fitsh"),
            text: text.to_string(),
        }
    }

    fn compile_with(
        entry: &str,
        headers: &[ExternalHeader],
    ) -> Ret<(FitshCompileOutput, Vec<String>)> {
        compile_with_rv64im_flavor_at_opts(
            Some("multi.fitsh"),
            entry,
            &[],
            &[],
            headers,
            false,
            &super::t3_header_call_tests::t3_addrs(),
            false,
            crate::lang::syntax::GuardLevel::L2,
            false,
            &[],
        )
        .map(|fc| (fc.release, fc.warnings))
    }

    fn err_of(entry: &str, headers: &[ExternalHeader]) -> String {
        match compile_with(entry, headers) {
            Ok(_) => panic!("expected error:\n{entry}"),
            Err(e) => e.to_string(),
        }
    }

    /// The header of A's parent `B`: declares `bhelp` but not `b_only`
    /// (`b_only` exists only in the in-file block B).
    const B_HEADER: &str =
        "pragma fitsh 1.0.0\ncontract B {\n    function bhelp(a: u64) -> u64 { return a }\n}\n";
    /// The header of B's own parent `Q` (only block B references it).
    const Q_HEADER: &str =
        "pragma fitsh 1.0.0\ncontract Q {\n    function qf() -> u64 { return 1 }\n}\n";
    /// A library header shared by both blocks.
    const L_HEADER: &str = "pragma fitsh 1.0.0\ncontract L {\n    function echo8(x: bytes) -> bytes { return x }\n    function combine(a: u64, b: u64) -> bytes { return 0x }\n}\n";

    /// One file, two contract blocks: A (inherits B, library L) first, then
    /// B (inherits Q, library L) with its own functions.
    fn two_blocks(a_body: &str, b_fns: &str) -> String {
        format!(
            "pragma fitsh 1.0.0\ncontract A {{\n    inherit [B]\n    library [L]\n    function external run(x: bytes) -> bytes {{\n        {a_body}\n        return x\n    }}\n}}\ncontract B {{\n    inherit [Q]\n    library [L]\n{b_fns}\n}}\n"
        )
    }

    const B_FNS: &str =
        "    function bhelp(a: u64) -> u64 { return a }\n    function b_only() { }\n";

    // ---------------- positive: own scope resolves ----------------

    /// `super.bhelp` resolves through A's own direct parent B (header
    /// supplied) even though B is also an in-file block.
    #[test]
    fn super_resolves_through_own_parent_in_multi_contract_file() {
        let entry = two_blocks("super.bhelp(1)", B_FNS);
        compile_with(&entry, &[header("B", B_HEADER), header("L", L_HEADER)])
            .unwrap_or_else(|e| panic!("{e}"));
    }

    /// `this.x` / `upper.x` see this contract plus the direct parents.
    #[test]
    fn this_and_upper_resolve_through_own_parent() {
        for body in ["this.bhelp(1)", "upper.bhelp(1)"] {
            let entry = two_blocks(body, B_FNS);
            compile_with(&entry, &[header("B", B_HEADER), header("L", L_HEADER)])
                .unwrap_or_else(|e| panic!("{body}: {e}"));
        }
    }

    // ---------------- negative: no sibling leakage ----------------

    /// B's in-file functions are not in A's own-function table: `self.b_only`
    /// inside A must fail the named-target check (it used to pass when the
    /// call table was built from the whole file).
    #[test]
    fn sibling_block_functions_do_not_leak_into_self_checks() {
        let entry = two_blocks("self.b_only()", B_FNS);
        let err = err_of(&entry, &[header("B", B_HEADER), header("L", L_HEADER)]);
        assert!(
            err.contains("function 'b_only' not found in this contract"),
            "{err}"
        );
        assert!(err.contains("self.b_only"), "{err}");
    }

    /// A's `super` set is A's direct parents only: `super.qf` (qf belongs to
    /// Q, the parent of block B) must not resolve through the sibling's
    /// parent. Same for `this`/`upper`.
    #[test]
    fn sibling_block_parent_does_not_leak_into_super_checks() {
        for body in ["super.qf()", "this.qf()", "upper.qf()"] {
            let entry = two_blocks(body, B_FNS);
            let err = err_of(
                &entry,
                &[
                    header("B", B_HEADER),
                    header("Q", Q_HEADER),
                    header("L", L_HEADER),
                ],
            );
            assert!(err.contains("function 'qf' not found"), "{body}: {err}");
        }
    }

    /// Symmetric: block B checks against its own parents only. `super.bhelp`
    /// inside B errors because B's parent is Q (bhelp is B's own function,
    /// declared by A's parent header B — the leak would silence this).
    #[test]
    fn second_block_checks_against_its_own_parents_only() {
        let entry = two_blocks(
            "log('a', 1)",
            "    function bhelp(a: u64) -> u64 { return a }\n    function bsuper() -> u64 { return super.bhelp(2) }\n",
        );
        let err = err_of(
            &entry,
            &[
                header("B", B_HEADER),
                header("Q", Q_HEADER),
                header("L", L_HEADER),
            ],
        );
        assert!(
            err.contains("function 'bhelp' not found in parent contracts (Q)"),
            "{err}"
        );
    }

    // ---------------- header reject rules across blocks ----------------

    /// A header name mismatch is rejected no matter which block references
    /// the header — here the mismatched header belongs to block B's parent
    /// Q, and the compile still fails before any block is accepted.
    #[test]
    fn header_name_mismatch_checked_for_second_block_reference() {
        let bad_q = header(
            "Q",
            "pragma fitsh 1.0.0\ncontract NotQ {\n    function qf() -> u64 { return 1 }\n}\n",
        );
        let entry = two_blocks("log('a', 1)", B_FNS);
        let err = err_of(
            &entry,
            &[header("B", B_HEADER), bad_q, header("L", L_HEADER)],
        );
        assert!(err.contains("declares contract 'NotQ'"), "{err}");
        assert!(err.contains("references it as 'Q'"), "{err}");

        // The library referenced by both blocks is checked just the same.
        let bad_l = header(
            "L",
            "pragma fitsh 1.0.0\ncontract NotL {\n    function echo8(x: bytes) -> bytes { return x }\n}\n",
        );
        let err = err_of(
            &entry,
            &[header("B", B_HEADER), header("Q", Q_HEADER), bad_l],
        );
        assert!(err.contains("declares contract 'NotL'"), "{err}");
        assert!(err.contains("references it as 'L'"), "{err}");
    }

    // ---------------- library header shared by two blocks ----------------

    /// One library header serves both blocks: each block's own `L.echo8`
    /// calls resolve through its own table.
    #[test]
    fn library_header_serves_both_blocks() {
        let entry = two_blocks(
            "log('e', L.echo8(0x01))",
            "    function bcall(x: bytes) -> bytes { return L.echo8(x) }\n",
        );
        compile_with(&entry, &[header("B", B_HEADER), header("L", L_HEADER)])
            .unwrap_or_else(|e| panic!("{e}"));
    }

    /// And the shared header's reject rules fire in both blocks: unknown
    /// function and wrong arity are reported for the block that calls it.
    #[test]
    fn library_checks_fire_in_both_blocks() {
        let unknown = "function 'nosuch' not found in library 'L'";
        let a_bad = two_blocks("L.nosuch(0x01)", B_FNS);
        let err = err_of(&a_bad, &[header("B", B_HEADER), header("L", L_HEADER)]);
        assert!(err.contains(unknown), "{err}");
        assert!(err.contains("multi.fitsh"), "{err}");

        let b_bad = two_blocks(
            "log('a', 1)",
            "    function bcall(x: bytes) -> bytes { L.nosuch(x) return x }\n",
        );
        let err = err_of(&b_bad, &[header("B", B_HEADER), header("L", L_HEADER)]);
        assert!(err.contains(unknown), "{err}");

        let arity = "declares 2 parameter(s) but is called with 1";
        let a_arity = two_blocks("log('c', L.combine(1))", B_FNS);
        let err = err_of(&a_arity, &[header("B", B_HEADER), header("L", L_HEADER)]);
        assert!(err.contains(arity), "{err}");

        let b_arity = two_blocks(
            "log('a', 1)",
            "    function bcall(x: bytes) -> bytes { log('c', L.combine(1)) return x }\n",
        );
        let err = err_of(&b_arity, &[header("B", B_HEADER), header("L", L_HEADER)]);
        assert!(err.contains(arity), "{err}");
    }
}

#[cfg(test)]
mod wp2_defensive_tests {
    //! WP2 F2.11 defensive-package checks.

    /// F2.11-3: warnings raised by regions both flavor passes carry appear
    /// once — the pass-1 and pass-2 warning lists are merged with an
    /// order-preserving dedup (pre-fix the pragma patch warning printed
    /// twice for any marked file).
    #[test]
    fn dual_pass_warnings_are_deduplicated() {
        // The patch-version warning fires on every pass (the pragma is in
        // both artifacts); the debug/release markers force pass 2 to run.
        let src = "pragma fitsh 1.0.7\ncontract C {\n    function f(x: u64) -> u64 {\n        debug log('d', x)\n        release x = x + 1\n        return x\n    }\n}\n";
        let (_, warnings) = crate::fitshc::compile_with_warnings(src).unwrap();
        let patch_warnings = warnings
            .iter()
            .filter(|w| w.contains("patch version"))
            .count();
        assert_eq!(
            patch_warnings, 1,
            "the dual-pass warning must be deduplicated: {warnings:?}"
        );
        assert!(!warnings.is_empty(), "the warning itself must survive");
    }
}
