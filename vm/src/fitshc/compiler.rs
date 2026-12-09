//! The compile pipeline: `.fitsh` source (or a loader-pretokenized stream)
//! → contract + source maps, in up to two flavor passes.
//!
//! Phase map, top to bottom of this module:
//! 1. **Entry wrappers** — every `pub fn compile*` here maps its narrower
//!    parameter list onto ONE funnel, [`compile_flavor_inner`]. The funnel's
//!    doc records the parameter law and the legacy-entry defaults.
//! 2. **Flavor session** ([`compile_flavor_inner`]) — tokenize (or take the
//!    loader's [`LoadedCompile`] stream), reset the C9 burn tally session,
//!    then run one pass per [`Flavor`]: pass 1 is always the debug flavor;
//!    the release pass re-parses the token-stripped stream only when the
//!    source carries flavor markers (otherwise pass 1 IS the release
//!    artifact). Warnings merge with an order-preserving dedup.
//! 3. **One parse** ([`compile_stream`]) — a full
//!    [`parse_top_level`] over an already-stripped token stream: contract
//!    tree, source maps, top-level test extraction, and the pass's
//!    [`super::state::BurnSources`] tally close-out.
//! 4. **C9 burn relocation** — the private [`relocate`] submodule (kept at
//!    `fitshc::compiler::*` paths via the `pub use` below): per-body
//!    region/jump classification, the value/address slot faces and the
//!    template self-check.
//!
//! Consumers: the vm's sim/inspect paths, and the fitshc crate
//! (`vm::fitshc::compiler::*` is part of the frozen cross-crate surface —
//! wrapper names and signatures stay put).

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
        // Legacy entry defaults (sim_addrlist = allow_tests_only, no
        // assert_lines, guard level L2, no template) — see the parameter
        // doc on `compile_flavor_inner`.
        allow_tests_only,
        addr_overrides,
        false,
        crate::lang::syntax::GuardLevel::L2,
        false,
        &[],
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
        // Legacy wrapper: sim_addrlist = allow_tests_only (sim always
        // followed the tests mode), and no template compile — see
        // `compile_flavor_inner`.
        allow_tests_only,
        addr_overrides,
        assert_lines,
        guard_level,
        require_as_assert,
        const_overrides,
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
    // fsr/c9d review D3: see the `sim_addrlist` doc on `compile_flavor_inner`.
    sim_addrlist: bool,
    addr_overrides: &[(String, field::Address)],
    assert_lines: bool,
    // CHANGES C4: runtime guard level (plan §2.4 — see the parameter doc on
    // `compile_flavor_inner`).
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
        // Legacy entry defaults — see the parameter doc on
        // `compile_flavor_inner`.
        allow_tests_only,
        addr_overrides,
        assert_lines,
        guard_level,
        require_as_assert,
        &mapped,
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
    // fsr/c9d review D3: placeholder-address face WITHOUT the rest of the T6
    // tests mode — see the `sim_addrlist` doc on `compile_flavor_inner`.
    sim_addrlist: bool,
    addr_overrides: &[(String, field::Address)],
    flavor: Flavor,
    // WP5 (C-2): opt-in `assert`/`abort` line receipts (default false —
    // token stream and output byte-identical).
    assert_lines: bool,
    // CHANGES C4: runtime guard level (plan §2.4 — see the parameter doc on
    // `compile_flavor_inner`).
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

// The raw token type — spelled through the module alias below (the vm
// exports several `Token`-ish names; the alias keeps the long pipeline
// signatures readable).
type Token2 = crate::rt::Token;

// The ONE funnel every `compile*` entry feeds (the wrappers above only map
// their narrower parameter lists onto it). Parameter law, in order:
// - `sim_addrlist` (fsr/c9d review D3): the placeholder-address face WITHOUT
//   the rest of the T6 tests mode — the burn wiring's build-lane template
//   pass arms it so bare `library [<name>]` / `inherit [<name>]` compile
//   against deterministic placeholders while the flavor selection, the
//   kernel scan and the tests-only file law stay exactly the plain build's.
//   LEGACY ENTRIES pass `allow_tests_only` here (sim always followed the
//   tests mode).
// - `assert_lines` (WP5 C-2): opt-in contract `assert`/`abort` line
//   receipts; the legacy tests/warnings entries keep it off (`false`).
// - `guard_level` (CHANGES C4, plan §2.4): the single channel from the
//   fitshc build/test configuration into the compiler; legacy vm entries
//   keep the compiler default `GuardLevel::L2`.
// - `placeholder_missing_consts` (C9 wire-B, plan task 8): the
//   template-compile switch (see
//   `compile_with_rv64im_flavor_loaded_template`); legacy entries pass
//   `false` — a value-less const with no override stays the directed error
//   (the `fitshc build` behavior).
// - `loaded`: pretokenized input from the fitshc loader (`include` already
//   spliced, `TokenSpan::file` indexes `files`); `None` tokenizes `code`
//   here and implies the header-check master switch ON.
// P1 exception (clippy::too_many_arguments): internal fitshc→vm compile-pipeline channel (tokens/spans/cap/audit bits); a local refactor would ripple across the whole compile chain
#[allow(clippy::too_many_arguments)]
fn compile_flavor_inner(
    file: Option<&str>,
    code: &str,
    external_rv64im: &[(&str, Vec<u8>)],
    external_bodies: &[ExternalBody],
    external_headers: &[ExternalHeader],
    allow_tests_only: bool,
    sim_addrlist: bool,
    addr_overrides: &[(String, field::Address)],
    assert_lines: bool,
    guard_level: crate::lang::syntax::GuardLevel,
    require_as_assert: bool,
    const_overrides: &[(String, ConstOverride)],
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

// ---------------------------------------------------------------------------
// C9 task 2 (wire-A): burn relocation table construction — the C9 phase of
// the compile pipeline, split into the private `relocate` submodule. The
// `pub use` keeps the historical `fitshc::compiler::*` paths for the burn
// wiring (`vm/src/fitshc/burn.rs`, the fitshc crate) and the wire tests.
// ---------------------------------------------------------------------------

mod relocate;

pub use relocate::{
    BurnRelocation, FuncBurnReport, SlotBurnReport, build_burn_relocation,
    build_lockscript_burn_plan,
};

#[cfg(test)]
mod compiler_tests;
#[cfg(test)]
mod t2_external_body_tests;
#[cfg(test)]
mod t3_header_call_tests;
#[cfg(test)]
mod t5_only_fn_tests;
#[cfg(test)]
mod t6m_multi_contract_header_tests;
#[cfg(test)]
mod wp2_defensive_tests;
