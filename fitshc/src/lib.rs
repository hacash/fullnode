//! fitshc build orchestration: `.fitsh` source + rust kernels (`<name>.rs`
//! files or native fitsh kernel bodies) → compiled contract with verified,
//! injected calc containers.
//!
//! Layering (see `vm/doc/fitshc-calc.loc.md`): `vm::fitshc` stays a pure
//! library (tokenizer/parser, `collect_calc_requests`,
//! `compile_with_rv64im`); this crate owns everything that touches the file
//! system or spawns processes (kernel discovery, `// fitshc:` metadata,
//! wrapper-crate generation, cargo/rustc, packing, verification). The
//! shared kernel cache is retained but not wired: every kernel build runs
//! in a private temp directory that is deleted before returning, and no
//! kernel manifests are written next to the contract. Nodes and consensus
//! never build kernels — only this CLI does.

pub mod burn_gates;
pub mod burn_wire;
pub mod callplan;
pub mod deploy;
pub mod driver;
pub mod fitshcfg;
pub mod include;
pub mod inspect;
pub mod junit;
pub mod lockfile;
pub mod lockscript;
pub mod meta;
pub mod plan;
pub mod publish;
pub mod recipe;
pub mod repro;
pub mod resolve;
pub mod runner;
pub mod rustbuild;
pub mod simexec;
pub mod testrt;
pub mod testrt_front;
pub mod teststate;
pub mod tools;
pub mod txbuild;
pub mod witness;

/// Inline fixture material for unit tests (see module docs); compiled only in test builds.
#[cfg(test)]
pub mod testdata;

#[cfg(test)]
mod include_props_tests;

#[cfg(test)]
mod burn_wire_tests;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::json;
use vm::calc::SpaceCap;
use vm::calc::container::CalcContainer;
use vm::fitshc::compiler::FitshCompileOutput;

use vm::fitshc::CalcRequest;

use crate::resolve::{ElfDefaults, Resolution, resolve_requests};
use crate::rustbuild::KernelBuildRequest;

/// Options for a contract build.
#[derive(Debug, Clone)]
pub struct BuildConfig {
    /// `--calc name=path` overrides.
    pub overrides: BTreeMap<String, PathBuf>,
    /// `--body name=path` overrides (T2: body files of bodyless
    /// `function`/`abstract` declarations; default: sibling `<name>.fi`).
    pub body_overrides: BTreeMap<String, PathBuf>,
    /// `--use-cache`: prefer prebuilt `.hcf1`/`.elf` artifacts over the
    /// sources (which stay the fallback when no artifact exists).
    pub use_cache: bool,
    /// Rebuild core/compiler_builtins for the C profiles too.
    pub strict: bool,
    /// Packing defaults for bare `.elf` inputs (profile, IO sizes, mem).
    pub elf_defaults: ElfDefaults,
    /// Cache root override for the shared kernel cache (`$FITSHC_CACHE` by
    /// default on that path). Retained but currently not wired: the engine
    /// ignores this field and every build uses a private temp directory.
    pub cache_root: Option<PathBuf>,
    /// Never read or write the shared cache (release pipelines). Retained
    /// but currently not wired: there is no shared cache to bypass.
    pub no_cache: bool,
    /// Write `<name>.hcf1` / `<name>.calc.manifest.json` next to the fitsh
    /// (or into `artifact_dir`). Defaults on for normal builds.
    pub emit_artifacts: bool,
    /// Optional directory for the side artifacts (defaults: the fitsh dir).
    pub artifact_dir: Option<PathBuf>,
    /// `[toolchain] rustc` from fitsh.toml: exact `major.minor.patch`. When
    /// set, kernel builds run under `RUSTUP_TOOLCHAIN=<version>` and the
    /// probed rustc must report exactly that version.
    pub rustc_pin: Option<String>,
    /// T3: cross-contract call checks against sibling `<Name>.fitsh` header
    /// files of the entry's inherit / library references. Golden T7 C2:
    /// default OFF — a wrong-name call builds and fails at RUNTIME with the
    /// deterministic CallNotExternal error; opt-in via `--header-check`.
    pub header_check: bool,
    /// Rewrite `assert`/`abort` to `require <source line>`. Default follows
    /// flavor (on in debug, off in release) unless the CLI overrides it.
    pub assert_lines: bool,
    /// CHANGES C4: runtime guard level (plan §2.4 — levels are policy).
    /// `--guard-level <0-3|L0-L3>`; compiler default L2 (boundary
    /// hardening). Recorded in build.json `flags.guard_level` and the test
    /// lock header ("a flag that changes `.code` bytes must be recorded").
    pub guard_level: vm::lang::syntax::GuardLevel,
    /// Size switch: compile `require <code>, cond` as `assert cond`.
    /// CLI `--require-as-assert` > fitsh.toml `[build] require_as_assert` > false.
    pub require_as_assert: bool,
    /// Emit / return the debug flavor artifact (`function debug` halves).
    pub debug_flavor: bool,
    /// inherit/library name → CONTRACT address (`[addr]`, `--addr`).
    pub addr_overrides: Vec<(String, field::Address)>,
    /// Const name → fixed-length scalar overrides (`[const]`, lockscript instantiation).
    pub const_overrides: Vec<(String, vm::fitshc::ConstOverride)>,
    /// C9 wire-B (plan task 8): TEMPLATE-compile switch. A value-less typed
    /// const bakes its burn placeholder face instead of failing on the
    /// missing override. Only the burn wiring's template passes arm this
    /// (with `const_overrides` empty); every user-facing entry keeps it off,
    /// so `fitshc build`'s "unbound value-less const is an error" behavior
    /// is unchanged. The test-track compile cache keys this flag — a
    /// template entry never serves a binding-carrying compile (the
    /// CompileKey template/instance split).
    pub placeholder_missing_consts: bool,
    /// fsr/c9d review D3: the build lane's TEMPLATE pass arms this together
    /// with `placeholder_missing_consts` — bare `library [<name>]` /
    /// `inherit [<name>]` compile against their deterministic placeholder
    /// addresses (the burn rewrites the slots from the binding chain), while
    /// the flavor selection, the kernel scan and the tests-only file law
    /// stay exactly the plain build's. Every other entry keeps it off: the
    /// strict build still fails an unresolvable name at compile time.
    pub sim_addrlist: bool,
    /// `[src] Name = path` — header / deploy lookup when the name is not the stem.
    pub src_map: BTreeMap<String, PathBuf>,
    /// `[header] paths` plus `--header-path`. Searched after `[src]`.
    pub header_paths: Vec<PathBuf>,
}

impl Default for BuildConfig {
    fn default() -> Self {
        BuildConfig {
            overrides: BTreeMap::new(),
            body_overrides: BTreeMap::new(),
            use_cache: false,
            strict: false,
            elf_defaults: ElfDefaults::default(),
            cache_root: None,
            no_cache: false,
            emit_artifacts: true,
            artifact_dir: None,
            rustc_pin: None,
            header_check: false,
            assert_lines: false,
            guard_level: vm::lang::syntax::GuardLevel::L2,
            require_as_assert: false,
            debug_flavor: false,
            addr_overrides: Vec::new(),
            const_overrides: Vec::new(),
            placeholder_missing_consts: false,
            sim_addrlist: false,
            src_map: BTreeMap::new(),
            header_paths: Vec::new(),
        }
    }
}

/// What was built/fetched for one kernel.
#[derive(Debug, Clone)]
pub struct KernelArtifact {
    pub name: String,
    pub origin: &'static str,
    /// Path of the source of truth (`.rs`, `.hcf1` or `.elf`), when on disk.
    pub source: Option<PathBuf>,
    pub profile_byte: u8,
    pub input_max: u16,
    pub output_max: u16,
    pub mem_kib: u32,
    pub image_len: usize,
    pub code_len: usize,
    pub rodata_len: usize,
    pub init_len: usize,
    pub image_id: String,
    pub cache_hit: bool,
    /// T9: the `--version` lines this kernel was built under
    /// (rust-source kernels only; `None` for prebuilt / fitsh bodies).
    pub rustc_version: Option<String>,
    pub cargo_version: Option<String>,
    /// T9: the recipe label recorded in `<unit>.build.json` (profile name,
    /// e.g. "rv64im"); rust-source kernels only.
    pub recipe: Option<String>,
    /// Container bytes as injected into the contract.
    pub container_bytes: Vec<u8>,
    /// Cache/build directory (rust-source kernels only).
    pub build_dir: Option<PathBuf>,
    /// Where the packed `.hcf1` was written (when artifacts are emitted).
    pub hcf1_path: Option<PathBuf>,
}

/// T2: resolve the contract's bodyless `function`/`abstract` declarations to
/// body-file texts. Lookup order: a `--body name=path` override, then the
/// sibling `<name>.fi` of the `.fitsh` file. A missing body file is an error
/// listing the searched paths and the declaration the file must carry. This
/// is the only place body files are read — the vm receives plain texts.
///
/// Returns the texts (fed to `compile_with_rv64im_at` as `external_bodies`)
/// and, per declaration, `(name, is_abstract, source_file)` for contractmap
/// bookkeeping.
pub fn resolve_body_files(
    source: &str,
    fitsh_path: &Path,
    overrides: &BTreeMap<String, PathBuf>,
) -> BodyFilesResolved {
    resolve_body_files_tokens(source, &[], &[], fitsh_path, overrides)
}

pub fn resolve_body_files_tokens(
    source: &str,
    tokens: &[vm::Token],
    spans: &[vm::lang::TokenSpan],
    fitsh_path: &Path,
    overrides: &BTreeMap<String, PathBuf>,
) -> BodyFilesResolved {
    let decls = if tokens.is_empty() {
        vm::fitshc::collect_bodyless_functions(source).map_err(|e| e.to_string())?
    } else {
        vm::fitshc::collect_bodyless_functions_tokens(tokens, spans).map_err(|e| e.to_string())?
    };
    let dir = fitsh_path.parent().unwrap_or(Path::new("."));
    let mut bodies = Vec::new();
    let mut sources = Vec::new();
    for decl in decls {
        let kind = if decl.is_abstract {
            "abstract"
        } else {
            "function"
        };
        let path = if let Some(p) = overrides.get(&decl.name) {
            if !p.is_file() {
                return Err(format!("--body override {} does not exist", p.display()));
            }
            p.clone()
        } else {
            let cand = dir.join(format!("{}.fi", decl.name));
            if !cand.is_file() {
                let decl_text = vm::fitshc::render_sig_tokens(&decl.sig_tokens);
                return Err(format!(
                    "no body file found for {kind} '{}'\n  searched:\n    {}\n  \
                     write a file holding exactly one definition:\n    {decl_text} {{ ... }}\n  \
                     or pass --body {}=<path>",
                    decl.name,
                    cand.display(),
                    decl.name
                ));
            }
            cand
        };
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        bodies.push(vm::fitshc::ExternalBody {
            name: decl.name.clone(),
            file: path.display().to_string(),
            text,
        });
        sources.push((
            decl.name.clone(),
            decl.is_abstract,
            path.display().to_string(),
        ));
    }
    Ok((bodies, sources))
}

/// T3: load the sibling `<Name>.fitsh` header files of the entry's inherit /
/// library references. A reference without such a file is simply skipped
/// (that parent/library contributes no signatures and its call sites are not
/// name-checked — compiling proceeds as before); a file that exists is read
/// as plain text and handed to the vm, which scans signatures only. This is
/// the only place header files are read.
pub fn resolve_header_files(
    source: &str,
    fitsh_path: &Path,
    src_map: &BTreeMap<String, PathBuf>,
    header_paths: &[PathBuf],
) -> Result<Vec<vm::fitshc::ExternalHeader>, String> {
    let (inherits, libs) = vm::fitshc::collect_contract_refs(source).map_err(|e| e.to_string())?;
    let dir = fitsh_path.parent().unwrap_or(Path::new("."));
    let mut headers = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for name in inherits.iter().chain(libs.iter()) {
        if !seen.insert(name.clone()) {
            continue;
        }
        let cand = header_candidate(name, dir, src_map, header_paths)?;
        let Some(cand) = cand else {
            continue;
        };
        let text =
            std::fs::read_to_string(&cand).map_err(|e| format!("read {}: {e}", cand.display()))?;
        headers.push(vm::fitshc::ExternalHeader {
            name: name.clone(),
            file: cand.display().to_string(),
            text,
        });
    }
    Ok(headers)
}

/// `[src]` is exact. A missing explicit path fails. Otherwise the first
/// `<header path>/<Name>.fitsh` wins, then the entry directory.
fn header_candidate(
    name: &str,
    entry_dir: &Path,
    src_map: &BTreeMap<String, PathBuf>,
    header_paths: &[PathBuf],
) -> Result<Option<PathBuf>, String> {
    if let Some(explicit) = src_map.get(name) {
        if !explicit.is_file() {
            return Err(format!(
                "[src] {name} = {} is not a file",
                explicit.display()
            ));
        }
        return Ok(Some(explicit.clone()));
    }
    for dir in header_paths {
        let cand = dir.join(format!("{name}.fitsh"));
        if cand.is_file() {
            return Ok(Some(cand));
        }
    }
    let sibling = entry_dir.join(format!("{name}.fitsh"));
    if sibling.is_file() {
        return Ok(Some(sibling));
    }
    Ok(None)
}

/// Compile a `.fitsh` source, resolving every `function rv64im <name>(...)`
/// declaration without an inline payload to container bytes first, and every
/// bodyless `function`/`abstract` declaration to its `.fi` body text (T2).
/// The final compile re-runs the full parser, so signature and duplicate
/// checks stay exactly where they are today.
///
/// The fourth return element maps each source-map entry (`foo` /
/// `abstract::foo`) to the file its body came from (inline bodies point at
/// the entry `.fitsh`), for the contractmap.
/// Full compile result of `compile_fitsh_with_calcs` (output + artifacts +
/// warnings + per-entry source maps + top-level tests), aliased for
/// readability; the type is unchanged.
pub type FitshCompileAllResult = Result<
    (
        FitshCompileOutput,
        Vec<KernelArtifact>,
        Vec<String>,
        Vec<(String, String)>,
        vm::fitshc::TopLevelTests,
    ),
    String,
>;

/// Flavor-carrying compile result (`compile_fitsh_calcs_inner` path).
pub type FitshFlavorCompileResult = Result<
    (
        FitshCompileOutput,
        Option<vm::fitshc::FlavorCompile>,
        Vec<KernelArtifact>,
        Vec<String>,
        Vec<(String, String)>,
    ),
    String,
>;

/// External-body scan result shared by the two `resolve_body_files*` entry
/// points.
pub type BodyFilesResolved =
    Result<(Vec<vm::fitshc::ExternalBody>, Vec<(String, bool, String)>), String>;

pub fn compile_fitsh_with_calcs(
    source: &str,
    fitsh_path: &Path,
    cfg: &BuildConfig,
) -> FitshCompileAllResult {
    compile_fitsh_calcs_inner(source, fitsh_path, cfg, None).map(
        |(out, fc, artifacts, warnings, func_sources)| {
            let tests = match fc {
                Some(f) if cfg.debug_flavor => f.tests_debug,
                Some(f) => f.tests_release,
                None => Default::default(),
            };
            (out, artifacts, warnings, func_sources, tests)
        },
    )
}

/// C9 wire-A (plan task 2): [`compile_fitsh_with_calcs`] plus the flavor
/// compile itself — the burn relocation sources ride
/// `fc.burn_sources_debug` / `fc.burn_sources_release`, so the caller can
/// build the relocation table for the exact artifact it ships
/// (`vm::fitshc::compiler::build_burn_relocation` on the same pass's
/// `ContractSto`). The five leading tuple elements are identical to
/// [`compile_fitsh_with_calcs`].
pub fn compile_fitsh_with_calcs_flavor(
    source: &str,
    fitsh_path: &Path,
    cfg: &BuildConfig,
) -> Result<
    (
        (
            FitshCompileOutput,
            Vec<KernelArtifact>,
            Vec<String>,
            Vec<(String, String)>,
            vm::fitshc::TopLevelTests,
        ),
        Option<vm::fitshc::FlavorCompile>,
    ),
    String,
> {
    compile_fitsh_calcs_inner(source, fitsh_path, cfg, None).map(
        |(out, fc, artifacts, warnings, func_sources)| {
            let tests = match &fc {
                Some(f) if cfg.debug_flavor => f.tests_debug.clone(),
                Some(f) => f.tests_release.clone(),
                None => Default::default(),
            };
            ((out, artifacts, warnings, func_sources, tests), fc)
        },
    )
}

/// T6 tests-mode compile: same kernel resolution, but the final pass runs
/// through the T7 flavor entry — tests-only files are allowed, `library [<name>]`
/// / `inherit [<name>]` without addresses compile against `addr_overrides`
/// (unique placeholders for the rest), and both artifacts (debug + release)
/// plus the top-level test material come back for the runner.
pub struct TestsCompile {
    /// The official artifact (debug code stripped).
    pub release: FitshCompileOutput,
    /// Pass-1 artifact: every debug statement / block / debug-half function
    /// present (`fitshc test --debug` runs this one).
    pub debug: FitshCompileOutput,
    /// Top-level test material of the debug pass (sections, includes, consts).
    pub tests_debug: vm::fitshc::TopLevelTests,
    /// Top-level test material of the release pass (same sections; the
    /// `contracts` are the stripped artifacts).
    pub tests_release: vm::fitshc::TopLevelTests,
    /// `(contract, function)` halves that exist only in the debug artifact:
    /// tests calling one are debug-only (skipped + annotated in the default
    /// mode, executed under `--debug`).
    pub debug_only_funcs: Vec<(String, String)>,
    pub artifacts: Vec<KernelArtifact>,
    pub warnings: Vec<String>,
    /// C9 wire-B (plan task 8): relocation sources of BOTH flavor passes —
    /// the burn wiring builds the table for the exact artifact it ships
    /// (the same flavor pick as `debug` / `release`), through
    /// `vm::fitshc::compiler::build_burn_relocation` /
    /// `build_lockscript_burn_plan`.
    pub burn_debug: vm::fitshc::state::BurnSources,
    pub burn_release: vm::fitshc::state::BurnSources,
}

pub fn compile_fitsh_tests_with_calcs(
    source: &str,
    fitsh_path: &Path,
    cfg: &BuildConfig,
    addr_overrides: &[(String, field::Address)],
) -> Result<TestsCompile, String> {
    compile_fitsh_calcs_inner(source, fitsh_path, cfg, Some(addr_overrides)).map(
        |(out, fc, artifacts, warnings, _)| {
            let fc = fc.expect("tests mode always carries the flavor compile");
            TestsCompile {
                debug: fc.debug,
                tests_debug: fc.tests_debug,
                tests_release: fc.tests_release,
                debug_only_funcs: fc.info.debug_only_funcs,
                release: out,
                artifacts,
                warnings,
                burn_debug: fc.burn_sources_debug,
                burn_release: fc.burn_sources_release,
            }
        },
    )
}

/// `addr_overrides == Some(..)` selects the T6 tests entry (tests-only files
/// allowed, sim addrlist, debug sections collected back); `None` keeps the
/// plain strict compile of `fitshc build`.
pub(crate) fn compile_fitsh_calcs_inner(
    source: &str,
    fitsh_path: &Path,
    cfg: &BuildConfig,
    addr_overrides: Option<&[(String, field::Address)]>,
) -> FitshFlavorCompileResult {
    // Packing/verification always runs against the container format's own
    // ceiling (the single source in vm::fitshc::kernel), never against a
    // chain `SpaceCap`.
    let cap = &format_space_cap();
    let loaded = crate::include::load_source(fitsh_path, source)?;
    let include_paths = loaded.includes.clone();
    let source = loaded.text.as_str();
    let flavor = if addr_overrides.is_some() {
        // Tests compile both flavors; the union of the two strips is the
        // kernel / .fi set either artifact may reference.
        None
    } else if cfg.debug_flavor {
        Some(vm::fitshc::debug_flavor::Flavor::Debug)
    } else {
        Some(vm::fitshc::debug_flavor::Flavor::Release)
    };
    let (scan_tokens, scan_spans) = scan_tokens_for(&loaded, flavor)?;
    let (external_bodies, mut body_sources) = resolve_body_files_tokens(
        source,
        &scan_tokens,
        &scan_spans,
        fitsh_path,
        &cfg.body_overrides,
    )?;
    for p in &include_paths {
        body_sources.push((
            format!("include::{}", p.display()),
            false,
            p.display().to_string(),
        ));
    }
    // T3: header files of the inherit / library references (loaded only when
    // the opt-in `--header-check` / `header_check` is set — golden T7 C2
    // default OFF).
    let external_headers = if cfg.header_check {
        resolve_header_files(source, fitsh_path, &cfg.src_map, &cfg.header_paths)?
    } else {
        Vec::new()
    };
    let requests: Vec<CalcRequest> =
        vm::fitshc::collect_calc_requests_tokens(&scan_tokens, &scan_spans)
            .map_err(|e| e.to_string())?;
    let resolutions = resolve_requests(fitsh_path, &requests, &cfg.overrides, cfg.use_cache)?;

    let mut pairs: Vec<(String, Vec<u8>)> = Vec::new();
    let mut artifacts = Vec::new();
    let mut warnings = Vec::new();
    for (name, res) in resolutions {
        let origin = res.origin();
        match res {
            Resolution::Rs {
                path,
                meta,
                has_input,
            } => {
                let req = KernelBuildRequest {
                    name: &name,
                    source_path: &path,
                    meta: &meta,
                    has_input,
                    cap,
                    strict: cfg.strict,
                    cache_root: cfg.cache_root.clone(),
                    no_cache: cfg.no_cache,
                    rustc_pin: cfg.rustc_pin.clone(),
                };
                let built = req.build()?;
                warnings.extend(kernel_warnings(
                    &name,
                    &built.container,
                    built.container_bytes.len(),
                    cap,
                ));
                artifacts.push(KernelArtifact {
                    name: name.clone(),
                    origin,
                    source: Some(path),
                    profile_byte: built.container.profile,
                    input_max: built.container.input_max,
                    output_max: built.container.output_max,
                    mem_kib: built.container.mem_kib,
                    image_len: built.container_bytes.len(),
                    code_len: built.container.exec_filesz(),
                    rodata_len: built.container.ro_filesz(),
                    init_len: built.container.rw_filesz(),
                    image_id: hex::encode(built.container.image_id()),
                    cache_hit: built.cache_hit,
                    rustc_version: Some(built.versions.0.clone()),
                    cargo_version: Some(built.versions.1.clone()),
                    recipe: Some(meta.profile.as_str().to_string()),
                    container_bytes: built.container_bytes.clone(),
                    // Private build dirs are deleted before returning; do
                    // not record a path that no longer exists.
                    build_dir: built.build_dir_retained.then_some(built.build_dir),
                    hcf1_path: None,
                });
                pairs.push((name, built.container_bytes));
            }
            Resolution::Container(path) => {
                let (c, bytes) = crate::resolve::load_container_file(&path, cap)?;
                warnings.extend(kernel_warnings(&name, &c, bytes.len(), cap));
                artifacts.push(KernelArtifact {
                    name: name.clone(),
                    origin,
                    source: Some(path.clone()),
                    profile_byte: c.profile,
                    input_max: c.input_max,
                    output_max: c.output_max,
                    mem_kib: c.mem_kib,
                    image_len: bytes.len(),
                    code_len: c.exec_filesz(),
                    rodata_len: c.ro_filesz(),
                    init_len: c.rw_filesz(),
                    image_id: hex::encode(c.image_id()),
                    cache_hit: false,
                    rustc_version: None,
                    cargo_version: None,
                    recipe: None,
                    container_bytes: bytes.clone(),
                    build_dir: None,
                    hcf1_path: None,
                });
                pairs.push((name, bytes));
            }
            Resolution::Elf(path) => {
                let (c, bytes) = crate::resolve::pack_elf_file(&path, &cfg.elf_defaults, cap)?;
                warnings.extend(kernel_warnings(&name, &c, bytes.len(), cap));
                artifacts.push(KernelArtifact {
                    name: name.clone(),
                    origin,
                    source: Some(path),
                    profile_byte: c.profile,
                    input_max: c.input_max,
                    output_max: c.output_max,
                    mem_kib: c.mem_kib,
                    image_len: bytes.len(),
                    code_len: c.exec_filesz(),
                    rodata_len: c.ro_filesz(),
                    init_len: c.rw_filesz(),
                    image_id: hex::encode(c.image_id()),
                    cache_hit: false,
                    rustc_version: None,
                    cargo_version: None,
                    recipe: None,
                    container_bytes: bytes.clone(),
                    build_dir: None,
                    hcf1_path: None,
                });
                pairs.push((name, bytes));
            }
            Resolution::FitshBody { req } => {
                // Native fitsh kernel body: lower with the fitsh→RV64IM
                // backend. Metadata comes from the body's leading
                // `// fitshc:` comment block (same schema as rust kernels);
                // errors keep the function name for pointing at the source.
                let meta = crate::meta::fitsh_body_meta(fitsh_path, source, &req.name)?;
                // C3-R2: the kernel body's struct table, built from the same
                // flavor-stripped stream the compiler sees, under the real
                // D-S20 scope law (file table + the owning block's table).
                // Mainline passed no struct table into the pre-lowering.
                let kernel_structs = vm::fitshc::parse_top::kernel_struct_env_for_kernel(
                    &scan_tokens,
                    &req.name,
                    cfg.guard_level,
                )
                .map_err(|e| e.to_string())?;
                let bytes = vm::fitshc::compile_rv64im_body_kernel_at(
                    &req.name,
                    req.body.clone().unwrap_or_default(),
                    &req.body_spans,
                    req.arg_name.as_deref(),
                    &[],
                    &[],
                    &[],
                    &meta,
                    cap,
                    Some(&fitsh_path.display().to_string()),
                    &kernel_structs,
                )
                .map_err(|e| e.to_string())?;
                let c = vm::fitshc::kernel::decode_container(&bytes).map_err(|e| e.to_string())?;
                // fitsh bodies are stackless by construction (no calls, no
                // spills — the frame is bank/frame registers): the
                // small-stack heuristic never applies to them
                warnings.extend(
                    kernel_warnings(&name, &c, bytes.len(), cap)
                        .into_iter()
                        .filter(|w| !w.contains("B of stack remain")),
                );
                artifacts.push(KernelArtifact {
                    name: name.clone(),
                    origin,
                    source: Some(fitsh_path.to_path_buf()),
                    profile_byte: c.profile,
                    input_max: c.input_max,
                    output_max: c.output_max,
                    mem_kib: c.mem_kib,
                    image_len: bytes.len(),
                    code_len: c.exec_filesz(),
                    rodata_len: c.ro_filesz(),
                    init_len: c.rw_filesz(),
                    image_id: hex::encode(c.image_id()),
                    cache_hit: false,
                    rustc_version: None,
                    cargo_version: None,
                    recipe: None,
                    container_bytes: bytes.clone(),
                    build_dir: None,
                    hcf1_path: None,
                });
                pairs.push((name, bytes));
            }
        }
    }

    let inject: Vec<(&str, Vec<u8>)> = pairs.iter().map(|(n, b)| (n.as_str(), b.clone())).collect();
    // T4: the compile pass itself can warn (e.g. calling a `()` function with
    // arguments); those warnings surface next to the kernel ones. T2: the
    // CLI-resolved body texts ride along as external_bodies; T3: the header
    // texts as external_headers (signature checks only). T7: both artifacts
    // come from one flavor entry — pass 1 (debug) always compiles the full
    // debug code, the release artifact is stripped at the token layer.
    // Tests mode (T6, addr_overrides present) opens the simulation path
    // (tests-only files, placeholder addresses) and hands back the whole
    // FlavorCompile; the plain build keeps the strict entry and only uses
    // the release artifact.
    let mut bound: BTreeMap<String, field::Address> = cfg.addr_overrides.iter().cloned().collect();
    if let Some(extra) = addr_overrides {
        for (n, a) in extra {
            bound.insert(n.clone(), *a);
        }
    }
    let bound: Vec<(String, field::Address)> = bound.into_iter().collect();
    let tests_mode = addr_overrides.is_some();
    let fc = vm::fitshc::compile_with_rv64im_flavor_loaded_template(
        Some(&fitsh_path.display().to_string()),
        source,
        vm::fitshc::LoadedCompile {
            files: loaded.files.clone(),
            file_lines: loaded.file_lines.clone(),
            tokens: loaded.tokens.clone(),
            spans: loaded.spans.clone(),
            only: flavor,
            // Audit A1 IA-BUILD-04 (kept law, golden T7 C2 flip): when the
            // switch is false the whole feature is off — the cross-contract
            // header checks *and* the own-function / parent / library name &
            // shape checks. The switch itself is now opt-in (`--header-check`)
            // and defaults to false.
            header_checks_enabled: cfg.header_check,
        },
        &inject,
        &external_bodies,
        &external_headers,
        tests_mode,
        // fsr/c9d review D3: the build lane's template pass opens ONLY the
        // placeholder-address face (sim) — the tests-only file law, the
        // flavor selection and the kernel scan stay the plain build's.
        tests_mode || cfg.sim_addrlist,
        &bound,
        cfg.assert_lines,
        cfg.guard_level,
        cfg.require_as_assert,
        &cfg.const_overrides,
        // C9 wire-B (plan task 8): the template-compile switch rides the
        // config; user-facing entries keep it off (the flag's doc).
        cfg.placeholder_missing_consts,
    )
    .map_err(|e| e.to_string())?;
    let compile_warnings = fc.warnings.clone();
    let (output, flavor) = if tests_mode {
        (fc.release.clone(), Some(fc))
    } else {
        let output = if cfg.debug_flavor {
            fc.debug.clone()
        } else {
            fc.release.clone()
        };
        (output, Some(fc))
    };
    warnings.extend(compile_warnings);

    // T2: per-function source files for the contractmap — split bodies point
    // at their `.fi` file, inline ones at the entry `.fitsh`.
    let mut func_sources: Vec<(String, String)> = body_sources
        .into_iter()
        .map(|(name, is_abstract, path)| {
            (
                if is_abstract {
                    format!("abstract::{name}")
                } else {
                    name
                },
                path,
            )
        })
        .collect();
    for (key, _) in &output.1 {
        if !func_sources.iter().any(|(k, _)| k == key) {
            func_sources.push((key.clone(), fitsh_path.display().to_string()));
        }
    }

    let _ = cfg.emit_artifacts;
    Ok((output, flavor, artifacts, warnings, func_sources))
}

fn kernel_warnings(
    _name: &str,
    _c: &CalcContainer,
    _encoded_len: usize,
    _cap: &SpaceCap,
) -> Vec<String> {
    // Container layout is a kernel property. Deploy-time capacity is not
    // decided here.
    Vec::new()
}

fn scan_tokens_for(
    loaded: &crate::include::LoadedSource,
    only: Option<vm::fitshc::debug_flavor::Flavor>,
) -> Result<(Vec<vm::Token>, Vec<vm::lang::TokenSpan>), String> {
    use vm::fitshc::debug_flavor::{Flavor, strip_for_flavor_files};
    let file = loaded.files.first().map(|s| s.as_str());
    let strip = |flavor| {
        strip_for_flavor_files(
            loaded.tokens.clone(),
            loaded.spans.clone(),
            flavor,
            file,
            &loaded.files,
        )
        .map_err(|e| e.to_string())
    };
    match only {
        Some(flavor) => {
            let (tokens, spans, _) = strip(flavor)?;
            Ok((tokens, spans))
        }
        None => {
            let (mut tokens, mut spans, info) = strip(Flavor::Debug)?;
            if info.markers_present {
                let (release_tokens, release_spans, _) = strip(Flavor::Release)?;
                tokens.extend(release_tokens);
                spans.extend(release_spans);
            }
            Ok((tokens, spans))
        }
    }
}

/// Format ceiling for packing a container: the container format's own
/// maximum, not a chain's `SpaceCap`. Delegates to the single source in
/// `vm::fitshc::kernel`.
pub fn format_space_cap() -> SpaceCap {
    vm::fitshc::kernel::format_space_cap()
}

/// Write the per-kernel deploy artifacts into `dir`: `<name>.hcf1` (the
/// packed container) and `<name>.calc.manifest.json` (build record).
/// Returns the written container path. A prebuilt container that already is
/// the destination file is left untouched (no self-overwrite).
pub fn write_kernel_artifacts(
    dir: &Path,
    artifact: &KernelArtifact,
    cap: &SpaceCap,
) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let hcf1 = dir.join(format!("{}.hcf1", artifact.name));
    let same_file = artifact.source.as_ref().is_some_and(|s| s == &hcf1);
    if !same_file {
        std::fs::write(&hcf1, &artifact.container_bytes)
            .map_err(|e| format!("write {}: {e}", hcf1.display()))?;
    }
    let manifest = dir.join(format!("{}.calc.manifest.json", artifact.name));
    let doc = json!({
        "kernel": artifact.name,
        "origin": artifact.origin,
        "source": artifact.source.as_ref().map(|p| p.display().to_string()),
        "profile_byte": artifact.profile_byte,
        "input_max": artifact.input_max,
        "output_max": artifact.output_max,
        "mem_kib": artifact.mem_kib,
        "image": {
            "code": artifact.code_len,
            "rodata": artifact.rodata_len,
            "init": artifact.init_len,
            "total": artifact.image_len,
            "id": artifact.image_id,
        },
        "cap": {
            "call_data_size": cap.call_data_size,
            "value_size": cap.value_size,
            "calc_mem_kib_max": cap.calc_mem_kib_max,
            "calc_image_max": cap.calc_image_max,
        },
        "cache_hit": artifact.cache_hit,
        "build_dir": artifact.build_dir.as_ref().map(|p| p.display().to_string()),
    });
    std::fs::write(
        &manifest,
        serde_json::to_string_pretty(&doc).unwrap_or_default(),
    )
    .map_err(|e| format!("write {}: {e}", manifest.display()))?;
    Ok(hcf1)
}

/// Compile the single native fitsh kernel body of a contract (`run` /
/// `image` on a `.fitsh` file). Errors name the candidates when the
/// contract carries zero or several body kernels, or forwards the lowering
/// error otherwise.
pub fn single_body_kernel(
    fitsh_path: &Path,
    source: &str,
    cap: &SpaceCap,
    guard_level: vm::lang::syntax::GuardLevel,
) -> Result<(String, Vec<u8>), String> {
    let requests = vm::fitshc::collect_calc_requests(source).map_err(|e| e.to_string())?;
    let bodies: Vec<_> = requests.iter().filter(|r| r.body.is_some()).collect();
    match bodies.len() {
        1 => {}
        0 => {
            return Err(format!(
                "{}: no native fitsh kernel body (function rv64im f(...) {{ ... }}) found",
                fitsh_path.display()
            ));
        }
        n => {
            let names: Vec<String> = bodies.iter().map(|r| r.name.clone()).collect();
            return Err(format!(
                "{}: {n} fitsh kernel bodies ({}) but this command runs one; \
                 split the contract or use `fitshc build`",
                fitsh_path.display(),
                names.join(", ")
            ));
        }
    }
    let req = bodies[0];
    let meta = crate::meta::fitsh_body_meta(fitsh_path, source, &req.name)?;
    // C3-R2: build the kernel struct table from the file's own tokens (this
    // entry tokenizes locally — no LoadedSource scope), under the real D-S20
    // scope law.
    let (kernel_tokens, _) = vm::lang::Tokenizer::new(source.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())?;
    let kernel_structs =
        vm::fitshc::parse_top::kernel_struct_env_for_kernel(&kernel_tokens, &req.name, guard_level)
            .map_err(|e| e.to_string())?;
    let bytes = vm::fitshc::compile_rv64im_body_kernel_at(
        &req.name,
        req.body.clone().unwrap_or_default(),
        &req.body_spans,
        req.arg_name.as_deref(),
        &[],
        &[],
        &[],
        &meta,
        cap,
        Some(&fitsh_path.display().to_string()),
        &kernel_structs,
    )
    .map_err(|e| e.to_string())?;
    Ok((req.name.clone(), bytes))
}

/// Execute a resolved container locally (the `fitshc run` smoke test):
/// interpreter+AOT exactly like a node would.
pub fn run_container(
    container: CalcContainer,
    input: &[u8],
    cycles: u64,
) -> Result<(Vec<u8>, u64, u64), String> {
    let cap = format_space_cap();
    let obj = vm::calc::CalcFnObj::build(container, &cap, vm::calc::CalcHostConfig::new())
        .map_err(|e| format!("verify/build kernel: {e}"))?;
    let limits = vm::calc::CalcRunLimits {
        cycles,
        resource: i64::MAX,
        deadline: None,
    };
    let exec = obj.run(input, limits);
    match exec.result {
        Ok(out) => Ok((out, exec.cycles_used, exec.resource.max(0) as u64)),
        Err(e) => Err(format!(
            "kernel run failed: {} (cycles used: {})",
            describe_run_abort(&e, exec.exit_code),
            exec.cycles_used
        )),
    }
}

/// Decode a calc run abort for the CLI failure surface (P2-D03 T4).
///
/// Architectural aborts travel as a guest HALT with a nonzero exit code
/// (`vm/src/calc/interp.rs` GuestExit → `CalcExec { result: Err(Trap),
/// exit_code }`), so the exit code — not the coarse `CalcAbort2::Trap`
/// classification — carries the meaning: 90 = arithmetic fault, 71 = cast
/// failure (same constants as `ItrErrCode`, rv64 trap thunk). Everything
/// else maps to a plain-language cause.
pub fn describe_run_abort(abort: &vm::calc::CalcAbort2, exit_code: u64) -> String {
    const EXIT_ARITH: u64 = 90;
    const EXIT_CAST: u64 = 71;
    match abort {
        vm::calc::CalcAbort2::Trap => {
            if exit_code == EXIT_ARITH {
                "kernel aborted: arithmetic fault (exit code 90) — checked overflow \
                 or division fault"
                    .to_string()
            } else if exit_code == EXIT_CAST {
                "kernel aborted: cast failure (exit code 71) — a runtime `as` cast \
                 was out of range"
                    .to_string()
            } else if exit_code != 0 {
                format!("kernel exited with code {exit_code} (guest halt)")
            } else {
                "kernel aborted: machine trap (no exit code reported)".to_string()
            }
        }
        vm::calc::CalcAbort2::OutOfGas => {
            "kernel aborted: out of gas (cycle budget exhausted)".to_string()
        }
        vm::calc::CalcAbort2::Deadline => "kernel aborted: wall-clock deadline elapsed".to_string(),
        vm::calc::CalcAbort2::OutOfResource => {
            "kernel aborted: resource budget cannot cover the minimum charge".to_string()
        }
        vm::calc::CalcAbort2::EngineMismatch => {
            "kernel aborted: interpreter/AOT engine mismatch (fatal, not guest-visible)".to_string()
        }
    }
}

#[cfg(test)]
mod lib_tests {
    use super::*;

    /// GP-B1 T8 ①: the lock header's params_hash pins the FULL mainnet
    /// parameter set. The pinned value is the re-bless baseline: any change
    /// to any parameter (or any field added to the eight structs — the
    /// nested destructuring in `params_digest` is the compile-time
    /// exhaustiveness guard) moves this test and forces one attributed
    /// lock re-bless across the seven golden entries.
    #[test]
    fn params_digest_pins_the_full_mainnet_set() {
        let d = params_digest();
        assert_eq!(d.len(), 16, "the header renders a 16-hex digest: {d}");
        assert!(d.chars().all(|c| c.is_ascii_hexdigit()), "{d}");
        assert_eq!(d, "d8bf7d160e305f3e", "the pinned full-set digest");
        // Determinism: the digest is a pure function of the const profile.
        assert_eq!(params_digest(), d);
        // The retired 10-field subset hashed to 0b3a6f822ffade29 — the new
        // digest must differ (the full set strictly contains the subset).
        assert_ne!(d, "0b3a6f822ffade29");
    }

    #[test]
    fn inline_only_contract_builds_without_any_files() {
        // No requests → identical to plain compile_with_rv64im.
        let src = "pragma fitsh 1.0.0\ncontract D {\n    function external f(x: bytes) -> bytes { return x }\n}\n";
        let cfg = BuildConfig::default();
        let (out, artifacts, _, _, _) =
            compile_fitsh_with_calcs(src, Path::new("/tmp/none.fitsh"), &cfg).unwrap();
        assert!(artifacts.is_empty());
        assert_eq!(out.2, "D");
    }

    #[test]
    fn run_abort_decode_pins_exit_code_messages() {
        use vm::calc::CalcAbort2;
        let m = describe_run_abort(&CalcAbort2::Trap, 90);
        assert!(m.contains("arithmetic fault") && m.contains("90"), "{m}");
        let m = describe_run_abort(&CalcAbort2::Trap, 71);
        assert!(m.contains("cast failure") && m.contains("71"), "{m}");
        let m = describe_run_abort(&CalcAbort2::Trap, 5);
        assert!(m.contains("kernel exited with code 5"), "{m}");
        let m = describe_run_abort(&CalcAbort2::Trap, 0);
        assert!(m.contains("machine trap"), "{m}");
        let m = describe_run_abort(&CalcAbort2::OutOfGas, 0);
        assert!(m.contains("out of gas"), "{m}");
        let m = describe_run_abort(&CalcAbort2::Deadline, 0);
        assert!(m.contains("deadline"), "{m}");
        let m = describe_run_abort(&CalcAbort2::OutOfResource, 0);
        assert!(m.contains("resource budget"), "{m}");
        let m = describe_run_abort(&CalcAbort2::EngineMismatch, 0);
        assert!(m.contains("engine mismatch"), "{m}");
    }

    #[test]
    fn missing_kernel_error_lists_paths() {
        let src =
            "pragma fitsh 1.0.0\ncontract D {\n    function rv64im hash(data: bytes) -> bytes\n}\n";
        let cfg = BuildConfig::default();
        let err = match compile_fitsh_with_calcs(
            src,
            Path::new("/tmp/definitely-missing-dir/c.fitsh"),
            &cfg,
        ) {
            Ok(_) => panic!("expected resolution failure"),
            Err(e) => e,
        };
        assert!(err.contains("hash.rs"), "{err}");
    }
}

/// T6 (GP-B1 T8 ①): stable digest of the FULL mainnet parameter set for the
/// lock header (`params mainnet <hash>`). The old 10-field subset retired:
/// every field of `HacashParams` — protocol (VM execution, contract storage
/// fee, tex caps, tx type flags, the two gas-budget tables), mint limits
/// and the mint/inscription/diamond rule blocks — rides the buffer, in
/// struct declaration order, as big-endian u64s (slices as length + items;
/// a domain tag pins the encoding). The nested destructuring IS the
/// exhaustiveness guard: a field added to any of the eight parameter
/// structs breaks this compilation, so the digest can never silently miss
/// a new parameter (the authority is the hacash-params / base source — no
/// hand-maintained field list). Any value change still flips EVERY
/// committed lock (one attributed re-bless); `params_hash` remains defense
/// in depth over the per-root line-level lock compare.
pub fn params_digest() -> String {
    let p = &hacash_params::MAINNET_PARAMS;
    let hacash_params::HacashParams {
        version,
        protocol:
            hacash_params::ProtocolParams {
                ast_tree_depth_max,
                ast_snapshot_try_gas,
                vm:
                    base::VmExecutionParams {
                        contract_store_perm_periods,
                        contract_storage_fee:
                            base::ContractStorageFeeParams {
                                rule_version,
                                activation_height,
                                target_capacity_blocks,
                                curve_steps,
                                period_floor,
                                max_block_discount_bytes,
                                supplement_schedule,
                            },
                        initial_fee_purity_floor,
                        fee_purity_reductions,
                        gas_budget_lookup: vm_gas_budget_lookup,
                        tx_gas_budget_cap_byte: vm_tx_gas_budget_cap_byte,
                        compute_limit_byte,
                        resource_limit_byte,
                        storage_limit_byte,
                    },
                diamond_form_flag,
                max_type3_signers,
                tex_diamond_pay_max,
                tex_diamond_get_max,
                tex_diamond_get_max_per_tx,
                tex_repeat_times_max,
                tex_repeat_cells_max,
                tex_repeat_cells_max_per_tx,
                tx_actions_max,
                tx_gas_budget_cap_byte,
                tx_type_1,
                tx_type_2,
                tx_type_3,
                type1_deprecated_after_height,
                fee_size_limit_after_height,
                max_fee_size_after_limit_height,
                gas_budget_lookup,
            },
        mint:
            base::MintParams {
                max_block_txs,
                max_block_size,
                max_tx_size,
                difficulty_adjust_blocks,
                difficulty_group_blocks,
                each_block_target_time,
            },
        mint_rules:
            hacash_params::MintRules {
                asset_alive_height,
                asset_mainnet_min_serial,
                asset_non_mainnet_alive_height,
                asset_non_mainnet_min_serial,
                diamond:
                    hacash_params::DiamondRules {
                        custom_message_after,
                        burn_90_percent_after,
                        average_bid_burn_after,
                        visual_gene_block_hash_after,
                        visual_gene_bid_fee_after,
                        minimum_bid_after,
                    },
                inscription:
                    hacash_params::InscriptionRules {
                        cooldown_blocks,
                        content_max_bytes,
                        readable_type_max,
                        max_per_diamond,
                        append_free_max,
                        append_tier1_max,
                        append_tier2_max,
                    },
                block_reward_step_blocks,
                block_reward_schedule,
            },
    } = *p;

    let mut buf = Vec::new();
    buf.extend_from_slice(b"hacash-params-digest v1");
    let put = |buf: &mut Vec<u8>, v: u64| buf.extend_from_slice(&v.to_be_bytes());
    let put_slice = |buf: &mut Vec<u8>, items: &[u64]| {
        put(buf, items.len() as u64);
        for v in items {
            put(buf, *v);
        }
    };
    // HacashParams
    put(&mut buf, version as u64);
    // ProtocolParams
    put(&mut buf, ast_tree_depth_max as u64);
    put(&mut buf, ast_snapshot_try_gas as u64);
    // VmExecutionParams
    put(&mut buf, contract_store_perm_periods);
    // ContractStorageFeeParams
    put(&mut buf, rule_version as u64);
    put(&mut buf, activation_height);
    put(&mut buf, target_capacity_blocks);
    put(&mut buf, curve_steps);
    put(&mut buf, period_floor);
    put(&mut buf, max_block_discount_bytes);
    // (height, rate) pairs, flat: h0, r0, h1, r1, ..
    put_slice(
        &mut buf,
        &supplement_schedule
            .iter()
            .flat_map(|(h, r)| [*h, *r])
            .collect::<Vec<_>>(),
    );
    put(&mut buf, initial_fee_purity_floor);
    // (activation, floor) pairs, flat.
    put_slice(
        &mut buf,
        &fee_purity_reductions
            .iter()
            .flat_map(|(h, f)| [*h, *f])
            .collect::<Vec<_>>(),
    );
    put_slice(
        &mut buf,
        &vm_gas_budget_lookup
            .iter()
            .map(|v| *v as u64)
            .collect::<Vec<_>>(),
    );
    put(&mut buf, vm_tx_gas_budget_cap_byte as u64);
    put(&mut buf, compute_limit_byte as u64);
    put(&mut buf, resource_limit_byte as u64);
    put(&mut buf, storage_limit_byte as u64);
    // ProtocolParams (rest)
    put(&mut buf, diamond_form_flag);
    put(&mut buf, max_type3_signers as u64);
    put(&mut buf, tex_diamond_pay_max as u64);
    put(&mut buf, tex_diamond_get_max as u64);
    put(&mut buf, tex_diamond_get_max_per_tx as u64);
    put(&mut buf, tex_repeat_times_max as u64);
    put(&mut buf, tex_repeat_cells_max as u64);
    put(&mut buf, tex_repeat_cells_max_per_tx as u64);
    put(&mut buf, tx_actions_max as u64);
    put(&mut buf, tx_gas_budget_cap_byte as u64);
    put(&mut buf, tx_type_1 as u64);
    put(&mut buf, tx_type_2 as u64);
    put(&mut buf, tx_type_3 as u64);
    put(&mut buf, type1_deprecated_after_height);
    put(&mut buf, fee_size_limit_after_height);
    put(&mut buf, max_fee_size_after_limit_height as u64);
    put_slice(
        &mut buf,
        &gas_budget_lookup
            .iter()
            .map(|v| *v as u64)
            .collect::<Vec<_>>(),
    );
    // MintParams
    put(&mut buf, max_block_txs as u64);
    put(&mut buf, max_block_size as u64);
    put(&mut buf, max_tx_size as u64);
    put(&mut buf, difficulty_adjust_blocks);
    put(&mut buf, difficulty_group_blocks);
    put(&mut buf, each_block_target_time);
    // MintRules
    put(&mut buf, asset_alive_height);
    put(&mut buf, asset_mainnet_min_serial);
    put(&mut buf, asset_non_mainnet_alive_height);
    put(&mut buf, asset_non_mainnet_min_serial);
    // DiamondRules
    put(&mut buf, custom_message_after as u64);
    put(&mut buf, burn_90_percent_after as u64);
    put(&mut buf, average_bid_burn_after as u64);
    put(&mut buf, visual_gene_block_hash_after as u64);
    put(&mut buf, visual_gene_bid_fee_after as u64);
    put(&mut buf, minimum_bid_after as u64);
    // InscriptionRules
    put(&mut buf, cooldown_blocks);
    put(&mut buf, content_max_bytes as u64);
    put(&mut buf, readable_type_max as u64);
    put(&mut buf, max_per_diamond as u64);
    put(&mut buf, append_free_max as u64);
    put(&mut buf, append_tier1_max as u64);
    put(&mut buf, append_tier2_max as u64);
    put(&mut buf, block_reward_step_blocks);
    put_slice(
        &mut buf,
        &block_reward_schedule
            .iter()
            .map(|v| *v as u64)
            .collect::<Vec<_>>(),
    );

    let d = sys::calculate_hash(buf);
    hex::encode(d)[..16].to_string()
}
