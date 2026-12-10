//! fitsh.toml — project configuration discovery and parsing (PLAN T8).
//!
//! Deploy configuration moved out of the fitsh language: `deploy { }` blocks
//! are gone and a `fitsh.toml` next to (or above) the entry contract carries
//! them instead. Discovery walks upward from the entry file's directory and
//! takes the first `fitsh.toml`; when none is found every setting falls back
//! to its default. Priority everywhere: command line > fitsh.toml > default.
//! Relative paths inside the file resolve against the fitsh.toml's own
//! directory. Unknown sections or keys are errors carrying the line number.
//!
//! Sections:
//!
//! ```toml
//! [project]
//! main = "contract.fitsh"      # default `fitshc build` entry (last principal)
//! # main = { file = "pack.fitsh", unit = "App" }
//! entries = ["App.fitsh", "MultiAddrCtrl.fitsh"]  # `fitshc build --all`
//! # entries = [{ file = "pack.fitsh", unit = "MultiAddrCtrl" }]
//!
//! [toolchain]
//! rustc = "1.85.0"             # exact major.minor.patch; checked at build
//! strict = false               # rebuild core/compiler_builtins
//!
//! [body]
//! foo = "src/foo_v2.fi"        # like --body foo=path (CLI wins by name)
//!
//! [test]
//! state = "tests/state.json"   # default --state path for call/test/gas
//! files = ["a.test.fitsh", "b.test.fitsh"]  # `fitshc test` / `fitshc test <dir>`
//! guard_level = "L1"           # test-track compile level (CHANGES C4): "0"-"3"
//!                              # or "L0"-"L3"; CLI --guard-level wins; default L2
//!
//! [build]
//! require_as_assert = false    # rewrite require <code>, cond → assert cond
//! assert_as_require_line = false
//! target = "target"            # artifact directory; default <toml dir>/target
//!
//! [header]
//! paths = ["libs", "vendor/fitsh"]  # searched after [src], before the entry dir
//!
//! [node]
//! api = "http://127.0.0.1:8081"     # fitshc deploy quote endpoint
//! # [node.space_cap]               # optional ceilings for `fitshc check`
//! # contract_size = 65535
//! # function_size = 16383
//! # calc_image_max = 16383
//!
//! [deploy]
//! fee = "1hac"
//! nonce = 1
//! construct_argv = "0x"
//! periods = 1000               # ask the node to price this tier
//! protocol_cost = "1h244"      # exact action amount; ignores periods and the quote
//!
//! [addr]
//! LibMath = "d6x…"             # inherit/library names → CONTRACT address
//!
//! [src]
//! LibMath = "libs/LibMath.fitsh"  # optional path when the name ≠ stem
//!
//! [const]
//! OWNER_A = "1Mz…"             # overlay source consts; every value rides the
//!                              # ONE literal grammar (bool / decimal integer /
//!                              # readable address / 0x-hex bytes, see
//!                              # parse_const_scalar)
//! ```
//!
//! Flavor overlays: after `fitsh.toml`, `fitsh.debug.toml` (debug / test) or
//! `fitsh.release.toml` (release / build default) in the same directory
//! override scalar keys and map entries, and append list values.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use field::{Address, Amount};

/// File name discovered upward from the entry directory.
pub const FITSH_TOML: &str = "fitsh.toml";
/// Everything a fitsh.toml can configure. All-`None` when no file was found
/// (the "fitsh.toml > default" rung collapses to plain defaults).
#[derive(Debug, Clone, Default)]
pub struct FitshToml {
    /// The file these settings came from; `None` = defaults (no file found).
    pub path: Option<PathBuf>,
    /// Directory relative paths resolve against (the fitsh.toml's own dir,
    /// or the start directory when no file was found).
    pub base_dir: PathBuf,
    /// `[project] main` — default `fitshc build` entry, absolute.
    pub main: Option<PathBuf>,
    /// Optional unit name of `[project] main` (`{ file, unit }` form).
    pub main_unit: Option<String>,
    /// `[project] entries` — pack build units for `fitshc build --all`.
    pub entries: Vec<BuildTarget>,
    /// `[toolchain] rustc` — exact `major.minor.patch` requirement.
    pub rustc: Option<String>,
    /// `[toolchain] strict` — rebuild core/compiler_builtins.
    pub toolchain_strict: Option<bool>,
    /// `[body]` — function name → body file, absolute.
    pub body: BTreeMap<String, PathBuf>,
    /// `[test] state` — default `--state` path, absolute.
    pub test_state: Option<PathBuf>,
    /// `[test] files` — pack test entries for `fitshc test` / `fitshc test <dir>`.
    pub test_files: Vec<PathBuf>,
    /// `[test] guard_level` (CHANGES C4 / C7): the guard level the test track
    /// compiles every deployed contract at (and the lock header pins). The
    /// CLI `--guard-level` wins over it; neither present → compiler default
    /// L2. Levels are policy — the same source at different levels compiles
    /// to DIFFERENT artifacts, so a pack's matrix files each pin one level.
    pub test_guard_level: Option<vm::lang::syntax::GuardLevel>,
    /// `[build] require_as_assert` — rewrite `require <code>, cond` to
    /// `assert cond` in compiled artifacts. Default off; CLI wins.
    pub build_require_as_assert: Option<bool>,
    /// `[build] assert_as_require_line`. `None` follows the flavor
    /// (on for debug, off for release).
    pub build_assert_as_require_line: Option<bool>,
    /// `[build] target` — artifact directory, absolute. `None` means
    /// `<base_dir>/target`.
    pub target: Option<PathBuf>,
    /// Flavor overlay file actually merged (`fitsh.debug.toml` / `fitsh.release.toml`).
    pub overlay_path: Option<PathBuf>,
    /// `[addr]` — inherit/library name → CONTRACT address.
    pub addr: BTreeMap<String, Address>,
    /// `[src]` — name → source path (headers, implicit deploy).
    pub src: BTreeMap<String, PathBuf>,
    /// `[header] paths` — directories searched for `<Name>.fitsh`.
    pub header_paths: Vec<PathBuf>,
    /// `[node] api` — fullnode HTTP base for `fitshc deploy`.
    pub node_api: Option<String>,
    /// `[node.space_cap]` — optional capacity ceilings for `fitshc check`.
    pub node_space_cap: Option<NodeSpaceCap>,
    /// `[deploy]` fee text.
    pub deploy_fee: Option<String>,
    /// `[deploy]` nonce.
    pub deploy_nonce: Option<u32>,
    /// `[deploy]` construct argument, `0x` hex.
    pub deploy_construct_argv: Option<String>,
    /// `[deploy] periods` — ask the node to price this tier.
    pub deploy_periods: Option<u64>,
    /// `[deploy] protocol_cost` — exact action amount.
    pub deploy_protocol_cost: Option<Amount>,
    /// `[deploy] by` — deployer address.
    pub deploy_by: Option<String>,
    /// `[deploy] gas_max`.
    pub deploy_gas_max: Option<u8>,
    /// `[unlock] by`.
    pub unlock_by: Option<String>,
    /// `[unlock] fee`.
    pub unlock_fee: Option<String>,
    /// `[unlock] gas_max`.
    pub unlock_gas_max: Option<u8>,
    /// `[unlock] unit`.
    pub unlock_unit: Option<String>,
    /// `[unlock] leaf`.
    pub unlock_leaf: Option<String>,
    /// `[unlock] witness` (alias `argv`): FitSH witness literal. See
    /// `witness::parse_witness_text`.
    pub unlock_witness: Option<String>,
    /// `[unlock] signers` — extra addresses that must sign a spend.
    pub unlock_signers: Vec<String>,
    pub unlock_hac: Vec<UnlockPay>,
    pub unlock_sat: Vec<UnlockPay>,
    pub unlock_asset: Vec<UnlockAsset>,
    pub unlock_diamond: Vec<UnlockDiamonds>,
    /// `[const]` — const name → raw literal text (parsed by
    /// [`parse_const_scalar`]: bool / integer / readable address / 0x hex).
    pub consts: BTreeMap<String, String>,
}

/// One HAC or SAT payment out of a lockscript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockPay {
    pub to: String,
    pub amount: String,
}

/// One asset payment out of a lockscript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockAsset {
    pub to: String,
    pub serial: u64,
    pub amount: u64,
}

/// Diamond names paid from a lockscript to one address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockDiamonds {
    pub to: String,
    pub names: Vec<String>,
}

/// Which flavor overlay to merge after `fitsh.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TomlFlavor {
    Debug,
    Release,
}

impl TomlFlavor {
    pub fn overlay_name(self) -> &'static str {
        match self {
            Self::Debug => "fitsh.debug.toml",
            Self::Release => "fitsh.release.toml",
        }
    }
}

/// One `fitshc build` emit target: a source file plus an optional unit name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildTarget {
    pub file: PathBuf,
    pub unit: Option<String>,
}

// ---------- serde shapes (deny_unknown_fields gives the unknown-section /
// unknown-key errors; toml spans give the line numbers) ----------

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDoc {
    project: Option<RawProject>,
    toolchain: Option<RawToolchain>,
    body: Option<BTreeMap<String, String>>,
    test: Option<RawTest>,
    build: Option<RawBuild>,
    header: Option<RawHeader>,
    node: Option<RawNode>,
    deploy: Option<RawDeploy>,
    unlock: Option<RawUnlock>,
    addr: Option<BTreeMap<String, String>>,
    src: Option<BTreeMap<String, String>>,
    #[serde(rename = "const")]
    consts: Option<BTreeMap<String, toml::Value>>,
}

#[derive(Clone, serde::Deserialize)]
#[serde(untagged)]
enum RawFileRef {
    Path(String),
    Table {
        file: String,
        #[serde(default)]
        unit: Option<String>,
    },
}

impl RawFileRef {
    fn parts(self) -> (String, Option<String>) {
        match self {
            Self::Path(p) => (p, None),
            Self::Table { file, unit } => (file, unit),
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProject {
    main: Option<RawFileRef>,
    entries: Option<Vec<RawFileRef>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawToolchain {
    rustc: Option<String>,
    strict: Option<bool>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHeader {
    paths: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default)]
pub struct NodeSpaceCap {
    pub contract_size: Option<usize>,
    pub function_size: Option<usize>,
    pub calc_image_max: Option<usize>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNode {
    api: Option<String>,
    space_cap: Option<RawSpaceCap>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSpaceCap {
    contract_size: Option<usize>,
    function_size: Option<usize>,
    calc_image_max: Option<usize>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDeploy {
    fee: Option<String>,
    nonce: Option<u32>,
    construct_argv: Option<String>,
    periods: Option<u64>,
    protocol_cost: Option<String>,
    by: Option<String>,
    gas_max: Option<u8>,
}

#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUnlock {
    by: Option<String>,
    fee: Option<String>,
    gas_max: Option<u8>,
    unit: Option<String>,
    leaf: Option<String>,
    witness: Option<String>,
    /// Old name of `witness`. Accepted so an existing file still loads.
    argv: Option<String>,
    signers: Option<Vec<String>>,
    hac: Option<Vec<RawPay>>,
    sat: Option<Vec<RawPay>>,
    asset: Option<Vec<RawAssetPay>>,
    diamond: Option<Vec<RawDiamondPay>>,
}

#[derive(Clone, serde::Deserialize)]
struct RawPay {
    to: String,
    amount: toml::Value,
}

#[derive(Clone, serde::Deserialize)]
struct RawAssetPay {
    to: String,
    serial: u64,
    amount: u64,
}

#[derive(Clone, serde::Deserialize)]
struct RawDiamondPay {
    to: String,
    names: Vec<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTest {
    state: Option<String>,
    files: Option<Vec<String>>,
    /// CHANGES C4 / C7: `"0"`-`"3"` / `"L0"`-`"L3"` — parsed through
    /// `GuardLevel::parse` (a bad value is a directed error).
    guard_level: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBuild {
    require_as_assert: Option<bool>,
    assert_as_require_line: Option<bool>,
    target: Option<String>,
}

// ---------- discovery ----------

/// First `fitsh.toml` found walking upward from `dir` (which must be a
/// directory path, absolute or relative).
pub fn discover(dir: &Path) -> Option<PathBuf> {
    let mut dir = dir.to_path_buf();
    loop {
        let cand = dir.join(FITSH_TOML);
        if cand.is_file() {
            return Some(cand);
        }
        if !dir.pop() {
            return None;
        }
    }
}

/// Defaults with `base_dir` as the relative-path anchor.
pub fn defaults(base_dir: &Path) -> FitshToml {
    FitshToml {
        base_dir: base_dir.to_path_buf(),
        ..FitshToml::default()
    }
}

/// Load the configuration for an entry file: discover upward from its
/// directory; when no fitsh.toml exists return defaults anchored there.
pub fn load_for_entry(entry: &Path) -> Result<FitshToml, String> {
    load_for_entry_flavor(entry, TomlFlavor::Release)
}

pub fn load_for_entry_flavor(entry: &Path, flavor: TomlFlavor) -> Result<FitshToml, String> {
    let dir = entry.parent().unwrap_or_else(|| Path::new("."));
    load_flavored(dir, flavor)
}

/// Load from a start directory (the cwd when the CLI got no file argument).
pub fn load(start_dir: &Path) -> Result<FitshToml, String> {
    load_flavored(start_dir, TomlFlavor::Release)
}

pub fn load_flavored(start_dir: &Path, flavor: TomlFlavor) -> Result<FitshToml, String> {
    match discover(start_dir) {
        Some(path) => {
            let base = parse(&path)?;
            let overlay = path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(flavor.overlay_name());
            if overlay.is_file() {
                Ok(merge_toml(base, parse(&overlay)?))
            } else {
                Ok(base)
            }
        }
        None => {
            let overlay = discover_named(start_dir, flavor.overlay_name());
            match overlay {
                Some(path) => {
                    let mut cfg = parse(&path)?;
                    cfg.overlay_path = Some(path);
                    Ok(cfg)
                }
                None => Ok(defaults(start_dir)),
            }
        }
    }
}

fn discover_named(dir: &Path, name: &str) -> Option<PathBuf> {
    let mut dir = dir.to_path_buf();
    loop {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
        if !dir.pop() {
            return None;
        }
    }
}

/// Overlay merge for an `Option` slot: `Some` in the overlay replaces the
/// base value, `None` keeps the base.
fn override_if_some<T>(dst: &mut Option<T>, over: Option<T>) {
    if over.is_some() {
        *dst = over;
    }
}

/// Append overlay list items not already present. EVERY merged list dedupes
/// (entries, test_files, header_paths, signers and the payment lists): the
/// lockscript pays each entry, so an overlay repeating a base entry must
/// not silently double it.
fn append_unique<T: PartialEq>(dst: &mut Vec<T>, extra: impl IntoIterator<Item = T>) {
    for item in extra {
        if !dst.contains(&item) {
            dst.push(item);
        }
    }
}

fn merge_toml(mut base: FitshToml, over: FitshToml) -> FitshToml {
    if over.main.is_some() {
        base.main = over.main;
        base.main_unit = over.main_unit;
    }
    append_unique(&mut base.entries, over.entries);
    override_if_some(&mut base.rustc, over.rustc);
    override_if_some(&mut base.toolchain_strict, over.toolchain_strict);
    base.body.extend(over.body);
    override_if_some(&mut base.target, over.target);
    override_if_some(&mut base.test_state, over.test_state);
    override_if_some(&mut base.test_guard_level, over.test_guard_level);
    append_unique(&mut base.test_files, over.test_files);
    override_if_some(
        &mut base.build_require_as_assert,
        over.build_require_as_assert,
    );
    override_if_some(
        &mut base.build_assert_as_require_line,
        over.build_assert_as_require_line,
    );
    append_unique(&mut base.header_paths, over.header_paths);
    override_if_some(&mut base.node_api, over.node_api);
    if over.node_space_cap.is_some() {
        base.node_space_cap = over.node_space_cap;
    }
    override_if_some(&mut base.deploy_fee, over.deploy_fee);
    override_if_some(&mut base.deploy_nonce, over.deploy_nonce);
    override_if_some(&mut base.deploy_construct_argv, over.deploy_construct_argv);
    override_if_some(&mut base.deploy_periods, over.deploy_periods);
    override_if_some(&mut base.deploy_protocol_cost, over.deploy_protocol_cost);
    override_if_some(&mut base.deploy_by, over.deploy_by);
    override_if_some(&mut base.deploy_gas_max, over.deploy_gas_max);
    append_unique(&mut base.unlock_signers, over.unlock_signers);
    override_if_some(&mut base.unlock_by, over.unlock_by);
    override_if_some(&mut base.unlock_fee, over.unlock_fee);
    override_if_some(&mut base.unlock_gas_max, over.unlock_gas_max);
    override_if_some(&mut base.unlock_unit, over.unlock_unit);
    override_if_some(&mut base.unlock_leaf, over.unlock_leaf);
    override_if_some(&mut base.unlock_witness, over.unlock_witness);
    append_unique(&mut base.unlock_hac, over.unlock_hac);
    append_unique(&mut base.unlock_sat, over.unlock_sat);
    append_unique(&mut base.unlock_asset, over.unlock_asset);
    append_unique(&mut base.unlock_diamond, over.unlock_diamond);
    base.addr.extend(over.addr);
    base.src.extend(over.src);
    base.consts.extend(over.consts);
    base.overlay_path = over.path;
    base
}

/// `[project] main` for the no-file-argument CLI forms (PLAN T8): the first
/// fitsh.toml above the process cwd supplies it, exactly like `build`'s
/// `load(cwd)`. `Ok(None)` when there is no fitsh.toml above the cwd or it
/// carries no `[project] main` — the caller turns that into its own usage
/// error pointing at the entry contract. A malformed toml surfaces here, so
/// callers only consult this when no explicit file argument was given (an
/// explicit file must keep working regardless of any stray fitsh.toml).
pub fn main_from_cwd() -> Result<Option<PathBuf>, String> {
    let cwd = std::env::current_dir().map_err(|e| format!("current dir: {e}"))?;
    let fcfg = load(&cwd)?;
    Ok(fcfg.main)
}

/// Does a CLI positional claim the `<file>` slot of a no-file-argument
/// command (PLAN T8)? Paths do; everything else stays a trailing argument:
/// `test` selectors (`section::name`, `[a, b]` lists) and bare function
/// names (`fn quote`, `call quote`) never carry a file extension, while a
/// path almost always does (`c.fitsh`, `kernel.code`). An existing path
/// claims the slot regardless of its extension.
pub fn arg_claims_file(arg: &str) -> bool {
    let p = Path::new(arg);
    if p.is_file() || p.is_dir() {
        return true;
    }
    p.file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.contains('.'))
        .unwrap_or(false)
}

/// One parse context: the toml file (error locations), its text (the line
/// scans behind [`err_at`]) and the anchor every relative path resolves
/// against. Shared by the per-section parsers below.
struct Ctx<'a> {
    path: &'a Path,
    text: &'a str,
    base_dir: PathBuf,
}

impl Ctx<'_> {
    /// Resolve one path value against the toml directory; an empty path is
    /// a directed error.
    fn resolve(&self, section: &str, key: &str, raw: &str) -> Result<PathBuf, String> {
        if raw.trim().is_empty() {
            return Err(self.err_at(section, key, "path must not be empty".to_string()));
        }
        let p = Path::new(raw);
        Ok(if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.base_dir.join(p)
        })
    }

    /// Semantic error anchored at the offending `key =` line.
    fn err_at(&self, section: &str, key: &str, msg: String) -> String {
        err_at(self.path, self.text, section, key, msg)
    }
}

fn parse(path: &Path) -> Result<FitshToml, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let raw: RawDoc = toml::from_str(&text).map_err(|e| serde_err(path, &text, e))?;
    let cx = Ctx {
        path,
        text: &text,
        base_dir: path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf(),
    };

    // The checks below run in source order and that order IS the diagnostic
    // precedence for a file with several bad keys — the per-section parsers
    // must stay called in exactly this sequence.
    let project = parse_project(&cx, raw.project)?;
    let (rustc, toolchain_strict) = parse_toolchain(&cx, raw.toolchain)?;
    let body = parse_body_map(&cx, raw.body)?;
    let test_files = parse_test_files(&cx, raw.test.as_ref())?;
    let (build_require_as_assert, build_assert_as_require_line) =
        parse_build_flags(raw.build.as_ref());
    let addr = parse_addr_map(&cx, raw.addr)?;
    let src = parse_src_map(&cx, raw.src)?;
    let consts = parse_const_map(&cx, raw.consts)?;
    let test_state = parse_test_state(&cx, raw.test.as_ref())?;
    // CHANGES C4 / C7: `[test] guard_level` — the test track's compile level
    // (`--guard-level` CLI wins at the caller; absent → compiler default L2).
    let test_guard_level = parse_test_guard(&cx, raw.test.as_ref())?;

    let target = parse_build_target(&cx, raw.build.as_ref())?;
    let header_paths = parse_header_paths(&cx, raw.header)?;
    let (node_api, node_space_cap) = parse_node(&cx, raw.node)?;
    let deploy = parse_deploy(&cx, raw.deploy)?;
    let unlock = parse_unlock(&cx, raw.unlock)?;

    Ok(FitshToml {
        path: Some(path.to_path_buf()),
        base_dir: cx.base_dir,
        main: project.main,
        main_unit: project.main_unit,
        entries: project.entries,
        rustc,
        toolchain_strict,
        body,
        test_state,
        test_files,
        test_guard_level,
        build_require_as_assert,
        build_assert_as_require_line,
        target,
        header_paths,
        node_api,
        node_space_cap,
        deploy_fee: deploy.fee,
        deploy_nonce: deploy.nonce,
        deploy_construct_argv: deploy.construct_argv,
        deploy_periods: deploy.periods,
        deploy_protocol_cost: deploy.protocol_cost,
        deploy_by: deploy.by,
        deploy_gas_max: deploy.gas_max,
        unlock_by: unlock.by,
        unlock_fee: unlock.fee,
        unlock_gas_max: unlock.gas_max,
        unlock_unit: unlock.unit,
        unlock_leaf: unlock.leaf,
        unlock_witness: unlock.witness,
        unlock_signers: unlock.signers,
        unlock_hac: unlock.hac,
        unlock_sat: unlock.sat,
        unlock_asset: unlock.asset,
        unlock_diamond: unlock.diamond,
        overlay_path: None,
        addr,
        src,
        consts,
    })
}

/// `[project]`: the `main` entry (a path or `{ file, unit }`) plus the
/// The parsed `[project]` section.
struct ProjectSection {
    main: Option<PathBuf>,
    main_unit: Option<String>,
    entries: Vec<BuildTarget>,
}

/// `--all` pack entries and the default `main` entry.
fn parse_project(cx: &Ctx, project: Option<RawProject>) -> Result<ProjectSection, String> {
    let mut main_unit = None;
    let main = if let Some(m) = project.as_ref().and_then(|s| s.main.clone()) {
        let (file, unit) = m.parts();
        main_unit = unit;
        Some(cx.resolve("project", "main", &file)?)
    } else {
        None
    };
    let mut entries = Vec::new();
    if let Some(list) = project.and_then(|s| s.entries) {
        for e in list {
            let (file, unit) = e.parts();
            entries.push(BuildTarget {
                file: cx.resolve("project", "entries", &file)?,
                unit,
            });
        }
    }
    Ok(ProjectSection {
        main,
        main_unit,
        entries,
    })
}

/// `[toolchain]`: the exact rustc version pin and the strict flag.
fn parse_toolchain(
    cx: &Ctx,
    toolchain: Option<RawToolchain>,
) -> Result<(Option<String>, Option<bool>), String> {
    let rustc = toolchain
        .as_ref()
        .and_then(|s| s.rustc.clone())
        .map(|v| {
            if is_exact_version(&v) {
                Ok(v)
            } else {
                Err(cx.err_at(
                    "toolchain",
                    "rustc",
                    format!(
                        "rustc must be an exact major.minor.patch version (e.g. \"1.85.0\"), got \"{v}\""
                    ),
                ))
            }
        })
        .transpose()?;
    let strict = toolchain.as_ref().and_then(|s| s.strict);
    Ok((rustc, strict))
}

/// `[body]`: function name → body file, resolved against the toml dir.
fn parse_body_map(
    cx: &Ctx,
    body: Option<BTreeMap<String, String>>,
) -> Result<BTreeMap<String, PathBuf>, String> {
    let mut out = BTreeMap::new();
    for (name, val) in body.unwrap_or_default() {
        out.insert(name, cx.resolve("body", "<key>", &val)?);
    }
    Ok(out)
}

/// `[test] files` — pack test entries for `fitshc test`.
fn parse_test_files(cx: &Ctx, test: Option<&RawTest>) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    if let Some(list) = test.and_then(|s| s.files.clone()) {
        for e in list {
            out.push(cx.resolve("test", "files", &e)?);
        }
    }
    Ok(out)
}

/// `[build]` boolean flags (no validation — a wrong type is a serde error).
fn parse_build_flags(build: Option<&RawBuild>) -> (Option<bool>, Option<bool>) {
    (
        build.and_then(|s| s.require_as_assert),
        build.and_then(|s| s.assert_as_require_line),
    )
}

/// `[addr]`: inherit/library name → CONTRACT address.
fn parse_addr_map(
    cx: &Ctx,
    addr: Option<BTreeMap<String, String>>,
) -> Result<BTreeMap<String, Address>, String> {
    let mut out = BTreeMap::new();
    for (name, raw_addr) in addr.unwrap_or_default() {
        let a = Address::from_readable(&raw_addr).map_err(|e| {
            cx.err_at(
                "addr",
                &name,
                format!("invalid address \"{raw_addr}\": {e}"),
            )
        })?;
        if !a.is_contract() {
            return Err(cx.err_at(
                "addr",
                &name,
                format!("address {raw_addr} must be CONTRACT type"),
            ));
        }
        out.insert(name, a);
    }
    Ok(out)
}

/// `[src]`: name → source path (headers, implicit deploy).
fn parse_src_map(
    cx: &Ctx,
    src: Option<BTreeMap<String, String>>,
) -> Result<BTreeMap<String, PathBuf>, String> {
    let mut out = BTreeMap::new();
    for (name, val) in src.unwrap_or_default() {
        out.insert(name, cx.resolve("src", "<key>", &val)?);
    }
    Ok(out)
}

/// `[const]`: raw literal text per name, validated through the ONE literal
/// grammar at load (see [`parse_const_scalar`]).
fn parse_const_map(
    cx: &Ctx,
    consts: Option<BTreeMap<String, toml::Value>>,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (name, val) in consts.unwrap_or_default() {
        let s = match val {
            toml::Value::String(s) => s,
            toml::Value::Integer(n) => n.to_string(),
            toml::Value::Boolean(b) => b.to_string(),
            other => {
                return Err(cx.err_at(
                    "const",
                    &name,
                    format!("const value must be a string or integer, got {other}"),
                ));
            }
        };
        parse_const_scalar(&name, &s)?;
        out.insert(name, s);
    }
    Ok(out)
}

/// `[test] state` — the default `--state` path.
fn parse_test_state(cx: &Ctx, test: Option<&RawTest>) -> Result<Option<PathBuf>, String> {
    test.and_then(|s| s.state.clone())
        .map(|v| cx.resolve("test", "state", &v))
        .transpose()
}

/// `[test] guard_level` through the ONE level grammar (`0`-`3` / `L0`-`L3`).
fn parse_test_guard(
    cx: &Ctx,
    test: Option<&RawTest>,
) -> Result<Option<vm::lang::syntax::GuardLevel>, String> {
    test.and_then(|s| s.guard_level.clone())
        .map(|v| {
            vm::lang::syntax::GuardLevel::parse(&v).ok_or_else(|| {
                cx.err_at(
                    "test",
                    "guard_level",
                    format!("guard_level expects 0-3 or L0-L3, got \"{v}\""),
                )
            })
        })
        .transpose()
}

/// `[build] target` — the artifact directory.
fn parse_build_target(cx: &Ctx, build: Option<&RawBuild>) -> Result<Option<PathBuf>, String> {
    build
        .and_then(|b| b.target.clone())
        .map(|v| cx.resolve("build", "target", &v))
        .transpose()
}

/// `[header] paths` — directories searched for `<Name>.fitsh`.
fn parse_header_paths(cx: &Ctx, header: Option<RawHeader>) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    if let Some(list) = header.and_then(|h| h.paths) {
        for (i, p) in list.into_iter().enumerate() {
            out.push(cx.resolve("header", &format!("paths[{i}]"), &p)?);
        }
    }
    Ok(out)
}

/// `[node]` — api URL and optional space_cap ceilings for `fitshc check`.
fn parse_node(
    cx: &Ctx,
    node: Option<RawNode>,
) -> Result<(Option<String>, Option<NodeSpaceCap>), String> {
    let Some(node) = node else {
        return Ok((None, None));
    };
    let api = match node.api {
        Some(api) => {
            // IA-DEPLOY-01: the deploy quote fetch (`deploy::http_get`) speaks
            // plain HTTP only, so an `https://` api would load here and then be
            // guaranteed to fail at run time. Reject the scheme at load with a
            // directed message instead of deferring the failure.
            if api.starts_with("https://") {
                return Err(cx.err_at(
                    "node",
                    "api",
                    format!("api quotes only support http:// URLs, got \"{api}\""),
                ));
            }
            if api.starts_with("http://") {
                Some(api.trim_end_matches('/').to_string())
            } else {
                return Err(cx.err_at(
                    "node",
                    "api",
                    format!("api must be an http:// URL, got \"{api}\""),
                ));
            }
        }
        None => None,
    };
    let space_cap = node.space_cap.map(|c| NodeSpaceCap {
        contract_size: c.contract_size,
        function_size: c.function_size,
        calc_image_max: c.calc_image_max,
    });
    Ok((api, space_cap))
}

/// The validated `[deploy]` section.
struct DeploySection {
    fee: Option<String>,
    nonce: Option<u32>,
    construct_argv: Option<String>,
    periods: Option<u64>,
    protocol_cost: Option<Amount>,
    by: Option<String>,
    gas_max: Option<u8>,
}

fn parse_deploy(cx: &Ctx, deploy: Option<RawDeploy>) -> Result<DeploySection, String> {
    let deploy = deploy.as_ref();
    let fee = deploy.and_then(|d| d.fee.clone());
    if let Some(fee) = &fee {
        crate::amount_lit::parse_amount_lit(fee.as_str())
            .map_err(|e| cx.err_at("deploy", "fee", format!("invalid amount \"{fee}\": {e}")))?;
    }
    let nonce = deploy.and_then(|d| d.nonce);
    let construct_argv = deploy.and_then(|d| d.construct_argv.clone());
    if let Some(raw_argv) = &construct_argv {
        let hexpart = raw_argv
            .strip_prefix("0x")
            .or_else(|| raw_argv.strip_prefix("0X"))
            .ok_or_else(|| {
                cx.err_at(
                    "deploy",
                    "construct_argv",
                    format!("construct_argv must be 0x-prefixed bytes, got \"{raw_argv}\""),
                )
            })?;
        hex::decode(hexpart).map_err(|e| {
            cx.err_at(
                "deploy",
                "construct_argv",
                format!("construct_argv is not valid hex: {e}"),
            )
        })?;
    }
    let periods = deploy.and_then(|d| d.periods);
    if periods == Some(0) {
        return Err(cx.err_at("deploy", "periods", "periods must be at least 1".into()));
    }
    let protocol_cost = deploy
        .and_then(|d| d.protocol_cost.clone())
        .map(|v| {
            crate::amount_lit::parse_amount_lit(v.as_str()).map_err(|e| {
                cx.err_at(
                    "deploy",
                    "protocol_cost",
                    format!("invalid amount \"{v}\": {e}"),
                )
            })
        })
        .transpose()?;
    let by = deploy.and_then(|d| d.by.clone());
    if let Some(by) = &by {
        Address::from_readable(by)
            .map_err(|e| cx.err_at("deploy", "by", format!("invalid address \"{by}\": {e}")))?;
    }
    let gas_max = deploy.and_then(|d| d.gas_max);
    Ok(DeploySection {
        fee,
        nonce,
        construct_argv,
        periods,
        protocol_cost,
        by,
        gas_max,
    })
}

/// The validated `[unlock]` section (all fields, payments included).
struct UnlockSection {
    by: Option<String>,
    fee: Option<String>,
    gas_max: Option<u8>,
    unit: Option<String>,
    leaf: Option<String>,
    witness: Option<String>,
    signers: Vec<String>,
    hac: Vec<UnlockPay>,
    sat: Vec<UnlockPay>,
    asset: Vec<UnlockAsset>,
    diamond: Vec<UnlockDiamonds>,
}

fn parse_unlock(cx: &Ctx, unlock: Option<RawUnlock>) -> Result<UnlockSection, String> {
    let unlock = unlock.as_ref();
    let by = unlock.and_then(|u| u.by.clone());
    if let Some(by) = &by {
        Address::from_readable(by)
            .map_err(|e| cx.err_at("unlock", "by", format!("invalid address \"{by}\": {e}")))?;
    }
    let fee = unlock.and_then(|u| u.fee.clone());
    if let Some(fee) = &fee {
        crate::amount_lit::parse_amount_lit(fee.as_str())
            .map_err(|e| cx.err_at("unlock", "fee", format!("invalid amount \"{fee}\": {e}")))?;
    }
    let gas_max = unlock.and_then(|u| u.gas_max);
    let unit = unlock.and_then(|u| u.unit.clone());
    let leaf = unlock.and_then(|u| u.leaf.clone());
    if unlock.is_some_and(|u| u.witness.is_some() && u.argv.is_some()) {
        return Err(cx.err_at("unlock", "witness", "set witness or argv, not both".into()));
    }
    let witness = unlock.and_then(|u| u.witness.clone().or(u.argv.clone()));
    if let Some(raw) = &witness {
        crate::witness::parse_witness_text(raw).map_err(|e| cx.err_at("unlock", "witness", e))?;
    }
    let mut signers = Vec::new();
    if let Some(list) = unlock.and_then(|u| u.signers.clone()) {
        for raw_addr in list {
            Address::from_readable(&raw_addr).map_err(|e| {
                cx.err_at(
                    "unlock",
                    "signers",
                    format!("invalid address \"{raw_addr}\": {e}"),
                )
            })?;
            if signers.contains(&raw_addr) {
                return Err(cx.err_at(
                    "unlock",
                    "signers",
                    format!("signer {raw_addr} is listed twice"),
                ));
            }
            signers.push(raw_addr);
        }
    }
    let pay_to = |label: &str, to: &str| -> Result<String, String> {
        Address::from_readable(to)
            .map_err(|e| cx.err_at("unlock", label, format!("invalid address \"{to}\": {e}")))?;
        Ok(to.to_string())
    };
    let amount_text = |value: &toml::Value| -> String {
        match value {
            toml::Value::String(s) => s.clone(),
            toml::Value::Integer(n) => n.to_string(),
            other => other.to_string(),
        }
    };
    let mut hac = Vec::new();
    for pay in unlock.and_then(|u| u.hac.clone()).unwrap_or_default() {
        pay_to("hac", &pay.to)?;
        let amount = amount_text(&pay.amount);
        crate::amount_lit::parse_amount_lit(amount.as_str())
            .map_err(|e| cx.err_at("unlock", "hac", format!("invalid amount \"{amount}\": {e}")))?;
        hac.push(UnlockPay { to: pay.to, amount });
    }
    let mut sat = Vec::new();
    for pay in unlock.and_then(|u| u.sat.clone()).unwrap_or_default() {
        pay_to("sat", &pay.to)?;
        let amount = amount_text(&pay.amount);
        amount.parse::<u64>().map_err(|_| {
            cx.err_at(
                "unlock",
                "sat",
                format!("amount must be an integer, got \"{amount}\""),
            )
        })?;
        sat.push(UnlockPay { to: pay.to, amount });
    }
    let mut asset = Vec::new();
    for pay in unlock.and_then(|u| u.asset.clone()).unwrap_or_default() {
        pay_to("asset", &pay.to)?;
        asset.push(UnlockAsset {
            to: pay.to,
            serial: pay.serial,
            amount: pay.amount,
        });
    }
    let mut diamond = Vec::new();
    for pay in unlock.and_then(|u| u.diamond.clone()).unwrap_or_default() {
        pay_to("diamond", &pay.to)?;
        if pay.names.is_empty() {
            return Err(cx.err_at("unlock", "diamond", "names must not be empty".into()));
        }
        for name in &pay.names {
            field::DiamondName::from_readable(name).map_err(|e| {
                cx.err_at(
                    "unlock",
                    "diamond",
                    format!("invalid diamond \"{name}\": {e}"),
                )
            })?;
        }
        diamond.push(UnlockDiamonds {
            to: pay.to,
            names: pay.names,
        });
    }
    Ok(UnlockSection {
        by,
        fee,
        gas_max,
        unit,
        leaf,
        witness,
        signers,
        hac,
        sat,
        asset,
        diamond,
    })
}

/// `*.test.fitsh` files in `dir`, sorted by file name.
pub fn glob_test_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let rd = std::fs::read_dir(dir).map_err(|e| format!("reading {}: {e}", dir.display()))?;
    for ent in rd {
        let ent = ent.map_err(|e| format!("reading {}: {e}", dir.display()))?;
        let p = ent.path();
        let is_test = p
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.ends_with(".test.fitsh"))
            .unwrap_or(false);
        if p.is_file() && is_test {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

/// Resolve `fitshc test [path]` to one or more `*.test.fitsh` entries.
///
/// * omitted path — `[test] files` of the cwd toml, else `*.test.fitsh` next
///   to that toml, else `[project] main` when it is a test file
/// * directory — `[test] files` of that dir's toml if set, else glob
/// * file — must be `*.test.fitsh`
pub fn resolve_test_targets(cli: Option<&Path>) -> Result<Vec<PathBuf>, String> {
    match cli {
        None => {
            let cwd = std::env::current_dir().map_err(|e| format!("current dir: {e}"))?;
            let fcfg = load_flavored(&cwd, TomlFlavor::Debug)?;
            if !fcfg.test_files.is_empty() {
                return Ok(fcfg.test_files);
            }
            if let Some(main) = &fcfg.main
                && main
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".test.fitsh"))
            {
                return Ok(vec![main.clone()]);
            }
            let dir = fcfg
                .path
                .as_ref()
                .and_then(|p| p.parent())
                .unwrap_or(&fcfg.base_dir);
            let globbed = glob_test_files(dir)?;
            if globbed.is_empty() {
                return Err(
                    "missing <file.test.fitsh> (or a pack directory) and no [test] files \
                     in a fitsh.toml above the cwd"
                        .to_string(),
                );
            }
            Ok(globbed)
        }
        Some(p) if p.is_dir() => {
            let fcfg = load_flavored(p, TomlFlavor::Debug)?;
            if !fcfg.test_files.is_empty() {
                return Ok(fcfg.test_files);
            }
            let globbed = glob_test_files(p)?;
            if globbed.is_empty() {
                return Err(format!(
                    "no *.test.fitsh in {} and no [test] files in its fitsh.toml",
                    p.display()
                ));
            }
            Ok(globbed)
        }
        Some(p) => {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !name.ends_with(".test.fitsh") {
                return Err(format!(
                    "old step-DSL track retired; write <name>.test.fitsh or pass a pack \
                     directory — got '{}'",
                    p.display()
                ));
            }
            Ok(vec![p.to_path_buf()])
        }
    }
}

/// Resolve `fitshc build [file] [--all] [--unit Name]` to compile entries.
pub fn resolve_build_targets(
    cli: Option<&Path>,
    all: bool,
    cli_unit: Option<&str>,
    flavor: TomlFlavor,
) -> Result<Vec<BuildTarget>, String> {
    if all && cli_unit.is_some() {
        return Err(
            "fitshc build --all does not take --unit (put unit on each [project] entry)"
                .to_string(),
        );
    }
    if let Some(p) = cli {
        if p.is_dir() {
            let fcfg = load_flavored(p, flavor)?;
            return pack_targets(fcfg, all, cli_unit);
        }
        if all {
            return Err(
                "fitshc build --all does not take a file argument (pass a pack directory)"
                    .to_string(),
            );
        }
        return Ok(vec![BuildTarget {
            file: p.to_path_buf(),
            unit: cli_unit.map(str::to_string),
        }]);
    }
    let cwd = std::env::current_dir().map_err(|e| format!("current dir: {e}"))?;
    let fcfg = load_flavored(&cwd, flavor)?;
    pack_targets(fcfg, all, cli_unit)
}

fn pack_targets(
    fcfg: FitshToml,
    all: bool,
    cli_unit: Option<&str>,
) -> Result<Vec<BuildTarget>, String> {
    if all {
        if !fcfg.entries.is_empty() {
            return Ok(fcfg.entries);
        }
        if let Some(main) = fcfg.main {
            return Ok(vec![BuildTarget {
                file: main,
                unit: fcfg.main_unit,
            }]);
        }
        return Err(
            "fitshc build --all needs [project] entries (or main) in a fitsh.toml".to_string(),
        );
    }
    let file = fcfg.main.ok_or_else(|| {
        "missing <file.fitsh> and no [project] main in a fitsh.toml \
         (try --help)"
            .to_string()
    })?;
    Ok(vec![BuildTarget {
        file,
        unit: cli_unit.map(str::to_string).or(fcfg.main_unit),
    }])
}

/// CLI `--addr Name=addr` wins over `[addr]` of the same name.
pub fn merge_addrs(
    cli: BTreeMap<String, Address>,
    toml: &BTreeMap<String, Address>,
) -> Vec<(String, Address)> {
    let mut merged = toml.clone();
    merged.extend(cli);
    merged.into_iter().collect()
}

/// `[const]` values parsed through the ONE literal-form override grammar
/// ([`parse_const_scalar`]). A value that parses as none of the forms is an
/// error at toml load.
pub fn const_scalar_overrides(
    toml: &FitshToml,
) -> Result<Vec<(String, vm::fitshc::ConstOverride)>, String> {
    let mut out = Vec::new();
    for (name, raw) in &toml.consts {
        out.push((name.clone(), parse_const_scalar(name, raw)?));
    }
    Ok(out)
}

/// The ONE literal-form override parser (PLAN §value) shared by every override
/// source — `fitsh.toml [const]`, `state.json` const entries and CLI
/// `--const NAME=VAL`. Grammar (the `ArgLiteral` / `construct_argv` law):
/// `true`/`false` → bool, a decimal integer → integer, a readable address →
/// address, a `0x`-prefixed hex string (bare `0x` = the empty byte string)
/// → bytes.
pub fn parse_const_scalar(name: &str, raw: &str) -> Result<vm::fitshc::ConstOverride, String> {
    use vm::fitshc::ConstOverride;
    let text = raw.trim();
    if text == "true" {
        return Ok(ConstOverride::Bool(true));
    }
    if text == "false" {
        return Ok(ConstOverride::Bool(false));
    }
    if let Some(hexpart) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        if hexpart.len() % 2 == 0
            && let Ok(b) = hex::decode(hexpart)
        {
            return Ok(ConstOverride::Bytes(b));
        }
        return Err(format!(
            "const '{name}' = {raw:?} is not valid 0x-prefixed hex bytes"
        ));
    }
    if let Ok(n) = text.parse::<u128>() {
        return Ok(ConstOverride::Int(n));
    }
    if let Ok(addr) = Address::from_readable(text) {
        return Ok(ConstOverride::Address(addr));
    }
    Err(format!(
        "const '{name}' = {raw:?} is not a bool, integer, readable address, or 0x-hex bytes"
    ))
}

/// Exactly three dot-separated non-empty numeric components.
pub fn is_exact_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// CLI `--body name=path` wins over the `[body]` entry of the same name.
/// Both maps hold resolved paths.
pub fn merge_bodies(
    cli: BTreeMap<String, PathBuf>,
    toml: &BTreeMap<String, PathBuf>,
) -> BTreeMap<String, PathBuf> {
    let mut merged = toml.clone();
    merged.extend(cli);
    merged
}

// ---------- line-numbered errors ----------

/// 1-based line of the byte offset.
fn line_of(text: &str, byte: usize) -> usize {
    let byte = byte.min(text.len());
    text[..byte].matches('\n').count() + 1
}

/// Format a serde-level (unknown section/key, wrong type, syntax) error with
/// the line its span points at.
fn serde_err(path: &Path, text: &str, e: toml::de::Error) -> String {
    // IA-TESTFR-07: a duplicate `[table]` header renders (spanned or not) as
    // the toml crate's two-line "invalid table header / duplicate key `t` in
    // …" message — the second line carries no position. A light line scan
    // pins the SECOND header's line (and names the first), one message line,
    // same simple-scan precedent as `key_line` below.
    if e.message().contains("duplicate key")
        && let Some((name, line, first)) = duplicate_table_header(text)
    {
        return format!(
            "{}:{}: duplicate table header '{name}' (first defined at line {first})",
            path.display(),
            line
        );
    }
    match e.span() {
        Some(span) => format!(
            "{}:{}: {}",
            path.display(),
            line_of(text, span.start),
            e.message()
        ),
        None => format!("{}: {}", path.display(), e),
    }
}

/// The repeated `[table]` header of a hand-written fitsh.toml, if any:
/// `(rendered header, 1-based line of the second definition, line of the
/// first)`. Header lines only — a line whose first non-blank char is `[`,
/// with any trailing comment stripped; `[[array]]` spellings are tracked
/// under their own key so they never collide with `[array]`.
fn duplicate_table_header(text: &str) -> Option<(String, usize, usize)> {
    let mut seen: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for (i, raw) in text.lines().enumerate() {
        let t = raw.trim_start();
        if t.is_empty() || !t.starts_with('[') {
            continue;
        }
        let t = match t.find('#') {
            Some(pos) => t[..pos].trim_end(),
            None => t.trim_end(),
        };
        let key = if t.len() >= 4 && t.starts_with("[[") && t.ends_with("]]") {
            format!("[[{}]]", t[2..t.len() - 2].trim())
        } else if t.len() >= 2 && t.starts_with('[') && t.ends_with(']') {
            format!("[{}]", t[1..t.len() - 1].trim())
        } else {
            continue;
        };
        if let Some(first) = seen.get(&key) {
            return Some((key, i + 1, *first));
        }
        seen.insert(key, i + 1);
    }
    None
}

/// Format a semantic error (bad amount, bad periods, …) anchored at the
/// offending `key =` line. `section` `None` = root table.
fn err_at(path: &Path, text: &str, section: &str, key: &str, msg: String) -> String {
    let where_ = match key_line(text, section, key) {
        Some(line) => format!("{}:{line}", path.display()),
        None => path.display().to_string(),
    };
    format!("{where_}: [{section}] {msg}")
}

/// Locate the 1-based line of `key =` inside `[section]` (a simple line scan:
/// fitsh.toml is a small hand-written file).
fn key_line(text: &str, section: &str, key: &str) -> Option<usize> {
    let mut in_section = false;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#') {
            continue;
        }
        if let Some(rest) = t.strip_prefix('[') {
            let name = rest.trim_end().trim_end_matches(']').trim();
            in_section = name == section;
            continue;
        }
        if in_section
            && let Some((k, _)) = t.split_once('=')
            && k.trim().trim_matches('"').trim_matches('\'') == key
        {
            return Some(i + 1);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fitshc-toml-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }

    /// IA-TESTFR-07: the toml crate renders a duplicate `[table]` header as
    /// a two-line message ("invalid table header" + a spanless-looking
    /// "duplicate key `test` in document root" line), so the actionable
    /// part surfaced without a usable position. `serde_err` now pre-scans
    /// for the repeated header and emits ONE line naming it with the
    /// SECOND definition's line (and the first's).
    #[test]
    fn duplicate_table_header_error_carries_the_line() {
        let dir = tmp("dup-header");
        write(
            &dir,
            FITSH_TOML,
            "[test]\nstate = \"s.json\"\n\n[test]\nfiles = [\"a.test.fitsh\"]\n",
        );
        let err = match load(&dir) {
            Err(e) => e,
            Ok(_) => panic!("a duplicated [test] header must be rejected"),
        };
        assert!(err.contains(":4:"), "the second header's line: {err}");
        assert!(err.contains("duplicate table header '[test]'"), "{err}");
    }

    #[test]
    fn discover_walks_upward_and_takes_the_first() {
        let root = tmp("discover");
        std::fs::create_dir_all(root.join("a/b/c")).unwrap();
        let top = write(&root, FITSH_TOML, "[project]\nmain = \"x.fitsh\"\n");
        // First found from a/b/c is the root one; a nearer one wins.
        assert_eq!(discover(&root.join("a/b/c")), Some(top.clone()));
        let near = write(
            &root.join("a/b"),
            FITSH_TOML,
            "[project]\nmain = \"y.fitsh\"\n",
        );
        assert_eq!(discover(&root.join("a/b/c")), Some(near.clone()));
        assert_eq!(discover(&root.join("a/b")), Some(near));
        assert_eq!(discover(&root.join("a")), Some(top));
    }

    #[test]
    fn no_toml_yields_defaults() {
        let dir = tmp("none");
        let cfg = load(&dir).unwrap();
        assert!(cfg.path.is_none());
        assert!(cfg.main.is_none());
        assert!(cfg.rustc.is_none());
        assert!(cfg.target.is_none());
        assert_eq!(cfg.base_dir, dir);
    }

    #[test]
    fn parses_every_section_and_resolves_paths_against_the_toml_dir() {
        let dir = tmp("sections");
        write(
            &dir,
            FITSH_TOML,
            "[project]\nmain = \"contract.fitsh\"\n\
             entries = [\"App.fitsh\", \"MultiAddrCtrl.fitsh\"]\n\
             \n[toolchain]\nrustc = \"1.85.0\"\n\
             \n[body]\nfoo = \"src/foo_v2.fi\"\nbar = \"/abs/bar.fi\"\n\
             \n[build]\ntarget = \"out\"\nrequire_as_assert = false\n\
             \n[test]\nstate = \"tests/state.json\"\n\
             files = [\"a.test.fitsh\", \"b.test.fitsh\"]\n",
        );
        let cfg = load(&dir).unwrap();
        assert_eq!(
            cfg.main.as_deref(),
            Some(dir.join("contract.fitsh").as_path())
        );
        assert_eq!(
            cfg.entries,
            vec![
                BuildTarget {
                    file: dir.join("App.fitsh"),
                    unit: None
                },
                BuildTarget {
                    file: dir.join("MultiAddrCtrl.fitsh"),
                    unit: None
                },
            ]
        );
        assert_eq!(
            cfg.test_files,
            vec![dir.join("a.test.fitsh"), dir.join("b.test.fitsh")]
        );
        assert_eq!(cfg.rustc.as_deref(), Some("1.85.0"));
        assert_eq!(cfg.build_require_as_assert, Some(false));
        assert_eq!(cfg.body.get("foo").unwrap(), &dir.join("src/foo_v2.fi"));
        assert_eq!(cfg.body.get("bar").unwrap(), &PathBuf::from("/abs/bar.fi"));
        assert_eq!(
            cfg.test_state.as_deref(),
            Some(dir.join("tests/state.json").as_path())
        );
        assert_eq!(cfg.target.as_deref(), Some(dir.join("out").as_path()));
    }

    /// CHANGES C4 / C7: `[test] guard_level` parses through the ONE level
    /// grammar (`0`-`3` / `L0`-`L3`); absence stays `None` (the caller's CLI
    /// layer wins, then the compiler default L2).
    #[test]
    fn test_guard_level_key_parses_both_spellings() {
        let dir = tmp("guard_level");
        write(&dir, FITSH_TOML, "[test]\nguard_level = \"0\"\n");
        assert_eq!(
            load(&dir).unwrap().test_guard_level,
            Some(vm::lang::syntax::GuardLevel::L0)
        );
        write(&dir, FITSH_TOML, "[test]\nguard_level = \"L3\"\n");
        assert_eq!(
            load(&dir).unwrap().test_guard_level,
            Some(vm::lang::syntax::GuardLevel::L3)
        );
        write(&dir, FITSH_TOML, "[test]\nstate = \"s.json\"\n");
        assert_eq!(load(&dir).unwrap().test_guard_level, None);
    }

    /// A bad `[test] guard_level` value is a directed error (section + key +
    /// the accepted spellings), never a silent L2 fallthrough.
    #[test]
    fn test_guard_level_bad_value_is_directed() {
        let dir = tmp("guard_level_bad");
        write(&dir, FITSH_TOML, "[test]\nguard_level = \"L9\"\n");
        let err = load(&dir).unwrap_err();
        assert!(err.contains("guard_level expects 0-3 or L0-L3"), "{err}");
        assert!(err.contains("got \"L9\""), "{err}");
    }

    #[test]
    fn unknown_section_and_unknown_key_carry_line_numbers() {
        let dir = tmp("unknown");
        write(
            &dir,
            FITSH_TOML,
            "[project]\nmain = \"c.fitsh\"\n\n[deploys]\nfee = \"1:248\"\n",
        );
        let err = load(&dir).unwrap_err();
        assert!(err.contains("unknown field"), "{err}");
        assert!(err.contains(":4:"), "line number missing: {err}");

        write(&dir, FITSH_TOML, "[build]\ntarget = \"out\"\nmaks = true\n");
        let err = load(&dir).unwrap_err();
        assert!(err.contains("unknown field"), "{err}");
        assert!(err.contains(":3:"), "line number missing: {err}");
    }

    #[test]
    fn semantic_errors_carry_line_numbers() {
        let dir = tmp("semantic");
        write(&dir, FITSH_TOML, "[const]\nOWNER = \"not-an-address\"\n");
        let err = load(&dir).unwrap_err();
        assert!(err.contains("not a bool"), "{err}");

        write(&dir, FITSH_TOML, "[toolchain]\nrustc = \"1.85\"\n");
        let err = load(&dir).unwrap_err();
        assert!(err.contains("major.minor.patch"), "{err}");
        assert!(err.contains(":2:"), "line number missing: {err}");

        write(&dir, FITSH_TOML, "[const]\nN = true\n");
        assert!(load(&dir).is_ok());

        write(&dir, FITSH_TOML, "[test]\nassert_lines = true\n");
        let err = load(&dir).unwrap_err();
        assert!(err.contains("unknown field"), "{err}");
    }

    #[test]
    fn merge_bodies_cli_wins_by_name() {
        let toml = BTreeMap::from([
            ("foo".to_string(), PathBuf::from("/t/foo.fi")),
            ("bar".to_string(), PathBuf::from("/t/bar.fi")),
        ]);
        let cli = BTreeMap::from([("foo".to_string(), PathBuf::from("/c/foo_v2.fi"))]);
        let merged = merge_bodies(cli, &toml);
        assert_eq!(merged.get("foo").unwrap(), &PathBuf::from("/c/foo_v2.fi"));
        assert_eq!(merged.get("bar").unwrap(), &PathBuf::from("/t/bar.fi"));
        assert_eq!(merged.len(), 2);
    }

    #[test]
    fn overlay_unlock_payments_append_deduped() {
        // An overlay repeating a base payment must not silently double the
        // spend: every other list merged here (entries, test_files,
        // header_paths, signers) dedupes, and the lockscript pays each
        // entry, so a repeated entry would pay twice.
        let dir = tmp("overlay-unlock");
        write(
            &dir,
            FITSH_TOML,
            "[unlock]\n\
             hac = [{ to = \"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9\", amount = 5 }]\n\
             sat = [{ to = \"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9\", amount = 6 }]\n\
             asset = [{ to = \"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9\", serial = 1, amount = 2 }]\n\
             diamond = [{ to = \"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9\", names = [\"WTYUIA\"] }]\n",
        );
        write(
            &dir,
            "fitsh.debug.toml",
            "[unlock]\n\
             hac = [{ to = \"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9\", amount = 5 }, \
                    { to = \"QLbz7JHiBTtN3dkzAjuaRhnUFLgybGJom\", amount = 7 }]\n\
             sat = [{ to = \"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9\", amount = 6 }]\n\
             asset = [{ to = \"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9\", serial = 1, amount = 2 }]\n\
             diamond = [{ to = \"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9\", names = [\"WTYUIA\"] }]\n",
        );
        let cfg = load_flavored(&dir, TomlFlavor::Debug).unwrap();
        assert_eq!(
            cfg.unlock_hac,
            vec![
                UnlockPay {
                    to: "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9".into(),
                    amount: "5".into()
                },
                UnlockPay {
                    to: "QLbz7JHiBTtN3dkzAjuaRhnUFLgybGJom".into(),
                    amount: "7".into()
                },
            ]
        );
        assert_eq!(cfg.unlock_sat.len(), 1, "{:?}", cfg.unlock_sat);
        assert_eq!(cfg.unlock_asset.len(), 1, "{:?}", cfg.unlock_asset);
        assert_eq!(cfg.unlock_diamond.len(), 1, "{:?}", cfg.unlock_diamond);
    }

    #[test]
    fn exact_version_check() {
        assert!(is_exact_version("1.85.0"));
        assert!(is_exact_version("0.0.0"));
        assert!(!is_exact_version("1.85"));
        assert!(!is_exact_version("1.85.0.1"));
        assert!(!is_exact_version("1.85.x"));
        assert!(!is_exact_version("1.85.0-beta"));
        assert!(!is_exact_version(""));
    }

    #[test]
    fn empty_toml_is_all_defaults_but_anchored() {
        let dir = tmp("empty");
        write(&dir, FITSH_TOML, "# nothing configured\n");
        let cfg = load(&dir).unwrap();
        assert!(cfg.path.is_some());
        assert!(cfg.main.is_none());
        assert!(cfg.target.is_none());
        assert_eq!(cfg.base_dir, dir);
    }

    #[test]
    fn debug_overlay_overrides_scalars_and_maps_and_appends_lists() {
        let dir = tmp("overlay");
        write(
            &dir,
            FITSH_TOML,
            "[project]\nmain = \"App.fitsh\"\nentries = [\"App.fitsh\"]\n\
             [build]\nrequire_as_assert = false\n\
             [test]\nfiles = [\"a.test.fitsh\"]\n\
             [addr]\nLibMath = \"d6xDeezwCY8JnoVtLDME15NJFKCM3deja\"\n\
             [src]\nLibMath = \"libs/LibMath.fitsh\"\n\
             [const]\nOWNER_A = \"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9\"\n",
        );
        write(
            &dir,
            "fitsh.debug.toml",
            "[build]\nrequire_as_assert = true\n\
             [test]\nfiles = [\"b.test.fitsh\"]\n\
             [addr]\nSigLib = \"QLbz7JHiBTtN3dkzAjuaRhnUFLgybGJom\"\n\
             [src]\nSigLib = \"SigLib.fitsh\"\n\
             [const]\nOWNER_B = 7\n",
        );
        let release = load_flavored(&dir, TomlFlavor::Release).unwrap();
        assert_eq!(release.build_require_as_assert, Some(false));
        assert_eq!(release.test_files, vec![dir.join("a.test.fitsh")]);
        assert_eq!(release.addr.len(), 1);
        assert!(release.addr.contains_key("LibMath"));
        assert!(!release.addr.contains_key("SigLib"));
        assert!(release.overlay_path.is_none());

        let debug = load_flavored(&dir, TomlFlavor::Debug).unwrap();
        assert_eq!(debug.build_require_as_assert, Some(true));
        assert_eq!(
            debug.test_files,
            vec![dir.join("a.test.fitsh"), dir.join("b.test.fitsh")]
        );
        assert!(debug.addr.contains_key("LibMath"));
        assert!(debug.addr.contains_key("SigLib"));
        assert_eq!(
            debug.src.get("LibMath").unwrap(),
            &dir.join("libs/LibMath.fitsh")
        );
        assert_eq!(debug.src.get("SigLib").unwrap(), &dir.join("SigLib.fitsh"));
        assert_eq!(
            debug.consts.get("OWNER_A").map(String::as_str),
            Some("1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9")
        );
        assert_eq!(debug.consts.get("OWNER_B").map(String::as_str), Some("7"));
        assert!(
            debug
                .overlay_path
                .as_ref()
                .is_some_and(|p| p.ends_with("fitsh.debug.toml"))
        );
    }

    #[test]
    fn node_api_https_is_rejected_as_unsupported() {
        // IA-DEPLOY-01: the quote fetch (`deploy::http_get`) speaks plain
        // HTTP only, so an `https://` api used to load fine here and was
        // guaranteed to fail at deploy time. The config layer now rejects
        // the scheme it cannot honor.
        let dir = tmp("api-https");
        write(
            &dir,
            FITSH_TOML,
            "[node]\napi = \"https://node.example:9334\"\n",
        );
        let err = load(&dir).unwrap_err();
        assert!(
            err.contains("api quotes only support http:// URLs"),
            "{err}"
        );
        assert!(err.contains("\"https://node.example:9334\""), "{err}");
        assert!(err.contains(": [node] "), "{err}");
        assert!(err.contains(":2:"), "the api line: {err}");
    }

    #[test]
    fn node_api_http_is_kept_with_trailing_slash_trimmed() {
        let dir = tmp("api-http");
        write(
            &dir,
            FITSH_TOML,
            "[node]\napi = \"http://127.0.0.1:9334/\"\n",
        );
        let cfg = load(&dir).unwrap();
        assert_eq!(cfg.node_api.as_deref(), Some("http://127.0.0.1:9334"));
    }
}
