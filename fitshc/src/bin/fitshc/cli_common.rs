//! Shared CLI infrastructure of the `fitshc` subcommands.
//!
//! One internal module (declared by `main.rs`, consumed by the sibling
//! subcommand modules through the bin root's glob re-import) holding:
//!
//! - [`CommonArgs`] — the flag surface shared by build/burn/verify plus the
//!   kernel commands (pack/image/run): one parser, one place per flag's
//!   subcommand-validity wording;
//! - path/target-dir resolution ([`lex_abs`], [`default_artifact`],
//!   [`artifact_dir`]) — the `<target>/<flavor>/<unit>.*` artifact layout
//!   every command reads and writes;
//! - the unit/name laws ([`check_path_safe_name`],
//!   [`check_instance_label`], [`select_unit`]);
//! - compile-flag resolution shared by the `.fitsh` lanes
//!   ([`resolve_rewrites`], [`resolve_state_arg`]);
//! - the binding-chain primitives of the ONE burn law ([`upsert`],
//!   [`upsert_addr`], [`unmatched_bindings`], [`warn_unmatched`],
//!   [`record_bindings_from_json`]) — build/burn/verify all fold the same
//!   `fitsh.toml < --state < --const/--addr` layer stack through them.
//!
//! Dependency direction: bins consume the `fitshc` lib; the lib never
//! reaches back into this module. Everything here is crate-private.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use fitshc::fitshcfg::{self, FitshToml};
use fitshc::meta::{MemSpec, ProfileName};
use fitshc::resolve::ElfDefaults;

pub(crate) struct CommonArgs {
    pub(crate) rest: Vec<String>,
    pub(crate) overrides: BTreeMap<String, PathBuf>,
    /// `--body name=path` (repeatable): body file of a bodyless
    /// `function`/`abstract` declaration (T2).
    pub(crate) body_overrides: BTreeMap<String, PathBuf>,
    /// `--header-check`: opt-in T3 cross-contract call checks
    /// (`build`/`verify`; golden T7 C2 — default OFF, a wrong-name /
    /// wrong-visibility call fails at runtime with the deterministic
    /// call-dispatch error instead).
    pub(crate) header_check: bool,
    /// `--prefer-artifacts` (alias `--use-cache`): prebuilt `.hcf1`/`.elf`
    /// artifacts win over the sources.
    pub(crate) prefer_artifacts: bool,
    /// `--no-cache` / `FITSHC_NO_CACHE=1`: skip the shared kernel build cache.
    pub(crate) no_cache: bool,
    pub(crate) strict: bool,
    pub(crate) elf_defaults: ElfDefaults,
    pub(crate) target_dir: Option<PathBuf>,
    pub(crate) out: Option<String>,
    pub(crate) verbose: bool,
    /// `image`/`run`: kernel takes only `out`.
    pub(crate) no_input: bool,
    /// `image`: print `0x` + hex of the container on stdout.
    pub(crate) hex: bool,
    /// verify: the `<stem>.code` or `<unit>.lockscript` file to compare against.
    pub(crate) code: Option<String>,
    /// `--guard-level <0-3|L0-L3>` (build/verify): the runtime guard level
    /// (CHANGES C4, plan §2.4). None = compiler default L2. Recorded in
    /// build.json `flags.guard_level`; verify must match the level the
    /// artifact was built with.
    pub(crate) guard_level: Option<vm::lang::syntax::GuardLevel>,
    /// `--require-as-assert` / `--no-require-as-assert`.
    pub(crate) require_as_assert: Option<bool>,
    /// `--assert-as-require-line` / `--no-assert-as-require-line`.
    pub(crate) assert_as_require_line: Option<bool>,
    /// `--debug` / `--release`. `None` = subcommand default.
    pub(crate) flavor_debug: Option<bool>,
    /// `--unit Name`.
    pub(crate) unit: Option<String>,
    /// `fitshc build --all`: compile every `[project] entries` unit.
    pub(crate) all: bool,
    /// `--addr Name=address` (repeatable).
    pub(crate) addrs: BTreeMap<String, field::Address>,
    /// `--const NAME=VAL` (repeatable; `build` only) — parsed through the
    /// ONE literal-form override grammar (`fitshcfg::parse_const_scalar`).
    pub(crate) consts: BTreeMap<String, vm::fitshc::ConstOverride>,
    /// `--header-path` directories, appended after `[header] paths`.
    pub(crate) header_paths: Vec<PathBuf>,
    /// `--state <file>` (burn): the chain state JSON whose `const`/`addr`
    /// entries ride the binding chain (priority level 3).
    pub(crate) state: Option<String>,
    /// `--require-burn` / `--no-fallback` (build/burn; fsr/c9d review D5):
    /// refuse the recompile fallback — every binding must burn into the
    /// template or the command fails with no artifact served. On `burn` it
    /// additionally refuses a zero-hit face (no binding hit the unit) and
    /// unmatched bindings; `build` keeps zero-hit legal (an `--all` pack
    /// shares one chain across units).
    pub(crate) require_burn: bool,
    /// `-h` / `--help` seen on a subcommand with a dedicated help page
    /// (`build` / `verify`): the caller prints its usage and exits 0.
    /// Other subcommands answer the directed no-per-command-help error
    /// right here at parse time.
    pub(crate) help: bool,
}

impl CommonArgs {
    pub(crate) fn parse(args: &[String], sub: &str) -> Result<CommonArgs, String> {
        let mut me = CommonArgs {
            rest: Vec::new(),
            overrides: BTreeMap::new(),
            body_overrides: BTreeMap::new(),
            header_check: false,
            prefer_artifacts: false,
            no_cache: false,
            strict: false,
            elf_defaults: ElfDefaults::default(),
            target_dir: None,
            out: None,
            verbose: false,
            no_input: false,
            hex: false,
            code: None,
            guard_level: None,
            require_as_assert: None,
            assert_as_require_line: None,
            flavor_debug: None,
            unit: None,
            all: false,
            addrs: BTreeMap::new(),
            consts: BTreeMap::new(),
            header_paths: Vec::new(),
            help: false,
            state: None,
            require_burn: false,
        };
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            macro_rules! val {
                ($what:expr) => {{
                    i += 1;
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| format!("missing value for {}", $what))?
                }};
            }
            match a.as_str() {
                "--calc" => {
                    if sub != "build" && sub != "verify" {
                        return Err(format!(
                            "--calc is not valid for `{sub}` (it overrides kernels of a .fitsh build)"
                        ));
                    }
                    let v = val!("--calc");
                    let (name, path) = v
                        .split_once('=')
                        .ok_or("--calc expects name=path (e.g. --calc kernel=./kernel.hcf1)")?;
                    me.overrides
                        .insert(name.trim().to_string(), PathBuf::from(path.trim()));
                }
                "--body" => {
                    if sub != "build" && sub != "verify" {
                        return Err(format!(
                            "--body is not valid for `{sub}` (it supplies the body file of a .fitsh build)"
                        ));
                    }
                    let v = val!("--body");
                    let (name, path) = v
                        .split_once('=')
                        .ok_or("--body expects name=path (e.g. --body foo=./foo.fi)")?;
                    me.body_overrides
                        .insert(name.trim().to_string(), PathBuf::from(path.trim()));
                }
                "--header-path" => {
                    if sub != "build" && sub != "verify" {
                        return Err(format!("--header-path is not valid for `{sub}`"));
                    }
                    me.header_paths.push(PathBuf::from(val!("--header-path")));
                }
                "--header-check" => {
                    if sub != "build" && sub != "verify" {
                        return Err(format!(
                            "--header-check is not valid for `{sub}` (it runs the \
                             cross-contract checks of a .fitsh build/verify)"
                        ));
                    }
                    me.header_check = true;
                }
                "--guard-level" => {
                    if sub != "build" && sub != "verify" {
                        return Err(format!(
                            "--guard-level is not valid for `{sub}` (it selects the \
                             runtime guard level of a .fitsh build/verify)"
                        ));
                    }
                    let v = val!("--guard-level");
                    me.guard_level =
                        Some(vm::lang::syntax::GuardLevel::parse(&v).ok_or_else(|| {
                            format!("--guard-level expects 0-3 or L0-L3, got '{v}'")
                        })?);
                }
                "--prefer-artifacts" => {
                    if sub != "build" && sub != "verify" {
                        return Err(format!(
                            "--prefer-artifacts is not valid for `{sub}` (it prefers the prebuilt \
                             artifacts of a .fitsh build)"
                        ));
                    }
                    me.prefer_artifacts = true;
                }
                "--use-cache" => {
                    if sub != "build" && sub != "verify" {
                        return Err(format!(
                            "--use-cache is not valid for `{sub}` (it prefers the prebuilt \
                             artifacts of a .fitsh build)"
                        ));
                    }
                    eprintln!(
                        "note: `--use-cache` is deprecated; use `--prefer-artifacts` \
                         (artifact preference, not the shared kernel build cache)"
                    );
                    me.prefer_artifacts = true;
                }
                "--no-cache" => {
                    if sub != "build" && sub != "image" && sub != "run" && sub != "burn" {
                        return Err(format!(
                            "--no-cache is not valid for `{sub}` (it disables the shared \
                             kernel build cache)"
                        ));
                    }
                    me.no_cache = true;
                }
                "--strict" => me.strict = true,
                "--in" => {
                    if sub == "image" {
                        return Err(
                            "--in is not valid for `image`; set `// fitshc: input_max` in the .rs"
                                .into(),
                        );
                    }
                    let v = val!("--in");
                    me.elf_defaults.input_max = v
                        .parse()
                        .map_err(|_| format!("--in expects an integer byte size, got '{v}'"))?;
                }
                "--out" => {
                    if sub == "image" {
                        return Err(
                            "--out is not valid for `image`; set `// fitshc: output_max` in the .rs"
                                .into(),
                        );
                    }
                    let v = val!("--out");
                    me.elf_defaults.output_max = v
                        .parse()
                        .map_err(|_| format!("--out expects an integer byte size, got '{v}'"))?;
                }
                "--profile" => {
                    if sub == "image" {
                        return Err(
                            "--profile is not valid for `image`; set `// fitshc: profile` in the .rs"
                                .into(),
                        );
                    }
                    let v = val!("--profile");
                    me.elf_defaults.profile = ProfileName::parse(&v).ok_or_else(|| {
                        format!("unknown profile '{v}' (expected rv64im|rv64imb|rv64imc|rv64imcb)")
                    })?;
                    // rv64im / rv64imb / rv64imc / rv64imcb are all admitted
                    // by the chain; hash stays rejected (see --hash).
                }
                "--mem" => {
                    if sub == "image" {
                        return Err(
                            "--mem is not valid for `image`; set `// fitshc: mem_kib` in the .rs"
                                .into(),
                        );
                    }
                    let v = val!("--mem");
                    me.elf_defaults.mem = if v == "auto" {
                        MemSpec::Auto
                    } else {
                        MemSpec::KiB(v.parse().map_err(|_| {
                            format!("--mem expects 'auto' or an integer KiB size, got '{v}'")
                        })?)
                    };
                }
                "--hash" => {
                    return Err("hash ecalls are not admitted in v1".into());
                }
                "--no-input" => {
                    if sub != "image" && sub != "run" {
                        return Err(format!("--no-input is not valid for `{sub}`"));
                    }
                    me.no_input = true;
                }
                "--hex" => {
                    if sub != "image" {
                        return Err(format!(
                            "--hex is not valid for `{sub}` (it prints an image container)"
                        ));
                    }
                    me.hex = true;
                }
                "--target" => {
                    me.target_dir = Some(PathBuf::from(val!("--target")));
                }
                "-o" | "--output" => {
                    if sub == "verify" {
                        return Err("-o is not valid for `verify`; pass --code <file>".into());
                    }
                    me.out = Some(val!("-o"));
                }
                "--verbose" | "-v" => me.verbose = true,
                "--all" => {
                    if sub != "build" {
                        return Err(format!(
                            "--all is not valid for `{sub}` (only `fitshc build --all`)"
                        ));
                    }
                    me.all = true;
                }
                "--unit" => {
                    if sub != "build" && sub != "verify" && sub != "burn" {
                        return Err(format!("--unit is not valid for `{sub}`"));
                    }
                    me.unit = Some(val!("--unit"));
                }
                "--state" => {
                    if sub != "burn" && sub != "verify" {
                        return Err(format!(
                            "--state is not valid for `{sub}` (it names the chain state \
                             JSON whose const/addr entries ride the burn/verify binding chain)"
                        ));
                    }
                    me.state = Some(val!("--state"));
                }
                "--addr" => {
                    if sub != "build" && sub != "verify" && sub != "burn" {
                        return Err(format!("--addr is not valid for `{sub}`"));
                    }
                    let v = val!("--addr");
                    let (name, addr) = v
                        .split_once('=')
                        .ok_or("--addr expects Name=address (e.g. --addr LibMath=d6x…)")?;
                    let adr = field::Address::from_readable(addr.trim())
                        .map_err(|e| format!("--addr {name}: invalid address '{addr}': {e}"))?;
                    if !adr.is_contract() {
                        return Err(format!(
                            "--addr {}: address {} must be CONTRACT type",
                            name.trim(),
                            addr.trim()
                        ));
                    }
                    me.addrs.insert(name.trim().to_string(), adr);
                }
                "--const" => {
                    if sub != "build" && sub != "burn" && sub != "verify" {
                        return Err(format!(
                            "--const is not valid for `{sub}` (it overrides a const \
                             overlay value of a .fitsh build)"
                        ));
                    }
                    let v = val!("--const");
                    let (name, raw) = v.split_once('=').ok_or(
                        "--const expects NAME=VAL (e.g. --const OWNER_A=1Mz…, --const \
                         FLAG=true, --const K=0x0a0b)",
                    )?;
                    let over = fitshcfg::parse_const_scalar(name.trim(), raw.trim())
                        .map_err(|e| format!("--const: {e}"))?;
                    me.consts.insert(name.trim().to_string(), over);
                }
                "--debug" => {
                    if me.flavor_debug == Some(false) {
                        return Err("--debug and --release are mutually exclusive".into());
                    }
                    me.flavor_debug = Some(true);
                }
                "--release" => {
                    if me.flavor_debug == Some(true) {
                        return Err("--debug and --release are mutually exclusive".into());
                    }
                    me.flavor_debug = Some(false);
                }
                "--assert-as-require-line" => me.assert_as_require_line = Some(true),
                "--no-assert-as-require-line" => me.assert_as_require_line = Some(false),
                "--code" => {
                    if sub != "verify" {
                        return Err(format!(
                            "--code is not valid for `{sub}` (it names the .code of `fitshc verify`)"
                        ));
                    }
                    me.code = Some(val!("--code"));
                }
                "--require-as-assert" => me.require_as_assert = Some(true),
                "--no-require-as-assert" => me.require_as_assert = Some(false),
                // fsr/c9d review D5: refuse the recompile fallback — the
                // artifact must be the burned template or the command fails.
                "--require-burn" | "--no-fallback" => {
                    if sub != "build" && sub != "burn" {
                        return Err(format!(
                            "--require-burn is not valid for `{sub}` (it refuses the \
                             recompile fallback of a binding-carrying build/burn)"
                        ));
                    }
                    me.require_burn = true;
                }
                // F8.1 precedent (test): `--help` is a flag of its own even
                // where no per-command help page exists — the generic
                // unknown-flag answer used to self-reference ("try --help"
                // after refusing '--help'). The generic message below stays
                // verbatim (pinned by fitshc-tests e2e_build).
                "--help" | "-h" => {
                    if sub == "build" || sub == "verify" {
                        me.help = true; // caller prints its usage page, exits 0
                    } else {
                        return Err(format!(
                            "no per-command help for `{sub}`; see `fitshc --help`"
                        ));
                    }
                }
                other if other.starts_with("--") => {
                    return Err(format!("unknown flag '{other}' (try --help)"));
                }
                _ => me.rest.push(a.clone()),
            }
            i += 1;
        }
        Ok(me)
    }
}

/// Absolute path with `.` and `..` removed, without requiring the file to exist.
pub(crate) fn lex_abs(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir().unwrap_or_default().join(path)
    };
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// fsr/c9d review D7(a): a unit/instance name lands in an artifact FILE name
/// (`<Unit>@<instance>.code|.lockscript`), so it must never carry path
/// structure. The path-safe law is the floor every `--unit` consumer
/// (build/burn/verify/deploy/unlock) applies — source identifiers may use
/// any spelling, but never one that escapes the artifact directory.
pub(crate) fn check_path_safe_name(what: &str, name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err(format!("{what} must be non-empty"));
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(format!(
            "{what} '{name}' must not contain path separators or '..'"
        ));
    }
    Ok(())
}

/// fsr/c9d review D7(a): the instance label is a user-invented name — the
/// strict charset `[A-Za-z0-9_.-]`, no leading `.`, no `..` on top of the
/// path-safe floor. (`fitshc burn`'s `Unit@instance` spec; `verify` applies
/// the same law to its `Unit@instance` spelling.)
pub(crate) fn check_instance_label(what: &str, name: &str) -> Result<(), String> {
    check_path_safe_name(what, name)?;
    if name.starts_with('.') {
        return Err(format!("{what} '{name}' must not start with '.'"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err(format!(
            "{what} '{name}' carries a character outside the instance charset \
             [A-Za-z0-9_.-]"
        ));
    }
    Ok(())
}

pub(crate) fn resolve_rewrites(
    flavor_debug: bool,
    assert_cli: Option<bool>,
    require_cli: Option<bool>,
    toml_require: Option<bool>,
    toml_assert: Option<bool>,
) -> Result<(bool, bool), String> {
    let require_as_assert = require_cli.unwrap_or(toml_require.unwrap_or(false));
    let assert_as_require_line = assert_cli.unwrap_or(toml_assert.unwrap_or(flavor_debug));
    if assert_as_require_line && require_as_assert {
        return Err(
            "--assert-as-require-line and --require-as-assert are mutually exclusive".into(),
        );
    }
    Ok((assert_as_require_line, require_as_assert))
}

pub(crate) fn select_unit<'a>(
    tests: &'a vm::fitshc::TopLevelTests,
    unit: Option<&str>,
) -> Result<&'a vm::fitshc::Principal, String> {
    if tests.units_order.is_empty() {
        return Err("no contract or lockscript to emit".into());
    }
    match unit {
        Some(name) => tests
            .units_order
            .iter()
            .find(|p| p.name() == name)
            .ok_or_else(|| {
                let have: Vec<&str> = tests.units_order.iter().map(|p| p.name()).collect();
                format!("unit '{name}' not found (have: {})", have.join(", "))
            }),
        None => Ok(tests.units_order.last().unwrap()),
    }
}

pub(crate) fn default_artifact(
    src: &Path,
    name: &str,
    target_cli: Option<&Path>,
) -> Result<PathBuf, String> {
    let fcfg = fitshcfg::load_for_entry(src)
        .unwrap_or_else(|_| fitshcfg::defaults(src.parent().unwrap_or(Path::new("."))));
    // WP4: `--target` steers the default output root of image/pack too
    // (default: fitsh.toml [build] target, else <toml dir>/target/release).
    Ok(artifact_dir(&fcfg, target_cli, false)?.join(name))
}

/// The `<target>/<flavor>/` artifact directory of one command invocation:
/// `--target` wins, then fitsh.toml `[build] target`, then
/// `<fitsh.toml dir>/target` — the flavor subdirectory (`debug`/`release`)
/// is appended (the layout of every emitted artifact:
/// `<target>/<flavor>/<unit>.*`).
pub(crate) fn artifact_dir(
    fcfg: &FitshToml,
    cli: Option<&Path>,
    debug: bool,
) -> Result<PathBuf, String> {
    let base = if let Some(dir) = cli {
        dir.to_path_buf()
    } else if let Some(dir) = &fcfg.target {
        dir.clone()
    } else {
        fcfg.base_dir.join("target")
    };
    Ok(base.join(if debug { "debug" } else { "release" }))
}

/// T8 wiring point for the T6 subcommands: `--state` absent → fall back to
/// fitsh.toml `[test] state` (already resolved against the toml's directory
/// by `fitshcfg::load_for_entry`); no toml / no `[test]` → `None` (empty
/// state `{}`). A malformed fitsh.toml surfaces, same as `build`.
pub(crate) fn resolve_state_arg(
    entry: &Path,
    explicit: &Option<String>,
    flavor: fitshcfg::TomlFlavor,
) -> Result<Option<String>, String> {
    if let Some(p) = explicit {
        return Ok(Some(p.clone()));
    }
    let fcfg = fitshcfg::load_for_entry_flavor(entry, flavor)?;
    Ok(fcfg.test_state.map(|p| p.display().to_string()))
}

/// The only `<stem><suffix>` file in `dir` (deploy/unlock pick their unit
/// artifact this way when neither `--unit` nor the toml names one). `keep`
/// filters stems — unlock excludes the `<address>.lockscript.json` archive
/// names (an address stem is not a unit). The error wording is pinned: it
/// names the suffix, points at `fitshc build` and the `--unit` escape.
pub(crate) fn sole_stem(
    dir: &Path,
    suffix: &str,
    keep: impl Fn(&str) -> bool,
) -> Result<String, String> {
    let mut names = Vec::new();
    if dir.is_dir() {
        for ent in fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
            let ent = ent.map_err(|e| format!("read {}: {e}", dir.display()))?;
            let name = ent.file_name().to_string_lossy().into_owned();
            if let Some(stem) = name.strip_suffix(suffix)
                && keep(stem)
            {
                names.push(stem.to_string());
            }
        }
    }
    names.sort();
    match names.len() {
        1 => Ok(names.remove(0)),
        0 => Err(format!(
            "no {suffix} in {} — run fitshc build first, or pass --unit",
            dir.display()
        )),
        _ => Err(format!(
            "pass --unit Name ({} contains {})",
            dir.display(),
            names.join(", ")
        )),
    }
}

// ===========================================================================
// Shared resolution helpers (flavor / entry / strict / header paths)
// ===========================================================================

/// The `.toml` flavor a `--debug`/`--release` pair selects (`debug` comes
/// from `CommonArgs::flavor_debug` or the subcommand's own default).
pub(crate) fn flavor_of(debug: bool) -> fitshcfg::TomlFlavor {
    if debug {
        fitshcfg::TomlFlavor::Debug
    } else {
        fitshcfg::TomlFlavor::Release
    }
}

/// Entry resolution shared by burn/verify: an explicit `<file.fitsh>`
/// positional wins (its flavored toml face is loaded); without one the entry
/// is the `[project] main` of the first fitsh.toml above the cwd — and that
/// toml's face is returned so the command reads one config, not two.
pub(crate) fn resolve_entry_file(
    rest_first: Option<&String>,
    flavor: fitshcfg::TomlFlavor,
) -> Result<(String, FitshToml), String> {
    match rest_first {
        Some(f) => {
            let fcfg = fitshcfg::load_for_entry_flavor(Path::new(f), flavor)?;
            Ok((f.clone(), fcfg))
        }
        None => {
            let cwd = env::current_dir().map_err(|e| format!("current dir: {e}"))?;
            let fcfg = fitshcfg::load_flavored(&cwd, flavor)?;
            let main = fcfg.main.clone().ok_or_else(|| {
                "missing <file.fitsh> and no [project] main in a fitsh.toml above the cwd \
                 (try --help)"
                    .to_string()
            })?;
            Ok((main.display().to_string(), fcfg))
        }
    }
}

/// `--strict` OR the fitsh.toml `[toolchain] strict` face (CLI wins by
/// being an OR — either source arms the strict kernel builds).
pub(crate) fn resolve_strict(cli_strict: bool, fcfg: &FitshToml) -> bool {
    cli_strict || fcfg.toolchain_strict.unwrap_or(false)
}

/// The header search path: fitsh.toml `[header] paths` first, then the CLI
/// `--header-path` directories (build/verify/burn share the order).
pub(crate) fn merge_header_paths(fcfg: &FitshToml, cli: &[PathBuf]) -> Vec<PathBuf> {
    let mut header_paths = fcfg.header_paths.clone();
    header_paths.extend(cli.iter().cloned());
    header_paths
}

// ===========================================================================
// Binding-chain primitives of the ONE burn law (build / burn / verify)
// ===========================================================================

/// The value road of the unified binding chain, low → high: fitsh.toml
/// `[const]` first, then the state JSON's const entries (`state_path` is
/// already resolved by the caller — burn falls back to `[test] state`,
/// verify applies `--state` only), then the CLI `--const`. Returns the
/// chain and the parsed state (the address road folds the state's anchor
/// entries separately, through [`fold_addr_chain`]).
pub(crate) fn fold_const_chain(
    fcfg: &FitshToml,
    cli_consts: &BTreeMap<String, vm::fitshc::ConstOverride>,
    state_path: Option<String>,
) -> Result<
    (
        Vec<(String, vm::fitshc::ConstOverride)>,
        Option<fitshc::teststate::StateJson>,
    ),
    String,
> {
    let mut chain_consts = fitshcfg::const_scalar_overrides(fcfg)?;
    let mut state = None;
    if let Some(state_path) = state_path {
        let text =
            fs::read_to_string(&state_path).map_err(|e| format!("reading {state_path}: {e}"))?;
        let parsed = fitshc::teststate::parse_state_json(&text)
            .map_err(|e| format!("parsing {state_path}: {e}"))?;
        for (n, v) in fitshc::testrt_front::state_const_layer(&parsed) {
            upsert(&mut chain_consts, n, v);
        }
        state = Some(parsed);
    }
    for (n, v) in cli_consts {
        upsert(&mut chain_consts, n.clone(), v.clone());
    }
    Ok((chain_consts, state))
}

/// The address road of the unified binding chain, low → high (the D2 order
/// every lane shares): the const chain's Address values seed the road first,
/// then fitsh.toml `[addr]`, then the state.json anchor entries, then the
/// CLI `--addr` — each layer upserts over the previous by name.
pub(crate) fn fold_addr_chain(
    chain_consts: &[(String, vm::fitshc::ConstOverride)],
    toml_addrs: &BTreeMap<String, field::Address>,
    state: Option<&fitshc::teststate::StateJson>,
    cli_addrs: &BTreeMap<String, field::Address>,
) -> Vec<(String, field::Address)> {
    let mut chain_addrs: Vec<(String, field::Address)> = Vec::new();
    for (n, v) in chain_consts {
        if let vm::fitshc::ConstOverride::Address(a) = v {
            upsert_addr(&mut chain_addrs, n.clone(), *a);
        }
    }
    for (n, a) in toml_addrs {
        upsert_addr(&mut chain_addrs, n.clone(), *a);
    }
    if let Some(state) = state {
        for w in &state.addr {
            if let fitshc::teststate::WorldAddrForm::Anchor(a) = &w.form
                && vm::ContractAddress::from_addr(*a).is_ok()
            {
                upsert_addr(&mut chain_addrs, w.name.clone(), *a);
            }
        }
    }
    for (n, a) in cli_addrs {
        upsert_addr(&mut chain_addrs, n.clone(), *a);
    }
    chain_addrs
}

pub(crate) fn upsert(
    layer: &mut Vec<(String, vm::fitshc::ConstOverride)>,
    name: String,
    value: vm::fitshc::ConstOverride,
) {
    if let Some(slot) = layer.iter_mut().find(|(n, _)| n == &name) {
        slot.1 = value;
    } else {
        layer.push((name, value));
    }
}

pub(crate) fn upsert_addr(
    layer: &mut Vec<(String, field::Address)>,
    name: String,
    addr: field::Address,
) {
    if let Some(slot) = layer.iter_mut().find(|(n, _)| n == &name) {
        slot.1 = addr;
    } else {
        layer.push((name, addr));
    }
}

/// The unmatched-binding report (plan task 9 + fsr/c9d review D5): a chain
/// name that hits no slot of this unit is another unit's business in the
/// build loop — a burn names exactly ONE unit, so it warns (and
/// `--require-burn` refuses). `wrong_typed` carries the D1(b) corner: a
/// chain value that hit THIS unit's address slot carrying a non-address
/// value — the unified table skips it (a same-named const of another unit),
/// and the skip must stay visible instead of counting as a silent hit.
pub(crate) struct UnmatchedBindings {
    pub consts: Vec<String>,
    pub addrs: Vec<String>,
    pub wrong_typed: Vec<String>,
}

pub(crate) fn unmatched_bindings(
    chain_consts: &[(String, vm::fitshc::ConstOverride)],
    chain_addrs: &[(String, field::Address)],
    value_slots: &[String],
    addr_slots: &[String],
) -> UnmatchedBindings {
    let mut consts = Vec::new();
    let mut wrong_typed = Vec::new();
    for (n, v) in chain_consts {
        let is_value_slot = value_slots.iter().any(|s| s == n);
        let is_addr_slot = addr_slots.iter().any(|s| s == n);
        if !is_value_slot && !is_addr_slot {
            consts.push(n.clone());
        } else if !is_value_slot
            && is_addr_slot
            && !matches!(v, vm::fitshc::ConstOverride::Address(_))
        {
            wrong_typed.push(n.clone());
        }
    }
    let mut addrs = Vec::new();
    for (n, _) in chain_addrs {
        if !value_slots.iter().any(|s| s == n) && !addr_slots.iter().any(|s| s == n) {
            addrs.push(n.clone());
        }
    }
    UnmatchedBindings {
        consts,
        addrs,
        wrong_typed,
    }
}

/// The unmatched-binding warning face (plan task 9): same report, printed.
pub(crate) fn warn_unmatched(
    chain_consts: &[(String, vm::fitshc::ConstOverride)],
    chain_addrs: &[(String, field::Address)],
    value_slots: &[String],
    addr_slots: &[String],
    spec: &str,
) {
    let un = unmatched_bindings(chain_consts, chain_addrs, value_slots, addr_slots);
    for n in &un.consts {
        eprintln!(
            "fitshc: warning: burn '{spec}': --const/state/[const] binding '{n}' names \
             no slot of this unit"
        );
    }
    for n in &un.addrs {
        eprintln!(
            "fitshc: warning: burn '{spec}': --addr/state/[addr] binding '{n}' names \
             no slot of this unit"
        );
    }
    for n in &un.wrong_typed {
        eprintln!(
            "fitshc: warning: burn '{spec}': binding '{n}' hits this unit's address \
             slot carrying a non-address value — the unified table skips it (a \
             same-named const of another unit)"
        );
    }
}

/// D6 ruling (2026-12-07): `verify --unit u@i` reconstructs the instance's
/// binding table from its persisted `.burn.json` (the record is the
/// authoritative description of the artifact). The rendered values parse
/// through the ONE override grammar.
pub(crate) fn record_bindings_from_json(
    label: &str,
    text: &str,
) -> Result<
    (
        Vec<(String, vm::fitshc::ConstOverride)>,
        Vec<(String, field::Address)>,
    ),
    String,
> {
    let doc: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("{label}: not a burn record: {e}"))?;
    let mut consts: Vec<(String, vm::fitshc::ConstOverride)> = Vec::new();
    let mut addrs: Vec<(String, field::Address)> = Vec::new();
    if let Some(list) = doc.get("bindings").and_then(|v| v.as_array()) {
        for b in list {
            let name = b
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("{label}: binding without a name"))?;
            let value = b
                .get("value")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("{label}: binding '{name}' without a value"))?;
            let over = fitshcfg::parse_const_scalar(name, value)
                .map_err(|e| format!("{label}: binding '{name}={value}': {e}"))?;
            if let vm::fitshc::ConstOverride::Address(a) = &over {
                addrs.push((name.to_string(), *a));
            }
            consts.push((name.to_string(), over));
        }
    }
    Ok((consts, addrs))
}

/// T7: shared overlay / guard / rewrite resolution for `test` / `call` / `gas`.
#[derive(Debug, Clone)]
pub(crate) struct RunPolicy {
    pub overlay_debug: bool,
    pub guard_level: vm::lang::syntax::GuardLevel,
    pub assert_lines: bool,
    pub require_as_assert: bool,
}

/// Resolve the run policy. `default_debug_overlay` is true for `test`
/// (IA-TESTRT-01: toml always Debug; `--release` only flips artifact/lock
/// name + assert-line default) and false for `call`/`gas` (Release toml +
/// Release artifact default).
pub(crate) fn resolve_run_policy(
    entry: &Path,
    flavor_debug: Option<bool>,
    default_debug_overlay: bool,
    guard_cli: Option<vm::lang::syntax::GuardLevel>,
    assert_as_require_line: Option<bool>,
    require_as_assert: Option<bool>,
) -> Result<RunPolicy, String> {
    let overlay_debug = flavor_debug.unwrap_or(default_debug_overlay);
    // IA-TESTRT-01: the test track anchors EVERY fitsh.toml read to Debug.
    // call/gas follow the selected overlay for toml.
    let toml_flavor = if default_debug_overlay {
        fitshcfg::TomlFlavor::Debug
    } else if overlay_debug {
        fitshcfg::TomlFlavor::Debug
    } else {
        fitshcfg::TomlFlavor::Release
    };
    let fcfg = fitshcfg::load_for_entry_flavor(entry, toml_flavor).unwrap_or_default();
    let guard_level = guard_cli
        .or(fcfg.test_guard_level)
        .unwrap_or(vm::lang::syntax::GuardLevel::L2);
    let (assert_lines, require_as_assert) = resolve_rewrites(
        overlay_debug,
        assert_as_require_line,
        require_as_assert,
        fcfg.build_require_as_assert,
        fcfg.build_assert_as_require_line,
    )?;
    Ok(RunPolicy {
        overlay_debug,
        guard_level,
        assert_lines,
        require_as_assert,
    })
}

#[cfg(test)]
mod run_policy_tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn scratch(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("fitshc-run-policy-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// T7 matrix: test defaults Debug overlay + L2; call/gas default
    /// Release/L2/no assert-lines; `--guard-level L1` agrees across commands.
    #[test]
    fn resolve_run_policy_matrix_test_vs_call_defaults_and_guard() {
        let dir = scratch("matrix");
        let entry = dir.join("x.test.fitsh");
        fs::write(&entry, "pragma fitsh 1.0.0\n").unwrap();
        fs::write(dir.join("fitsh.toml"), "[test]\nguard_level = \"L3\"\n").unwrap();
        fs::write(
            dir.join("fitsh.release.toml"),
            "[test]\nguard_level = \"L0\"\n",
        )
        .unwrap();

        // test, no flags: Debug toml → L3; overlay_debug true → assert_lines
        let t = resolve_run_policy(&entry, None, true, None, None, None).unwrap();
        assert!(t.overlay_debug);
        assert_eq!(t.guard_level, vm::lang::syntax::GuardLevel::L3);
        assert!(t.assert_lines);
        assert!(!t.require_as_assert);

        // test --release: still Debug toml (IA-TESTRT-01) → L3; assert off
        let t_rel = resolve_run_policy(&entry, Some(false), true, None, None, None).unwrap();
        assert!(!t_rel.overlay_debug);
        assert_eq!(t_rel.guard_level, vm::lang::syntax::GuardLevel::L3);
        assert!(!t_rel.assert_lines);

        // call/gas, no flags: Release toml → L0; Release overlay; no assert
        let c = resolve_run_policy(&entry, None, false, None, None, None).unwrap();
        assert!(!c.overlay_debug);
        assert_eq!(c.guard_level, vm::lang::syntax::GuardLevel::L0);
        assert!(!c.assert_lines);

        // call --guard-level L1 == test --guard-level L1 (CLI wins)
        let g = vm::lang::syntax::GuardLevel::L1;
        let t_g = resolve_run_policy(&entry, None, true, Some(g), None, None).unwrap();
        let c_g = resolve_run_policy(&entry, None, false, Some(g), None, None).unwrap();
        assert_eq!(t_g.guard_level, g);
        assert_eq!(c_g.guard_level, g);
    }
}

#[cfg(test)]
mod common_args_flag_tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// Parse helpers: `CommonArgs` carries no `Debug`, so the faces go
    /// through matches instead of `unwrap`/`unwrap_err`.
    fn ok(list: &[&str], sub: &str) -> CommonArgs {
        match CommonArgs::parse(&args(list), sub) {
            Ok(c) => c,
            Err(e) => panic!("parse {sub} {list:?} must succeed: {e}"),
        }
    }

    fn err_of(list: &[&str], sub: &str) -> String {
        match CommonArgs::parse(&args(list), sub) {
            Ok(_) => panic!("parse {sub} {list:?} must fail"),
            Err(e) => e,
        }
    }

    /// B2 flag surface: `--prefer-artifacts` (build/verify) and its
    /// deprecated `--use-cache` alias map to the same flag; every other
    /// CommonArgs channel rejects both spellings with the directed
    /// not-valid error.
    #[test]
    fn prefer_artifacts_channel_is_build_verify_and_use_cache_alias_maps() {
        for sub in ["build", "verify"] {
            assert!(ok(&["--prefer-artifacts"], sub).prefer_artifacts);
            assert!(
                ok(&["--use-cache"], sub).prefer_artifacts,
                "{sub}: the deprecated alias must set the same flag"
            );
            assert!(!ok(&[], sub).prefer_artifacts, "{sub}: default stays off");
        }
        for sub in ["burn", "image", "run"] {
            for spelling in ["--prefer-artifacts", "--use-cache"] {
                let err = err_of(&[spelling], sub);
                let want = format!("not valid for `{sub}`");
                assert!(err.contains(&want), "{sub} {spelling}: {err}");
            }
        }
    }

    /// B1 flag surface: `--no-cache` is the build/image/run/burn channel
    /// only — verify rejects it (a verification hard-codes no_cache).
    #[test]
    fn no_cache_channel_is_build_image_run_burn() {
        for sub in ["build", "image", "run", "burn"] {
            assert!(
                ok(&["--no-cache"], sub).no_cache,
                "{sub}: flag sets no_cache"
            );
            assert!(!ok(&[], sub).no_cache, "{sub}: default stays off");
        }
        for sub in ["verify", "test", "call"] {
            let err = err_of(&["--no-cache"], sub);
            let want = format!("not valid for `{sub}`");
            assert!(err.contains(&want), "{sub}: {err}");
        }
    }

    /// build/deploy default-release (A2 matrix cell 3): the parse surface
    /// carries no flavor flag unless spelled — `flavor_debug` stays `None`
    /// (build.rs's `unwrap_or(false)` then means release), and the two
    /// spellings are mutually exclusive.
    #[test]
    fn flavor_flags_default_to_none_and_debug_release_exclude() {
        assert_eq!(
            ok(&[], "build").flavor_debug,
            None,
            "no flag = subcommand default"
        );
        assert_eq!(ok(&["--release"], "build").flavor_debug, Some(false));
        assert_eq!(ok(&["--debug"], "build").flavor_debug, Some(true));
        for order in [vec!["--release", "--debug"], vec!["--debug", "--release"]] {
            let err = err_of(&order, "build");
            assert!(err.contains("mutually exclusive"), "{order:?}: {err}");
        }
    }
}
