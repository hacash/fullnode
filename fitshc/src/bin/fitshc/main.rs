//! fitshc — FitSH contract compiler CLI with rustc-backed rv64im calc
//! kernel builds.
//!
//! ```text
//! fitshc build [file.fitsh] [--unit Name] [flags]       compile → <target>/<flavor>/<unit>.*
//! fitshc verify [<file.fitsh>] [--code <file>] [flags]  recompile & compare .code/.lockscript
//! fitshc pack <kernel.elf> [--profile P] [flags]        ELF → verified .hcf1 container
//! fitshc image <kernel.rs> [-o file] [--hex]            .rs → function rv64im container bytes
//! fitshc run <kernel.rs|.hcf1|.elf> [--input 0x..]      build (if .rs) and execute locally
//! fitshc fn <file.fitsh|file.fi> <name> [flags]         inspect one function
//! fitshc show <file> [name] --as <view>                 view a file / contract
//! fitshc fmt <file.fitsh|file.fi> [--check]             format the source
//! ```
//!
//! `function rv64im kernel(data: bytes) -> bytes` declarations without
//! `= 0x...` are resolved automatically: a fitsh kernel body (`{ ... }`)
//! lowers natively through the fitsh→RV64IM backend, otherwise a sibling
//! `kernel.rs` (or `calc/kernel.rs`) is compiled through a generated wrapper
//! crate, packed under the container format's own ceilings, verified and
//! injected into the contract. The compiler applies no chain capacity
//! checks — whether container bytes fit a given chain is decided by that
//! chain's own deploy-time validation. `= 0x...` stays the
//! prebuilt-container form. Artifacts land under
//! `<target>/<flavor>/<unit>.*` (default `<fitsh.toml dir>/target`).
//! See `vm/doc/fitshc-calc.loc.md` and the crate README.

// Subcommand handlers: one module per `fitshc` subcommand (the dispatch
// match and the shared argument plumbing stay in this file; child modules
// reach the shared helpers through `use super::*`).
mod build;
mod burn;
mod call;
mod deploy;
mod image;
mod pack;
mod run;
mod test;
mod unlock;
mod verify;

use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};

use fitshc::fitshcfg::{self, FitshToml};
use fitshc::meta::{MemSpec, ProfileName};
use fitshc::resolve::ElfDefaults;
use fitshc::{BuildConfig, compile_fitsh_with_calcs, run_container};

fn usage() {
    println!(
        "fitshc — FitSH compiler & rv64im calc kernel builder\n\
         \n\
         USAGE:\n\
         \x20   fitshc build [file.fitsh] [--unit Name] [flags]           compile one unit (default: last principal, release)\n\
         \x20   fitshc build --all                                        compile [project] entries of the pack\n\
         \x20   fitshc burn <file.fitsh> --unit Unit@instance [flags]     burn bindings into the template (writes <target>/<flavor>/<unit>@<instance>.code|.lockscript)\n\
         \x20   fitshc deploy [--unit Name] [--by addr] [--debug]         unsigned contract deploy transaction\n\
         \x20   fitshc unlock [--unit Name | --address addr] --leaf <name|index> [--by addr]\n\
         \x20       [--sign addr] [--witness <fitsh values>] [--hac to=addr,amount=1:248]\n\
         \x20       [--sat to=addr,amount=N] [--asset to=addr,serial=N,amount=N]\n\
         \x20       [--diamond to=addr,names=AAAAAA+BBBBBB]\n\
         \x20   fitshc verify [<file.fitsh>] [--code <file>] [flags]     recompile & compare .code/.lockscript bytes\n\
         \x20   fitshc test <file.test.fitsh|dir> [--state s.json] [flags]  run tests (a pack dir runs [test] files)\n\
         \x20   fitshc gas-report <lock|dir>... [--json] [--segments]    read-only gas buckets from lock files\n\
         \x20   fitshc call [file.fitsh] <func> [flags]                   call a function in local simulation\n\
         \x20   fitshc gas [file.fitsh] <func> [flags]                    same, with gas buckets\n\
         \x20   fitshc pack <kernel.elf> [flags]                          pack ELF → verified .hcf1\n\
         \x20   fitshc image <kernel.rs> [-o file] [--hex]                .rs → function rv64im container bytes\n\
         \x20   fitshc run <kernel.rs|kernel.hcf1|kernel.elf> [flags]     build + execute a kernel locally\n\
         \x20   fitshc fn [file.fitsh|file.fi] <name> [flags]             inspect one function\n\
         \x20   fitshc fn <file.fitsh> --all --json                       size table of every function\n\
         \x20   fitshc show [file] [name] --as <view> [flags]             view a file by type\n\
         \x20   fitshc fmt <file.fitsh|file.fi> [--check] [--tab]         format the source\n\
         \n\
         INSPECTION (fn/show/fmt):\n\
         \x20   fn compiles only the named function — errors elsewhere don't block it.\n\
         \x20   Views: sources → tokens/ir/asm/lang; bytecode/IR blobs → hex/raw/asm/map;\n\
         \x20   .hcf1/.elf → header/sections/memory/image/hex; .code → sizes/abi/sourcemap/hex/asm\n\
         \n\
         KERNEL RESOLUTION (function rv64im <name> without '= 0x..'):\n\
         \x20   1. --calc <name>=<path>          explicit .rs/.hcf1/.elf override\n\
         \x20   2. a '{{ ... }}' fitsh kernel body (lowers natively)\n\
         \x20   3. <name>.rs / calc/<name>.rs    rust kernel, auto-compiled (metadata in '// fitshc:' header)\n\
         \x20   4. <name>.hcf1 / <name>.elf      prebuilt artifacts\n\
         \x20   --use-cache (build/verify) moves the prebuilt artifacts to the front; the\n\
         \x20   fitsh body and the sources stay the fallback when no artifact exists\n\
         \n\
         BODY FILES (function/abstract <name> declared without '{{ ... }}'):\n\
         \x20   1. --body <name>=<path>          explicit body-file override\n\
         \x20   2. <name>.fi                     sibling body file (one definition per file)\n\
         \n\
         HEADER FILES (inherit/library <Name> with a sibling <Name>.fitsh):\n\
         \x20   function signatures only — names, parents and libraries are checked\n\
         \x20   at call sites; --header-check enables the checks (default off)\n\
         \n\
         FLAGS:\n\
         \x20   --release / --debug  flavor (build/verify default release; test default debug)\n\
         \x20   --unit Name          emit this contract/lockscript (default: last principal in the file);\n\
         \x20                       burn takes Unit@instance (the instance artifact name)\n\
         \x20   --addr Name=addr    inherit/library address (repeatable; build/verify/burn/test/call/gas)
         \x20   --const NAME=VAL    const override: true|false, decimal integer, readable
         \x20                       address, or 0x-hex bytes (repeatable; build/burn/verify/test/call/gas)\n\
         \x20   --header-path <dir>  extra directory for <Name>.fitsh (repeatable; after [header] paths)\n\
         \x20   --target <dir>       artifact root for build/deploy/unlock/verify/image/pack\n\
         \x20                        (default: <fitsh.toml dir>/target, or [build] target)\n\
         \x20   --assert-as-require-line / --no-assert-as-require-line\n\
         \x20   --require-as-assert / --no-require-as-assert\n\
         \x20   --calc name=path   explicit kernel override (repeatable; build only)\n\
         \x20   --body name=path   explicit function body-file override (repeatable; build only)\n\
         \x20   --header-check      enable the cross-contract call checks (build/verify)\n\
         \x20   --use-cache        prefer prebuilt .hcf1/.elf over the sources and the body (build/verify)\n\
         \x20   --strict           rebuild core/compiler_builtins (rv64imc/b: drops prebuilt +A caveat)\n\
         \x20   --in N --out N     IO sizes for bare .elf packing (default 1024/1024)\n\
         \x20   --profile P        rv64im (v1 admits only this; default rv64im)\n\
         \x20   --mem auto|N       memory window for .elf packing (default auto)\n\
         \x20   --no-input         image/run: the .rs kernel takes only `out` (zero-arg form)\n\
         \x20   --hex              image: also print the container as 0x… on stdout\n\
         \x20   --input 0x..       run: call data (hex)\n\
         \x20   --cycles N         run: cycle budget (default 1000000)\n\
         \x20   -o <path>          image/pack: container file (default: <target>/release/<name>.hcf1)\n\
         \x20   --verbose          print resolved kernel details / live test receipts\n\
         \x20   --code <file>      verify: bytes to compare (default: <target>/<flavor>/<unit>.code,\n\
         \x20                      .lockscript for lockscript units)\n\
         \x20   --state <file>     test/call/gas/burn/verify: chain state JSON (default: fitsh.toml [test] state)
         \x20   --require-burn     build/burn: refuse the recompile fallback — every binding must
         \x20                      burn into the template or the command fails (--no-fallback
         \x20                      is an alias); burn also refuses zero-hit / unmatched bindings\n\
         \n\
         CONFIG:\n\
         \x20   a fitsh.toml next to (or above) the entry file carries [project] main/entries,\n\
         \x20   [toolchain] rustc, [body], [build] target and [test] state; command-line\n\
         \x20   arguments win over it. Artifacts land in <target>/release or <target>/debug.\n\
         \x20   With a\n\
         \x20   [project] main, build/test/call/gas/fn/show may omit the file argument\n\
         \x20   (build/test/call/gas resolve from the cwd upward; a bare `fn <name>` or\n\
         \x20   `call <func>` positional is the function name of that entry)"
    );
}

struct CommonArgs {
    rest: Vec<String>,
    overrides: BTreeMap<String, PathBuf>,
    /// `--body name=path` (repeatable): body file of a bodyless
    /// `function`/`abstract` declaration (T2).
    body_overrides: BTreeMap<String, PathBuf>,
    /// `--header-check`: opt-in T3 cross-contract call checks
    /// (`build`/`verify`; golden T7 C2 — default OFF, a wrong-name /
    /// wrong-visibility call fails at runtime with the deterministic
    /// call-dispatch error instead).
    header_check: bool,
    /// `--use-cache`: prebuilt `.hcf1`/`.elf` artifacts win over the sources.
    use_cache: bool,
    strict: bool,
    elf_defaults: ElfDefaults,
    no_cache: bool,
    target_dir: Option<PathBuf>,
    out: Option<String>,
    verbose: bool,
    /// `image`/`run`: kernel takes only `out`.
    no_input: bool,
    /// `image`: print `0x` + hex of the container on stdout.
    hex: bool,
    /// verify: the `<stem>.code` or `<unit>.lockscript` file to compare against.
    code: Option<String>,
    /// `--guard-level <0-3|L0-L3>` (build/verify): the runtime guard level
    /// (CHANGES C4, plan §2.4). None = compiler default L2. Recorded in
    /// build.json `flags.guard_level`; verify must match the level the
    /// artifact was built with.
    guard_level: Option<vm::lang::syntax::GuardLevel>,
    /// `--require-as-assert` / `--no-require-as-assert`.
    require_as_assert: Option<bool>,
    /// `--assert-as-require-line` / `--no-assert-as-require-line`.
    assert_as_require_line: Option<bool>,
    /// `--debug` / `--release`. `None` = subcommand default.
    flavor_debug: Option<bool>,
    /// `--unit Name`.
    unit: Option<String>,
    /// `fitshc build --all`: compile every `[project] entries` unit.
    all: bool,
    /// `--addr Name=address` (repeatable).
    addrs: BTreeMap<String, field::Address>,
    /// `--const NAME=VAL` (repeatable; `build` only) — parsed through the
    /// ONE literal-form override grammar (`fitshcfg::parse_const_scalar`).
    consts: BTreeMap<String, vm::fitshc::ConstOverride>,
    /// `--header-path` directories, appended after `[header] paths`.
    header_paths: Vec<PathBuf>,
    /// `--state <file>` (burn): the chain state JSON whose `const`/`addr`
    /// entries ride the binding chain (priority level 3).
    state: Option<String>,
    /// `--require-burn` / `--no-fallback` (build/burn; fsr/c9d review D5):
    /// refuse the recompile fallback — every binding must burn into the
    /// template or the command fails with no artifact served. On `burn` it
    /// additionally refuses a zero-hit face (no binding hit the unit) and
    /// unmatched bindings; `build` keeps zero-hit legal (an `--all` pack
    /// shares one chain across units).
    require_burn: bool,
}

impl CommonArgs {
    fn parse(args: &[String], sub: &str) -> Result<CommonArgs, String> {
        let mut me = CommonArgs {
            rest: Vec::new(),
            overrides: BTreeMap::new(),
            body_overrides: BTreeMap::new(),
            header_check: false,
            use_cache: false,
            strict: false,
            elf_defaults: ElfDefaults::default(),
            no_cache: false,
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
                // Golden T7 C11: the retired `--no-build` (renamed to
                // `--use-cache`) carries no rename hint anymore — it falls
                // through to the generic unknown-flag error below.
                "--use-cache" => {
                    if sub != "build" && sub != "verify" {
                        return Err(format!(
                            "--use-cache is not valid for `{sub}` (it prefers the prebuilt \
                             artifacts of a .fitsh build)"
                        ));
                    }
                    me.use_cache = true;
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
                        format!("unknown profile '{v}' (expected rv64im or rv64imc)")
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
fn lex_abs(path: &Path) -> PathBuf {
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

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        return;
    }
    let result = match args[1].as_str() {
        // `build` may omit the file: fitsh.toml [project] main supplies it.
        "build" => build::cmd_build(&args[2..]),
        "deploy" => deploy::cmd_deploy(&args[2..]),
        "unlock" => unlock::cmd_unlock(&args[2..]),
        // PLAN T8: test / call / gas / fn / show resolve a missing file
        // argument the same way (the commands themselves own the fallback —
        // `fitshc test` with no further arguments reaches cmd_test).
        "test" => test::cmd_test(&args[2..]),
        // C9 wire-C (plan task 12): burn writes the Unit@instance artifacts.
        "burn" if args.len() > 2 => burn::cmd_burn(&args[2..]),
        "burn" => {
            Err("burn requires a <file.fitsh> and --unit Unit@instance (try --help)".to_string())
        }
        // FIX WP9c: read-only tooling (F9.6; T9 D6: the F9.8
        // `sync-upstream` assistant is retired — it now answers the generic
        // unknown-command error).
        "gas-report" => fitshc::tools::gas_report::cmd(&args[2..]),
        "call" => call::cmd_call(&args[2..]),
        "gas" => call::cmd_gas(&args[2..]),
        "verify" if args.len() > 2 => verify::cmd_verify(&args[2..]),
        "verify" => Err("verify requires a <file.fitsh>; --code defaults to \
                         <target>/<flavor>/<unit>.code (try --help)"
            .to_string()),
        "pack" if args.len() > 2 => pack::cmd_pack(&args[2..]),
        "image" if args.len() > 2 => image::cmd_image(&args[2..]),
        "run" if args.len() > 2 => run::cmd_run(&args[2..]),
        // T5 inspection tools (thin dispatch: the logic lives in `inspect`).
        "fn" => fitshc::inspect::cmd_fn(&args[2..]),
        "show" => fitshc::inspect::cmd_show(&args[2..]),
        "fmt" if args.len() > 2 => fitshc::inspect::cmd_fmt(&args[2..]),
        "fmt" => Err("fmt requires a <file.fitsh|file.fi> (try --help)".to_string()),
        "-h" | "--help" | "help" => {
            usage();
            Ok(())
        }
        "pack" | "image" | "run" => {
            Err(format!("{} requires a file argument (try --help)", args[1]))
        }
        other if other.ends_with(".fitsh") => Err(format!(
            "use `fitshc build {other}` (the bare-file form is gone)"
        )),
        other => Err(format!("unknown command '{other}' (try --help)")),
    };
    if let Err(e) = result {
        // Errors go to stderr (scripts redirecting stdout stay clean) with a
        // uniform `fitshc: ` prefix identifying the emitting binary.
        eprintln!("fitshc: {e}");
        std::process::exit(1);
    }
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

fn resolve_rewrites(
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

fn select_unit<'a>(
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

fn default_artifact(src: &Path, name: &str, target_cli: Option<&Path>) -> Result<PathBuf, String> {
    let fcfg = fitshcfg::load_for_entry(src)
        .unwrap_or_else(|_| fitshcfg::defaults(src.parent().unwrap_or(Path::new("."))));
    // WP4: `--target` steers the default output root of image/pack too
    // (default: fitsh.toml [build] target, else <toml dir>/target/release).
    Ok(artifact_dir(&fcfg, target_cli, false)?.join(name))
}

fn artifact_dir(fcfg: &FitshToml, cli: Option<&Path>, debug: bool) -> Result<PathBuf, String> {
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
fn resolve_state_arg(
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

#[cfg(test)]
mod common_args_tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// PLAN §value (B2): `build --const NAME=VAL` parses every literal form of
    /// the ONE override grammar, bare `0x` included.
    #[test]
    fn build_const_parses_all_literal_forms() {
        use vm::fitshc::ConstOverride;
        let c = CommonArgs::parse(
            &args(&[
                "--const",
                "FLAG=true",
                "--const",
                "N=42",
                "--const",
                "O=1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
                "--const",
                "K=0x0a0b",
                "--const",
                "E=0x",
                "c.fitsh",
            ]),
            "build",
        )
        .unwrap();
        assert_eq!(c.consts.get("FLAG"), Some(&ConstOverride::Bool(true)));
        assert_eq!(c.consts.get("N"), Some(&ConstOverride::Int(42)));
        assert!(matches!(c.consts.get("O"), Some(ConstOverride::Address(_))));
        assert_eq!(
            c.consts.get("K"),
            Some(&ConstOverride::Bytes(vec![0x0a, 0x0b]))
        );
        assert_eq!(c.consts.get("E"), Some(&ConstOverride::Bytes(Vec::new())));
    }

    /// `--const` is valid for the binding lanes (build/burn/verify and the
    /// test front); other subcommands reject it. An unparsable value is a
    /// directed error.
    #[test]
    fn const_rejected_outside_build_and_bad_values_error() {
        // D6 ruling (2026-12-07): verify accepts --const (it reproduces a
        // burned instance from its `.burn.json` / flags).
        assert!(CommonArgs::parse(&args(&["--const", "X=1"]), "verify").is_ok());
        let err = match CommonArgs::parse(&args(&["--const", "X=1"]), "deploy") {
            Err(e) => e,
            Ok(_) => panic!("--const must stay off the deploy lane"),
        };
        assert!(err.contains("--const is not valid for `deploy`"), "{err}");
        let err = match CommonArgs::parse(&args(&["--const", "X=nope"]), "build") {
            Err(e) => e,
            Ok(_) => panic!("junk const value must be rejected"),
        };
        assert!(err.contains("is not a bool"), "{err}");
        let err = match CommonArgs::parse(&args(&["--const", "X"]), "build") {
            Err(e) => e,
            Ok(_) => panic!("a bare --const NAME must be rejected"),
        };
        assert!(err.contains("NAME=VAL"), "{err}");
        // Odd hex and address junk stay rejected.
        assert!(CommonArgs::parse(&args(&["--const", "X=0x1"]), "build").is_err());
    }

    /// fsr/c9d review D5: `--require-burn` (alias `--no-fallback`) is
    /// build/burn only; both spellings arm the same switch.
    #[test]
    fn require_burn_is_build_and_burn_only() {
        for spelling in ["--require-burn", "--no-fallback"] {
            let err = match CommonArgs::parse(&args(&[spelling]), "verify") {
                Err(e) => e,
                Ok(_) => panic!("{spelling} must stay build/burn-only"),
            };
            assert!(err.contains("--require-burn is not valid"), "{err}");
            assert!(
                CommonArgs::parse(&args(&[spelling]), "build")
                    .unwrap()
                    .require_burn,
                "{spelling} arms the switch on build"
            );
            assert!(
                CommonArgs::parse(&args(&[spelling]), "burn")
                    .unwrap()
                    .require_burn,
                "{spelling} arms the switch on burn"
            );
        }
    }
}
