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
// match stays in this file). The shared argument plumbing (the common flag
// parser, path/target-dir resolution, unit-name laws, binding-chain
// primitives) lives in `cli_common`; child modules reach every shared
// helper through `use super::*`.
mod build;
mod burn;
mod call;
mod check;
mod cli_common;
mod deploy;
mod image;
mod init;
mod pack;
mod run;
mod test;
mod unlock;
mod update;
mod verify;

use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};

use fitshc::fitshcfg::{self, FitshToml};
use fitshc::{BuildConfig, compile_fitsh_with_calcs, run_container};

use cli_common::*;

fn usage() {
    println!(
        "fitshc — FitSH compiler & rv64im calc kernel builder\n\
         \n\
         Product boundary: fitshc builds unsigned transaction packages and\n\
         locally reproducible runs; signing and broadcast are external.\n\
         \n\
         USAGE:\n\
         \x20   fitshc init [dir] [--kind contract|lockscript] [--force]  scaffold a minimal project\n\
         \x20   fitshc build [file.fitsh] [--unit Name] [flags]           compile one unit (default: last principal, release)\n\
         \x20   fitshc build --all                                        compile [project] entries of the pack\n\
         \x20   fitshc burn <file.fitsh> --unit Unit@instance [flags]     burn bindings into the template (writes <target>/<flavor>/<unit>@<instance>.code|.lockscript)\n\
         \x20   fitshc check [--unit Name] [--flavor release|debug]       preflight .code against [node] space_cap / fee notes\n\
         \x20   fitshc deploy [--unit Name|Unit@i] [--by addr] [--check]  unsigned contract deploy transaction\n\
         \x20   fitshc update --unit Name --old <old.code> --by addr [--to addr]  unsigned contract upgrade (diff edit)\n\
         \x20   fitshc unlock [--unit Name|Unit@i | --address addr] --leaf <name|index> [--by addr]\n\
         \x20       [--simulate] [--sign <account>] [--witness <fitsh values>] [--hac to=addr,amount=1hac]\n\
         \x20       [--sat to=addr,amount=N] [--asset to=addr,serial=N,amount=N]\n\
         \x20       [--diamond to=addr,names=AAAAAA+BBBBBB]\n\
         \x20   fitshc verify [<file.fitsh>] [--code <file>] [flags]     recompile & compare .code/.lockscript bytes\n\
         \x20   fitshc test <file.test.fitsh|dir> [--state s.json] [flags]  run tests (default debug; --release for deploy bytes)\n\
         \x20   fitshc gas-report <lock|dir>... [--json] [--segments]    read-only gas buckets from lock files\n\
         \x20   fitshc call [file.fitsh] <func> [flags]                   call a function in local simulation\n\
         \x20   fitshc gas [file.fitsh] <func> [flags]                    same as call, always prints gas buckets\n\
         \x20   fitshc pack <kernel.elf> [flags]                          pack ELF → verified .hcf1\n\
         \x20   fitshc image <kernel.rs> [-o file] [--hex]                .rs → function rv64im container bytes\n\
         \x20   fitshc run <kernel.rs|kernel.hcf1|kernel.elf> [flags]     build + execute a kernel locally\n\
         \x20   fitshc fn [file.fitsh|file.fi] <name> [flags]             inspect one function\n\
         \x20   fitshc fn <file.fitsh> --all --json                       size table of every function\n\
         \x20   fitshc show [file] [name] --as <view> [flags]             view a file by type\n\
         \x20   fitshc fmt <file.fitsh|file.fi> [--check] [--tab]         format the source\n\
         \n\
         GAS TOOLING:\n\
         \x20   call            one local call (optional gas via the same flags)\n\
         \x20   gas             same as call, always prints gas buckets\n\
         \x20   gas-report      aggregate buckets from lock files (never runs a test)\n\
         \x20   --gas-max N     call/gas/test budget (0..=99); deploy/unlock also read [deploy]/[unlock] gas_max\n\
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
         \x20   --prefer-artifacts (build/verify; alias --use-cache) moves the prebuilt artifacts to the front; the\n\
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
         \x20   --prefer-artifacts prefer prebuilt .hcf1/.elf over the sources and the body (build/verify)\n\
         \x20   --use-cache        deprecated alias of --prefer-artifacts\n\
         \x20   --no-cache         disable the shared kernel build cache (build/image/run/burn)\n\
         \x20   --strict           rebuild core/compiler_builtins (rv64imc/b: drops prebuilt +A caveat)\n\
         \x20   --in N --out N     IO sizes for bare .elf packing (default 1024/1024)\n\
         \x20   --profile P        rv64im|rv64imb|rv64imc|rv64imcb (default rv64im; hash rejected)\n\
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

fn main() {
    // DEF-h7-1: `env::args()` panics on a non-UTF-8 argv entry (exit 101
    // before any subcommand dispatch). Read `args_os` instead and turn a bad
    // argument into the uniform directed error — a crash is never the answer.
    let mut args: Vec<String> = Vec::new();
    for (i, a) in env::args_os().enumerate() {
        match a.into_string() {
            Ok(s) => args.push(s),
            Err(bad) => {
                eprintln!(
                    "fitshc: non-UTF-8 argument at argv position {i}: {bad:?} \
                     (argv must be valid UTF-8; try --help)"
                );
                std::process::exit(1);
            }
        }
    }
    if args.len() < 2 {
        usage();
        return;
    }
    let result = match args[1].as_str() {
        "init" => init::cmd_init(&args[2..]),
        // `build` may omit the file: fitsh.toml [project] main supplies it.
        "build" => build::cmd_build(&args[2..]),
        "check" => check::cmd_check(&args[2..]),
        "deploy" => deploy::cmd_deploy(&args[2..]),
        "update" => update::cmd_update(&args[2..]),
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
