//! `fitshc call` / `fitshc gas`: one function call in local simulation.

use super::*;

// ---------------------------------------------------------------------------
// T6: fitshc call / fitshc gas
// ---------------------------------------------------------------------------

struct CallArgs {
    file: String,
    func: String,
    args: Option<String>,
    state: Option<String>,
    deploys: Vec<(String, PathBuf)>,
    gas_max: Option<u8>,
    unbounded: bool,
    messages: Vec<Vec<u8>>,
    blobs: Vec<Vec<u8>>,
    help: bool,
    /// PLAN §value level 4: `--addr Name=address` (CONTRACT addresses only) and
    /// `--const NAME=VAL` (parsed through the ONE literal grammar).
    cli: fitshc::testrt_front::RunOverrides,
    /// U2: load this `.code` instead of compiling the entry.
    code: Option<PathBuf>,
    by: Option<String>,
    verbose: bool,
    prefer_artifact: bool,
    debug: bool,
    release: bool,
    guard_level: Option<vm::lang::syntax::GuardLevel>,
    assert_as_require_line: Option<bool>,
    require_as_assert: Option<bool>,
}

fn parse_call_args(args: &[String], _gas_mode: bool) -> Result<CallArgs, String> {
    let mut me = CallArgs {
        file: String::new(),
        func: String::new(),
        args: None,
        state: None,
        deploys: Vec::new(),
        gas_max: None,
        unbounded: false,
        messages: Vec::new(),
        blobs: Vec::new(),
        help: false,
        cli: fitshc::testrt_front::RunOverrides::default(),
        code: None,
        by: None,
        verbose: false,
        prefer_artifact: false,
        debug: false,
        release: false,
        guard_level: None,
        assert_as_require_line: None,
        require_as_assert: None,
    };
    let mut pos: Vec<String> = Vec::new();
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
            "--help" | "-h" => me.help = true,
            "--args" => me.args = Some(val!("--args")),
            "--state" => me.state = Some(val!("--state")),
            "--addr" => {
                let v = val!("--addr");
                me.cli.parse_addr_arg(&v)?;
            }
            "--const" => {
                let v = val!("--const");
                me.cli.parse_const_arg(&v)?;
            }
            "--deploy" => {
                let v = val!("--deploy");
                let (name, path) = v.split_once('=').ok_or(
                    "--deploy expects Name=path (a stem, a .fitsh source \
                            or a .code artifact)",
                )?;
                me.deploys
                    .push((name.trim().to_string(), PathBuf::from(path.trim())));
            }
            "--gas-max" => {
                let v = val!("--gas-max");
                let n: u8 = v
                    .parse()
                    .map_err(|_| format!("--gas-max expects 0..=99, got '{v}'"))?;
                if n > 99 {
                    return Err("--gas-max expects 0..=99".to_string());
                }
                me.gas_max = Some(n);
            }
            "--unbounded" => me.unbounded = true,
            "--code" => {
                let v = val!("--code");
                if me.code.is_some() {
                    return Err("call takes one --code".into());
                }
                me.code = Some(PathBuf::from(v));
            }
            "--by" => me.by = Some(val!("--by")),
            "--verbose" | "-v" => me.verbose = true,
            "--prefer-artifact" => me.prefer_artifact = true,
            "--debug" => {
                me.debug = true;
                me.release = false;
            }
            "--release" => {
                me.release = true;
                me.debug = false;
            }
            "--guard-level" => {
                let v = val!("--guard-level");
                me.guard_level = Some(
                    vm::lang::syntax::GuardLevel::parse(&v)
                        .ok_or_else(|| format!("--guard-level expects 0-3 or L0-L3, got '{v}'"))?,
                );
            }
            "--assert-as-require-line" => me.assert_as_require_line = Some(true),
            "--no-assert-as-require-line" => me.assert_as_require_line = Some(false),
            "--require-as-assert" => me.require_as_assert = Some(true),
            "--no-require-as-assert" => me.require_as_assert = Some(false),
            "--message" => {
                let v = val!("--message");
                let hexpart = v.strip_prefix("0x").ok_or("--message expects 0x.. bytes")?;
                let bytes =
                    hex::decode(hexpart).map_err(|e| format!("--message hex invalid: {e}"))?;
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err("--message carries 1..=255 bytes".to_string());
                }
                me.messages.push(bytes);
            }
            "--blob" => {
                let v = val!("--blob");
                let hexpart = v.strip_prefix("0x").ok_or("--blob expects 0x.. bytes")?;
                let bytes = hex::decode(hexpart).map_err(|e| format!("--blob hex invalid: {e}"))?;
                if bytes.len() > 65535 {
                    return Err("--blob carries at most 65535 bytes".to_string());
                }
                me.blobs.push(bytes);
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown flag '{other}' for this command"));
            }
            _ => pos.push(a.clone()),
        }
        i += 1;
    }
    if me.help {
        return Ok(me);
    }
    // PLAN T8 positional resolution. Two positionals are `<file> <func>`.
    // One positional is the file only when it looks like a path; a bare
    // word is the function name of the [project] main entry
    // (`fitshc call quote`). None → the entry comes from the toml.
    match pos.len() {
        0 => {
            me.file = fitshcfg::main_from_cwd()?
                .ok_or_else(|| {
                    "usage: fitshc call|gas <file.fitsh> <func> [flags] — or a [project] \
                     main in a fitsh.toml above the cwd"
                        .to_string()
                })?
                .display()
                .to_string();
        }
        1 => {
            let p = pos.remove(0);
            if fitshcfg::arg_claims_file(&p) {
                me.file = p;
            } else if let Some(m) = fitshcfg::main_from_cwd()? {
                me.file = m.display().to_string();
                me.func = p;
            } else {
                me.file = p;
            }
        }
        2 => {
            me.file = pos.remove(0);
            me.func = pos.remove(0);
        }
        _ => {
            return Err(format!("unexpected extra argument '{}'", pos[2]));
        }
    }
    if me.file.is_empty() || me.func.is_empty() {
        return Err(
            "usage: fitshc call|gas <file.fitsh> <func> [flags] — or `fitshc call <func>` \
             with a [project] main in a fitsh.toml above the cwd"
                .to_string(),
        );
    }
    if me.gas_max.is_some() && me.unbounded {
        return Err("--gas-max and --unbounded are mutually exclusive".to_string());
    }
    Ok(me)
}

fn call_usage(gas_mode: bool) {
    let (cmd, summary) = if gas_mode {
        (
            "gas",
            "call one contract function in local simulation and report gas buckets + total",
        )
    } else {
        ("call", "call one contract function in local simulation")
    };
    println!(
        "fitshc {cmd} — {summary}\n\
         \n\
         USAGE:\n\
         \x20   fitshc {cmd} <file.fitsh> <func> [flags]\n\
         \x20   fitshc {cmd} <func> [flags]                 entry from fitsh.toml [project] main\n\
         \n\
         FLAGS:\n\
         \x20   --args <fitsh values>  comma-separated call arguments\n\
         \x20   --state <file>         chain state JSON (default: fitsh.toml [test] state)\n\
         \x20   --addr Name=addr       inherit/library CONTRACT address override (repeatable;\n\
         \x20                          above state.json addr / fitsh.toml [addr])\n\
         \x20   --const NAME=VAL       const override: true|false, decimal integer, readable\n\
         \x20                          address, or 0x-hex bytes (repeatable; above state.json / [const])\n\
         \x20   --deploy Name=path     extra deploy source — stem (tries path.fitsh,\n\
         \x20                          then path.code), exact path.fitsh source or\n\
         \x20                          exact path.code artifact, same law as the\n\
         \x20                          deploy map's src slot (repeatable)\n\
         \x20   --gas-max <0..=99>     transaction gas ceiling (default 17)\n\
         \x20   --unbounded            unlimited gas (mutually exclusive with --gas-max)\n\
         \x20   --message 0x..         attach a 1..=255-byte message (repeatable)\n\
         \x20   --blob 0x..            attach a <=65535-byte blob (repeatable)\n\
         \x20   --code <path|.code>    load a built artifact (no entry recompile)\n\
         \x20   --prefer-artifact      if <target>/release/<unit>.code is newer than source, use it\n\
         \x20   --by <account>         caller account name (default: built-in caller)\n\
         \x20   --verbose              print artifact vs source resolution\n\
         \x20   -h, --help             show this help message"
    );
}

fn cmd_call_impl(args: &[String], gas_mode: bool) -> Result<(), String> {
    let cargs = parse_call_args(args, gas_mode)?;
    if cargs.help {
        call_usage(gas_mode);
        return Ok(());
    }
    let entry = Path::new(&cargs.file);
    let state_flavor = if cargs.debug && !cargs.release {
        fitshcfg::TomlFlavor::Debug
    } else {
        fitshcfg::TomlFlavor::Release
    };
    let state_path = resolve_state_arg(entry, &cargs.state, state_flavor)?;
    let state_text = match &state_path {
        Some(p) => std::fs::read_to_string(p).map_err(|e| format!("reading {p}: {e}"))?,
        None => "{}".to_string(),
    };
    let entry_code = resolve_call_code(&cargs, entry)?;
    let flavor_debug = if cargs.release {
        Some(false)
    } else if cargs.debug {
        Some(true)
    } else {
        None
    };
    let policy = resolve_run_policy(
        entry,
        flavor_debug,
        false, // call/gas default Release overlay
        cargs.guard_level,
        cargs.assert_as_require_line,
        cargs.require_as_assert,
    )?;
    let call_policy = fitshc::testrt_front::CallRunPolicy {
        debug_overlay: policy.overlay_debug,
        assert_lines: policy.assert_lines,
        require_as_assert: policy.require_as_assert,
        guard_level: policy.guard_level,
    };
    let prepared = fitshc::callplan::prepare_call_ex(
        entry,
        &state_text,
        &cargs.func,
        cargs.args.as_deref().unwrap_or(""),
        &cargs.deploys,
        cargs.gas_max,
        cargs.unbounded,
        &cargs.messages,
        &cargs.blobs,
        &cargs.cli,
        entry_code,
        cargs.verbose,
        cargs.by.clone(),
        call_policy,
    )?;

    // Chain + prelude (BTP T6): the SAME executor the test track uses —
    // deploys, balances, storages and advances in source order, one chain.
    let mut names_map = std::collections::HashMap::new();
    for (name, addr) in &prepared.state_names {
        names_map.insert(name.clone(), *addr);
    }
    let exec = fitshc::simexec::SimExec::from_state_json(Some(&state_text), &names_map)?;
    let mut exec = exec;
    {
        fitshc::testrt_front::execute_prelude(
            &mut exec,
            &prepared.steps,
            &prepared.names,
            &prepared.fee,
            false,
        )?;
    }

    // Driver transaction.
    let tx = fitshc::txbuild::build_call_tx(
        &prepared.names,
        &prepared.by,
        &[],
        prepared.gas_max,
        &prepared.fee,
        &prepared.messages,
        &prepared.blobs,
        &[],
        &[],
        &[],
        prepared.codes.clone(),
        prepared.addrlist.clone(),
        exec.alloc_timestamp(),
    )?;
    let receipt = fitshc::runner::ExecChain::execute_tx(&mut exec, tx);

    if !receipt.ok {
        let mut msg = format!("call failed: {}", receipt.error.unwrap_or_default());
        if let Some(obs) = &receipt.exit_obs {
            let path = fitshc::testrt::render_receipt_call_path(
                obs,
                Some(&cargs.file),
                &prepared.steps,
                &prepared.names,
                &|addr| {
                    vm::ContractAddress::from_addr(*addr)
                        .ok()
                        .and_then(|c| exec.chain.contract_sto(&c).ok().flatten())
                },
            );
            if !path.is_empty() {
                msg.push('\n');
                msg.push_str(&path);
            }
        }
        return Err(msg);
    }
    // Output: logs; the fitshc.return topic prints as `return <value>`.
    for log in &receipt.logs {
        if let Some(line) = fitshc::callplan::format_driver_log(&log.parts) {
            println!("{line}");
        }
    }
    if gas_mode {
        println!(
            "gas: compute {} resource {} storage {} (total {})",
            receipt.gas_compute,
            receipt.gas_resource,
            receipt.gas_storage,
            receipt.gas_compute + receipt.gas_resource + receipt.gas_storage
        );
    } else {
        println!(
            "gas: compute {} resource {} storage {}",
            receipt.gas_compute, receipt.gas_resource, receipt.gas_storage
        );
    }
    Ok(())
}

/// Resolve `--code` / `--prefer-artifact` to an optional entry `.code` path.
fn resolve_call_code(cargs: &CallArgs, entry: &Path) -> Result<Option<PathBuf>, String> {
    if let Some(p) = &cargs.code {
        let path = if p.extension().and_then(|e| e.to_str()) == Some("code")
            || p.extension().and_then(|e| e.to_str()) == Some("lockscript")
        {
            p.clone()
        } else {
            // Stem form: treat as `<stem>.code` next to cwd/entry.
            let candid = PathBuf::from(format!("{}.code", p.display()));
            if candid.is_file() { candid } else { p.clone() }
        };
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "lockscript")
        {
            return Err(
                "--code points at a .lockscript — use `fitshc unlock --simulate` for lockscript units"
                    .into(),
            );
        }
        if !path.is_file() {
            return Err(format!("--code {}: file not found", path.display()));
        }
        return Ok(Some(path));
    }
    if cargs.prefer_artifact {
        let fcfg = fitshcfg::load_for_entry(entry)
            .unwrap_or_else(|_| fitshcfg::defaults(entry.parent().unwrap_or(Path::new("."))));
        let flavor_dir = artifact_dir(&fcfg, None, cargs.debug)?;
        let stem = entry
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("contract");
        let art = flavor_dir.join(format!("{stem}.code"));
        if art.is_file() {
            let src_mtime = std::fs::metadata(entry).and_then(|m| m.modified()).ok();
            let art_mtime = std::fs::metadata(&art).and_then(|m| m.modified()).ok();
            if match (src_mtime, art_mtime) {
                (Some(s), Some(a)) => a >= s,
                _ => true,
            } {
                if cargs.verbose {
                    eprintln!("fitshc: call source=artifact {}", art.display());
                }
                return Ok(Some(art));
            }
        }
    }
    Ok(None)
}

pub(super) fn cmd_call(args: &[String]) -> Result<(), String> {
    cmd_call_impl(args, false)
}

pub(super) fn cmd_gas(args: &[String]) -> Result<(), String> {
    cmd_call_impl(args, true)
}

#[cfg(test)]
mod parse_call_args_tests {
    use super::*;
    use vm::fitshc::ConstOverride;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn call_and_gas_parse_addr_const_and_help_flags() {
        for gas_mode in [false, true] {
            let parsed = parse_call_args(
                &args(&[
                    "App.fitsh",
                    "run",
                    "--addr",
                    "Lib=d6xDeezwCY8JnoVtLDME15NJFKCM3deja",
                    "--const",
                    "K=0x01",
                    "--const",
                    "B=true",
                    "--const",
                    "B=false",
                ]),
                gas_mode,
            )
            .unwrap();
            assert!(!parsed.help);
            assert!(parsed.cli.addrs.contains_key("Lib"));
            assert_eq!(parsed.cli.consts.len(), 2);
            assert_eq!(
                parsed
                    .cli
                    .consts
                    .iter()
                    .find(|(n, _)| n == "B")
                    .map(|(_, v)| v.clone()),
                Some(ConstOverride::Bool(false))
            );

            // --help succeeds without file/func positionals.
            let help = parse_call_args(&args(&["--help"]), gas_mode).unwrap();
            assert!(help.help);

            // Non-contract --addr is rejected identically to `fitshc test`.
            let err = parse_call_args(
                &args(&[
                    "App.fitsh",
                    "run",
                    "--addr",
                    "X=1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
                ]),
                gas_mode,
            )
            .err()
            .unwrap();
            assert!(err.contains("must be CONTRACT type"), "{err}");

            // Missing `=` and invalid const value error.
            assert!(
                parse_call_args(&args(&["App.fitsh", "run", "--addr", "Lib"]), gas_mode).is_err()
            );
            assert!(
                parse_call_args(&args(&["App.fitsh", "run", "--const", "X=nope"]), gas_mode)
                    .is_err()
            );
        }
    }
}

#[cfg(test)]
mod resolve_call_code_tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "fitshc-call-code-tests-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn base_args() -> CallArgs {
        parse_call_args(&["App.fitsh".to_string(), "run".to_string()], false).unwrap()
    }

    fn set_mtime(path: &Path, secs: u64) {
        let f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        f.set_times(
            std::fs::FileTimes::new()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)),
        )
        .unwrap();
    }

    /// U2 `--code` faces: a full `.code` path passes through, a stem
    /// resolves to `<stem>.code` when that exists, a `.lockscript` target
    /// is a directed error, a missing file is a directed error.
    #[test]
    fn code_flag_faces_pass_stem_lockscript_and_missing() {
        let dir = scratch("code-faces");
        let entry = dir.join("App.fitsh");
        std::fs::write(&entry, b"").unwrap();
        let art = dir.join("App.code");
        std::fs::write(&art, b"ARTEXE").unwrap();

        // Full path.
        let mut a = base_args();
        a.code = Some(art.clone());
        assert_eq!(
            resolve_call_code(&a, &entry).unwrap(),
            Some(art.clone()),
            "a full .code path passes through"
        );

        // Stem form resolves to the sibling .code.
        let mut a = base_args();
        a.code = Some(dir.join("App"));
        assert_eq!(resolve_call_code(&a, &entry).unwrap(), Some(art.clone()));

        // .lockscript is a directed error (unlock --simulate owns those).
        let lock = dir.join("Mini.lockscript");
        std::fs::write(&lock, b"").unwrap();
        let mut a = base_args();
        a.code = Some(lock.clone());
        let err = match resolve_call_code(&a, &entry) {
            Ok(_) => panic!("a .lockscript --code must be a directed error"),
            Err(e) => e,
        };
        assert!(err.contains("unlock --simulate"), "{err}");

        // Missing file is a directed error.
        let mut a = base_args();
        a.code = Some(dir.join("Ghost.code"));
        let err = match resolve_call_code(&a, &entry) {
            Ok(_) => panic!("a missing --code must be a directed error"),
            Err(e) => e,
        };
        assert!(err.contains("file not found"), "{err}");
    }

    /// `--prefer-artifact` mtime rule (A2 matrix cell 8): the sibling
    /// `target/release/<stem>.code` wins only when it is at least as new
    /// as the entry source; an older artifact (and the flag omitted — the
    /// default) recompiles.
    #[test]
    fn prefer_artifact_mtime_rule() {
        let dir = scratch("mtime");
        let entry = dir.join("App.fitsh");
        std::fs::write(&entry, b"").unwrap();
        let art = dir.join("target").join("release").join("App.code");
        std::fs::create_dir_all(art.parent().unwrap()).unwrap();
        std::fs::write(&art, b"ARTEXE").unwrap();

        // (a) artifact newer than the source → the artifact wins.
        set_mtime(&entry, 1_000);
        set_mtime(&art, 2_000);
        let mut a = base_args();
        a.prefer_artifact = true;
        assert_eq!(
            resolve_call_code(&a, &entry).unwrap(),
            Some(art.clone()),
            "a newer artifact must be preferred"
        );

        // (b) artifact older than the source → recompile (None).
        set_mtime(&entry, 3_000);
        assert_eq!(
            resolve_call_code(&a, &entry).unwrap(),
            None,
            "an older artifact must not be preferred"
        );

        // (c) equal mtimes count as fresh enough (the `>=` law).
        set_mtime(&entry, 4_000);
        set_mtime(&art, 4_000);
        assert_eq!(
            resolve_call_code(&a, &entry).unwrap(),
            Some(art.clone()),
            "an equally fresh artifact must be preferred"
        );

        // (d) the flag omitted (default) recompiles even with a fresh
        // artifact.
        let a = base_args();
        assert_eq!(
            resolve_call_code(&a, &entry).unwrap(),
            None,
            "the default must recompile (no --prefer-artifact)"
        );
    }
}
