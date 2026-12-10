//! `fitshc verify`: recompile & compare `.code`/`.lockscript` bytes.

use super::*;
use field::*;
use serde_json::Value;
use std::fs;

/// `fitshc verify [<file.fitsh>] [--code <file>]`: recompile the contract
/// from source and compare the freshly encoded `ContractSto` against the
/// given bytes (default `<target>/<flavor>/<unit>.code`; `.lockscript` for
/// lockscript units) byte for byte. When `<target>/<flavor>/<unit>.build.json`
/// exists, toolchain version mismatches are reported first (they explain
/// differences, they never decide the exit code). On mismatch the first
/// differing section is named in contract-section order (metas / inherit /
/// library / function by signature). Exit 0 on identity, 1 otherwise.
/// All compared faces live under `<target>/<flavor>/` where `build` wrote
/// them (`--code` names an arbitrary file instead).
/// `-h` / `--help` page (C2): mirrors what `CommonArgs::parse` admits for
/// `verify` (note: no `--no-cache` — verify never trusts nor writes the
/// shared cache; no `-o` — use `--code`) and the main `fitshc --help`
/// wording; keep them in sync.
fn print_verify_usage() {
    println!(
        "fitshc verify — recompile and byte-compare against the built artifact\n\
         (exit 0 on identity, 1 on any differing section)\n\
         \n\
         USAGE:\n\
         \x20   fitshc verify <file.fitsh> [flags]\n\
         \n\
         FLAGS:\n\
         \x20   --code <file>          bytes to compare (default <target>/<flavor>/<unit>.code,\n\
         \x20                          `.lockscript` for lockscript units; explicit --code wins)\n\
         \x20   --unit Name            select the unit when a file has several (default: last principal)\n\
         \x20   --release / --debug    flavor override (verify default release; mutually exclusive)\n\
         \x20   --addr Name=addr       inherit/library CONTRACT address (repeatable; else [addr])\n\
         \x20   --const NAME=VAL       const override (repeatable; must match the artifact)\n\
         \x20   --header-path <dir>    extra header search dir (repeatable; after [header] paths)\n\
         \x20   --header-check         enable the cross-contract call checks (default off)\n\
         \x20   --calc name=path       explicit kernel override (repeatable)\n\
         \x20   --body name=path       explicit function body-file override (repeatable)\n\
         \x20   --prefer-artifacts     prefer prebuilt .hcf1/.elf over sources and body (alias\n\
         \x20                          --use-cache; resolution priority, not the build cache)\n\
         \x20   --strict               rebuild core/compiler_builtins (rv64imc/b: drops prebuilt +A caveat)\n\
         \x20   --profile P            rv64im|rv64imb|rv64imc|rv64imcb (default rv64im; hash rejected)\n\
         \x20   --in N --out N         kernel IO byte sizes for bare .elf packing (default 1024/1024)\n\
         \x20   --mem auto|N           memory window for bare .elf packing (default auto)\n\
         \x20   --target <dir>         artifact root (default <fitsh.toml dir>/target, or [build] target)\n\
         \x20   --state <file>         chain state JSON feeding the binding chain\n\
         \x20   --guard-level L        runtime guard level 0-3 / L0-L3 (must match the artifact)\n\
         \x20   --assert-as-require-line / --no-assert-as-require-line\n\
         \x20                          assert/require rewrite overrides (must match the artifact)\n\
         \x20   --require-as-assert / --no-require-as-assert\n\
         \x20                          the inverse rewrite; mutually exclusive with the above\n\
         \x20   --verbose              print resolved kernel details\n\
         \x20   -h, --help             show this help message"
    );
}

pub(super) fn cmd_verify(args: &[String]) -> Result<(), String> {
    let common = CommonArgs::parse(args, "verify")?;
    if common.help {
        print_verify_usage();
        return Ok(());
    }
    let debug_flavor = common.flavor_debug.unwrap_or(false);
    let flavor = flavor_of(debug_flavor);
    let (file_path, fcfg) = resolve_entry_file(common.rest.first(), flavor)?;
    // WP4: build.json / contractmap live next to the artifacts, under
    // `<target>/<flavor>/` — the build writes them there, never beside the
    // source.
    let flavor_dir = artifact_dir(&fcfg, common.target_dir.as_deref(), debug_flavor)?;
    let source = fs::read_to_string(&file_path).map_err(|e| format!("reading {file_path}: {e}"))?;
    let (assert_lines, require_as_assert) = resolve_rewrites(
        debug_flavor,
        common.assert_as_require_line,
        common.require_as_assert,
        fcfg.build_require_as_assert,
        fcfg.build_assert_as_require_line,
    )?;
    let header_paths = merge_header_paths(&fcfg, &common.header_paths);
    let strict = resolve_strict(common.strict, &fcfg);
    // C9 wire-C (plan task 12): `--unit Unit@instance` selects the unit by
    // its name and names the INSTANCE artifact the build's burn wrote
    // (`<target>/<flavor>/<Unit>@<instance>.code|.lockscript`).
    // fsr/c9d review D7(a): the spec names a file — the same name laws the
    // burn command enforces (instance label strict, unit name path-safe).
    if let Some(spec) = common.unit.as_deref() {
        match spec.split_once('@') {
            Some((u, i)) if !u.is_empty() && !i.is_empty() => {
                check_path_safe_name("unit name", u)?;
                check_instance_label("instance name", i)?;
            }
            _ => check_path_safe_name("unit name", spec)?,
        }
    }
    let instance_artifact: Option<String> = common.unit.as_deref().and_then(|s| {
        s.split_once('@')
            .filter(|(u, i)| !u.is_empty() && !i.is_empty())
            .map(|(u, i)| format!("{u}@{i}"))
    });
    // D6 ruling (2026-12-07): a `fitshc burn` instance persists its
    // `.burn.json` next to the artifact. `verify --unit u@i` reconstructs
    // the exact binding table from it (the record is the authoritative
    // description of what was burned); explicit layers may still override
    // for a deliberate what-if check.
    let record_bindings = match &instance_artifact {
        Some(spec) => {
            let p = flavor_dir.join(format!("{spec}.burn.json"));
            match fs::read_to_string(&p) {
                Ok(text) => Some(record_bindings_from_json(&p.display().to_string(), &text)?),
                Err(_) => None,
            }
        }
        None => None,
    };
    // The unified binding chain, low → high: toml < state.json < CLI < the
    // burn record. Address-specific layers outrank value-road Address
    // values (the D2 order every lane shares).
    // `verify` takes the state layer only when EXPLICITLY asked (`--state`).
    // The toml `[test] state` default belongs to the test track; silently
    // applying it here would change the plain verify baseline.
    let (mut chain_consts, state) = fold_const_chain(&fcfg, &common.consts, common.state.clone())?;
    let mut chain_addrs = fold_addr_chain(&chain_consts, &fcfg.addr, state.as_ref(), &common.addrs);
    if let Some((rec_consts, rec_addrs)) = &record_bindings {
        for (n, v) in rec_consts {
            upsert(&mut chain_consts, n.clone(), v.clone());
        }
        for (n, a) in rec_addrs {
            upsert_addr(&mut chain_addrs, n.clone(), *a);
        }
    }
    let cfg = BuildConfig {
        placeholder_missing_consts: false,
        sim_addrlist: false,
        overrides: common.overrides.clone(),
        body_overrides: fitshcfg::merge_bodies(common.body_overrides.clone(), &fcfg.body),
        prefer_artifacts: common.prefer_artifacts,
        strict,
        header_check: common.header_check,
        elf_defaults: common.elf_defaults.clone(),
        cache_root: None,
        // --no-cache semantics: a verification never trusts a shared cache
        // entry, and writing one would be equally wrong.
        no_cache: true,
        toolchain_versions: None,
        kernel_reuse: Default::default(),
        // verify writes no artifacts — the .code under test must not be
        // silently refreshed by the very command checking it.
        rustc_pin: fcfg.rustc.clone(),
        assert_lines,
        guard_level: common
            .guard_level
            .unwrap_or(vm::lang::syntax::GuardLevel::L2),
        require_as_assert,
        debug_flavor,
        addr_overrides: chain_addrs,
        const_overrides: chain_consts,
        src_map: fcfg.src.clone(),
        header_paths,
    };
    let ((contract, smaps, _), artifacts, warnings, _func_sources, tests) =
        compile_fitsh_with_calcs(&source, Path::new(&file_path), &cfg)?;
    let select_name = common.unit.as_deref().map(|s| {
        instance_artifact
            .as_deref()
            .and_then(|spec| spec.split_once('@'))
            .map(|(u, _)| u)
            .unwrap_or(s)
    });
    let principal = select_unit(&tests, select_name)?;
    // WP4: `--code` is optional — default to the build's own output
    // `<target>/<flavor>/<unit>.code` (lockscript units take `.lockscript`);
    // an explicit `--code` still wins. Unit resolution matches `build`
    // (`--unit`, else the last principal); an instance spec names the
    // instance artifact.
    let code_arg: String = match common.code.clone() {
        Some(p) => p,
        None => {
            let file = match &instance_artifact {
                Some(spec) => {
                    if principal.is_lockscript() {
                        format!("{spec}.lockscript")
                    } else {
                        format!("{spec}.code")
                    }
                }
                None => {
                    if principal.is_lockscript() {
                        format!("{}.lockscript", principal.name())
                    } else {
                        format!("{}.code", principal.name())
                    }
                }
            };
            flavor_dir.join(file).display().to_string()
        }
    };
    if principal.is_lockscript() {
        compare_lockscript(&code_arg, &tests, principal)?;
        // The lockscript arm ends here: `compare_lockscript` either verified
        // (return) or already exited 1 on a mismatch.
        return Ok(());
    }
    let contract = tests
        .contracts
        .iter()
        .find(|(n, _)| n == principal.name())
        .map(|(_, c)| c.clone())
        .unwrap_or(contract);
    let smaps = tests
        .contract_source_maps
        .iter()
        .find(|(n, _)| n == principal.name())
        .map(|(_, m)| m.clone())
        .unwrap_or(smaps);
    for w in &warnings {
        println!("Warning: {w}");
    }

    let rebuilt_sto = contract.into_sto();
    let rebuilt_bytes = rebuilt_sto.encode();
    let code_bytes = fs::read(&code_arg).map_err(|e| format!("reading {code_arg}: {e}"))?;

    // The unit's build.json turns toolchain drift into a printed note
    // before the byte comparison — informational only, the bytes decide.
    // WP4: it lives under `<target>/<flavor>/` named by the unit (where
    // `build` writes it), not beside the source.
    let build_json = flavor_dir.join(format!("{}.build.json", principal.name()));
    print_toolchain_drift_notes(&build_json, &artifacts);

    if rebuilt_bytes == code_bytes {
        println!(
            "Verified: {code_arg} is byte-identical to the freshly compiled contract ({} bytes).",
            code_bytes.len()
        );
        return Ok(());
    }

    // Name the first differing section. Function names come from the
    // recompiled source maps; the .code only carries signatures. A function
    // the source no longer declares (deleted since the .code was built) keeps
    // its name through the sibling contractmap the same build wrote.
    let names = collect_function_names(&smaps, &flavor_dir, principal.name());
    let detail = first_difference_detail(&rebuilt_sto, &rebuilt_bytes, &code_bytes, &names);
    println!("Mismatch: {code_arg} differs from the freshly compiled contract: {detail}");
    // C9 wire-B (plan task 10): a burned artifact differs from a plain
    // recompile exactly when the build's bindings exceeded this command's
    // chain — the build.json burn record names them (informational, the
    // bytes still decide).
    print_burn_record_note(&build_json);
    std::process::exit(1);
}

/// The lockscript arm of verify: encode the freshly compiled script and
/// compare against `code_arg`; on mismatch the first differing byte is
/// reported and the command exits 1.
fn compare_lockscript(
    code_arg: &str,
    tests: &vm::fitshc::TopLevelTests,
    principal: &vm::fitshc::Principal,
) -> Result<(), String> {
    let script = tests
        .lockscripts
        .iter()
        .find(|s| s.name == principal.name())
        .ok_or_else(|| format!("lockscript '{}' missing after compile", principal.name()))?;
    let rebuilt = vm::fitshc::lockscript::encode_lockscript_bytes(script);
    let recorded = fs::read(code_arg).map_err(|e| format!("reading {code_arg}: {e}"))?;
    if rebuilt == recorded {
        println!(
            "Verified: {code_arg} is byte-identical to the freshly compiled lockscript '{}' ({} bytes, {}).",
            script.name,
            recorded.len(),
            script.address.to_readable()
        );
        return Ok(());
    }
    let at = rebuilt
        .iter()
        .zip(recorded.iter())
        .position(|(a, b)| a != b);
    println!(
        "Mismatch: {code_arg} differs from lockscript '{}' (rebuilt {} B, file {} B, first byte {at:?}).",
        script.name,
        rebuilt.len(),
        recorded.len()
    );
    std::process::exit(1);
}

/// The build.json toolchain-drift notes: the fitshc version and every rust
/// kernel's recorded rustc line, compared against this run's. Informational
/// only — they explain differences, they never decide the exit code.
fn print_toolchain_drift_notes(build_json: &Path, artifacts: &[fitshc::KernelArtifact]) {
    let Ok(text) = fs::read_to_string(build_json) else {
        return;
    };
    let Ok(doc) = serde_json::from_str::<Value>(&text) else {
        return;
    };
    let this = env!("CARGO_PKG_VERSION");
    if let Some(recorded) = doc.get("fitshc").and_then(|v| v.as_str())
        && recorded != this
    {
        println!(
            "Note: {} records fitshc {recorded}; this fitshc is {this} — comparing bytes anyway.",
            build_json.display()
        );
    }
    if let Some(list) = doc.get("kernels").and_then(|v| v.as_array()) {
        for k in list {
            let name = k.get("name").and_then(|v| v.as_str()).unwrap_or("");
            // Non-rust kernels record rustc: null — nothing to compare.
            let rustc = match k.get("rustc").and_then(|v| v.as_str()) {
                Some(s) if !s.is_empty() => s,
                _ => continue,
            };
            let now = artifacts
                .iter()
                .find(|a| a.name == name)
                .and_then(|a| a.rustc_version.clone());
            if let Some(now_line) = now
                && now_line != rustc
            {
                println!(
                    "Note: kernel '{name}' was built with `{rustc}`; recompiled with `{now_line}` — comparing bytes anyway."
                );
            }
        }
    }
}

/// Signature → source-name table for the mismatch report: the recompiled
/// source maps first, then the sibling contractmap (a function deleted from
/// the source keeps its name through the map the same build wrote).
fn collect_function_names(
    smaps: &[(String, vm::SourceMap)],
    flavor_dir: &Path,
    unit: &str,
) -> BTreeMap<[u8; 4], String> {
    let mut names: BTreeMap<[u8; 4], String> = smaps
        .iter()
        .map(|(name, _)| (vm::calc_func_sign(name), name.clone()))
        .collect();
    let contractmap = flavor_dir.join(format!("{unit}.contractmap.json"));
    if let Ok(text) = fs::read_to_string(&contractmap)
        && let Ok(doc) = serde_json::from_str::<Value>(&text)
        && let Some(funcs) = doc.get("funcs").and_then(|v| v.as_array())
    {
        for f in funcs {
            if let Some(name) = f.get("name").and_then(|v| v.as_str()) {
                names
                    .entry(vm::calc_func_sign(name))
                    .or_insert_with(|| name.to_string());
            }
        }
    }
    names
}

/// The first-difference report of a contract mismatch: the recorded `.code`
/// decoded and compared section by section (`repro::first_code_difference`),
/// with a directed text when it does not even decode.
fn first_difference_detail(
    rebuilt_sto: &vm::contract::ContractSto,
    rebuilt_bytes: &[u8],
    code_bytes: &[u8],
    names: &BTreeMap<[u8; 4], String>,
) -> String {
    match field::Decode::decode(code_bytes) {
        Ok((recorded, used)) if used == code_bytes.len() => {
            fitshc::repro::first_code_difference(rebuilt_sto, &recorded, |sign| {
                names.get(&sign).cloned()
            })
            .unwrap_or_else(|| {
                format!(
                    "all sections match but the encodings differ (rebuilt {} B, .code {} B)",
                    rebuilt_bytes.len(),
                    code_bytes.len()
                )
            })
        }
        _ => format!(
            "the .code does not decode as a contract (rebuilt {} B, .code {} B)",
            rebuilt_bytes.len(),
            code_bytes.len()
        ),
    }
}

/// The mismatch-time burn-record note (C9 wire-B): a burned artifact differs
/// from a plain recompile exactly when the build's bindings exceeded this
/// command's chain — the build.json burn record names them (informational,
/// the bytes still decide).
fn print_burn_record_note(build_json: &Path) {
    let Ok(text) = fs::read_to_string(build_json) else {
        return;
    };
    let Ok(doc) = serde_json::from_str::<Value>(&text) else {
        return;
    };
    let Some(rec) = doc.get("burn") else {
        return;
    };
    let state = rec
        .get("recompiled")
        .and_then(|v| v.as_bool())
        .map(|b| if b { "recompile fallback" } else { "burned" })
        .unwrap_or("recorded");
    let bindings: Vec<String> = rec
        .get("bindings")
        .and_then(|v| v.as_array())
        .map(|l| {
            l.iter()
                .map(|b| {
                    format!(
                        "{}={}",
                        b.get("name").and_then(|v| v.as_str()).unwrap_or("?"),
                        b.get("value").and_then(|v| v.as_str()).unwrap_or("?")
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    println!(
        "Note: {} records a {state} build with binding(s) [{}] — recompile with those \
         values (fitsh.toml [const] / the same CLI consts) to reproduce the artifact.",
        build_json.display(),
        bindings.join(", ")
    );
}
