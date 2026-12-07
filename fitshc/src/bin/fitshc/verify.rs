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
pub(super) fn cmd_verify(args: &[String]) -> Result<(), String> {
    let common = CommonArgs::parse(args, "verify")?;
    let debug_flavor = common.flavor_debug.unwrap_or(false);
    let flavor = if debug_flavor {
        fitshcfg::TomlFlavor::Debug
    } else {
        fitshcfg::TomlFlavor::Release
    };
    let (file_path, fcfg): (String, FitshToml) = match common.rest.first() {
        Some(f) => {
            let fcfg = fitshcfg::load_for_entry_flavor(Path::new(f), flavor)?;
            (f.clone(), fcfg)
        }
        None => {
            let cwd = env::current_dir().map_err(|e| format!("current dir: {e}"))?;
            let fcfg = fitshcfg::load_flavored(&cwd, flavor)?;
            let main = fcfg.main.clone().ok_or_else(|| {
                "missing <file.fitsh> and no [project] main in a fitsh.toml above the cwd \
                 (try --help)"
                    .to_string()
            })?;
            (main.display().to_string(), fcfg)
        }
    };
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
    let mut header_paths = fcfg.header_paths.clone();
    header_paths.extend(common.header_paths.iter().cloned());
    let strict = common.strict || fcfg.toolchain_strict.unwrap_or(false);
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
                Ok(text) => Some(super::burn::record_bindings_from_json(
                    &p.display().to_string(),
                    &text,
                )?),
                Err(_) => None,
            }
        }
        None => None,
    };
    // The unified binding chain, low → high: toml < state.json < CLI < the
    // burn record. Address-specific layers outrank value-road Address
    // values (the D2 order every lane shares).
    let mut chain_consts = fitshcfg::const_scalar_overrides(&fcfg)?;
    let mut state = None;
    // `verify` takes the state layer only when EXPLICITLY asked (`--state`).
    // The toml `[test] state` default belongs to the test track; silently
    // applying it here would change the plain verify baseline.
    if let Some(state_path) = &common.state {
        let state_path = state_path.clone();
        let text =
            fs::read_to_string(&state_path).map_err(|e| format!("reading {state_path}: {e}"))?;
        let parsed = fitshc::teststate::parse_state_json(&text)
            .map_err(|e| format!("parsing {state_path}: {e}"))?;
        for (n, v) in fitshc::testrt_front::state_const_layer(&parsed) {
            super::burn::upsert(&mut chain_consts, n, v);
        }
        state = Some(parsed);
    }
    for (n, v) in &common.consts {
        super::burn::upsert(&mut chain_consts, n.clone(), v.clone());
    }
    let mut chain_addrs: Vec<(String, Address)> = Vec::new();
    for (n, v) in &chain_consts {
        if let vm::fitshc::ConstOverride::Address(a) = v {
            super::burn::upsert_addr(&mut chain_addrs, n.clone(), *a);
        }
    }
    for (n, a) in &fcfg.addr {
        super::burn::upsert_addr(&mut chain_addrs, n.clone(), *a);
    }
    if let Some(state) = &state {
        for w in &state.addr {
            if let fitshc::teststate::WorldAddrForm::Anchor(a) = &w.form
                && vm::ContractAddress::from_addr(*a).is_ok()
            {
                super::burn::upsert_addr(&mut chain_addrs, w.name.clone(), *a);
            }
        }
    }
    for (n, a) in &common.addrs {
        super::burn::upsert_addr(&mut chain_addrs, n.clone(), *a);
    }
    if let Some((rec_consts, rec_addrs)) = &record_bindings {
        for (n, v) in rec_consts {
            super::burn::upsert(&mut chain_consts, n.clone(), v.clone());
        }
        for (n, a) in rec_addrs {
            super::burn::upsert_addr(&mut chain_addrs, n.clone(), *a);
        }
    }
    let cfg = BuildConfig {
        placeholder_missing_consts: false,
        sim_addrlist: false,
        overrides: common.overrides.clone(),
        body_overrides: fitshcfg::merge_bodies(common.body_overrides.clone(), &fcfg.body),
        use_cache: common.use_cache,
        strict,
        header_check: common.header_check,
        elf_defaults: common.elf_defaults.clone(),
        cache_root: None,
        // --no-cache semantics: a verification never trusts a shared cache
        // entry, and writing one would be equally wrong.
        no_cache: true,
        // verify writes no artifacts — the .code under test must not be
        // silently refreshed by the very command checking it.
        emit_artifacts: false,
        artifact_dir: None,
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
        let script = tests
            .lockscripts
            .iter()
            .find(|s| s.name == principal.name())
            .ok_or_else(|| format!("lockscript '{}' missing after compile", principal.name()))?;
        let rebuilt = vm::fitshc::lockscript::encode_lockscript_bytes(script);
        let recorded = fs::read(&code_arg).map_err(|e| format!("reading {code_arg}: {e}"))?;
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
    if let Ok(text) = fs::read_to_string(&build_json)
        && let Ok(doc) = serde_json::from_str::<Value>(&text)
    {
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
    let mut names: BTreeMap<[u8; 4], String> = smaps
        .iter()
        .map(|(name, _)| (vm::calc_func_sign(name), name.clone()))
        .collect();
    let contractmap = flavor_dir.join(format!("{}.contractmap.json", principal.name()));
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
    let detail = match field::Decode::decode(&code_bytes) {
        Ok((recorded, used)) if used == code_bytes.len() => {
            fitshc::repro::first_code_difference(&rebuilt_sto, &recorded, |sign| {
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
    };
    println!("Mismatch: {code_arg} differs from the freshly compiled contract: {detail}");
    // C9 wire-B (plan task 10): a burned artifact differs from a plain
    // recompile exactly when the build's bindings exceeded this command's
    // chain — the build.json burn record names them (informational, the
    // bytes still decide).
    if let Ok(text) = fs::read_to_string(&build_json)
        && let Ok(doc) = serde_json::from_str::<Value>(&text)
        && let Some(rec) = doc.get("burn")
    {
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
    std::process::exit(1);
}
