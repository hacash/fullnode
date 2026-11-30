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
    let cfg = BuildConfig {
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
        require_as_assert,
        debug_flavor,
        addr_overrides: fitshcfg::merge_addrs(common.addrs.clone(), &fcfg.addr),
        const_overrides: fitshcfg::const_scalar_overrides(&fcfg)?,
        src_map: fcfg.src.clone(),
        header_paths,
    };
    let ((contract, smaps, _), artifacts, warnings, _func_sources, tests) =
        compile_fitsh_with_calcs(&source, Path::new(&file_path), &cfg)?;
    let principal = select_unit(&tests, common.unit.as_deref())?;
    // WP4: `--code` is optional — default to the build's own output
    // `<target>/<flavor>/<unit>.code` (lockscript units take `.lockscript`);
    // an explicit `--code` still wins. Unit resolution matches `build`
    // (`--unit`, else the last principal).
    let code_arg: String = match common.code.clone() {
        Some(p) => p,
        None => {
            let file = if principal.is_lockscript() {
                format!("{}.lockscript", principal.name())
            } else {
                format!("{}.code", principal.name())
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
    std::process::exit(1);
}
