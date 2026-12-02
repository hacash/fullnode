//! `fitshc build`: compile one unit (or `--all` pack entries) and write the artifacts.

use super::*;
use field::*;
use serde_json::{Value, json};
use std::fs;
use vm::contract::ContractSto;

pub(super) fn cmd_build(args: &[String]) -> Result<(), String> {
    let common = CommonArgs::parse(args, "build")?;
    if common.rest.len() > 1 {
        // Golden T7 C11: no hint pointing at the retired --fee/--nonce flags
        // — the plain unexpected-argument error stands.
        return Err(format!("unexpected argument '{}'", common.rest[1]));
    }
    let debug_flavor = common.flavor_debug.unwrap_or(false);
    let flavor = if debug_flavor {
        fitshcfg::TomlFlavor::Debug
    } else {
        fitshcfg::TomlFlavor::Release
    };
    let cli = common.rest.first().map(Path::new);
    let targets = fitshcfg::resolve_build_targets(cli, common.all, common.unit.as_deref(), flavor)?;
    // WP3: one transaction per command — every unit compiles first, all
    // writes land with a single `commit()` after the loop; any compile
    // failure (`?` below) drops the transaction, leaving the artifact dirs
    // untouched (not even created).
    let mut txn = fitshc::publish::Publish::new();
    // `Generated:` lines are printed only after commit succeeds.
    let mut generated: Vec<String> = Vec::new();
    for target in targets {
        let file_path = target.file.display().to_string();
        let fcfg = fitshcfg::load_for_entry_flavor(Path::new(&file_path), flavor)?;
        let source =
            fs::read_to_string(&file_path).map_err(|e| format!("reading {file_path}: {e}"))?;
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
            // T8 [body]: toml entries fill in, CLI `--body` wins by name.
            body_overrides: fitshcfg::merge_bodies(common.body_overrides.clone(), &fcfg.body),
            use_cache: common.use_cache,
            strict,
            elf_defaults: common.elf_defaults.clone(),
            cache_root: None,
            no_cache: true,
            emit_artifacts: false,
            artifact_dir: None,
            rustc_pin: fcfg.rustc.clone(),
            header_check: common.header_check,
            assert_lines,
            require_as_assert,
            debug_flavor,
            addr_overrides: fitshcfg::merge_addrs(common.addrs.clone(), &fcfg.addr),
            // PLAN §value: [const] is the lower layer; CLI `--const` wins by name.
            const_overrides: {
                let mut merged: BTreeMap<String, vm::fitshc::ConstOverride> =
                    fitshcfg::const_scalar_overrides(&fcfg)?
                        .into_iter()
                        .collect();
                merged.extend(common.consts.clone());
                merged.into_iter().collect()
            },
            src_map: fcfg.src.clone(),
            header_paths,
        };

        let ((_, _, _), artifacts, warnings, func_sources, tests) =
            compile_fitsh_with_calcs(&source, Path::new(&file_path), &cfg)?;

        for a in &artifacts {
            match &a.hcf1_path {
                Some(hcf1) => println!(
                    "Calc kernel '{}': {} (profile {:#04x}, mem {} KiB, in {}, out {}, image {} B, id {}{})",
                    a.name,
                    hcf1.display(),
                    a.profile_byte,
                    a.mem_kib,
                    a.input_max,
                    a.output_max,
                    a.image_len,
                    &a.image_id[..16.min(a.image_id.len())],
                    if a.cache_hit { " [cache]" } else { "" },
                ),
                None => println!(
                    "Calc kernel '{}': built from {} (profile {:#04x}, mem {} KiB, in {}, out {}, image {} B)",
                    a.name,
                    a.source
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                    a.profile_byte,
                    a.mem_kib,
                    a.input_max,
                    a.output_max,
                    a.image_len,
                ),
            }
        }
        for w in &warnings {
            println!("Warning: {w}");
        }

        let principal = select_unit(&tests, target.unit.as_deref())?;
        let flavor_dir = artifact_dir(&fcfg, common.target_dir.as_deref(), debug_flavor)?;
        let unit_name = principal.name().to_string();
        let build_sources = {
            let path = Path::new(&file_path);
            let mut body_files: Vec<PathBuf> = func_sources
                .iter()
                .map(|(_, src)| src.as_str())
                .filter(|src| *src != file_path)
                .map(PathBuf::from)
                .collect();
            if let Some(p) = &fcfg.path {
                body_files.push(p.clone());
            }
            if let Some(p) = &fcfg.overlay_path {
                body_files.push(p.clone());
            }
            let kernel_rs: Vec<PathBuf> = artifacts
                .iter()
                .filter(|a| a.rustc_version.is_some())
                .filter_map(|a| a.source.clone())
                .collect();
            fitshc::repro::collect_sources_under(path, &fcfg.base_dir, &body_files, &kernel_rs)?
        };
        if principal.is_lockscript() {
            let script = tests
                .lockscripts
                .iter()
                .find(|s| s.name == principal.name())
                .ok_or_else(|| {
                    format!("lockscript '{}' missing after compile", principal.name())
                })?;
            let bytes = vm::fitshc::lockscript::encode_lockscript_bytes(script);
            let manifest = fitshc::lockscript::lockscript_manifest_json(script);
            txn.stage(
                &flavor_dir,
                &format!("{unit_name}.lockscript"),
                bytes.clone(),
            );
            let manifest_bytes = serde_json::to_string_pretty(&manifest).unwrap_or_default();
            txn.stage(
                &flavor_dir,
                &format!("{unit_name}.lockscript.json"),
                manifest_bytes.clone().into_bytes(),
            );
            txn.stage(
                &flavor_dir,
                &format!("{}.lockscript.json", script.address.to_readable()),
                manifest_bytes.into_bytes(),
            );
            write_build_json_staged(
                &mut txn,
                &flavor_dir,
                &unit_name,
                &fcfg,
                &artifacts,
                &build_sources,
                &bytes,
                Some(script.address.to_readable()),
                cfg.header_check,
                common.use_cache,
                strict,
                cfg.assert_lines,
                cfg.require_as_assert,
                cfg.debug_flavor,
            )?;
            generated.push(format!(
                "Generated: {}/{unit_name}.lockscript",
                flavor_dir.display()
            ));
            generated.push(format!(
                "Generated: {}/{}.lockscript.json",
                flavor_dir.display(),
                script.address.to_readable()
            ));
            continue;
        }
        let contract_name = principal.name().to_string();
        let contract = tests
            .contracts
            .iter()
            .find(|(n, _)| n == &contract_name)
            .map(|(_, c)| c.clone())
            .ok_or_else(|| format!("contract '{contract_name}' missing after compile"))?;
        let smaps: Vec<(String, vm::SourceMap)> = tests
            .contract_source_maps
            .iter()
            .find(|(n, _)| n == &contract_name)
            .map(|(_, m)| m.clone())
            .unwrap_or_default();
        let sto = contract.into_sto();
        let code_bytes = sto.encode();
        // Audit A1 IA-BUILD-14: `funcs[].source` in the contractmap used to echo
        // the caller's path spelling (`go.fi` vs `/abs/go.fi` for the same
        // build), so the two provenance records of one build disagreed with each
        // other. Normalize to the build.json convention (relative to the
        // fitsh.toml base dir); anything unresolvable or outside the base dir
        // keeps its spelling (the source-manifest step above rejects
        // outside-root user sources anyway). The un-normalized `func_sources`
        // stay upstream for `build_sources`, whose entry filter compares
        // against the raw invocation path.
        let contractmap_sources: Vec<(String, String)> = {
            // Match `collect_sources_under`: an absent fitsh.toml anchors the
            // provenance root at the process cwd.
            let root_dir = if fcfg.base_dir.as_os_str().is_empty() {
                Path::new(".")
            } else {
                fcfg.base_dir.as_path()
            };
            let root = fs::canonicalize(root_dir).unwrap_or_else(|_| root_dir.to_path_buf());
            func_sources
                .iter()
                .map(|(k, src)| {
                    let norm = fs::canonicalize(src)
                        .ok()
                        .and_then(|abs| fitshc::repro::rel_under(&abs, &root).ok());
                    (k.clone(), norm.unwrap_or_else(|| src.clone()))
                })
                .collect()
        };
        let map = contract_map_json(&smaps, &contract_name, &sto, &contractmap_sources);
        txn.stage(
            &flavor_dir,
            &format!("{unit_name}.code"),
            code_bytes.clone(),
        );
        txn.stage(
            &flavor_dir,
            &format!("{unit_name}.contractmap.json"),
            serde_json::to_string_pretty(&map)
                .unwrap_or_default()
                .into_bytes(),
        );
        for a in &artifacts {
            txn.stage(
                &flavor_dir,
                &format!("{}.hcf1", a.name),
                a.container_bytes.clone(),
            );
        }
        write_build_json_staged(
            &mut txn,
            &flavor_dir,
            &unit_name,
            &fcfg,
            &artifacts,
            &build_sources,
            &code_bytes,
            None,
            cfg.header_check,
            common.use_cache,
            strict,
            cfg.assert_lines,
            cfg.require_as_assert,
            cfg.debug_flavor,
        )?;
        generated.push(format!(
            "Generated: {}/{unit_name}.code",
            flavor_dir.display()
        ));
    }
    txn.commit()?;
    for line in generated {
        println!("{line}");
    }
    Ok(())
}

// BUILD-TEST-PLAN WP3: the old `Stage` (staging dir + renames) is replaced
// by `fitshc::publish::Publish` — an in-memory transaction with file-level
// backup + rename rollback, committed once per command.

fn contract_map_json(
    smaps: &[(String, vm::SourceMap)],
    name: &str,
    sto: &vm::contract::ContractSto,
    func_sources: &[(String, String)],
) -> Value {
    let mut func_maps = Vec::new();
    for (fname, sm) in smaps {
        if let Ok(json_str) = sm.to_json()
            && let Ok(mut v) = serde_json::from_str::<Value>(&json_str)
        {
            if let Some(obj) = v.as_object_mut() {
                obj.insert("name".to_string(), json!(fname));
                if let Some(types) = declared_param_types(sto, fname, obj) {
                    obj.insert("param_types".to_string(), json!(types));
                }
                if let Some((_, src)) = func_sources.iter().find(|(k, _)| k == fname) {
                    obj.insert("source".to_string(), json!(src));
                }
            }
            func_maps.push(v);
        }
    }
    json!({
        "contract": name,
        "inherits": sto.inherit.as_list().iter().map(|a| a.to_readable()).collect::<Vec<_>>(),
        "libs": sto.library.as_list().iter().map(|a| a.to_readable()).collect::<Vec<_>>(),
        "funcs": func_maps
    })
}

// P1 exception (clippy::too_many_arguments): fitshc tx-construction / test-front parameter table (toolchain)
#[allow(clippy::too_many_arguments)]
fn write_build_json_staged(
    txn: &mut fitshc::publish::Publish,
    dir: &Path,
    unit: &str,
    fcfg: &FitshToml,
    artifacts: &[fitshc::KernelArtifact],
    sources: &[fitshc::repro::SourceEntry],
    bytes: &[u8],
    address: Option<String>,
    header_check: bool,
    use_cache: bool,
    strict: bool,
    // Audit A1 IA-BUILD-02: these three also change the `.code` bytes
    // (assert-line receipts embed file:line; the debug flavor keeps debug
    // code), so the build.json that "fully describes the build" must record
    // them or a byte drift cannot be explained from the manifest.
    assert_as_require_line: bool,
    require_as_assert: bool,
    debug_flavor: bool,
) -> Result<(), String> {
    let fitsh_toml_sha256 = match &fcfg.path {
        Some(p) => {
            let raw = fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?;
            json!(hex::encode(vm::calc::sha256_bytes(&raw)))
        }
        None => json!(null),
    };
    let sources_json: Vec<_> = sources
        .iter()
        .map(|s| json!({ "path": s.path, "sha256": s.sha256 }))
        .collect();
    let kernels_json: Vec<_> = artifacts
        .iter()
        .map(|a| {
            json!({
                "name": a.name,
                "rustc": a.rustc_version,
                "cargo": a.cargo_version,
                "recipe": a.recipe,
                "image_id": a.image_id,
            })
        })
        .collect();
    let mut doc = json!({
        "fitshc": env!("CARGO_PKG_VERSION"),
        "unit": unit,
        "fitsh_toml_sha256": fitsh_toml_sha256,
        "sources": sources_json,
        "kernels": kernels_json,
        "output": { "sha256": hex::encode(vm::calc::sha256_bytes(bytes)) },
        "flags": {
            "header_check": header_check,
            "use_cache": use_cache,
            "strict": strict,
            "assert_as_require_line": assert_as_require_line,
            "require_as_assert": require_as_assert,
            "debug_flavor": debug_flavor,
        },
    });
    if let Some(addr) = address {
        doc.as_object_mut()
            .unwrap()
            .insert("address".into(), json!(addr));
    }
    txn.stage(
        dir,
        &format!("{unit}.build.json"),
        serde_json::to_string_pretty(&doc)
            .unwrap_or_default()
            .into_bytes(),
    );
    Ok(())
}

/// Parameter type names for one contract-map function entry. The source map
/// carries the declared parameter *names*; the stored `pmdf` carries the
/// declared *types* — which for untyped parameters (T4) is the empty `()`
/// signature, so every name with no matching type is reported as "any".
/// `None` for entries without a plain-function signature (abstract hooks).
fn declared_param_types(
    sto: &ContractSto,
    fname: &str,
    obj: &serde_json::Map<String, Value>,
) -> Option<Vec<String>> {
    if fname.starts_with("abstract::") {
        return None;
    }
    let sign = vm::calc_func_sign(fname);
    let func = sto.userfuncs.iter().find(|f| f.sign.0 == sign)?;
    let declared = func.pmdf.param_types().unwrap_or_default();
    let names = obj
        .get("params")
        .and_then(|v| v.as_array())
        .map(|arr| arr.len())
        .unwrap_or(0);
    Some(if declared.len() == names && names > 0 {
        declared.iter().map(|t| t.name().to_string()).collect()
    } else if declared.is_empty() {
        vec!["any".to_string(); names]
    } else {
        // pmdf and source-map names disagree (hand-written code edge): every
        // declared type stays, anything beyond it is "any".
        let mut out: Vec<String> = declared.iter().map(|t| t.name().to_string()).collect();
        out.resize(names.max(declared.len()), "any".to_string());
        out
    })
}
