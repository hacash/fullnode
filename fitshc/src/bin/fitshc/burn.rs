//! `fitshc burn`: burn one unit's bindings into the compiled template — the
//! `Unit@instance` artifact writer (plan C9 task 12).
//!
//! `fitshc burn <file.fitsh> --unit Unit@instance [flags]` compiles the
//! TEMPLATE itself (empty binding chain, value-less consts on their burn
//! placeholders, bare `library`/`inherit` names on their deterministic
//! test-mode placeholders), folds the binding chain
//! `fitsh.toml [const]/[addr] < --state < --const/--addr`, and applies the
//! ONE burn law (`burn_wire`) — the same function the test track's deploy
//! braces, the lockscript instantiation and `fitshc build` run through. The
//! artifacts land as `<target>/<flavor>/<unit>@<instance>.code` (or
//! `.lockscript`) plus the plan-task-10 record as
//! `<unit>@<instance>.burn.json` (fsr/c9d review D4: the provenance face
//! persists next to the artifact — template/relocation/output hashes,
//! resolved bindings, burned|recompiled — instead of living only on stdout;
//! no `contractmap.json`, no `build.json`). `--require-burn` (alias
//! `--no-fallback`) refuses the recompile fallback: every binding must hit a
//! burnable slot of THIS unit, or no artifact ships (fsr/c9d review D5).

use super::*;
use field::*;
use std::fs;

pub(super) fn cmd_burn(args: &[String]) -> Result<(), String> {
    let common = CommonArgs::parse(args, "burn")?;
    if common.rest.len() > 1 {
        return Err(format!("unexpected argument '{}'", common.rest[1]));
    }
    let debug_flavor = common.flavor_debug.unwrap_or(false);
    let flavor = if debug_flavor {
        fitshcfg::TomlFlavor::Debug
    } else {
        fitshcfg::TomlFlavor::Release
    };
    // The instance spec is the command's whole point: `--unit Unit@instance`.
    let spec = common
        .unit
        .clone()
        .ok_or("burn names an instance: --unit Unit@instance (e.g. --unit C@prod)")?;
    if spec.matches('@').count() != 1 {
        return Err(format!(
            "--unit '{spec}': burn writes one instance — spell it Unit@instance \
             (unit name @ instance name)"
        ));
    }
    let (unit_name, instance) = spec.split_once('@').unwrap();
    if unit_name.is_empty() || instance.is_empty() {
        return Err(format!(
            "--unit '{spec}': both the unit name and the instance name must be non-empty"
        ));
    }
    // fsr/c9d review D7(a): the spec names a file. The instance label is a
    // user-invented name — strict charset; the unit part is a source
    // identifier — path-safe only (`deploy`/`unlock`/`verify` reuse the same
    // helpers).
    check_path_safe_name("unit name", unit_name)?;
    check_instance_label("instance name", instance)?;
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

    // The binding chain (plan task 9's priority, low → high):
    // fitsh.toml [const]/[addr] < --state < --const/--addr. D2 ruling
    // (2026-12-07): a const Address value is a first-class address binding
    // (the value road). The ONE order every lane uses:
    //   address-specific layers (fitsh.toml [addr] < state anchor < CLI
    //   --addr) win over the value road (fitsh.toml [const] < state const <
    //   CLI --const), which wins over the source inline default and the
    //   automatic resolution / fresh counter.
    let mut chain_consts: Vec<(String, vm::fitshc::ConstOverride)> =
        fitshcfg::const_scalar_overrides(&fcfg)?;
    let mut state = None;
    if let Some(state_path) = resolve_state_arg(Path::new(&file_path), &common.state, flavor)? {
        let text =
            fs::read_to_string(&state_path).map_err(|e| format!("reading {state_path}: {e}"))?;
        let parsed = fitshc::teststate::parse_state_json(&text)
            .map_err(|e| format!("parsing {state_path}: {e}"))?;
        for (n, v) in fitshc::testrt_front::state_const_layer(&parsed) {
            upsert(&mut chain_consts, n, v);
        }
        state = Some(parsed);
    }
    for (n, v) in &common.consts {
        upsert(&mut chain_consts, n.clone(), v.clone());
    }
    // The address road: seed the value road first (lowest), then the
    // address-specific layers in source order.
    let mut chain_addrs: Vec<(String, Address)> = Vec::new();
    for (n, v) in &chain_consts {
        if let vm::fitshc::ConstOverride::Address(a) = v {
            upsert_addr(&mut chain_addrs, n.clone(), *a);
        }
    }
    for (n, a) in &fcfg.addr {
        upsert_addr(&mut chain_addrs, n.clone(), *a);
    }
    if let Some(state) = &state {
        for w in &state.addr {
            if let fitshc::teststate::WorldAddrForm::Anchor(a) = &w.form
                && vm::ContractAddress::from_addr(*a).is_ok()
            {
                upsert_addr(&mut chain_addrs, w.name.clone(), *a);
            }
        }
    }
    for (n, a) in &common.addrs {
        upsert_addr(&mut chain_addrs, n.clone(), *a);
    }

    // The template compile: the same face the burn wiring's template passes
    // use (empty chains, placeholder consts, placeholder addresses).
    let cfg_t = BuildConfig {
        placeholder_missing_consts: true,
        // The burn command's template pass runs through the tests channel
        // (`compile_fitsh_tests_with_calcs(.., &[])`), whose tests mode
        // already opens the placeholder-address face — this knob stays off.
        sim_addrlist: false,
        overrides: common.overrides.clone(),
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
        guard_level: common
            .guard_level
            .unwrap_or(vm::lang::syntax::GuardLevel::L2),
        require_as_assert,
        debug_flavor,
        addr_overrides: Vec::new(),
        const_overrides: Vec::new(),
        src_map: fcfg.src.clone(),
        header_paths,
    };
    let tc = fitshc::compile_fitsh_tests_with_calcs(&source, Path::new(&file_path), &cfg_t, &[])?;
    let tests = if debug_flavor {
        &tc.tests_debug
    } else {
        &tc.tests_release
    };
    let bs = if debug_flavor {
        &tc.burn_debug
    } else {
        &tc.burn_release
    };
    let principal = select_unit(tests, Some(unit_name))?;
    let flavor_dir = artifact_dir(&fcfg, common.target_dir.as_deref(), debug_flavor)?;

    // The gates both lanes share, then the ONE burn application (plan task
    // 12: the same function everywhere).
    let unbound_placeholders: Vec<&String> = bs
        .placeholder_consts
        .iter()
        .filter(|n| !chain_consts.iter().any(|(bn, _)| bn == *n))
        .collect();
    let mut outcome_record: Option<fitshc::burn_wire::BurnRecord> = None;
    let mut artifact_bytes: Vec<u8> = Vec::new();
    // D7 ruling (2026-12-07): a burned lockscript instance also writes the
    // `.lockscript.json` manifest (`unlock --unit u@i` needs it, exactly as
    // a `build` artifact does). `(address, manifest bytes)`.
    let mut manifest: Option<(String, Vec<u8>)> = None;
    let mut recompiled_face = false;
    if !unbound_placeholders.is_empty() {
        // fsr/c9d review D5: --require-burn refuses the recompile fallback —
        // no artifact ships (rerun without the flag for the directed error
        // the full recompile would answer).
        if common.require_burn {
            return Err(format!(
                "burn '{spec}': --require-burn: value-less const(s) [{}] carry no \
                 binding — the recompile fallback is refused, no artifact ships",
                unbound_placeholders
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        // A value-less const no binding covers: the recompile answers the
        // directed error (the build law — never a placeholder artifact).
        let (bytes, script_face) = recompile_fallback(
            &source,
            Path::new(&file_path),
            &fcfg,
            &cfg_t,
            &chain_consts,
            &chain_addrs,
            debug_flavor,
            unit_name,
            strict,
        )?;
        artifact_bytes = bytes;
        if let Some(s) = &script_face {
            manifest = Some((
                s.address.to_readable(),
                serde_json::to_string_pretty(&fitshc::lockscript::lockscript_manifest_json(s))
                    .unwrap_or_default()
                    .into_bytes(),
            ));
        }
        recompiled_face = true;
        // fsr/c9d review P3: this fallback face used to carry the empty-hash
        // placeholder record (the B1 fix only covered the zero-hit arm). The
        // record gets the REAL template face hashes and the reason.
        let (template_sha, reloc_sha) = template_face_hashes(principal, tests, bs)?;
        outcome_record = Some(fitshc::burn_wire::BurnRecord {
            unit: spec.clone(),
            template_sha256: template_sha,
            relocation_sha256: reloc_sha,
            source_sha256: String::new(),
            bindings: Vec::new(),
            output_sha256: String::new(),
            recompiled: true,
            reason: Some(format!(
                "value-less const(s) [{}] carry no binding — served by a full recompile",
                unbound_placeholders
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        });
        eprintln!(
            "fitshc: warning: burn '{spec}': value-less const(s) [{}] carry no binding — \
             the artifact comes from a FULL RECOMPILE (the directed error follows if it \
             cannot take real values)",
            unbound_placeholders
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    } else {
        let chain_for_hits: Vec<(String, vm::fitshc::ConstOverride)> = chain_consts.clone();
        let addrs_for_hits: Vec<(String, Address)> = chain_addrs.clone();
        if principal.is_lockscript() {
            let script_t = tests
                .lockscripts
                .iter()
                .find(|s| s.name == principal.name())
                .ok_or_else(|| format!("lockscript '{}' missing after compile", unit_name))?;
            let plan = fitshc::burn_wire::build_lockscript_burn_plan(script_t, bs)
                .map_err(|e| format!("burn relocation table: {e}"))?;
            let value_slot_names: Vec<String> =
                plan.consts.iter().map(|c| c.name.clone()).collect();
            let addr_slot_names: Vec<String> =
                plan.lib_slots.iter().map(|s| s.name.clone()).collect();
            // fsr/c9d review D5: --require-burn makes an unmatched binding a
            // hard error (the burn names ONE unit — a name that hits no slot
            // is a typo, not another unit's business).
            let unmatched = unmatched_bindings(
                &chain_for_hits,
                &addrs_for_hits,
                &value_slot_names,
                &addr_slot_names,
            );
            if common.require_burn
                && (!unmatched.consts.is_empty()
                    || !unmatched.addrs.is_empty()
                    || !unmatched.wrong_typed.is_empty())
            {
                return Err(format!(
                    "burn '{spec}': --require-burn: binding(s) hit no slot of this unit \
                     ([{}]) — no artifact ships",
                    unmatched
                        .consts
                        .iter()
                        .chain(unmatched.addrs.iter())
                        .chain(unmatched.wrong_typed.iter())
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            warn_unmatched(
                &chain_for_hits,
                &addrs_for_hits,
                &value_slot_names,
                &addr_slot_names,
                &spec,
            );
            // The unified unbound-address-slot law (fsr/c9d): a name-only
            // slot carries NO source default (`default_addr: None`) — the
            // chain must provide a binding or no instance ships. D1(b): the
            // chain's Address VALUES count as coverage (the unified table
            // binds an address slot through the value road too). The SAME
            // gate face the contract lane runs, over the plan's lib slots.
            let unbound_slots: Vec<&str> = fitshc::burn_wire::unbound_addr_slot_names(
                plan.lib_slots
                    .iter()
                    .map(|s| (s.name.as_str(), s.default_addr.is_none())),
                &chain_addrs,
                &chain_consts,
            );
            if !unbound_slots.is_empty() {
                return Err(fitshc::burn_wire::unbound_addr_slot_error(
                    &spec,
                    &unbound_slots,
                ));
            }
            // B1 (fsr/c9d): the zero-hit record face needs the REAL hashes —
            // computed here, before the bindings move into the burn law.
            let template_sha = fitshc::burn_wire::sha256_hex(
                &vm::fitshc::lockscript::encode_lockscript_bytes(script_t),
            );
            let reloc_sha = fitshc::burn_wire::lockscript_plan_sha256(&plan);
            let mut scratch = std::collections::BTreeSet::new();
            match fitshc::burn_wire::burn_lockscript_bindings(
                &spec,
                script_t,
                &plan,
                &[],
                &[],
                &chain_consts,
                &chain_addrs,
                &mut scratch,
            ) {
                fitshc::burn_wire::BurnOutcome::Burned { artifact, record } => {
                    // fsr/c9d review D5: a zero-hit face serves the pristine
                    // template — under --require-burn that is a refusal.
                    if common.require_burn && record.is_none() {
                        return Err(format!(
                            "burn '{spec}': --require-burn: no binding hit this unit's \
                             slots — the pristine template is refused, no artifact ships"
                        ));
                    }
                    artifact_bytes = vm::fitshc::lockscript::encode_lockscript_bytes(&artifact);
                    manifest = Some((
                        artifact.address.to_readable(),
                        serde_json::to_string_pretty(
                            &fitshc::lockscript::lockscript_manifest_json(&artifact),
                        )
                        .unwrap_or_default()
                        .into_bytes(),
                    ));
                    outcome_record =
                        record.or_else(|| Some(zero_hit_record(&spec, &template_sha, &reloc_sha)));
                }
                fitshc::burn_wire::BurnOutcome::Recompile { reason, record } => {
                    if common.require_burn {
                        return Err(format!(
                            "burn '{spec}': --require-burn: the bindings did not burn \
                             ({reason}) — no artifact ships"
                        ));
                    }
                    eprintln!(
                        "fitshc: warning: burn '{spec}': the bindings did not burn — \
                         serving a full recompile ({reason})"
                    );
                    let (bytes, script_face) = recompile_fallback(
                        &source,
                        Path::new(&file_path),
                        &fcfg,
                        &cfg_t,
                        &chain_consts,
                        &chain_addrs,
                        debug_flavor,
                        unit_name,
                        strict,
                    )?;
                    artifact_bytes = bytes;
                    if let Some(s) = &script_face {
                        manifest = Some((
                            s.address.to_readable(),
                            serde_json::to_string_pretty(
                                &fitshc::lockscript::lockscript_manifest_json(s),
                            )
                            .unwrap_or_default()
                            .into_bytes(),
                        ));
                    }
                    recompiled_face = true;
                    outcome_record = Some(record);
                }
                fitshc::burn_wire::BurnOutcome::Invalid { reason } => {
                    return Err(format!("burn '{spec}': invalid binding: {reason}"));
                }
            }
        } else {
            let contract_name = principal.name().to_string();
            let sto_t = tests
                .contracts
                .iter()
                .find(|(n, _)| n == &contract_name)
                .map(|(_, c)| c.clone())
                .ok_or_else(|| format!("contract '{contract_name}' missing after compile"))?
                .into_sto();
            let rel =
                fitshc::burn_wire::build_burn_relocation(&contract_name, &sto_t, bs, &bs.unclaimed)
                    .map_err(|e| format!("burn relocation table: {e}"))?;
            let value_slot_names: Vec<String> = rel.slots.iter().map(|s| s.name.clone()).collect();
            let addr_slot_names: Vec<String> = rel
                .template
                .addrs
                .iter()
                .map(|a| a.name.clone())
                .collect::<Vec<_>>();
            // fsr/c9d review D5: --require-burn makes an unmatched binding a
            // hard error (the contract lane's law, one gate over both lanes).
            let unmatched = unmatched_bindings(
                &chain_for_hits,
                &addrs_for_hits,
                &value_slot_names,
                &addr_slot_names,
            );
            if common.require_burn
                && (!unmatched.consts.is_empty()
                    || !unmatched.addrs.is_empty()
                    || !unmatched.wrong_typed.is_empty())
            {
                return Err(format!(
                    "burn '{spec}': --require-burn: binding(s) hit no slot of this unit \
                     ([{}]) — no artifact ships",
                    unmatched
                        .consts
                        .iter()
                        .chain(unmatched.addrs.iter())
                        .chain(unmatched.wrong_typed.iter())
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            warn_unmatched(
                &chain_for_hits,
                &addrs_for_hits,
                &value_slot_names,
                &addr_slot_names,
                &spec,
            );
            // The unified unbound-address-slot law (fsr/c9d), now over the
            // table's OWN default_addr face (plan task 11): a name-only slot
            // has no source default — the chain must bind it or no instance
            // ships; an inline slot keeps its source default, a bound name
            // is covered. D1(b): the chain's Address VALUES count as
            // coverage (the unified table binds an address slot through the
            // value road too). (Was the parse-level `unresolved_addrs`
            // list; the table face is the self-describing authority.)
            let unbound_slots: Vec<&str> = fitshc::burn_wire::unbound_addr_slot_names(
                rel.template
                    .addrs
                    .iter()
                    .map(|a| (a.name.as_str(), a.default_addr.is_none())),
                &chain_addrs,
                &chain_consts,
            );
            if !unbound_slots.is_empty() {
                return Err(fitshc::burn_wire::unbound_addr_slot_error(
                    &spec,
                    &unbound_slots,
                ));
            }
            // B1 (fsr/c9d): real hashes for the zero-hit record face.
            let template_sha = fitshc::burn_wire::sha256_hex(&sto_t.encode());
            let reloc_sha = fitshc::burn_wire::relocation_sha256(&rel);
            let mut scratch = std::collections::BTreeSet::new();
            match fitshc::burn_wire::burn_contract_bindings(
                &spec,
                &sto_t,
                &rel,
                &[],
                &[],
                &chain_consts,
                &chain_addrs,
                &mut scratch,
            ) {
                fitshc::burn_wire::BurnOutcome::Burned { artifact, record } => {
                    // fsr/c9d review D5: a zero-hit face serves the pristine
                    // template — under --require-burn that is a refusal.
                    if common.require_burn && record.is_none() {
                        return Err(format!(
                            "burn '{spec}': --require-burn: no binding hit this unit's \
                             slots — the pristine template is refused, no artifact ships"
                        ));
                    }
                    artifact_bytes = artifact.encode();
                    outcome_record =
                        record.or_else(|| Some(zero_hit_record(&spec, &template_sha, &reloc_sha)));
                }
                fitshc::burn_wire::BurnOutcome::Recompile { reason, record } => {
                    if common.require_burn {
                        return Err(format!(
                            "burn '{spec}': --require-burn: the bindings did not burn \
                             ({reason}) — no artifact ships"
                        ));
                    }
                    eprintln!(
                        "fitshc: warning: burn '{spec}': the bindings did not burn — \
                         serving a full recompile ({reason})"
                    );
                    let (bytes, script_face) = recompile_fallback(
                        &source,
                        Path::new(&file_path),
                        &fcfg,
                        &cfg_t,
                        &chain_consts,
                        &chain_addrs,
                        debug_flavor,
                        unit_name,
                        strict,
                    )?;
                    artifact_bytes = bytes;
                    if let Some(s) = &script_face {
                        manifest = Some((
                            s.address.to_readable(),
                            serde_json::to_string_pretty(
                                &fitshc::lockscript::lockscript_manifest_json(s),
                            )
                            .unwrap_or_default()
                            .into_bytes(),
                        ));
                    }
                    recompiled_face = true;
                    outcome_record = Some(record);
                }
                fitshc::burn_wire::BurnOutcome::Invalid { reason } => {
                    return Err(format!("burn '{spec}': invalid binding: {reason}"));
                }
            }
        }
    }

    // The record: filled/adjusted with the final artifact hash and the
    // recompiled face (plan task 8: the output says where the artifact came
    // from; plan task 10: the four hashes + the resolved binding values).
    let mut record = outcome_record.unwrap_or_else(|| fitshc::burn_wire::BurnRecord {
        unit: spec.clone(),
        template_sha256: String::new(),
        relocation_sha256: String::new(),
        source_sha256: String::new(),
        bindings: Vec::new(),
        output_sha256: String::new(),
        recompiled: false,
        reason: None,
    });
    record.output_sha256 = fitshc::burn_wire::sha256_hex(&artifact_bytes);
    record.source_sha256 = fitshc::burn_wire::sha256_hex(source.as_bytes());
    record.recompiled = recompiled_face;
    // fsr/c9d review D4: the record rides the instance — the provenance face
    // persists as `<unit>@<instance>.burn.json` next to the artifact (the
    // stdout print stays for humans; build.json stays build-only).
    let record_bytes = serde_json::to_string_pretty(&record.to_json())
        .unwrap_or_default()
        .into_bytes();
    let mut txn = fitshc::publish::Publish::new();
    if principal.is_lockscript() {
        txn.stage(
            &flavor_dir,
            &format!("{spec}.lockscript"),
            artifact_bytes.clone(),
        );
        // D7: the instance manifest (`unlock --unit u@i` reads this name,
        // and the address-named archive is the same face a build emits).
        if let Some((addr, bytes)) = &manifest {
            txn.stage(
                &flavor_dir,
                &format!("{spec}.lockscript.json"),
                bytes.clone(),
            );
            txn.stage(
                &flavor_dir,
                &format!("{addr}.lockscript.json"),
                bytes.clone(),
            );
        }
    } else {
        txn.stage(&flavor_dir, &format!("{spec}.code"), artifact_bytes.clone());
    }
    txn.stage(&flavor_dir, &format!("{spec}.burn.json"), record_bytes);
    txn.commit()?;
    let artifact_name = if principal.is_lockscript() {
        format!("{spec}.lockscript")
    } else {
        format!("{spec}.code")
    };
    println!(
        "Burn: '{spec}' — {} ({} bytes)",
        if recompiled_face {
            "artifact served by a FULL RECOMPILE (the bindings did not burn)"
        } else if record.bindings.is_empty() {
            "no binding hit this unit — the artifact is the pristine template"
        } else {
            "bindings burned into the template"
        },
        artifact_bytes.len()
    );
    println!("Burn record: {}", record.lock_line());
    if !record.bindings.is_empty() {
        let list: Vec<String> = record
            .bindings
            .iter()
            .map(|(n, v)| format!("{n}={v}"))
            .collect();
        println!("Bindings: {}", list.join(", "));
    }
    println!("Generated: {}/{}", flavor_dir.display(), artifact_name);
    println!("Generated: {}/{}.burn.json", flavor_dir.display(), spec);
    if let Some((addr, _)) = &manifest {
        println!(
            "Generated: {}/{}.lockscript.json",
            flavor_dir.display(),
            spec
        );
        println!(
            "Generated: {}/{}.lockscript.json",
            flavor_dir.display(),
            addr
        );
    }
    Ok(())
}

/// The recompile fallback's own compile: the STRICT build channel with the
/// real binding chain baked (the burn stays comparable to the recompile byte
/// for byte either way — the C9 differential law). D3 ruling (2026-12-07):
/// the fallback must never be a sim/placeholder compile — a name-only address
/// slot the chain cannot cover is a directed compile error, not a placeholder
/// instance. A value-less const still unbound answers the directed "no
/// override provides one" error here (placeholder_missing_consts is off).
#[allow(clippy::too_many_arguments)]
fn recompile_fallback(
    source: &str,
    path: &Path,
    _fcfg: &FitshToml,
    cfg_t: &BuildConfig,
    chain_consts: &[(String, vm::fitshc::ConstOverride)],
    chain_addrs: &[(String, Address)],
    _debug_flavor: bool,
    unit_name: &str,
    _strict: bool,
) -> Result<(Vec<u8>, Option<vm::fitshc::CompiledLockscript>), String> {
    let cfg = BuildConfig {
        const_overrides: chain_consts.to_vec(),
        addr_overrides: chain_addrs.to_vec(),
        placeholder_missing_consts: false,
        sim_addrlist: false,
        ..cfg_t.clone()
    };
    let ((_, _, _, _, tests), _fc) = fitshc::compile_fitsh_with_calcs_flavor(source, path, &cfg)?;
    let tests = &tests;
    let principal = select_unit(tests, Some(unit_name))?;
    if principal.is_lockscript() {
        let script = tests
            .lockscripts
            .iter()
            .find(|s| s.name == principal.name())
            .ok_or_else(|| format!("lockscript '{}' missing after compile", unit_name))?;
        Ok((
            vm::fitshc::lockscript::encode_lockscript_bytes(script),
            Some(script.clone()),
        ))
    } else {
        let contract = tests
            .contracts
            .iter()
            .find(|(n, _)| n == principal.name())
            .map(|(_, c)| c.clone())
            .ok_or_else(|| format!("contract '{}' missing after compile", unit_name))?;
        Ok((contract.into_sto().encode(), None))
    }
}

/// The zero-hit record face (fsr/c9d): bindings went through the burn law
/// but none hit this unit's slots — the artifact is the pristine template.
/// The record carries the REAL template/relocation hashes (the empty-hash
/// placeholder used to panic the lock-line printer after the artifact had
/// already been committed).
fn zero_hit_record(
    spec: &str,
    template_sha: &str,
    reloc_sha: &str,
) -> fitshc::burn_wire::BurnRecord {
    fitshc::burn_wire::BurnRecord {
        unit: spec.to_string(),
        template_sha256: template_sha.to_string(),
        relocation_sha256: reloc_sha.to_string(),
        source_sha256: String::new(),
        bindings: Vec::new(),
        output_sha256: template_sha.to_string(),
        recompiled: false,
        reason: None,
    }
}

/// The template face's REAL hashes for a record assembled outside the burn
/// law (fsr/c9d review P3: the unbound-placeholder fallback face). Same
/// hashes the lanes' zero-hit records carry — the template compile + its
/// relocation table/plan.
fn template_face_hashes(
    principal: &vm::fitshc::Principal,
    tests: &vm::fitshc::TopLevelTests,
    bs: &vm::fitshc::state::BurnSources,
) -> Result<(String, String), String> {
    if principal.is_lockscript() {
        let script_t = tests
            .lockscripts
            .iter()
            .find(|s| s.name == principal.name())
            .ok_or_else(|| format!("lockscript '{}' missing after compile", principal.name()))?;
        let plan = fitshc::burn_wire::build_lockscript_burn_plan(script_t, bs)
            .map_err(|e| format!("burn relocation table: {e}"))?;
        Ok((
            fitshc::burn_wire::sha256_hex(&vm::fitshc::lockscript::encode_lockscript_bytes(
                script_t,
            )),
            fitshc::burn_wire::lockscript_plan_sha256(&plan),
        ))
    } else {
        let sto_t = tests
            .contracts
            .iter()
            .find(|(n, _)| n == principal.name())
            .map(|(_, c)| c.clone())
            .ok_or_else(|| format!("contract '{}' missing after compile", principal.name()))?
            .into_sto();
        let rel =
            fitshc::burn_wire::build_burn_relocation(principal.name(), &sto_t, bs, &bs.unclaimed)
                .map_err(|e| format!("burn relocation table: {e}"))?;
        Ok((
            fitshc::burn_wire::sha256_hex(&sto_t.encode()),
            fitshc::burn_wire::relocation_sha256(&rel),
        ))
    }
}

/// The unmatched-binding report (plan task 9 + fsr/c9d review D5): a chain
/// name that hits no slot of this unit is another unit's business in the
/// build loop — a burn names exactly ONE unit, so it warns (and
/// `--require-burn` refuses). `wrong_typed` carries the D1(b) corner: a
/// chain value that hit THIS unit's address slot carrying a non-address
/// value — the unified table skips it (a same-named const of another unit),
/// and the skip must stay visible instead of counting as a silent hit.
pub(super) struct UnmatchedBindings {
    pub consts: Vec<String>,
    pub addrs: Vec<String>,
    pub wrong_typed: Vec<String>,
}

impl UnmatchedBindings {
    pub fn is_empty(&self) -> bool {
        self.consts.is_empty() && self.addrs.is_empty() && self.wrong_typed.is_empty()
    }
}

pub(super) fn unmatched_bindings(
    chain_consts: &[(String, vm::fitshc::ConstOverride)],
    chain_addrs: &[(String, Address)],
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
pub(super) fn warn_unmatched(
    chain_consts: &[(String, vm::fitshc::ConstOverride)],
    chain_addrs: &[(String, Address)],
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
pub(super) fn record_bindings_from_json(
    label: &str,
    text: &str,
) -> Result<
    (
        Vec<(String, vm::fitshc::ConstOverride)>,
        Vec<(String, Address)>,
    ),
    String,
> {
    let doc: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("{label}: not a burn record: {e}"))?;
    let mut consts: Vec<(String, vm::fitshc::ConstOverride)> = Vec::new();
    let mut addrs: Vec<(String, Address)> = Vec::new();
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

pub(super) fn upsert(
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

pub(super) fn upsert_addr(layer: &mut Vec<(String, Address)>, name: String, addr: Address) {
    if let Some(slot) = layer.iter_mut().find(|(n, _)| n == &name) {
        slot.1 = addr;
    } else {
        layer.push((name, addr));
    }
}

#[cfg(test)]
mod burn_command_tests {
    use super::*;
    use serde_json::Value;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fitshc-burn-cmd-{tag}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    const SRC: &str = r#"pragma fitsh 1.0.0
contract C {
    const X: u64 = 200
    library [Callee]
    function external f(a: u64) -> u64 {
        var t = 0
        if a > X { t = X + a } else { t = a - 1 }
        return t + X
    }
}
"#;

    fn variant_src(x: &str, addr: &str) -> String {
        SRC.replace("const X: u64 = 200", &format!("const X: u64 = {x}"))
            .replace("library [Callee]", &format!("library [Callee: {addr}]"))
    }

    /// The task-12 face end to end: `fitshc burn C@prod` writes ONLY
    /// `<target>/<flavor>/C@prod.code` (no contractmap, no build.json) and
    /// the bytes equal the variant-source `fitshc build` (the differential
    /// law through the CLI surface).
    #[test]
    fn burn_writes_the_instance_code_equal_to_the_variant_build() {
        let dir = scratch("code");
        let src = dir.join("c.fitsh");
        std::fs::write(&src, SRC).unwrap();
        let var = dir.join("cvar.fitsh");
        std::fs::write(&var, variant_src("5", "emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS")).unwrap();
        let tgt = dir.join("tgt");
        let target = tgt.display().to_string();
        cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "C@prod",
            "--const",
            "X=5",
            "--addr",
            "Callee=emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS",
            "--target",
            &target,
        ]))
        .expect("burn succeeds");
        let burned = std::fs::read(tgt.join("release").join("C@prod.code")).unwrap();
        assert!(!burned.is_empty());
        // ONLY the instance artifact — no side products.
        assert!(
            !tgt.join("release").join("C@prod.contractmap.json").exists(),
            "no contractmap for a burn instance"
        );
        assert!(
            !tgt.join("release").join("C@prod.build.json").exists(),
            "no build.json for a burn instance (the record prints to stdout)"
        );
        // The variant-source build lands on the same bytes.
        super::build::cmd_build(&args(&[var.to_str().unwrap(), "--target", &target]))
            .expect("variant build");
        let plain = std::fs::read(tgt.join("release").join("C.code")).unwrap();
        assert_eq!(burned, plain, "burn C@prod == the variant build");
    }

    /// A lockscript instance writes `.lockscript` — the burned merkle equals
    /// the variant source's build.
    #[test]
    fn burn_writes_the_lockscript_instance() {
        const LKS: &str = r#"pragma fitsh 1.0.0
lockscript lks {
    const K: u64 = 200
    library [Dep]
    function claim(w: bytes, kind: u16, to: address, sat) {
        require 1, kind == K
        require 1, sat <= 100
        codecall Dep.guard
        end
    }
}
"#;
        let dir = scratch("lks");
        let src = dir.join("lks.fitsh");
        std::fs::write(&src, LKS).unwrap();
        let var = dir.join("lksvar.fitsh");
        std::fs::write(
            &var,
            LKS.replace("const K: u64 = 200", "const K: u64 = 9")
                .replace(
                    "library [Dep]",
                    "library [Dep: emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS]",
                ),
        )
        .unwrap();
        let tgt = dir.join("tgt");
        let target = tgt.display().to_string();
        cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "lks@p2",
            "--const",
            "K=9",
            "--addr",
            "Dep=emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS",
            "--target",
            &target,
        ]))
        .expect("lockscript burn succeeds");
        let burned = std::fs::read(tgt.join("release").join("lks@p2.lockscript")).unwrap();
        // D7 ruling (2026-12-07): the instance also writes the manifest
        // (unit-named + address-named) so `unlock --unit u@i` can read it.
        let manifest = tgt.join("release").join("lks@p2.lockscript.json");
        let text = std::fs::read_to_string(&manifest).expect("instance manifest");
        let doc: Value = serde_json::from_str(&text).expect("manifest JSON");
        let addr = doc["address"].as_str().expect("manifest address");
        assert!(
            tgt.join("release")
                .join(format!("{addr}.lockscript.json"))
                .exists(),
            "the address-named manifest archive is written too"
        );
        super::build::cmd_build(&args(&[var.to_str().unwrap(), "--target", &target]))
            .expect("variant build");
        let plain = std::fs::read(tgt.join("release").join("lks.lockscript")).unwrap();
        assert_eq!(
            burned, plain,
            "the burned lockscript equals the variant build"
        );
    }

    /// D6 ruling: the persisted record carries the source hash, the compiler
    /// version and the REQUESTED binding face, and `verify` parses it back
    /// through the ONE override grammar.
    #[test]
    fn record_roundtrips_the_requested_bindings() {
        let rec = fitshc::burn_wire::BurnRecord {
            unit: "C@i".to_string(),
            template_sha256: "aa".repeat(32),
            relocation_sha256: "bb".repeat(32),
            source_sha256: "dd".repeat(32),
            bindings: vec![
                (
                    "Dup".to_string(),
                    "emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS".to_string(),
                ),
                ("X".to_string(), "7".to_string()),
            ],
            output_sha256: "cc".repeat(32),
            recompiled: true,
            reason: Some("binding 'U' hits a non-burnable value slot".to_string()),
        };
        let text = serde_json::to_string_pretty(&rec.to_json()).unwrap();
        let doc: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["fitshc"], env!("CARGO_PKG_VERSION"));
        assert_eq!(doc["source_sha256"], "dd".repeat(32));
        let (consts, addrs) = super::record_bindings_from_json("t", &text).unwrap();
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].0, "Dup");
        assert_eq!(
            consts
                .iter()
                .find(|(n, _)| n == "X")
                .map(|(_, v)| format!("{v:?}")),
            Some("Int(7)".to_string())
        );
    }

    /// The binding chain folds fitsh.toml < --state < --const/--addr: the
    /// state layer alone lands the same bytes as the variant build, and the
    /// CLI layer overrides it.
    #[test]
    fn burn_folds_the_state_layer_into_the_chain() {
        let dir = scratch("state");
        let src = dir.join("c.fitsh");
        std::fs::write(&src, SRC).unwrap();
        let var = dir.join("cvar.fitsh");
        std::fs::write(&var, variant_src("5", "emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS")).unwrap();
        let state = dir.join("state.json");
        std::fs::write(
            &state,
            r#"{
    "height": 100000,
    "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
    "balances": {},
    "const": { "X": 5 },
    "addr": { "Callee": "emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS" }
}"#,
        )
        .unwrap();
        let tgt = dir.join("tgt");
        let target = tgt.display().to_string();
        cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "C@st",
            "--state",
            state.to_str().unwrap(),
            "--target",
            &target,
        ]))
        .expect("state-layer burn succeeds");
        let burned = std::fs::read(tgt.join("release").join("C@st.code")).unwrap();
        super::build::cmd_build(&args(&[var.to_str().unwrap(), "--target", &target]))
            .expect("variant build");
        let plain = std::fs::read(tgt.join("release").join("C.code")).unwrap();
        assert_eq!(burned, plain, "the state layer rides the chain");
    }

    /// A binding that cannot burn marks the output: the command still
    /// succeeds (the artifact comes from the recompile), and the bytes equal
    /// the variant build.
    #[test]
    fn burn_marks_the_recompile_fallback_face() {
        const UNTYPED: &str = r#"pragma fitsh 1.0.0
contract C {
    const X = 200
    function external f(a: u64) -> u64 { return a + X }
}
"#;
        let dir = scratch("fallback");
        let src = dir.join("u.fitsh");
        std::fs::write(&src, UNTYPED).unwrap();
        let var = dir.join("uvar.fitsh");
        std::fs::write(&var, UNTYPED.replace("const X = 200", "const X = 7")).unwrap();
        let tgt = dir.join("tgt");
        let target = tgt.display().to_string();
        cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "C@fb",
            "--const",
            "X=7",
            "--target",
            &target,
        ]))
        .expect("the fallback still serves an artifact");
        let burned = std::fs::read(tgt.join("release").join("C@fb.code")).unwrap();
        super::build::cmd_build(&args(&[var.to_str().unwrap(), "--target", &target]))
            .expect("variant build");
        let plain = std::fs::read(tgt.join("release").join("C.code")).unwrap();
        assert_eq!(burned, plain, "the fallback equals the variant build");
    }

    /// An unbound bare-name address slot has no source default: the build
    /// law (plan task 12) refuses here too — no placeholder instance ships.
    #[test]
    fn burn_refuses_an_unbound_address_slot() {
        let dir = scratch("unbound");
        let src = dir.join("c.fitsh");
        std::fs::write(&src, SRC).unwrap();
        let tgt = dir.join("tgt");
        let err = cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "C@bad",
            "--const",
            "X=5",
            "--target",
            &tgt.display().to_string(),
        ]))
        .err()
        .expect("unbound address slot must fail");
        assert!(err.contains("unbound address slot"), "{err}");
        assert!(
            !tgt.join("release").join("C@bad.code").exists(),
            "no artifact ships"
        );
    }

    /// The instance spec is directed: `--unit` without `@instance` fails
    /// before anything compiles.
    #[test]
    fn burn_requires_the_instance_spec() {
        let dir = scratch("spec");
        let src = dir.join("c.fitsh");
        std::fs::write(&src, SRC).unwrap();
        let err = cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "C",
            "--target",
            &dir.join("tgt").display().to_string(),
        ]))
        .err()
        .expect("a bare --unit must fail");
        assert!(err.contains("Unit@instance"), "{err}");
        let err = cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "C@a@b",
            "--target",
            &dir.join("tgt").display().to_string(),
        ]))
        .err()
        .expect("a double-@ spec must fail");
        assert!(err.contains("Unit@instance"), "{err}");
    }

    /// The unified unbound-address-slot gate (fsr/c9d), lockscript face: a
    /// name-only lib slot with no chain binding refuses — no placeholder
    /// instance ships (the contract lane's law, one gate over both lanes'
    /// default_addr faces).
    #[test]
    fn burn_refuses_an_unbound_lockscript_lib_slot() {
        const LKS: &str = r#"pragma fitsh 1.0.0
lockscript lks {
    const K: u64 = 200
    library [Dep]
    function claim(w: bytes, kind: u16, to: address, sat) {
        require 1, kind == K
        require 1, sat <= 100
        codecall Dep.guard
        end
    }
}
"#;
        let dir = scratch("lks-unbound");
        let src = dir.join("lks.fitsh");
        std::fs::write(&src, LKS).unwrap();
        let tgt = dir.join("tgt");
        let err = cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "lks@bad",
            "--target",
            &tgt.display().to_string(),
        ]))
        .err()
        .expect("the unbound lib slot must fail");
        assert!(err.contains("unbound address slot(s) [Dep]"), "{err}");
        assert!(
            !tgt.join("release").join("lks@bad.lockscript").exists(),
            "no artifact ships"
        );
        // An INLINE lib slot carries its source default: no binding needed,
        // the burn serves the pristine template face.
        let inline = LKS.replace(
            "library [Dep]",
            "library [Dep: emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS]",
        );
        let src_i = dir.join("lksi.fitsh");
        std::fs::write(&src_i, inline).unwrap();
        cmd_burn(&args(&[
            src_i.to_str().unwrap(),
            "--unit",
            "lks@inline",
            "--target",
            &tgt.display().to_string(),
        ]))
        .expect("an inline lib slot needs no binding");
        assert!(tgt.join("release").join("lks@inline.lockscript").exists());
    }

    /// B1 (fsr/c9d): bindings that hit NO slot of the unit serve the
    /// pristine template with a REAL record (the empty-hash placeholder
    /// used to panic the lock-line printer after the artifact committed).
    #[test]
    fn burn_zero_binding_serves_the_pristine_template_with_a_record() {
        let dir = scratch("zero-hit");
        let src = dir.join("c.fitsh");
        let tgt = dir.join("tgt");
        // Chain that misses entirely (no slots named Q on this unit) AND a
        // unit whose only address slot is inline — no panic, exit ok.
        let inline_src = SRC.replace(
            "library [Callee]",
            "library [Callee: emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS]",
        );
        std::fs::write(&src, &inline_src).unwrap();
        cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "C@quiet",
            "--const",
            "Q=1",
            "--target",
            &tgt.display().to_string(),
        ]))
        .expect("the zero-hit burn serves the template face");
        let burned = std::fs::read(tgt.join("release").join("C@quiet.code")).unwrap();
        // The pristine template equals the no-bindings build of the source.
        let plain_dir = dir.join("plain");
        std::fs::write(dir.join("plain.fitsh"), &inline_src).unwrap();
        super::build::cmd_build(&args(&[
            dir.join("plain.fitsh").to_str().unwrap(),
            "--target",
            &plain_dir.display().to_string(),
        ]))
        .expect("plain build");
        let plain = std::fs::read(plain_dir.join("release").join("C.code")).unwrap();
        assert_eq!(burned, plain, "the zero-hit artifact is the template");
    }

    /// The definition-dependency gate through the CLI (fsr/c9d): binding the
    /// fold source takes the recompile fallback whose bytes equal the
    /// variant build (the pre-fix face silently burned a stale fold).
    #[test]
    fn burn_definition_dependent_const_recompiles_to_the_same_bytes() {
        const DEP: &str = r#"pragma fitsh 1.0.0
contract C {
    const A: u64 = 3
    const B: u64 = A + 1
    function external f(a: u64) -> u64 {
        return a + A + B
    }
}
"#;
        let dir = scratch("def-dep");
        let src = dir.join("c.fitsh");
        std::fs::write(&src, DEP).unwrap();
        let var = dir.join("cvar.fitsh");
        std::fs::write(&var, DEP.replace("const A: u64 = 3", "const A: u64 = 5")).unwrap();
        let tgt = dir.join("tgt");
        cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "C@dep",
            "--const",
            "A=5",
            "--target",
            &tgt.display().to_string(),
        ]))
        .expect("the fallback serves an artifact");
        let burned = std::fs::read(tgt.join("release").join("C@dep.code")).unwrap();
        super::build::cmd_build(&args(&[
            var.to_str().unwrap(),
            "--target",
            &tgt.display().to_string(),
        ]))
        .expect("variant build");
        let plain = std::fs::read(tgt.join("release").join("C.code")).unwrap();
        assert_eq!(burned, plain, "the recompile fallback equals the variant");
    }

    /// fsr/c9d review D1(b): an Address value riding the CONST chain
    /// (`--const Callee=<contract addr>`) binds the address slot through the
    /// value road — the unified table. No "unbound address slot" refusal,
    /// and the bytes equal the variant inline build.
    #[test]
    fn burn_const_address_binds_the_address_slot() {
        let dir = scratch("unified-addr");
        let src = dir.join("c.fitsh");
        std::fs::write(&src, SRC).unwrap();
        let var = dir.join("cvar.fitsh");
        std::fs::write(&var, variant_src("5", "emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS")).unwrap();
        let tgt = dir.join("tgt");
        let target = tgt.display().to_string();
        cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "C@u",
            "--const",
            "X=5",
            "--const",
            "Callee=emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS",
            "--target",
            &target,
        ]))
        .expect("the --const address value binds the address slot");
        let burned = std::fs::read(tgt.join("release").join("C@u.code")).unwrap();
        super::build::cmd_build(&args(&[var.to_str().unwrap(), "--target", &target]))
            .expect("variant build");
        let plain = std::fs::read(tgt.join("release").join("C.code")).unwrap();
        assert_eq!(
            burned, plain,
            "the value-road address binding equals the variant build"
        );
    }

    /// fsr/c9d review D4: the burn record persists as
    /// `<unit>@<instance>.burn.json` next to the artifact — output hash,
    /// burned|recompiled face, resolved bindings. A fallback marks itself in
    /// the FILE (the stderr warning is transient).
    #[test]
    fn burn_record_persists_next_to_the_artifact() {
        let dir = scratch("record-file");
        let src = dir.join("c.fitsh");
        std::fs::write(&src, SRC).unwrap();
        let tgt = dir.join("tgt");
        let target = tgt.display().to_string();
        cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "C@p",
            "--const",
            "X=5",
            "--addr",
            "Callee=emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS",
            "--target",
            &target,
        ]))
        .expect("the burn succeeds");
        let burned = std::fs::read(tgt.join("release").join("C@p.code")).unwrap();
        let doc: Value = serde_json::from_str(
            &std::fs::read_to_string(tgt.join("release").join("C@p.burn.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            doc.get("output_sha256").and_then(|v| v.as_str()),
            Some(&fitshc::burn_wire::sha256_hex(&burned)[..]),
            "the record's output hash is the artifact's"
        );
        assert_eq!(doc.get("recompiled").and_then(|v| v.as_bool()), Some(false));
        let bindings = doc.get("bindings").and_then(|v| v.as_array()).unwrap();
        assert!(
            bindings
                .iter()
                .any(|b| b.get("name").and_then(|v| v.as_str()) == Some("X"))
        );
        assert!(
            bindings
                .iter()
                .any(|b| b.get("name").and_then(|v| v.as_str()) == Some("Callee")),
            "the record renders the address binding too"
        );
        // The fallback face: the FILE says recompiled (the stderr warning
        // alone used to be the only trace).
        const UNTYPED: &str = r#"pragma fitsh 1.0.0
contract C {
    const X = 200
    function external f(a: u64) -> u64 { return a + X }
}
"#;
        let src_u = dir.join("u.fitsh");
        std::fs::write(&src_u, UNTYPED).unwrap();
        cmd_burn(&args(&[
            src_u.to_str().unwrap(),
            "--unit",
            "C@fb",
            "--const",
            "X=7",
            "--target",
            &target,
        ]))
        .expect("the fallback serves");
        let doc: Value = serde_json::from_str(
            &std::fs::read_to_string(tgt.join("release").join("C@fb.burn.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            doc.get("recompiled").and_then(|v| v.as_bool()),
            Some(true),
            "the persisted record marks the recompile face"
        );
        // fsr/c9d review P3: the reason rides the persisted record too (the
        // stderr warning alone used to be the only trace of WHY).
        assert!(
            doc.get("reason")
                .map(|r| r.is_string() && r.as_str().map(|s| !s.is_empty()).unwrap_or(false))
                .unwrap_or(false),
            "the persisted record carries the fallback reason: {doc}"
        );
    }

    /// fsr/c9d review D5: `--require-burn` refuses the recompile fallback,
    /// the zero-hit pristine-template face and unmatched bindings — no
    /// artifact ships; the happy path still burns.
    #[test]
    fn require_burn_refuses_fallback_zero_hit_and_unmatched() {
        const UNTYPED: &str = r#"pragma fitsh 1.0.0
contract C {
    const X = 200
    function external f(a: u64) -> u64 { return a + X }
}
"#;
        let dir = scratch("require-burn");
        let tgt = dir.join("tgt");
        let target = tgt.display().to_string();
        // Fallback face.
        let src_u = dir.join("u.fitsh");
        std::fs::write(&src_u, UNTYPED).unwrap();
        let err = cmd_burn(&args(&[
            src_u.to_str().unwrap(),
            "--unit",
            "C@fb",
            "--const",
            "X=7",
            "--require-burn",
            "--target",
            &target,
        ]))
        .err()
        .expect("--require-burn refuses the fallback");
        assert!(err.contains("--require-burn"), "{err}");
        assert!(!tgt.join("release").join("C@fb.code").exists());
        // Zero-hit face (the slot set is inline; Q misses entirely) — the
        // unmatched gate catches it before the burn law runs, so the
        // refusal names the binding.
        let src_i = dir.join("ci.fitsh");
        std::fs::write(
            &src_i,
            SRC.replace(
                "library [Callee]",
                "library [Callee: emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS]",
            ),
        )
        .unwrap();
        let err = cmd_burn(&args(&[
            src_i.to_str().unwrap(),
            "--unit",
            "C@zero",
            "--const",
            "Q=1",
            "--require-burn",
            "--target",
            &target,
        ]))
        .err()
        .expect("--require-burn refuses the zero-hit face");
        assert!(err.contains("hit no slot"), "{err}");
        assert!(!tgt.join("release").join("C@zero.code").exists());
        // Unmatched binding.
        let err = cmd_burn(&args(&[
            src_i.to_str().unwrap(),
            "--unit",
            "C@miss",
            "--addr",
            "Ghost=emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS",
            "--require-burn",
            "--target",
            &target,
        ]))
        .err()
        .expect("--require-burn refuses unmatched bindings");
        assert!(err.contains("hit no slot"), "{err}");
        // The happy path still burns under the flag.
        let src = dir.join("c.fitsh");
        std::fs::write(&src, SRC).unwrap();
        cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "C@ok",
            "--const",
            "X=5",
            "--addr",
            "Callee=emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS",
            "--require-burn",
            "--target",
            &target,
        ]))
        .expect("the happy path burns under --require-burn");
        assert!(tgt.join("release").join("C@ok.code").exists());
    }

    /// fsr/c9d review D6: the inline-spelling face is PER-UNIT. A later
    /// block's name-only re-declaration cannot erase an earlier inline
    /// default, and a later inline cannot fake one for an earlier name-only
    /// block (the file-level last-wins map used to ship a placeholder
    /// instance in exactly that direction).
    #[test]
    fn multi_block_inline_spelling_stays_per_unit() {
        const ORDER_A_FIRST: &str = r#"pragma fitsh 1.0.0
contract A {
    const KA: u64 = 1
    library [Dep: emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS]
    function external f(a: u64) -> u64 { return a + KA }
}
contract B {
    const KB: u64 = 2
    library [Dep]
    function external g(a: u64) -> u64 { return a + KB }
}
"#;
        let dir = scratch("per-unit-inline");
        let tgt = dir.join("tgt");
        let target = tgt.display().to_string();
        // Order 1: inline first, name-only second. A's own spelling is
        // inline — no --addr needed for A; B still refuses unbound.
        let src = dir.join("ab.fitsh");
        std::fs::write(&src, ORDER_A_FIRST).unwrap();
        cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "A@i",
            "--target",
            &target,
        ]))
        .expect("unit A's inline default survives unit B's name-only spelling");
        assert!(tgt.join("release").join("A@i.code").exists());
        let err = cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "B@b",
            "--target",
            &target,
        ]))
        .err()
        .expect("unit B's name-only slot refuses unbound");
        assert!(err.contains("unbound address slot"), "{err}");
        // Order 2: name-only first, inline second. The dangerous direction:
        // the file-level map used to hand B a fake `default_addr` (its own
        // placeholder!) and SHIP the placeholder instance.
        let src2 = dir.join("ba.fitsh");
        std::fs::write(&src2, swap_block_order(ORDER_A_FIRST)).unwrap();
        let err = cmd_burn(&args(&[
            src2.to_str().unwrap(),
            "--unit",
            "B@b",
            "--target",
            &target,
        ]))
        .err()
        .expect("the name-only first block refuses unbound even with a later inline");
        assert!(err.contains("unbound address slot"), "{err}");
    }

    /// fsr/c9d review D7(a): the instance label is strictly charset-bound
    /// (the spec names a file); the unit part stays path-safe.
    #[test]
    fn instance_spec_charset_is_directed() {
        let dir = scratch("spec-charset");
        let src = dir.join("c.fitsh");
        std::fs::write(&src, SRC).unwrap();
        for bad in ["C@../evil", "C@a/b", "C@.hid", "C@x\\y"] {
            let err = cmd_burn(&args(&[
                src.to_str().unwrap(),
                "--unit",
                bad,
                "--target",
                &dir.join("tgt").display().to_string(),
            ]))
            .err()
            .expect("the spec's path structure must fail");
            assert!(
                err.contains("path separators")
                    || err.contains("must not start with")
                    || err.contains("charset"),
                "{bad}: {err}"
            );
        }
    }

    /// Swap the two contract blocks of [`ORDER_A_FIRST`] so the name-only
    /// block parses first (the D6 dangerous direction), keeping the pragma.
    fn swap_block_order(src: &str) -> String {
        let a_start = src.find("contract A {").unwrap();
        let b_start = src.find("contract B {").unwrap();
        let head = &src[..a_start];
        let block_a = &src[a_start..b_start];
        let block_b = &src[b_start..];
        format!("{head}{block_b}{block_a}")
    }

    /// fsr/c9d review D2 ruling (option c): the compiler never second-guesses
    /// the author — a binding that truncates at an `as u8` site BURNS (the
    /// former gate refused it into a recompile fallback that baked the same
    /// truncating bytes). The burned bytes equal the variant build, and the
    /// record says `burned`, not `recompiled`.
    #[test]
    fn truncating_cast_site_binding_burns_as_written() {
        const CAST_SRC: &str = r#"pragma fitsh 1.0.0
contract C {
    const X: u64 = 200
    function external f(a: u64) -> u64 {
        var t = X as u8
        return a + t as u64
    }
}
"#;
        let dir = scratch("cast-truncate");
        let src = dir.join("c.fitsh");
        std::fs::write(&src, CAST_SRC).unwrap();
        let var = dir.join("cvar.fitsh");
        std::fs::write(
            &var,
            CAST_SRC.replace("const X: u64 = 200", "const X: u64 = 300"),
        )
        .unwrap();
        let tgt = dir.join("tgt");
        let target = tgt.display().to_string();
        cmd_burn(&args(&[
            src.to_str().unwrap(),
            "--unit",
            "C@cut",
            "--const",
            "X=300",
            "--target",
            &target,
        ]))
        .expect("a value that truncates at the as-u8 site burns as written");
        let burned = std::fs::read(tgt.join("release").join("C@cut.code")).unwrap();
        // The record says BURNED — the former gate would have marked a
        // recompile fallback here.
        let doc: Value = serde_json::from_str(
            &std::fs::read_to_string(tgt.join("release").join("C@cut.burn.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(doc.get("recompiled").and_then(|v| v.as_bool()), Some(false));
        // And the bytes equal the variant build (the differential law).
        super::build::cmd_build(&args(&[var.to_str().unwrap(), "--target", &target]))
            .expect("variant build");
        let plain = std::fs::read(tgt.join("release").join("C.code")).unwrap();
        assert_eq!(
            burned, plain,
            "the truncating burn equals the variant build"
        );
    }
}
