//! `fitshc deploy`: the unsigned contract deploy transaction.
//!
//! Reads the build's `<target>/<flavor>/<unit>.code` (also `Unit@instance`
//! after `burn`) and writes `<unit>.tx` + `<unit>.submit.json`.

use super::*;
use field::*;
use serde_json::json;
use std::fs;

pub(super) fn cmd_deploy(args: &[String]) -> Result<(), String> {
    let mut unit: Option<String> = None;
    let mut debug = false;
    let mut saw_release = false;
    let mut by_cli: Option<String> = None;
    let mut target_dir: Option<PathBuf> = None;
    let mut do_check = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--unit" => {
                i += 1;
                let name = args.get(i).cloned().ok_or("missing value for --unit")?;
                if unit.is_some() {
                    return Err("deploy takes one unit".into());
                }
                unit = Some(name);
            }
            "--target" => {
                i += 1;
                target_dir = Some(PathBuf::from(
                    args.get(i).cloned().ok_or("missing value for --target")?,
                ));
            }
            "--by" => {
                i += 1;
                by_cli = Some(args.get(i).cloned().ok_or("missing value for --by")?);
            }
            "--check" => do_check = true,
            "--debug" => {
                if saw_release {
                    return Err("--debug and --release are mutually exclusive".into());
                }
                debug = true;
            }
            "--release" => {
                if debug {
                    return Err("--debug and --release are mutually exclusive".into());
                }
                saw_release = true;
            }
            "--help" | "-h" => {
                println!(
                    "fitshc deploy [--unit Name|Unit@instance] [--by addr] [--check] [--debug]\n\
                     Unsigned contract deploy tx. Example burn → deploy:\n\
                     \x20  fitshc burn App.fitsh --unit App@prod\n\
                     \x20  fitshc deploy --unit App@prod --by <addr>\n\
                     Lockscript units have no deploy tx — use `fitshc unlock`."
                );
                return Ok(());
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown flag '{other}' for `fitshc deploy`"));
            }
            other => {
                if unit.is_some() {
                    return Err(format!("unexpected argument '{other}'"));
                }
                unit = Some(other.to_string());
            }
        }
        i += 1;
    }
    let cwd = env::current_dir().map_err(|e| format!("current dir: {e}"))?;
    if let Some(name) = &unit {
        check_path_safe_name("unit name", name)?;
    }
    let flavor = flavor_of(debug);
    let fcfg = fitshcfg::load_flavored(&cwd, flavor)?;
    let flavor_dir = artifact_dir(&fcfg, target_dir.as_deref(), debug)?;
    let flavor_name = if debug { "debug" } else { "release" };
    let unit = match unit.or(fcfg.main_unit.clone()) {
        Some(name) => name,
        None => sole_stem(&flavor_dir, ".code", |_| true)?,
    };
    // Lockscript units: directed error (no deploy transaction).
    let lock_json = flavor_dir.join(format!("{unit}.lockscript.json"));
    let code_path = flavor_dir.join(format!("{unit}.code"));
    if lock_json.is_file() && !code_path.is_file() {
        return Err(format!(
            "unit '{unit}' is a lockscript — there is no deploy transaction; \
             address is in {}; spend with `fitshc unlock --unit {unit} --leaf …`",
            lock_json.display()
        ));
    }
    if do_check {
        check::run_code_check(&fcfg, &flavor_dir, &unit, debug)?;
    }
    let bytes = fs::read(&code_path).map_err(|e| {
        format!(
            "reading {}: {e} — run `fitshc build{}` first",
            code_path.display(),
            if debug { " --debug" } else { "" }
        )
    })?;
    let (sto, used) = vm::contract::ContractSto::decode(&bytes)
        .map_err(|e| format!("decode {}: {e}", code_path.display()))?;
    if used != bytes.len() {
        return Err(format!(
            "{}: trailing bytes after the contract",
            code_path.display()
        ));
    }
    maybe_print_burn_summary(&flavor_dir, &unit);
    let charge = vm::action::contract_deploy_charge_bytes(&sto) as u64;
    let quote = if fcfg.deploy_protocol_cost.is_none() {
        let api = fcfg.node_api.clone().ok_or_else(|| {
            "deploy needs [node] api to quote a storage fee, or [deploy] protocol_cost".to_string()
        })?;
        Some(fitshc::deploy::fetch_quote(&api, charge)?)
    } else {
        None
    };
    let selected = fitshc::deploy::select_price(
        quote.as_ref(),
        fcfg.deploy_periods,
        fcfg.deploy_protocol_cost.clone(),
    )?;
    if selected.ignored_periods {
        println!("Warning: [deploy] periods is ignored because protocol_cost is set");
    }
    if let Some(q) = &quote {
        println!(
            "node quote: current periods {}, full price {} periods, next block {}..{}",
            q.periods, q.p_max, q.next_periods_lo, q.next_periods_hi
        );
    }
    let fee_text = fcfg
        .deploy_fee
        .clone()
        .unwrap_or_else(|| "1hac".to_string());
    let fee = fitshc::amount_lit::parse_amount_lit(fee_text.as_str())
        .map_err(|e| format!("invalid [deploy] fee: {e}"))?;
    let nonce = fcfg.deploy_nonce.unwrap_or(1);
    let gas_max = fcfg.deploy_gas_max.unwrap_or(8);
    let by_text = by_cli
        .or(fcfg.deploy_by.clone())
        .ok_or("deploy needs --by or [deploy] by (the deployer address)")?;
    let by = Address::from_readable(&by_text).map_err(|e| format!("--by: {e}"))?;
    let argv = match &fcfg.deploy_construct_argv {
        Some(raw) => {
            let hexpart = raw
                .strip_prefix("0x")
                .or_else(|| raw.strip_prefix("0X"))
                .ok_or_else(|| format!("construct_argv must be 0x-prefixed, got {raw}"))?;
            hex::decode(hexpart).map_err(|e| format!("construct_argv: {e}"))?
        }
        None => Vec::new(),
    };
    let timestamp = sys::curtimes();
    let cost = if selected.basis != fitshc::deploy::PriceBasis::ProtocolCost {
        if let (Some(q), Some(base_u232)) = (&quote, selected.u232) {
            let (settled, unsettled) = fitshc::deploy::settle_price(
                base_u232,
                q.floor_purity,
                fitshc::deploy::PRICE_SETTLE_ROUNDS,
                |price| {
                    let trial = fitshc::txbuild::assemble_deploy_tx(
                        by,
                        &fee,
                        gas_max,
                        timestamp,
                        price.clone(),
                        nonce,
                        argv.clone(),
                        sto.clone(),
                    )?;
                    Ok(trial.type3_fee_purity())
                },
            )?;
            if let Some(delta) = unsettled {
                eprintln!(
                    "fitshc: warning: deploy price did not settle in {} rounds; \
                     using the last price {settled} (last round moved by {})",
                    fitshc::deploy::PRICE_SETTLE_ROUNDS,
                    fitshc::deploy::amount_u232(delta),
                );
            }
            settled
        } else {
            selected.amount.clone()
        }
    } else {
        selected.amount.clone()
    };
    let tx = fitshc::txbuild::assemble_deploy_tx(
        by,
        &fee,
        gas_max,
        timestamp,
        cost.clone(),
        nonce,
        argv,
        sto,
    )?;
    let sign_hash = fitshc::txbuild::main_sign_hash(&tx);
    let address = vm::ContractAddress::calculate(&by, &Uint4::from(nonce)).to_readable();
    let tx_bytes = tx.encode();
    let basis = match selected.basis {
        fitshc::deploy::PriceBasis::Quote => "quote",
        fitshc::deploy::PriceBasis::Periods => "periods",
        fitshc::deploy::PriceBasis::ProtocolCost => "protocol_cost",
    };
    let doc = json!({
        "unit": unit,
        "basis": basis,
        "periods": selected.periods,
        "charge_bytes": charge,
        "fee": fee_text,
        "nonce": nonce,
        "gas_max": gas_max,
        "by": by.to_readable(),
        "address": address,
        "protocol_cost": cost.to_string(),
        "code_sha256": hex::encode(vm::calc::sha256_bytes(&bytes)),
        "sign_hash": sign_hash,
        "flavor": flavor_name,
        "tx": hex::encode(&tx_bytes),
    });
    let mut txn = fitshc::publish::Publish::new();
    txn.stage(&flavor_dir, &format!("{unit}.tx"), tx_bytes);
    txn.stage(
        &flavor_dir,
        &format!("{unit}.submit.json"),
        serde_json::to_string_pretty(&doc)
            .unwrap_or_default()
            .into_bytes(),
    );
    txn.commit()?;
    println!(
        "Deploy {unit}: address {address}, cost {cost} ({} bytes, basis {basis})",
        charge
    );
    println!("Generated: {}/{unit}.tx", flavor_dir.display());
    println!("Sign hash: {sign_hash}");
    Ok(())
}

/// Print a short binding summary from `<unit>.burn.json` when present.
pub(super) fn maybe_print_burn_summary(flavor_dir: &Path, unit: &str) {
    let p = flavor_dir.join(format!("{unit}.burn.json"));
    let Ok(text) = fs::read_to_string(&p) else {
        return;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return;
    };
    print!(
        "burn {}: ",
        v.get("unit").and_then(|x| x.as_str()).unwrap_or(unit)
    );
    if let Some(arr) = v.get("bindings").and_then(|b| b.as_array()) {
        let parts: Vec<String> = arr
            .iter()
            .filter_map(|b| {
                let n = b.get("name")?.as_str()?;
                let val = b.get("value")?.as_str()?;
                Some(format!("{n}={val}"))
            })
            .collect();
        if parts.is_empty() {
            println!("(no bindings)");
        } else {
            println!("{}", parts.join(", "));
        }
    } else {
        println!("(see {})", p.display());
    }
}

#[cfg(test)]
mod deploy_tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn scratch(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("fitshc-deploy-tests-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// A2 matrix cell 4: `deploy` defaults to the release flavor — the
    /// artifact lookup reads `target/release/<unit>.code` (the missing-file
    /// error names the release path and the bare build hint), `--debug`
    /// flips it to `target/debug/…` with the `build --debug` hint, and the
    /// two spellings exclude each other.
    #[test]
    fn deploy_defaults_to_release_artifact_lookup() {
        let dir = scratch("flavor");
        let tgt = dir.join("tgt");
        let err = cmd_deploy(&args(&[
            "--unit",
            "Nope",
            "--target",
            &tgt.display().to_string(),
        ]))
        .unwrap_err();
        assert!(
            err.contains(&tgt.join("release").join("Nope.code").display().to_string())
                && err.contains("run `fitshc build` first"),
            "default must read the release artifact: {err}"
        );
        let err = cmd_deploy(&args(&[
            "--unit",
            "Nope",
            "--target",
            &tgt.display().to_string(),
            "--debug",
        ]))
        .unwrap_err();
        assert!(
            err.contains(&tgt.join("debug").join("Nope.code").display().to_string())
                && err.contains("run `fitshc build --debug` first"),
            "--debug must read the debug artifact: {err}"
        );
        let err = cmd_deploy(&args(&[
            "--unit",
            "Nope",
            "--target",
            &tgt.display().to_string(),
            "--release",
            "--debug",
        ]))
        .unwrap_err();
        assert!(err.contains("mutually exclusive"), "{err}");
    }
}
