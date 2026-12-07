//! `fitshc deploy`: the unsigned contract deploy transaction.

use super::*;
use field::*;
use serde_json::json;
use std::fs;

pub(super) fn cmd_deploy(args: &[String]) -> Result<(), String> {
    let mut unit: Option<String> = None;
    let mut debug = false;
    let mut saw_release = false;
    let mut by_cli: Option<String> = None;
    // WP4: `--target <dir>` — artifact root to read the .code from (default:
    // fitsh.toml [build] target, else <toml dir>/target).
    let mut target_dir: Option<PathBuf> = None;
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
    // fsr/c9d review D7(a): the unit name lands in the artifact file name —
    // the same path-safe floor `burn`/`verify` enforce (source identifiers
    // keep any spelling; path structure never passes).
    if let Some(name) = &unit {
        check_path_safe_name("unit name", name)?;
    }
    let flavor = if debug {
        fitshcfg::TomlFlavor::Debug
    } else {
        fitshcfg::TomlFlavor::Release
    };
    let fcfg = fitshcfg::load_flavored(&cwd, flavor)?;
    let flavor_dir = artifact_dir(&fcfg, target_dir.as_deref(), debug)?;
    let flavor_name = if debug { "debug" } else { "release" };
    let unit = match unit.or(fcfg.main_unit.clone()) {
        Some(name) => name,
        None => sole_code_unit(&flavor_dir)?,
    };
    let code_path = flavor_dir.join(format!("{unit}.code"));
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
        .unwrap_or_else(|| "1:248".to_string());
    let fee = Amount::from(fee_text.as_str()).map_err(|e| format!("invalid [deploy] fee: {e}"))?;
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
            // IA-DEPLOY-02: a price still moving after the round budget is
            // no longer silently pinned to the last iterate. The settled
            // value is still the best available price, so the deploy
            // proceeds with an unchanged exit code; the stderr warning
            // keeps the wobble visible instead of hiding it in the
            // submit.json amount.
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

fn sole_code_unit(dir: &Path) -> Result<String, String> {
    let mut names = Vec::new();
    if dir.is_dir() {
        for ent in fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
            let ent = ent.map_err(|e| format!("read {}: {e}", dir.display()))?;
            let name = ent.file_name().to_string_lossy().into_owned();
            if let Some(stem) = name.strip_suffix(".code") {
                names.push(stem.to_string());
            }
        }
    }
    names.sort();
    match names.len() {
        1 => Ok(names.remove(0)),
        0 => Err(format!(
            "no .code in {} — run fitshc build first, or pass --unit",
            dir.display()
        )),
        _ => Err(format!(
            "pass --unit Name ({} contains {})",
            dir.display(),
            names.join(", ")
        )),
    }
}
