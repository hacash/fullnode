//! `fitshc unlock`: unsigned lockscript unlock transaction.

use super::*;
use field::*;
use serde_json::json;
use std::fs;

pub(super) fn cmd_unlock(args: &[String]) -> Result<(), String> {
    let mut unit: Option<String> = None;
    let mut leaf: Option<String> = None;
    let mut by_cli: Option<String> = None;
    let mut witness_text: Option<String> = None;
    let mut script_addr: Option<String> = None;
    // WP4: `--target <dir>` — artifact root to read the lockscript manifest
    // from (default: fitsh.toml [build] target, else <toml dir>/target).
    let mut target_dir: Option<PathBuf> = None;
    let mut hac: Vec<(Address, Amount)> = Vec::new();
    let mut sat: Vec<(Address, u64)> = Vec::new();
    let mut asset: Vec<(Address, u64, u64)> = Vec::new();
    let mut diamonds: Vec<(Address, Vec<field::DiamondName>)> = Vec::new();
    let mut sign_cli: Vec<String> = Vec::new();
    let mut debug = false;
    let mut saw_release = false;
    let mut i = 0;
    while i < args.len() {
        let take = |args: &[String], i: &mut usize, flag: &str| -> Result<String, String> {
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match args[i].as_str() {
            "--unit" => {
                let name = take(args, &mut i, "--unit")?;
                if unit.is_some() {
                    return Err("unlock takes one unit".into());
                }
                unit = Some(name);
            }
            "--leaf" => leaf = Some(take(args, &mut i, "--leaf")?),
            "--by" => by_cli = Some(take(args, &mut i, "--by")?),
            "--sign" => sign_cli.push(take(args, &mut i, "--sign")?),
            "--witness" | "--argv" => {
                if witness_text.is_some() {
                    return Err("unlock takes one --witness".into());
                }
                witness_text = Some(take(args, &mut i, "--witness")?);
            }
            "--address" => {
                if script_addr.is_some() {
                    return Err("unlock takes one --address".into());
                }
                script_addr = Some(take(args, &mut i, "--address")?);
            }
            "--target" => target_dir = Some(PathBuf::from(take(args, &mut i, "--target")?)),
            "--hac" => hac.push(parse_hac_pay(&take(args, &mut i, "--hac")?)?),
            "--sat" => {
                let raw = take(args, &mut i, "--sat")?;
                let (addr, text) = parse_pay_raw(&raw)?;
                let n: u64 = text
                    .parse()
                    .map_err(|_| format!("--sat amount must be an integer, got {text}"))?;
                sat.push((addr, n));
            }
            "--asset" => asset.push(parse_asset_pay(&take(args, &mut i, "--asset")?)?),
            "--diamond" => diamonds.push(parse_diamond_pay(&take(args, &mut i, "--diamond")?)?),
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
                return Err(format!("unknown flag '{other}' for `fitshc unlock`"));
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
    // the same path-safe floor `burn`/`verify` enforce.
    if let Some(name) = &unit {
        check_path_safe_name("unit name", name)?;
    }
    let flavor = if debug {
        fitshcfg::TomlFlavor::Debug
    } else {
        fitshcfg::TomlFlavor::Release
    };
    let fcfg = fitshcfg::load_flavored(&cwd, flavor)?;
    let leaf = leaf
        .or(fcfg.unlock_leaf.clone())
        .ok_or("unlock needs --leaf <name|index> or [unlock] leaf")?;
    let flavor_dir = artifact_dir(&fcfg, target_dir.as_deref(), debug)?;
    let json_path = if let Some(addr) = &script_addr {
        Address::from_readable(addr).map_err(|e| format!("--address: {e}"))?;
        flavor_dir.join(format!("{addr}.lockscript.json"))
    } else {
        let unit = match unit
            .clone()
            .or(fcfg.unlock_unit.clone())
            .or(fcfg.main_unit.clone())
        {
            Some(name) => name,
            None => sole_lock_unit(&flavor_dir)?,
        };
        flavor_dir.join(format!("{unit}.lockscript.json"))
    };
    let text = fs::read_to_string(&json_path).map_err(|e| {
        format!(
            "reading {}: {e} — run `fitshc build{}` first",
            json_path.display(),
            if debug { " --debug" } else { "" }
        )
    })?;
    let (manifest_name, script, codeconf, leaves) =
        fitshc::lockscript::read_lockscript_manifest(&text)?;
    if let Some(want) = unit.as_deref().or(fcfg.unlock_unit.as_deref())
        && script_addr.is_some()
        && want != manifest_name
    {
        return Err(format!(
            "--unit {want} does not match lockscript '{manifest_name}' at {}",
            json_path.display()
        ));
    }
    let unit = unit.or(fcfg.unlock_unit.clone()).unwrap_or(manifest_name);
    let chosen = if let Ok(index) = leaf.parse::<usize>() {
        leaves.into_iter().find(|l| l.index == index)
    } else {
        leaves.into_iter().find(|l| l.name == leaf)
    }
    .ok_or_else(|| format!("leaf '{leaf}' not found in {}", json_path.display()))?;
    let by_text = by_cli
        .or(fcfg.unlock_by.clone())
        .ok_or("unlock needs --by <address> or [unlock] by (the fee payer)")?;
    let by = Address::from_readable(&by_text).map_err(|e| format!("--by: {e}"))?;
    let mut signers = Vec::new();
    for raw in fcfg.unlock_signers.iter().chain(sign_cli.iter()) {
        let addr = Address::from_readable(raw).map_err(|e| format!("signer {raw}: {e}"))?;
        if signers.contains(&addr) {
            return Err(format!("signer {} is listed twice", addr.to_readable()));
        }
        signers.push(addr);
    }
    let fee_text = fcfg
        .unlock_fee
        .clone()
        .or(fcfg.deploy_fee.clone())
        .unwrap_or_else(|| "1:248".to_string());
    let fee = Amount::from(fee_text.as_str()).map_err(|e| format!("invalid fee: {e}"))?;
    let gas_max = fcfg.unlock_gas_max.or(fcfg.deploy_gas_max).unwrap_or(8);
    let witness = match witness_text.as_deref().or(fcfg.unlock_witness.as_deref()) {
        Some(raw) => {
            fitshc::witness::parse_witness_text(raw).map_err(|e| format!("witness: {e}"))?
        }
        None => Vec::new(),
    };
    if hac.is_empty() {
        for pay in &fcfg.unlock_hac {
            hac.push(parse_hac_pay(&format!(
                "to={},amount={}",
                pay.to, pay.amount
            ))?);
        }
    }
    if sat.is_empty() {
        for pay in &fcfg.unlock_sat {
            let n: u64 = pay.amount.parse().map_err(|_| {
                format!("[unlock] sat amount must be an integer, got {}", pay.amount)
            })?;
            let to = Address::from_readable(&pay.to).map_err(|e| format!("sat to: {e}"))?;
            sat.push((to, n));
        }
    }
    if asset.is_empty() {
        for pay in &fcfg.unlock_asset {
            let to = Address::from_readable(&pay.to).map_err(|e| format!("asset to: {e}"))?;
            asset.push((to, pay.serial, pay.amount));
        }
    }
    if diamonds.is_empty() {
        for pay in &fcfg.unlock_diamond {
            let to = Address::from_readable(&pay.to).map_err(|e| format!("diamond to: {e}"))?;
            let mut names = Vec::new();
            for name in &pay.names {
                names.push(
                    field::DiamondName::from_readable(name)
                        .map_err(|e| format!("diamond {name}: {e}"))?,
                );
            }
            diamonds.push((to, names));
        }
    }
    let prove = fitshc::lockscript::prove_for_leaf(&chosen, codeconf, witness)?;
    let tx = fitshc::txbuild::assemble_unlock_tx(
        by,
        script,
        &fee,
        gas_max,
        sys::curtimes(),
        prove,
        &hac,
        &sat,
        &asset,
        &diamonds,
        &signers,
    )?;
    let hashes = fitshc::txbuild::signer_hashes(&tx, &by, &signers);
    let tx_bytes = tx.encode();
    let leaf_name = chosen.name.clone();
    let signers_json: Vec<_> = hashes
        .iter()
        .map(|s| {
            json!({
                "address": s.address,
                "hash": s.hash,
                "with_fee": s.with_fee,
            })
        })
        .collect();
    let doc = json!({
        "unit": unit,
        "leaf": leaf_name,
        "leaf_index": chosen.index,
        "address": script.to_readable(),
        "by": by.to_readable(),
        "fee": fee_text,
        "gas_max": gas_max,
        "signers": signers_json,
        "flavor": if debug { "debug" } else { "release" },
        "tx": hex::encode(&tx_bytes),
    });
    let mut txn = fitshc::publish::Publish::new();
    txn.stage(&flavor_dir, &format!("{unit}.{leaf_name}.tx"), tx_bytes);
    txn.stage(
        &flavor_dir,
        &format!("{unit}.unlock.json"),
        serde_json::to_string_pretty(&doc)
            .unwrap_or_default()
            .into_bytes(),
    );
    txn.commit()?;
    println!(
        "Unlock {unit} leaf {leaf_name}: script {}",
        script.to_readable()
    );
    println!("Generated: {}/{unit}.{leaf_name}.tx", flavor_dir.display());
    for signer in &hashes {
        let kind = if signer.with_fee {
            "hash_with_fee"
        } else {
            "hash"
        };
        println!("Sign {} ({kind}): {}", signer.address, signer.hash);
    }
    Ok(())
}

fn parse_asset_pay(raw: &str) -> Result<(Address, u64, u64), String> {
    let fields = parse_pay_raw_map(raw)?;
    let to = Address::from_readable(fields.get("to").ok_or("asset is missing to=")?)
        .map_err(|e| format!("to: {e}"))?;
    let serial = fields
        .get("serial")
        .ok_or("asset is missing serial=")?
        .parse::<u64>()
        .map_err(|_| "asset serial must be an integer".to_string())?;
    let amount = fields
        .get("amount")
        .ok_or("asset is missing amount=")?
        .parse::<u64>()
        .map_err(|_| "asset amount must be an integer".to_string())?;
    Ok((to, serial, amount))
}

fn parse_diamond_pay(raw: &str) -> Result<(Address, Vec<field::DiamondName>), String> {
    let fields = parse_pay_raw_map(raw)?;
    let to = Address::from_readable(fields.get("to").ok_or("diamond is missing to=")?)
        .map_err(|e| format!("to: {e}"))?;
    let names_raw = fields.get("names").ok_or("diamond is missing names=")?;
    let mut names = Vec::new();
    for name in names_raw.split('+') {
        if name.is_empty() {
            continue;
        }
        names.push(
            field::DiamondName::from_readable(name).map_err(|e| format!("diamond {name}: {e}"))?,
        );
    }
    if names.is_empty() {
        return Err("diamond names must not be empty".into());
    }
    Ok((to, names))
}

fn parse_pay_raw_map(raw: &str) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut out = std::collections::BTreeMap::new();
    for part in raw.split(',') {
        let (key, value) = part
            .split_once('=')
            .ok_or_else(|| format!("expected key=value pairs, got {raw}"))?;
        out.insert(key.trim().to_string(), value.trim().to_string());
    }
    Ok(out)
}

fn parse_pay_raw(raw: &str) -> Result<(Address, String), String> {
    let mut to = None;
    let mut amount = None;
    for part in raw.split(',') {
        let (key, value) = part
            .split_once('=')
            .ok_or_else(|| format!("expected to=addr,amount=N, got {raw}"))?;
        match key.trim() {
            "to" => {
                to = Some(Address::from_readable(value.trim()).map_err(|e| format!("to: {e}"))?);
            }
            "amount" => amount = Some(value.trim().to_string()),
            other => return Err(format!("unknown pay field '{other}'")),
        }
    }
    Ok((
        to.ok_or("pay is missing to=")?,
        amount.ok_or("pay is missing amount=")?,
    ))
}

fn parse_hac_pay(raw: &str) -> Result<(Address, Amount), String> {
    let (addr, text) = parse_pay_raw(raw)?;
    let amount = Amount::from(text.as_str()).map_err(|e| format!("amount: {e}"))?;
    Ok((addr, amount))
}

fn sole_lock_unit(dir: &Path) -> Result<String, String> {
    let mut names = Vec::new();
    if dir.is_dir() {
        for ent in fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
            let ent = ent.map_err(|e| format!("read {}: {e}", dir.display()))?;
            let name = ent.file_name().to_string_lossy().into_owned();
            if let Some(stem) = name.strip_suffix(".lockscript.json") {
                // `<address>.lockscript.json` is the archive. A unit file is
                // the latest build of a source name.
                if Address::from_readable(stem).is_err() {
                    names.push(stem.to_string());
                }
            }
        }
    }
    names.sort();
    match names.len() {
        1 => Ok(names.remove(0)),
        0 => Err(format!(
            "no .lockscript.json in {} — run fitshc build first, or pass --unit",
            dir.display()
        )),
        _ => Err(format!(
            "pass --unit Name ({} contains {})",
            dir.display(),
            names.join(", ")
        )),
    }
}
