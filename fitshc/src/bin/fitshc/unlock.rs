//! `fitshc unlock`: unsigned lockscript unlock transaction.
//!
//! Reads the build's `<target>/<flavor>/<unit>.lockscript.json` manifest
//! (or the `<address>.lockscript.json` archive via `--address`) and writes
//! `<unit>.<leaf>.tx` + `<unit>.unlock.json` into the same directory.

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
    let mut simulate = false;
    let mut state_cli: Option<String> = None;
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
            "--state" => state_cli = Some(take(args, &mut i, "--state")?),
            "--simulate" => simulate = true,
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
            "--help" | "-h" => {
                println!(
                    "fitshc unlock [--unit Name|Unit@i | --address addr] --leaf <name|index> --by …\n\
                     Without --simulate: write unsigned .tx (external wallet signs).\n\
                     With --simulate: local spend (needs --by/--sign as signable account names\n\
                     from state.json {{pass}} entries or the built-in caller; bare addresses error).\n\
                     Example after burn:\n\
                     \x20  fitshc unlock --unit Mini@prod --leaf accept --by alice --simulate --state state.json"
                );
                return Ok(());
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
    let flavor = flavor_of(debug);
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
            // `<address>.lockscript.json` is the archive. A unit file is the
            // latest build of a source name.
            None => sole_stem(&flavor_dir, ".lockscript.json", |stem| {
                Address::from_readable(stem).is_err()
            })?,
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
    deploy::maybe_print_burn_summary(&flavor_dir, &unit);
    let chosen = if let Ok(index) = leaf.parse::<usize>() {
        leaves.into_iter().find(|l| l.index == index)
    } else {
        leaves.into_iter().find(|l| l.name == leaf)
    }
    .ok_or_else(|| format!("leaf '{leaf}' not found in {}", json_path.display()))?;
    let by_text = by_cli
        .or(fcfg.unlock_by.clone())
        .ok_or("unlock needs --by <address|account> or [unlock] by (the fee payer)")?;
    if simulate {
        return simulate_unlock(
            &fcfg,
            &cwd,
            state_cli.as_deref(),
            &unit,
            &chosen,
            codeconf,
            script,
            &by_text,
            &sign_cli,
            witness_text.as_deref().or(fcfg.unlock_witness.as_deref()),
            &mut hac,
            &mut sat,
            &mut asset,
            &mut diamonds,
        );
    }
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
        .unwrap_or_else(|| "1hac".to_string());
    let fee = fitshc::amount_lit::parse_amount_lit(fee_text.as_str())
        .map_err(|e| format!("invalid fee: {e}"))?;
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
    let amount =
        fitshc::amount_lit::parse_amount_lit(text.as_str()).map_err(|e| format!("amount: {e}"))?;
    Ok((addr, amount))
}

/// Local spend simulation (same semantic shape as test.unlock + submit).
/// `--by` / `--sign` must be signable account names from state.json `{pass}`
/// (or the built-in `caller`); a bare address is a directed error.
#[allow(clippy::too_many_arguments)]
fn simulate_unlock(
    fcfg: &FitshToml,
    cwd: &Path,
    state_cli: Option<&str>,
    unit: &str,
    chosen: &fitshc::lockscript::PublishedLeaf,
    codeconf: u8,
    script: Address,
    by_name: &str,
    sign_cli: &[String],
    witness_raw: Option<&str>,
    hac: &mut Vec<(Address, Amount)>,
    sat: &mut Vec<(Address, u64)>,
    asset: &mut Vec<(Address, u64, u64)>,
    diamonds: &mut Vec<(Address, Vec<field::DiamondName>)>,
) -> Result<(), String> {
    use fitshc::runner::ExecChain;
    use fitshc::txbuild::{CALLER_NAME, Names, TransferSpec};
    use std::collections::HashMap;
    use vm::Bytecode;

    let state_path = match state_cli {
        Some(p) => Some(PathBuf::from(p)),
        None => fcfg.test_state.clone(),
    };
    let state_text = match &state_path {
        Some(p) => {
            let abs = if p.is_absolute() {
                p.clone()
            } else {
                cwd.join(p)
            };
            Some(fs::read_to_string(&abs).map_err(|e| {
                format!(
                    "reading state {}: {e} — pass --state or use fitshc init's state.json",
                    abs.display()
                )
            })?)
        }
        None => None,
    };
    let world = fitshc::teststate::parse_state_json(state_text.as_deref().unwrap_or("{}"))
        .map_err(|e| format!("state.json: {e}"))?;
    let mut names = Names::with_caller().map_err(|e| format!("names: {e}"))?;
    for w in &world.addr {
        match &w.form {
            fitshc::teststate::WorldAddrForm::Pass(pass) => {
                names
                    .add_account(&w.name, pass.as_bytes().to_vec(), w.line as u32)
                    .map_err(|e| format!("state addr '{}': {e}", w.name))?;
            }
            fitshc::teststate::WorldAddrForm::Anchor(addr) => {
                names
                    .add_passless(&w.name, *addr, w.line as u32)
                    .map_err(|e| format!("state addr '{}': {e}", w.name))?;
            }
        }
    }
    let require_signable = |label: &str, name: &str| -> Result<(), String> {
        if names.account(name).is_ok() {
            return Ok(());
        }
        if Address::from_readable(name).is_ok() {
            return Err(format!(
                "{label} '{name}' is a bare address — --simulate needs a signable account name \
                 from state.json addr.{{ \"pass\": \"…\" }} (or the built-in '{CALLER_NAME}')"
            ));
        }
        Err(format!(
            "{label} '{name}' is not a signable account in state — add addr.{name} = {{ pass = \"…\" }} \
             or pass --state / use `fitshc init` state sample"
        ))
    };
    require_signable("--by", by_name)?;
    let mut signer_names: Vec<String> = Vec::new();
    for raw in fcfg.unlock_signers.iter().chain(sign_cli.iter()) {
        require_signable("--sign", raw)?;
        if !signer_names.contains(raw) {
            signer_names.push(raw.clone());
        }
    }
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
            let mut ns = Vec::new();
            for name in &pay.names {
                ns.push(
                    field::DiamondName::from_readable(name)
                        .map_err(|e| format!("diamond {name}: {e}"))?,
                );
            }
            diamonds.push((to, ns));
        }
    }
    let fee_text = fcfg
        .unlock_fee
        .clone()
        .or(fcfg.deploy_fee.clone())
        .unwrap_or_else(|| "1hac".to_string());
    let fee = fitshc::amount_lit::parse_amount_lit(fee_text.as_str())
        .map_err(|e| format!("invalid fee: {e}"))?;
    let gas_max = fcfg.unlock_gas_max.or(fcfg.deploy_gas_max).unwrap_or(8);
    let witness = match witness_raw {
        Some(raw) => {
            fitshc::witness::parse_witness_text(raw).map_err(|e| format!("witness: {e}"))?
        }
        None => Vec::new(),
    };
    let prove = fitshc::lockscript::prove_for_leaf(chosen, codeconf, witness)?;
    let mut name_map: HashMap<String, Address> = HashMap::new();
    for (n, acc) in &names.accounts {
        name_map.insert(n.clone(), Address::from(*acc.address()));
    }
    for (n, a) in &names.passless {
        name_map.insert(n.clone(), *a);
    }
    for (n, a) in &names.contracts {
        name_map.insert(n.clone(), *a);
    }
    let mut exec = fitshc::simexec::SimExec::from_state_json(state_text.as_deref(), &name_map)?;
    if exec.chain.balance(&script).ok().flatten().is_none() {
        // Still allow empty balance if no transfers from script; warn.
        if !hac.is_empty() || !sat.is_empty() || !asset.is_empty() || !diamonds.is_empty() {
            return Err(format!(
                "script {} has no balance in state — fund it under balances \
                 (readable address key) via --state or `fitshc init` state sample",
                script.to_readable()
            ));
        }
    }
    let mut transfers_after = Vec::new();
    for (to, amount) in hac.iter() {
        transfers_after.push(TransferSpec::HacFromTo {
            from: script,
            to: *to,
            amount: amount.clone(),
        });
    }
    for (to, n) in sat.iter() {
        transfers_after.push(TransferSpec::SatFromTo {
            from: script,
            to: *to,
            satoshi: *n,
        });
    }
    for (to, serial, atoms) in asset.iter() {
        transfers_after.push(TransferSpec::AssetFromTo {
            from: script,
            to: *to,
            serial: *serial,
            atoms: *atoms,
        });
    }
    // Diamonds: not in TransferSpec; simulate path currently HAC/SAT/asset only.
    if !diamonds.is_empty() {
        return Err(
            "--simulate does not yet attach diamond transfers; omit --diamond or drop --simulate"
                .into(),
        );
    }
    let by_addr = names.addr_of(by_name).unwrap();
    let mut addrlist = vec![by_addr, script];
    for s in &signer_names {
        let a = names.addr_of(s).unwrap();
        if !addrlist.contains(&a) {
            addrlist.push(a);
        }
    }
    for t in &transfers_after {
        let to = *t.to();
        if !addrlist.contains(&to) {
            addrlist.push(to);
        }
    }
    let tx = fitshc::txbuild::build_call_tx(
        &names,
        by_name,
        &signer_names,
        gas_max,
        &fee,
        &[],
        &[],
        &[prove],
        &[],
        &transfers_after,
        vec![Bytecode::END as u8],
        addrlist,
        sys::curtimes(),
    )?;
    let receipt = exec.execute_tx(tx);
    let gas = receipt.gas_compute + receipt.gas_resource + receipt.gas_storage;
    if receipt.ok {
        println!("ok unit={unit} leaf={} gas={gas}", chosen.name);
        Ok(())
    } else {
        let err = receipt.error.unwrap_or_else(|| "failed".into());
        Err(format!(
            "simulate failed unit={unit} leaf={} gas={gas}: {err}",
            chosen.name
        ))
    }
}
