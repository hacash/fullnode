//! Explicit snapshot inspection and optional TSV export without starting a node.
use base::corestate::TEXT_KEY_PREFIX;
use mainnet::supply::Audit;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufWriter, Write},
    process::ExitCode,
};
use sys::{errf, Ret};

pub(super) fn run(mut args: impl Iterator<Item = std::ffi::OsString>) -> Ret<ExitCode> {
    let mut dir = None;
    let mut snapshot = false;
    let mut dump = None;
    let mut top = 20usize;
    while let Some(key) = args.next() {
        let mut next = || {
            args.next()
                .ok_or_else(|| errf!("missing value for {:?}", key))
        };
        match key.to_str() {
            Some("--data-dir" | "--snapshot") if dir.is_none() => {
                snapshot = key == "--snapshot";
                dir = Some(sys::ini::executable_path(next()?)?);
            }
            Some("--dump") => dump = Some(sys::ini::executable_path(next()?)?),
            Some("--top") => {
                top = next()?
                    .to_string_lossy()
                    .parse()
                    .map_err(|_| errf!("invalid --top count"))?
            }
            Some("--help" | "-h") => {
                println!("fullnode supply-audit (--data-dir OFFLINE_NODE_DIR | --snapshot LIVE_OR_OFFLINE_STATE_DIR) [--top N] [--dump NEW.tsv]");
                return Ok(ExitCode::SUCCESS);
            }
            Some(arg) if !arg.starts_with('-') && dir.is_none() => {
                snapshot = true;
                dir = Some(sys::ini::executable_path(arg)?);
            }
            _ => return Err(errf!("unknown argument {:?}", key)),
        }
    }
    let root =
        dir.ok_or_else(|| errf!("expected --data-dir OFFLINE_NODE_DIR or --snapshot STATE_DIR"))?;
    let inspect = |state: &db::StoredState<'_>| {
        let cp = state.checkpoint();
        state.verify_identity(
            mainnet::params::MAINNET_CHAIN_ID,
            mainnet::params::GENESIS_HASH.into(),
        )?;
        let mut audit = Audit::new(cp.height(), cp.hash(), state)?;
        let mut text_keys = BTreeSet::new();
        let mut export = vec![];
        let mut histogram = BTreeMap::new();
        let mut richest = BTreeSet::new();
        state.scan(|key, raw| {
            let account = audit.observe(key, raw)?;
            if key[0] == TEXT_KEY_PREFIX {
                text_keys.insert(String::from_utf8_lossy(key).into_owned());
            }
            *histogram.entry(key[0]).or_insert(0u64) += 1;
            if let Some((addr, bal)) = account {
                if dump.is_some() {
                    export.push((
                        Reverse(bal.hacash),
                        addr.to_readable(),
                        bal.satoshi.uint(),
                        bal.diamond.uint(),
                        bal.assets.length(),
                    ));
                } else if top > 0 {
                    richest.insert((bal.hacash, Reverse(addr.to_readable())));
                    if richest.len() > top {
                        richest.pop_first();
                    }
                }
            }
            Ok(())
        })?;
        let report = audit.finish()?;
        if let Some(path) = dump {
            let mut out =
                BufWriter::new(File::create_new(path).map_err(|e| errf!("create dump: {e}"))?);
            writeln!(
                out,
                "address\thac_238\thac\tsatoshi\tdiamond\tassets\thac_fin"
            )
            .map_err(|e| errf!("write dump: {e}"))?;
            export.sort_unstable();
            for (index, (Reverse(amount), addr, sat, dia, assets)) in export.into_iter().enumerate()
            {
                writeln!(
                    out,
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    addr,
                    amount.to_238_u128()?,
                    amount.to_unit_string("mei"),
                    sat,
                    dia,
                    assets,
                    amount.to_fin_string()
                )
                .map_err(|e| errf!("write dump: {e}"))?;
                if index < top {
                    richest.insert((amount, Reverse(addr)));
                }
            }
            out.flush().map_err(|e| errf!("write dump: {e}"))?;
        }
        println!("text keys {text_keys:?}");
        for (key, count) in histogram {
            println!("prefix 0x{key:02x}: {count}");
        }
        for (amount, Reverse(addr)) in richest.into_iter().rev() {
            println!("{} {} HAC", addr, amount.to_unit_string("mei"));
        }
        sys::display::line(&report.summary);
        Ok(report.balanced)
    };
    let policy = mainnet::params::address_policy();
    let ok = if snapshot {
        db::with_state_snapshot(&root, policy.context(), inspect)?
    } else {
        db::with_existing_state(&root, mainnet::STATE_DB_VERSION, policy.context(), inspect)?
    };
    Ok(ExitCode::from(if ok { 0 } else { 2 }))
}
