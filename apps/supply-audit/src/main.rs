#![forbid(unsafe_code)]

use anyhow::{bail, Context, Result};
use std::{
    fs::File,
    io::{BufWriter, Write},
    path::PathBuf,
};
use sys::errf;
mod audit;

fn main() -> Result<std::process::ExitCode> {
    let mut args = std::env::args().skip(1);
    let mut dir = None;
    let mut snapshot = false;
    let mut dump = None;
    let mut top = 20;
    while let Some(key) = args.next() {
        match key.as_str() {
            "--data-dir" | "--snapshot" if dir.is_none() => {
                snapshot = key == "--snapshot";
                dir = Some(PathBuf::from(args.next().context("missing directory")?));
            }
            "--dump" => dump = Some(PathBuf::from(args.next().context("missing file")?)),
            "--top" => top = args.next().context("missing top count")?.parse()?,
            "--version" | "-V" => {
                println!(
                    "supply_audit v{} build={} state_db=v{}",
                    env!("CARGO_PKG_VERSION"),
                    env!("HACASH_BUILD_TIME"),
                    mainnet::STATE_DB_VERSION
                );
                return Ok(std::process::ExitCode::SUCCESS);
            }
            "--help" | "-h" => {
                println!("supply_audit (--data-dir OFFLINE_NODE_DIR | --snapshot LIVE_OR_OFFLINE_STATE_DIR) [--top N] [--dump NEW.tsv]");
                return Ok(std::process::ExitCode::SUCCESS);
            }
            arg if !arg.starts_with('-') && dir.is_none() => {
                snapshot = true;
                dir = Some(PathBuf::from(arg));
            }
            _ => bail!("unknown argument {key}"),
        }
    }
    let root = dir.context("expected --data-dir OFFLINE_NODE_DIR or --snapshot STATE_DIR")?;
    let inspect = |state: &db::StoredState<'_>| {
        let out = if let Some(path) = dump {
            let mut out =
                BufWriter::new(File::create_new(path).map_err(|e| errf!("create dump: {e}"))?);
            writeln!(
                out,
                "address\thac_238\thac\tsatoshi\tdiamond\tassets\thac_fin"
            )
            .map_err(|e| errf!("write dump: {e}"))?;
            Some(out)
        } else {
            None
        };
        audit::audit(state, top, out)
    };
    let ok = if snapshot {
        db::with_state_snapshot(&root, mainnet::params::address_policy().context(), inspect)?
    } else {
        db::with_existing_state(
            &root,
            mainnet::STATE_DB_VERSION,
            mainnet::params::address_policy().context(),
            inspect,
        )?
    };
    Ok(std::process::ExitCode::from(if ok { 0 } else { 2 }))
}
