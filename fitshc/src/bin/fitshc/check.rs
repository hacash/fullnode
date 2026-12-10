//! `fitshc check`: preflight a built `.code` against configured SpaceCap
//! ceilings and print deploy fee / nonce sources (no chain account lookup).

use super::*;
use field::{Decode, Encode};
use std::fs;
use vm::calc::SpaceCap;

pub(super) fn cmd_check(args: &[String]) -> Result<(), String> {
    let mut unit: Option<String> = None;
    let mut debug = false;
    let mut saw_release = false;
    let mut flavor_cli: Option<bool> = None; // Some(true)=debug
    let mut target_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--unit" => {
                i += 1;
                let name = args.get(i).cloned().ok_or("missing value for --unit")?;
                if unit.is_some() {
                    return Err("check takes one unit".into());
                }
                unit = Some(name);
            }
            "--target" => {
                i += 1;
                target_dir = Some(PathBuf::from(
                    args.get(i).cloned().ok_or("missing value for --target")?,
                ));
            }
            "--flavor" => {
                i += 1;
                let v = args.get(i).ok_or("missing value for --flavor")?;
                flavor_cli = Some(match v.as_str() {
                    "debug" => true,
                    "release" => false,
                    other => {
                        return Err(format!("--flavor expects release|debug, got '{other}'"));
                    }
                });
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
            "--help" | "-h" => {
                println!(
                    "fitshc check [--unit Name] [--flavor release|debug] [--target dir]\n\
                     Preflight a built .code against [node] space_cap and print fee/nonce sources.\n\
                     Does not look up on-chain accounts."
                );
                return Ok(());
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown flag '{other}' for `fitshc check`"));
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
    if let Some(f) = flavor_cli {
        debug = f;
    }
    let cwd = env::current_dir().map_err(|e| format!("current dir: {e}"))?;
    if let Some(name) = &unit {
        check_path_safe_name("unit name", name)?;
    }
    let flavor = flavor_of(debug);
    let fcfg = fitshcfg::load_flavored(&cwd, flavor)?;
    let flavor_dir = artifact_dir(&fcfg, target_dir.as_deref(), debug)?;
    let unit = match unit.or(fcfg.main_unit.clone()) {
        Some(name) => name,
        None => sole_stem(&flavor_dir, ".code", |_| true)?,
    };
    run_code_check(&fcfg, &flavor_dir, &unit, debug)
}

/// Shared by `fitshc check` and `fitshc deploy --check`.
pub(super) fn run_code_check(
    fcfg: &FitshToml,
    flavor_dir: &Path,
    unit: &str,
    debug: bool,
) -> Result<(), String> {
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
    let encoded_len = sto.encode().len();
    println!(
        "check {unit}: .code {} bytes (encoded {})",
        bytes.len(),
        encoded_len
    );

    let fee_src = if fcfg.deploy_fee.is_some() {
        format!(
            "[deploy] fee = {}",
            fcfg.deploy_fee.as_deref().unwrap_or("")
        )
    } else {
        "default fee 1hac (no [deploy] fee)".to_string()
    };
    let cost_src = if fcfg.deploy_protocol_cost.is_some() {
        "[deploy] protocol_cost".to_string()
    } else if fcfg.node_api.is_some() {
        "[node] api quote".to_string()
    } else {
        "missing — deploy needs [deploy] protocol_cost or [node] api".to_string()
    };
    let nonce_src = match fcfg.deploy_nonce {
        Some(n) => format!("[deploy] nonce = {n}"),
        None => "default nonce 1 (config value; not looked up on chain)".to_string(),
    };
    println!("fee source: {fee_src}");
    println!("protocol cost source: {cost_src}");
    println!("nonce source: {nonce_src}");

    let Some(cap_cfg) = &fcfg.node_space_cap else {
        println!(
            "warning: no [node] space_cap and no capacity endpoint — skipping capacity checks"
        );
        return Ok(());
    };
    let mut cap = SpaceCap::default();
    if let Some(v) = cap_cfg.contract_size {
        cap.contract_size = v;
    }
    if let Some(v) = cap_cfg.function_size {
        cap.function_size = v;
    }
    if let Some(v) = cap_cfg.calc_image_max {
        cap.calc_image_max = v;
    }
    let mut errs = Vec::new();
    if encoded_len > cap.contract_size {
        errs.push(format!(
            "contract_size: encoded {encoded_len} exceeds [node] space_cap.contract_size {}",
            cap.contract_size
        ));
    }
    for f in sto.userfuncs.as_list() {
        let n = f.code_stuff.data.len();
        if n > cap.function_size {
            errs.push(format!(
                "function_size: userfunc 0x{} code {n} exceeds space_cap.function_size {}",
                hex::encode(f.sign.as_bytes()),
                cap.function_size
            ));
        }
    }
    for f in sto.calcfuncs.as_list() {
        let n = f.code_stuff.data.len();
        if n > cap.calc_image_max {
            errs.push(format!(
                "calc_image_max: calcfunc 0x{} image {n} exceeds space_cap.calc_image_max {}",
                hex::encode(f.sign.as_bytes()),
                cap.calc_image_max
            ));
        }
    }
    if !errs.is_empty() {
        return Err(errs.join("; "));
    }
    println!(
        "capacity ok (contract_size≤{}, function_size≤{}, calc_image_max≤{})",
        cap.contract_size, cap.function_size, cap.calc_image_max
    );
    Ok(())
}

#[cfg(test)]
mod check_tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn scratch(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("fitshc-check-tests-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// U8 parse faces: the `--flavor` closed set, the debug/release mutual
    /// exclusion and the one-unit rule are directed compile-style errors.
    #[test]
    fn check_parse_faces_are_directed() {
        let tgt = scratch("parse").join("tgt");
        let t = tgt.display().to_string();
        let err = cmd_check(&args(&["--flavor", "both", "--target", &t])).unwrap_err();
        assert!(err.contains("--flavor expects release|debug"), "{err}");
        let err = cmd_check(&args(&["--debug", "--release", "--target", &t])).unwrap_err();
        assert!(err.contains("mutually exclusive"), "{err}");
        let err = cmd_check(&args(&["--unit", "A", "--unit", "B", "--target", &t])).unwrap_err();
        assert!(err.contains("check takes one unit"), "{err}");
        let err = cmd_check(&args(&["--wat", "--target", &t])).unwrap_err();
        assert!(err.contains("unknown flag '--wat'"), "{err}");
    }

    /// U8 default flavor: the preflight reads the RELEASE artifact unless
    /// told otherwise — the missing-file error names
    /// `target/release/<unit>.code` (and `--flavor debug` the debug one).
    #[test]
    fn check_defaults_to_the_release_artifact() {
        let dir = scratch("flavor");
        let tgt = dir.join("tgt");
        let t = tgt.display().to_string();
        let err = cmd_check(&args(&["--unit", "Nope", "--target", &t])).unwrap_err();
        assert!(
            err.contains(&tgt.join("release").join("Nope.code").display().to_string())
                && err.contains("run `fitshc build` first"),
            "default must read the release artifact: {err}"
        );
        let err = cmd_check(&args(&[
            "--unit", "Nope", "--target", &t, "--flavor", "debug",
        ]))
        .unwrap_err();
        assert!(
            err.contains(&tgt.join("debug").join("Nope.code").display().to_string()),
            "--flavor debug must read the debug artifact: {err}"
        );
    }
}
