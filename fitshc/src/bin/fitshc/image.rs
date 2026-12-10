//! `fitshc image`: `.rs`/`.fitsh` kernel → container bytes.
//!
//! The container lands at `-o`, else at the default artifact path
//! `<target>/<flavor>/<name>.hcf1` — the same root `build` uses. `--hex`
//! moves the summary to stderr and prints the `0x…` bytes on stdout.

use super::*;
use fitshc::meta::{infer_kernel_has_input, parse_kernel_meta};
use fitshc::rustbuild::KernelBuildRequest;
use std::fs;

pub(super) fn cmd_image(args: &[String]) -> Result<(), String> {
    let common = CommonArgs::parse(args, "image")?;
    if common.rest.len() != 1 {
        return Err("fitshc image requires exactly one <kernel.rs>".into());
    }
    let rs_path = PathBuf::from(&common.rest[0]);
    if rs_path.extension().and_then(|e| e.to_str()) == Some("fitsh") {
        return cmd_image_fitsh(&rs_path, &common);
    }
    if rs_path.extension().and_then(|e| e.to_str()) != Some("rs") {
        return Err(format!(
            "fitshc image expects a .rs or .fitsh kernel, got {}",
            rs_path.display()
        ));
    }
    let name = rs_path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or("kernel file has no stem")?;
    let out = match &common.out {
        Some(o) => PathBuf::from(o),
        None => default_artifact(
            &rs_path,
            &format!("{name}.hcf1"),
            common.target_dir.as_deref(),
        )?,
    };
    if lex_abs(&out) == lex_abs(&rs_path) {
        return Err(format!(
            "output path {} would overwrite the input source; pass -o with a different path",
            out.display()
        ));
    }
    let source =
        fs::read_to_string(&rs_path).map_err(|e| format!("read {}: {e}", rs_path.display()))?;
    let meta = parse_kernel_meta(&rs_path, &source)?;
    let has_input = if common.no_input {
        false
    } else {
        infer_kernel_has_input(&source, name)?
    };
    let cap = fitshc::format_space_cap();
    let built = KernelBuildRequest {
        name,
        source_path: &rs_path,
        meta: &meta,
        has_input,
        cap: &cap,
        strict: common.strict,
        cache_root: None,
        no_cache: common.no_cache,
        rustc_pin: None,
        versions: None,
    }
    .build()?;
    // Same gate as a FitSH `= 0x` body. Fail before any output file exists.
    vm::contract::Func::new(name)
        .and_then(|f| f.rv64im_container_bytes_with_cap(built.container_bytes.clone(), &cap))
        .map_err(|e| e.to_string())?;
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    fs::write(&out, &built.container_bytes).map_err(|e| format!("write {}: {e}", out.display()))?;
    let summary = format!(
        "image {} -> {} (profile {:#04x}, mem {} KiB, in {}, out {}, {} B)",
        rs_path.display(),
        out.display(),
        built.container.profile,
        built.mem_kib,
        built.container.input_max,
        built.container.output_max,
        built.container_bytes.len()
    );
    if common.hex {
        println!("0x{}", hex::encode(&built.container_bytes));
        eprintln!("{summary}");
    } else {
        println!("{summary}");
    }
    Ok(())
}

/// `fitshc image contract.fitsh`: compile the contract's single native
/// fitsh kernel body into a container file.
fn cmd_image_fitsh(fitsh_path: &Path, common: &CommonArgs) -> Result<(), String> {
    let source = fs::read_to_string(fitsh_path)
        .map_err(|e| format!("read {}: {e}", fitsh_path.display()))?;
    let cap = fitshc::format_space_cap();
    let (name, bytes) =
        fitshc::single_body_kernel(fitsh_path, &source, &cap, vm::lang::syntax::GuardLevel::L2)?;
    let out = match &common.out {
        Some(o) => PathBuf::from(o),
        None => default_artifact(
            fitsh_path,
            &format!("{name}.hcf1"),
            common.target_dir.as_deref(),
        )?,
    };
    if lex_abs(&out) == lex_abs(fitsh_path) {
        return Err(format!(
            "output path {} would overwrite the input source; pass -o with a different path",
            out.display()
        ));
    }
    // Same gate as a FitSH `= 0x` body.
    vm::contract::Func::new(&name)
        .and_then(|f| f.rv64im_container_bytes_with_cap(bytes.clone(), &cap))
        .map_err(|e| e.to_string())?;
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    fs::write(&out, &bytes).map_err(|e| format!("write {}: {e}", out.display()))?;
    let c = vm::fitshc::kernel::decode_container(&bytes).map_err(|e| e.to_string())?;
    let summary = format!(
        "image {} (kernel '{name}') -> {} (profile {:#04x}, mem {} KiB, in {}, out {}, {} B)",
        fitsh_path.display(),
        out.display(),
        c.profile,
        c.mem_kib,
        c.input_max,
        c.output_max,
        bytes.len()
    );
    if common.hex {
        println!("0x{}", hex::encode(&bytes));
        eprintln!("{summary}");
    } else {
        println!("{summary}");
    }
    Ok(())
}
