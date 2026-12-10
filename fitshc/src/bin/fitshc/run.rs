//! `fitshc run`: build (if needed) and execute a kernel locally.

use super::*;
use fitshc::meta::{infer_kernel_has_input, parse_kernel_meta};
use fitshc::rustbuild::KernelBuildRequest;
use std::fs;

pub(super) fn cmd_run(args: &[String]) -> Result<(), String> {
    let mut input_hex = String::new();
    let mut cycles: u64 = 1_000_000;
    let mut no_input_flag = false;
    let mut filtered: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" if i + 1 < args.len() => {
                input_hex = args[i + 1].clone();
                i += 2;
            }
            "--cycles" if i + 1 < args.len() => {
                cycles = args[i + 1].parse().map_err(|_| {
                    format!(
                        "--cycles expects an integer cycle budget, got '{}'",
                        args[i + 1]
                    )
                })?;
                i += 2;
            }
            "--no-input" => {
                no_input_flag = true;
                i += 1;
            }
            other => {
                filtered.push(other.to_string());
                i += 1;
            }
        }
    }
    let common = CommonArgs::parse(&filtered, "run")?;
    let kernel_path = common.rest.first().cloned().ok_or_else(|| {
        "fitshc run requires a <kernel.rs|.hcf1|.elf|.fitsh> (try --help)".to_string()
    })?;
    let path = Path::new(&kernel_path);
    let input = if input_hex.is_empty() {
        Vec::new()
    } else {
        let h = input_hex
            .strip_prefix("0x")
            .or_else(|| input_hex.strip_prefix("0X"))
            .unwrap_or(&input_hex);
        hex::decode(h).map_err(|e| {
            format!("--input expects hex (optional 0x prefix), got '{input_hex}': {e}")
        })?
    };
    let cap = fitshc::format_space_cap();
    let (container, origin) = match path.extension().and_then(|e| e.to_str()) {
        Some("fitsh") => {
            let source =
                fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let (name, bytes) =
                fitshc::single_body_kernel(path, &source, &cap, vm::lang::syntax::GuardLevel::L2)?;
            let c = vm::fitshc::kernel::decode_container(&bytes).map_err(|e| e.to_string())?;
            println!(
                "built {} (kernel '{name}', profile {:#04x}, mem {} KiB, image {} B)",
                path.display(),
                c.profile,
                c.mem_kib,
                bytes.len()
            );
            (c, "fitsh-source")
        }
        Some("rs") => {
            let name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or("kernel file has no stem")?;
            let source =
                fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let meta = parse_kernel_meta(path, &source)?;
            // Without a fitsh declaration, infer the signature shape unless
            // the user pinned the zero-arg form with --no-input.
            let has_input = if no_input_flag {
                false
            } else {
                infer_kernel_has_input(&source, name)?
            };
            let built = KernelBuildRequest {
                name,
                source_path: path,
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
            println!(
                "built {} (profile {:#04x}, mem {} KiB, image {} B{})",
                path.display(),
                built.container.profile,
                built.mem_kib,
                built.container_bytes.len(),
                if built.cache_hit { " [cache]" } else { "" }
            );
            (built.container, "rust-source")
        }
        Some("hcf1") | Some("hcf") => {
            let (c, _) = fitshc::resolve::load_container_file(path, &cap)?;
            (c, "prebuilt-container")
        }
        Some("elf") => {
            let (c, _) = fitshc::resolve::pack_elf_file(path, &common.elf_defaults, &cap)?;
            (c, "prebuilt-elf")
        }
        other => {
            return Err(format!(
                "unsupported kernel type '.{}': expected .rs, .hcf1, .elf or .fitsh",
                other.unwrap_or("<no extension>")
            ));
        }
    };
    let (out, used, resource) = run_container(container.clone(), &input, cycles)?;
    println!(
        "kernel: {} (profile {:#04x}, mem {} KiB)",
        origin, container.profile, container.mem_kib
    );
    println!("output: 0x{}", hex::encode(&out));
    println!("cycles: {used}, resource: {resource}");
    Ok(())
}
