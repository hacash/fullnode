//! `fitshc pack`: ELF kernel → verified `.hcf1` container (written to `-o`
//! or the default `<target>/<flavor>/<stem>.hcf1` artifact path).

use super::*;
use std::fs;

pub(super) fn cmd_pack(args: &[String]) -> Result<(), String> {
    let common = CommonArgs::parse(args, "pack")?;
    if common.strict {
        return Err("--strict is not valid for `pack` (it compiles nothing)".into());
    }
    let elf_path = common
        .rest
        .first()
        .cloned()
        .ok_or_else(|| "fitshc pack requires a <kernel.elf> (try --help)".to_string())?;
    let out = match common.out {
        Some(o) => PathBuf::from(o),
        None => {
            let stem = Path::new(&elf_path)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("kernel");
            default_artifact(
                Path::new(&elf_path),
                &format!("{stem}.hcf1"),
                common.target_dir.as_deref(),
            )?
        }
    };
    if out == Path::new(&elf_path) {
        return Err(format!(
            "output path {} would overwrite the input ELF; pass -o with a different path",
            out.display()
        ));
    }
    let cap = fitshc::format_space_cap();
    let (c, bytes) =
        fitshc::resolve::pack_elf_file(Path::new(&elf_path), &common.elf_defaults, &cap)?;
    fs::write(&out, &bytes).map_err(|e| format!("write {}: {e}", out.display()))?;
    println!(
        "packed {} -> {} (profile {:#04x}, mem {} KiB, in {}, out {}, image {} B, id {})",
        elf_path,
        out.display(),
        c.profile,
        c.mem_kib,
        c.input_max,
        c.output_max,
        bytes.len(),
        hex::encode(&c.image_id()[..8])
    );
    Ok(())
}
