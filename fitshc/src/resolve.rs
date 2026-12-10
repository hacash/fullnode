//! Request resolution: turn collected `function rv64im` declarations into
//! concrete kernel sources, mirroring the priority order of the design doc.
//!
//! For a declaration `function rv64im <name>(...)` without `= 0x...`, in the
//! directory of the `.fitsh` file:
//!
//! 1. `--calc <name>=<path>` — explicit override; the path may be a packed
//!    `.hcf1` container or a raw `.elf` (packed with the CLI IO flags or the
//!    defaults).
//!
//! Then sources and prebuilt artifacts in one of two orders:
//!
//! * default — `<name>.rs` → `calc/<name>.rs` → `<name>.hcf1` → `<name>.elf`
//!   (a native fitsh kernel body sits between the override and the files);
//! * `--use-cache` — `<name>.hcf1` → `<name>.elf` → fitsh body →
//!   `<name>.rs` → `calc/<name>.rs`.
//!
//! Source files win over prebuilt artifacts by default so a stale `.hcf1`
//! can never be deployed by accident; `--use-cache` is the explicit
//! "the prebuilt artifacts are the deliverable" choice (sources remain the
//! fallback when no artifact exists).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use vm::calc::SpaceCap;
use vm::calc::container::CalcContainer;
use vm::calc::verify::verify_container_with_cap;
use vm::fitshc::CalcRequest;

use crate::meta::{KernelMeta, MemSpec, ProfileName, parse_kernel_meta};

/// Packing parameters used for bare `.elf` inputs (`--calc name=x.elf`,
/// `<name>.elf` fallback, and `fitshc pack`). An ELF carries no `// fitshc:`
/// header, so the CLI flags land here; they mirror the metadata defaults.
#[derive(Debug, Clone)]
pub struct ElfDefaults {
    pub profile: ProfileName,
    pub input_max: u16,
    pub output_max: u16,
    pub hash: bool,
    /// Explicit memory admission or minimum-fit `auto`.
    pub mem: MemSpec,
}

impl Default for ElfDefaults {
    fn default() -> Self {
        // Mirrors the `// fitshc:` metadata defaults.
        ElfDefaults {
            profile: ProfileName::Rv64im,
            input_max: 1024,
            output_max: 1024,
            hash: false,
            mem: MemSpec::Auto,
        }
    }
}

/// How a request was satisfied.
#[derive(Debug, Clone)]
pub enum Resolution {
    /// Rust kernel source, auto-compiled by the build engine.
    Rs {
        path: PathBuf,
        meta: KernelMeta,
        has_input: bool,
    },
    /// Packed container file (`.hcf1` or an explicit override of one).
    Container(PathBuf),
    /// Raw ELF, packed later with the CLI's `ElfDefaults`.
    Elf(PathBuf),
    /// A native fitsh kernel body (`function rv64im f(...) { ... }`):
    /// lowered by the fitsh→RV64IM backend, no rust toolchain involved.
    /// An explicit `--calc` override redirects to a file kernel instead.
    FitshBody { req: CalcRequest },
}

impl Resolution {
    pub fn origin(&self) -> &'static str {
        match self {
            Resolution::Rs { .. } => "rust-source",
            Resolution::Container(_) => "prebuilt-container",
            Resolution::Elf { .. } => "prebuilt-elf",
            Resolution::FitshBody { .. } => "fitsh-source",
        }
    }
}

/// Resolve every request. Duplicated names (a compile error later in
/// `compile_with_rv64im`) are collapsed here.
pub fn resolve_requests(
    fitsh_path: &Path,
    requests: &[CalcRequest],
    overrides: &BTreeMap<String, PathBuf>,
    prefer_artifacts: bool,
) -> Result<Vec<(String, Resolution)>, String> {
    let dir = fitsh_path.parent().unwrap_or(Path::new("."));
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for req in requests {
        if !seen.insert(req.name.clone()) {
            continue;
        }
        let res = resolve_one(dir, req, overrides, prefer_artifacts)?;
        out.push((req.name.clone(), res));
    }
    Ok(out)
}

fn resolve_one(
    dir: &Path,
    req: &CalcRequest,
    overrides: &BTreeMap<String, PathBuf>,
    prefer_artifacts: bool,
) -> Result<Resolution, String> {
    let name = &req.name;
    let mut searched: Vec<String> = Vec::new();

    // 1. explicit override
    if let Some(path) = overrides.get(name) {
        return classify_override(path, req);
    }

    // 2. native fitsh kernel body (no file needed). Default order: first
    //    source form; under `--use-cache` the prebuilt artifacts jump ahead
    //    of every source form.
    if req.body.is_some() && !prefer_artifacts {
        return Ok(Resolution::FitshBody { req: req.clone() });
    }

    // 3. `--use-cache`: pre-packed container and pre-compiled ELF before any
    //    source (the explicit "the build outputs are the deliverable" choice).
    if prefer_artifacts {
        let hcf1 = dir.join(format!("{name}.hcf1"));
        searched.push(hcf1.display().to_string());
        if hcf1.is_file() {
            return Ok(Resolution::Container(hcf1));
        }
        let elf = dir.join(format!("{name}.elf"));
        searched.push(elf.display().to_string());
        if elf.is_file() {
            return Ok(Resolution::Elf(elf));
        }
        if req.body.is_some() {
            return Ok(Resolution::FitshBody { req: req.clone() });
        }
    }

    // 4./5. rust sources. Default order: sources win over prebuilt artifacts
    // so a stale `.hcf1` can never be deployed by accident.
    for cand in [
        dir.join(format!("{name}.rs")),
        dir.join(format!("calc/{name}.rs")),
    ] {
        searched.push(cand.display().to_string());
        if cand.is_file() {
            let source = std::fs::read_to_string(&cand)
                .map_err(|e| format!("read {}: {e}", cand.display()))?;
            let meta = parse_kernel_meta(&cand, &source)?;
            return Ok(Resolution::Rs {
                path: cand,
                meta,
                has_input: req.has_input,
            });
        }
    }

    // 6./7. prebuilt artifacts (default order: after the sources).
    if !prefer_artifacts {
        let hcf1 = dir.join(format!("{name}.hcf1"));
        searched.push(hcf1.display().to_string());
        if hcf1.is_file() {
            return Ok(Resolution::Container(hcf1));
        }
        let elf = dir.join(format!("{name}.elf"));
        searched.push(elf.display().to_string());
        if elf.is_file() {
            return Ok(Resolution::Elf(elf));
        }
    }

    let sig = if req.has_input {
        format!("pub fn {name}(input: &[u8], out: &mut [u8]) -> usize")
    } else {
        format!("pub fn {name}(out: &mut [u8]) -> usize")
    };
    Err(format!(
        "no kernel found for 'function rv64im {name}'\n  searched:\n    {}\n  \
         provide {name}.rs defining `{sig}` (see vm/doc/fitshc-calc.loc.md §2), \
         or a {name}.hcf1 / {name}.elf artifact, or pass --calc {name}=<path>",
        searched.join("\n    ")
    ))
}

fn classify_override(path: &Path, req: &CalcRequest) -> Result<Resolution, String> {
    if !path.is_file() {
        return Err(format!("--calc override {} does not exist", path.display()));
    }
    match path.extension().and_then(|e| e.to_str()) {
        Some("rs") => {
            let source = std::fs::read_to_string(path)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            let meta = parse_kernel_meta(path, &source)?;
            Ok(Resolution::Rs {
                path: path.to_path_buf(),
                meta,
                has_input: req.has_input,
            })
        }
        Some("hcf1") | Some("hcf") => Ok(Resolution::Container(path.to_path_buf())),
        Some("elf") => Ok(Resolution::Elf(path.to_path_buf())),
        other => Err(format!(
            "--calc override {} has unsupported type {:?} (expected .rs, .hcf1 or .elf)",
            path.display(),
            other
        )),
    }
}

/// Load and verify a `.hcf1` container file for injection.
pub fn load_container_file(
    path: &Path,
    cap: &SpaceCap,
) -> Result<(CalcContainer, Vec<u8>), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let (c, used) =
        CalcContainer::decode(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    if used != bytes.len() {
        return Err(format!(
            "{}: trailing bytes after container",
            path.display()
        ));
    }
    verify_container_with_cap(&c, cap).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((c, bytes))
}

/// Actionable hints for the ELF-layout failures shared by `pack`, `run .elf`
/// and bare `.elf` kernel fallbacks. (The rust build path has its own
/// richer translation because it also knows the recipe/profile.)
pub fn pack_error_hint(msg: &str) -> Option<&'static str> {
    if msg.contains("unknown allocated section") {
        Some(
            "the ELF carries an extra allocated section (e.g. `.eh_frame`); link with the \
             container script that discards it, or rebuild the kernel with the current fitshc",
        )
    } else if msg.contains("missing .text")
        || msg.contains("does not start at")
        || msg.contains("relocation section")
    {
        Some(
            "the ELF layout does not match the container map; pass the container linker script \
             (`-T container.ld`, as fitshc-generated builds do) and link statically / non-PIC",
        )
    } else {
        None
    }
}

fn attach_pack_hint(path: &Path, e: impl std::fmt::Display) -> String {
    let msg = format!("{}: {e}", path.display());
    match pack_error_hint(&msg) {
        Some(hint) => format!("{msg}\nhint: {hint}"),
        None => msg,
    }
}

/// Pack a `.elf` file with the effective `ElfDefaults` (profile, IO sizes,
/// `mem`), verified under `cap`.
pub fn pack_elf_file(
    path: &Path,
    elf_defaults: &ElfDefaults,
    cap: &SpaceCap,
) -> Result<(CalcContainer, Vec<u8>), String> {
    let elf = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let meta = KernelMeta {
        profile: elf_defaults.profile,
        input_max: elf_defaults.input_max,
        output_max: elf_defaults.output_max,
        mem_kib: elf_defaults.mem,
        hash: elf_defaults.hash,
    };
    // Golden T7 C8: no metadata pre-check — packing itself runs under `cap`
    // and `verify_container_with_cap` below rejects out-of-range declarations
    // deterministically (`mem_kib out of range`, `io size invalid`,
    // `isa profile not admitted`).
    let c = match elf_defaults.mem {
        crate::meta::MemSpec::Auto => vm::calc::pack_elf_min_mem(
            cap,
            &elf,
            meta.profile_byte(),
            meta.input_max,
            meta.output_max,
        ),
        crate::meta::MemSpec::KiB(kib) => vm::calc::pack_elf(
            cap,
            &elf,
            meta.profile_byte(),
            kib,
            meta.input_max,
            meta.output_max,
        ),
    }
    .map_err(|e| attach_pack_hint(path, e))?;
    verify_container_with_cap(&c, cap).map_err(|e| attach_pack_hint(path, e))?;
    let bytes = c.encode().map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((c, bytes))
}

#[cfg(test)]
mod resolve_tests {
    use super::*;
    use std::fs;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fitshc-resolve-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn req(name: &str, has_input: bool) -> CalcRequest {
        CalcRequest {
            body_spans: Vec::new(),
            name: name.to_string(),
            has_input,
            arg_name: has_input.then(|| "data".to_string()),
            body: None,
        }
    }

    #[test]
    fn rs_wins_over_hcf1_and_elf() {
        let d = tmpdir("priority");
        fs::write(
            d.join("hash.rs"),
            "// fitshc: profile = rv64im\npub fn hash(_: &[u8], _: &mut [u8]) -> usize { 0 }",
        )
        .unwrap();
        fs::write(d.join("hash.hcf1"), b"stale").unwrap();
        fs::write(d.join("hash.elf"), b"\x7fELFstub").unwrap();
        let out = resolve_requests(
            &d.join("c.fitsh"),
            &[req("hash", true)],
            &BTreeMap::new(),
            false,
        )
        .unwrap();
        assert!(matches!(out[0].1, Resolution::Rs { .. }));
    }

    #[test]
    fn calc_subdir_is_searched() {
        let d = tmpdir("subdir");
        fs::create_dir_all(d.join("calc")).unwrap();
        fs::write(
            d.join("calc/hash.rs"),
            "pub fn hash(_: &[u8], _: &mut [u8]) -> usize { 0 }",
        )
        .unwrap();
        let out = resolve_requests(
            &d.join("c.fitsh"),
            &[req("hash", true)],
            &BTreeMap::new(),
            false,
        )
        .unwrap();
        let Resolution::Rs { path, meta, .. } = &out[0].1 else {
            panic!("expected Rs");
        };
        assert!(path.ends_with("calc/hash.rs"));
        assert_eq!(meta.profile, ProfileName::Rv64im);
    }

    #[test]
    fn prefer_artifacts_prefers_artifacts_and_falls_through_to_sources() {
        let d = tmpdir("usecache-elf");
        fs::write(
            d.join("hash.rs"),
            "pub fn hash(_: &[u8], _: &mut [u8]) -> usize { 0 }",
        )
        .unwrap();
        fs::write(d.join("hash.elf"), b"\x7fELFstub").unwrap();
        let out = resolve_requests(
            &d.join("c.fitsh"),
            &[req("hash", true)],
            &BTreeMap::new(),
            true,
        )
        .unwrap();
        assert!(matches!(out[0].1, Resolution::Elf { .. }));

        let d2 = tmpdir("usecache-hcf");
        fs::write(
            d2.join("hash.rs"),
            "pub fn hash(_: &[u8], _: &mut [u8]) -> usize { 0 }",
        )
        .unwrap();
        fs::write(d2.join("hash.hcf1"), b"HCF1").unwrap();
        let out2 = resolve_requests(
            &d2.join("c.fitsh"),
            &[req("hash", true)],
            &BTreeMap::new(),
            true,
        )
        .unwrap();
        assert!(matches!(out2[0].1, Resolution::Container(_)));
    }

    #[test]
    fn prefer_artifacts_without_artifacts_still_compiles_the_rs_source() {
        let d = tmpdir("usecache-rs-only");
        fs::write(
            d.join("hash.rs"),
            "pub fn hash(_: &[u8], _: &mut [u8]) -> usize { 0 }",
        )
        .unwrap();
        let out = resolve_requests(
            &d.join("c.fitsh"),
            &[req("hash", true)],
            &BTreeMap::new(),
            true,
        )
        .unwrap();
        assert!(matches!(out[0].1, Resolution::Rs { .. }));
    }

    #[test]
    fn override_beats_everything() {
        let d = tmpdir("override");
        fs::write(
            d.join("hash.rs"),
            "pub fn hash(_: &[u8], _: &mut [u8]) -> usize { 0 }",
        )
        .unwrap();
        let ext = tmpdir("override-ext");
        let extpath = ext.join("packed.hcf1");
        fs::write(&extpath, b"HCF1").unwrap();
        let mut ov = BTreeMap::new();
        ov.insert("hash".to_string(), extpath.clone());
        let out = resolve_requests(&d.join("c.fitsh"), &[req("hash", true)], &ov, false).unwrap();
        assert!(matches!(&out[0].1, Resolution::Container(p) if *p == extpath));
    }

    #[test]
    fn missing_kernel_lists_searched_paths_and_signature() {
        let d = tmpdir("missing");
        let err = resolve_requests(
            &d.join("c.fitsh"),
            &[req("hash", false)],
            &BTreeMap::new(),
            false,
        )
        .unwrap_err();
        assert!(err.contains("hash.rs"), "{err}");
        assert!(err.contains("calc/hash.rs"), "{err}");
        assert!(err.contains("hash.hcf1"), "{err}");
        assert!(
            err.contains("pub fn hash(out: &mut [u8]) -> usize"),
            "{err}"
        );
        assert!(err.contains("--calc hash="), "{err}");
    }

    #[test]
    fn meta_errors_from_rs_carry_through() {
        let d = tmpdir("badmeta");
        fs::write(
            d.join("hash.rs"),
            "// fitshc: profile = mips\npub fn hash(_: &[u8], _: &mut [u8]) -> usize { 0 }",
        )
        .unwrap();
        let err = resolve_requests(
            &d.join("c.fitsh"),
            &[req("hash", true)],
            &BTreeMap::new(),
            false,
        )
        .unwrap_err();
        assert!(err.contains("unknown profile"), "{err}");
    }

    #[test]
    fn pack_error_hints_cover_layout_failures() {
        assert!(pack_error_hint("calc elf: unknown allocated section '.eh_frame'").is_some());
        assert!(pack_error_hint("calc elf: missing .text").is_some());
        assert!(pack_error_hint("calc elf: .text does not start at 0x1000").is_some());
        assert!(pack_error_hint("calc elf: relocation section present").is_some());
        assert!(pack_error_hint("decode: bad magic").is_none());
    }
}
