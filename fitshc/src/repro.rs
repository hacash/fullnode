//! Reproducible builds: the `<unit>.build.json` source manifest (named
//! after the emitted unit, written next to the artifacts under
//! `<target>/<flavor>/`) and the `.code` first-difference report.
//!
//! `build` records every user source it consumed (entry `.fitsh`, each `.fi`
//! body file, each rust kernel `.rs` plus everything its `mod` / `include!`
//! declarations pull in) as a path relative to the entry directory with the
//! SHA-256 of the raw bytes. Paths are discovered whitelisted — nothing is
//! globbed — so `tests/*.fitsh` call fixtures never enter the list. Every
//! user source must live inside the entry directory (the manifest is the
//! reproducibility contract; a source reached through `../` would break it).
//!
//! `verify` recompiles from source and compares the freshly encoded
//! `ContractSto` against the `.code` file byte for byte; on mismatch the
//! helpers here name the first differing section in contract-section order
//! (metas → inherit → library → functions → abstracts → tail).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use field::Encode;
use vm::calc::sha256_bytes;
use vm::contract::ContractSto;

/// One `sources` entry of `<unit>.build.json`: `path` relative to the entry
/// directory (forward slashes), `sha256` over the raw file bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceEntry {
    pub path: String,
    pub sha256: String,
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(hex::encode(sha256_bytes(&bytes)))
}

fn canonical(path: &Path) -> Result<PathBuf, String> {
    path.canonicalize()
        .map_err(|e| format!("resolve {}: {e}", path.display()))
}

/// Relative path (forward slashes) of `file` under `base`, erroring when the
/// file lies outside `base`. Both must be canonical already. Public so the
/// CLI can normalize the contractmap's per-function `source` to the same
/// convention as the build.json sources (audit A1 IA-BUILD-14).
pub fn rel_under(file: &Path, base: &Path) -> Result<String, String> {
    let rel = file.strip_prefix(base).map_err(|_| {
        format!(
            "source file {} is outside the entry directory {}; user sources (entry .fitsh, \
             .fi body files, kernel .rs and their mod/include! dependencies) must live under it",
            file.display(),
            base.display()
        )
    })?;
    let mut out = String::new();
    for c in rel.components() {
        match c {
            // A leftover RootDir/CurDir contributes no text — and no leading
            // separator (`out` is empty there), so an absolute path under an
            // empty base cannot render as `//x`.
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            other => {
                if !out.is_empty() {
                    out.push('/');
                }
                out.push_str(&other.as_os_str().to_string_lossy());
            }
        }
    }
    if out.is_empty() {
        return Err(format!(
            "source file {} resolves to the entry directory itself",
            file.display()
        ));
    }
    Ok(out)
}

/// The build source manifest: the entry `.fitsh` first, then every other
/// user source sorted by relative path (deterministic across directories).
/// `body_files` are the `.fi` files the compile consumed (from T2's
/// `func_sources`), `kernel_rs` the rust kernel sources; `mod` / `include!`
/// dependencies are walked from each kernel. Any file outside the entry
/// directory is an error.
pub fn collect_sources(
    entry_fitsh: &Path,
    body_files: &[PathBuf],
    kernel_rs: &[PathBuf],
) -> Result<Vec<SourceEntry>, String> {
    collect_sources_under(
        entry_fitsh,
        entry_fitsh.parent().unwrap_or(Path::new(".")),
        body_files,
        kernel_rs,
    )
}

/// Like [`collect_sources`], but `root` is the project directory (the
/// `fitsh.toml` directory). Every listed file must live under it.
pub fn collect_sources_under(
    entry_fitsh: &Path,
    root: &Path,
    body_files: &[PathBuf],
    kernel_rs: &[PathBuf],
) -> Result<Vec<SourceEntry>, String> {
    // `Path::new("demo.fitsh").parent()` is `Some("")` — anchor that at ".".
    let parent = if root.as_os_str().is_empty() {
        Path::new(".")
    } else {
        root
    };
    let entry_dir = canonical(parent)?;
    let entry_canon = canonical(entry_fitsh)?;

    // rel → canonical abs (BTreeMap: stable ordering, duplicates collapse).
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    let add = |f: &Path, files: &mut BTreeMap<String, PathBuf>| -> Result<(), String> {
        let canon = canonical(f)?;
        let rel = rel_under(&canon, &entry_dir)?;
        files.insert(rel, canon);
        Ok(())
    };
    add(&entry_canon, &mut files)?;
    for f in body_files {
        add(f, &mut files)?;
    }
    for k in kernel_rs {
        add(k, &mut files)?;
        for dep in scan_rust_deps(k) {
            add(&dep, &mut files)?;
        }
    }

    let entry_rel = rel_under(&entry_canon, &entry_dir)?;
    let mut out = Vec::with_capacity(files.len());
    out.push(SourceEntry {
        path: entry_rel,
        sha256: sha256_file(&entry_canon)?,
    });
    for (rel, abs) in files {
        if abs == entry_canon {
            continue;
        }
        out.push(SourceEntry {
            path: rel,
            sha256: sha256_file(&abs)?,
        });
    }
    Ok(out)
}

/// Recursively collect the files a rust kernel pulls in through `mod name;`
/// (with the `#[path = "..."]` override, `name/mod.rs` included) and
/// `include!("...")`, resolved against each declaring file's directory.
/// Targets that do not exist are skipped — rustc is the authority on missing
/// modules (`#[cfg]`-gated ones may be absent); the walk only ever *adds*
/// real files. `tests/*.fitsh` fixtures are never matched: `mod` resolves
/// `.rs` files only, and an `include!` target must exist to be listed.
///
/// This is a textual scan, so it over-includes harmlessly but can
/// under-include: a dependency assembled only by a macro (e.g.
/// `include!(concat!("a", ".rs"))`) is not discovered (audit A1
/// IA-BUILD-15). Over-including costs nothing (the file is hashed as-is);
/// under-including means the file is missing from `<unit>.build.json`
/// `sources`. rustc's dep-info sees more, but is only recorded in the
/// private build directory's `deps.json`, which is deleted with it.
pub fn scan_rust_deps(kernel_rs: &Path) -> Vec<PathBuf> {
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut queue: Vec<PathBuf> = vec![kernel_rs.to_path_buf()];
    let mut out: Vec<PathBuf> = Vec::new();
    while let Some(file) = queue.pop() {
        let Ok(canon) = file.canonicalize() else {
            continue;
        };
        if !seen.insert(canon.clone()) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&canon) else {
            continue;
        };
        for target in declared_targets(&strip_rust_comments(&text)) {
            let dir = canon.parent().unwrap_or(Path::new("."));
            let candidates: Vec<PathBuf> = match &target {
                DeclTarget::Mod(name) => {
                    vec![
                        dir.join(format!("{name}.rs")),
                        dir.join(format!("{name}/mod.rs")),
                    ]
                }
                DeclTarget::Path(rel) => vec![dir.join(rel)],
            };
            for cand in candidates {
                if cand.is_file() {
                    if let Ok(c) = cand.canonicalize()
                        && !seen.contains(&c)
                    {
                        out.push(c.clone());
                        queue.push(c);
                    }
                    break;
                }
            }
        }
    }
    out
}

enum DeclTarget {
    /// `mod name;` — rust name-based module.
    Mod(String),
    /// `#[path = "..."] mod ...;` or `include!("...")` — explicit relative path.
    Path(String),
}

/// Replace rust comments with spaces (string literals stay: `include!` and
/// `#[path]` carry their argument in one). A light lexical pass is enough —
/// the collector only ever adds files that exist.
fn strip_rust_comments(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let mut depth_block = 0usize; // /* */ nesting
    while i < b.len() {
        let (c, d) = (b[i], b.get(i + 1).copied());
        if depth_block > 0 {
            match (c, d) {
                (b'/', Some(b'*')) => {
                    depth_block += 1;
                    out.extend_from_slice(b"  ");
                    i += 2;
                }
                (b'*', Some(b'/')) => {
                    depth_block -= 1;
                    out.extend_from_slice(b"  ");
                    i += 2;
                }
                _ => {
                    out.push(if c == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                }
            }
            continue;
        }
        match (c, d) {
            (b'/', Some(b'/')) => {
                // line comment: blank until newline
                while i < b.len() && b[i] != b'\n' {
                    out.push(b' ');
                    i += 1;
                }
            }
            (b'/', Some(b'*')) => {
                depth_block = 1;
                out.extend_from_slice(b"  ");
                i += 2;
            }
            (b'"', _) => {
                // keep string literals verbatim (their content is an argument)
                out.push(c);
                i += 1;
                while i < b.len() {
                    out.push(b[i]);
                    if b[i] == b'\\' && i + 1 < b.len() {
                        out.push(b[i + 1]);
                        i += 2;
                        continue;
                    }
                    if b[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Find every `mod` / `include!` file target in comment-stripped rust code.
fn declared_targets(code: &str) -> Vec<DeclTarget> {
    let chars: Vec<char> = code.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let mut pending_path_attr: Option<String> = None;
    while i < chars.len() {
        // `#[…]` attribute; a `path = "…"` one feeds the next `mod`.
        if chars[i] == '#' && chars.get(i + 1) == Some(&'[') {
            let mut j = i + 2;
            while j < chars.len() && chars[j] != ']' {
                j += 1;
            }
            if j < chars.len() {
                let attr: String = chars[i + 2..j].iter().collect();
                let attr = attr.trim();
                pending_path_attr = if attr.starts_with("path") {
                    attr.find('"').and_then(|q| {
                        attr[q + 1..]
                            .find('"')
                            .map(|e| attr[q + 1..q + 1 + e].to_string())
                    })
                } else {
                    None
                };
                i = j + 1;
                continue;
            }
        }
        if starts_word(&chars, i, "include") {
            let mut j = skip_ws(&chars, i + "include".len());
            if chars.get(j) == Some(&'!') {
                j = skip_ws(&chars, j + 1);
                if chars.get(j) == Some(&'(') {
                    j = skip_ws(&chars, j + 1);
                    if chars.get(j) == Some(&'"')
                        && let Some((val, next)) = read_string(&chars, j)
                    {
                        out.push(DeclTarget::Path(val));
                        i = next;
                        continue;
                    }
                }
            }
        }
        if starts_word(&chars, i, "mod") {
            let j = skip_ws(&chars, i + "mod".len());
            if let Some((name, after_name)) = read_ident(&chars, j) {
                let after = skip_ws(&chars, after_name);
                // `mod name;` pulls a file; `mod name { … }` is inline.
                if chars.get(after) == Some(&';') {
                    match pending_path_attr.take() {
                        Some(p) => out.push(DeclTarget::Path(p)),
                        None => out.push(DeclTarget::Mod(name)),
                    }
                    i = after + 1;
                    continue;
                }
                pending_path_attr = None;
            }
        }
        i += 1;
    }
    out
}

fn skip_ws(chars: &[char], mut i: usize) -> usize {
    while i < chars.len() && chars[i].is_whitespace() {
        i += 1;
    }
    i
}

fn starts_word(chars: &[char], i: usize, word: &str) -> bool {
    let w: Vec<char> = word.chars().collect();
    if i + w.len() > chars.len() || chars[i..i + w.len()] != w[..] {
        return false;
    }
    let before_ok = i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '_');
    let after = i + w.len();
    let after_ok = after >= chars.len() || !(chars[after].is_alphanumeric() || chars[after] == '_');
    before_ok && after_ok
}

fn read_ident(chars: &[char], i: usize) -> Option<(String, usize)> {
    if i >= chars.len() || !(chars[i].is_alphabetic() || chars[i] == '_') {
        return None;
    }
    let mut j = i + 1;
    while j < chars.len() && (chars[j].is_alphanumeric() || chars[j] == '_') {
        j += 1;
    }
    Some((chars[i..j].iter().collect(), j))
}

fn read_string(chars: &[char], at: usize) -> Option<(String, usize)> {
    // chars[at] == '"'
    let mut out = String::new();
    let mut i = at + 1;
    while i < chars.len() {
        match chars[i] {
            '\\' if i + 1 < chars.len() => {
                out.push(chars[i]);
                out.push(chars[i + 1]);
                i += 2;
            }
            '"' => return Some((out, i + 1)),
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// .code first-difference report (verify)
// ---------------------------------------------------------------------------

/// Name the first difference between the freshly compiled contract and the
/// recorded one, in PLAN T9 order: metas → inherit → library → functions
/// (by signature) → abstract calls → tail. `name_of_sign` maps a function
/// signature back to its source name (the compiled source maps know it; the
/// `.code` side often does not). `None` = sectionally identical (any
/// remaining byte difference is ordering/encoding-level).
pub fn first_code_difference(
    rebuilt: &ContractSto,
    recorded: &ContractSto,
    name_of_sign: impl Fn([u8; 4]) -> Option<String>,
) -> Option<String> {
    if rebuilt.metas.encode() != recorded.metas.encode() {
        return Some("contract metas (vrsn/revision/mark/mext) differ".to_string());
    }
    if rebuilt.inherit.encode() != recorded.inherit.encode() {
        return Some("inherit address list differs".to_string());
    }
    if rebuilt.library.encode() != recorded.library.encode() {
        return Some("library address list differs".to_string());
    }
    if rebuilt.userfuncs.encode() != recorded.userfuncs.encode() {
        let rebuilt_funcs: Vec<_> = rebuilt.userfuncs.iter().collect();
        let recorded_funcs: Vec<_> = recorded.userfuncs.iter().collect();
        let recorded_by_sign: BTreeMap<[u8; 4], _> =
            recorded_funcs.iter().map(|f| (f.sign.0, *f)).collect();
        let rebuilt_signs: BTreeSet<[u8; 4]> = rebuilt_funcs.iter().map(|f| f.sign.0).collect();
        for f in &rebuilt_funcs {
            let sign = f.sign.0;
            let name = name_of_sign(sign);
            match recorded_by_sign.get(&sign) {
                Some(other) => {
                    if f.encode() != (*other).encode() {
                        return Some(format!(
                            "function {} differs",
                            func_label(name.as_deref(), sign)
                        ));
                    }
                }
                None => {
                    return Some(format!(
                        "function {} exists only in the recompiled source, not in the .code",
                        func_label(name.as_deref(), sign)
                    ));
                }
            }
        }
        for f in &recorded_funcs {
            let sign = f.sign.0;
            if !rebuilt_signs.contains(&sign) {
                let name = name_of_sign(sign);
                return Some(format!(
                    "function {} exists only in the .code, not in the recompiled source",
                    func_label(name.as_deref(), sign)
                ));
            }
        }
        return Some(
            "user function table differs in layout/order though each function matches".to_string(),
        );
    }
    if rebuilt.abstcalls.encode() != recorded.abstcalls.encode() {
        return Some("abstract call table differs".to_string());
    }
    if rebuilt.calcfuncs.encode() != recorded.calcfuncs.encode()
        || rebuilt.morextend.encode() != recorded.morextend.encode()
    {
        return Some("contract tail (calcfuncs/morextend) differs".to_string());
    }
    None
}

fn func_label(name: Option<&str>, sign: [u8; 4]) -> String {
    match name {
        Some(n) => format!("'{}' (sign {})", n, hex::encode(sign)),
        None => format!(
            "with sign {} (name not derivable from the .code)",
            hex::encode(sign)
        ),
    }
}

#[cfg(test)]
mod repro_tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fitshc-t9-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn comments_do_not_confuse_the_scanner() {
        let code = r#"
// mod ghost;
/* mod also_ghost; */
/// doc comment mod docmod;
pub fn kernel(_: &[u8], out: &mut [u8]) -> usize { out[0] = 1; 1 }
"#;
        assert!(declared_targets(&strip_rust_comments(code)).is_empty());
    }

    #[test]
    fn string_literals_are_kept_but_only_existing_files_list() {
        // String contents survive the comment strip (an `include!` argument
        // lives in one), so a `mod name;` *inside* a string is scanned like
        // a real declaration — but the walk only lists files that exist, so
        // a made-up name introduces nothing.
        let code = r#"const S: &str = "mod made_up_name;"; pub fn k() {}"#;
        let dir = tmp("scan-str");
        let kernel = dir.join("k.rs");
        std::fs::write(&kernel, code).unwrap();
        assert!(scan_rust_deps(&kernel).is_empty());
        assert_eq!(declared_targets(&strip_rust_comments(code)).len(), 1);
    }

    #[test]
    fn mod_include_and_path_attr_are_found() {
        let code = "mod helpers;\npub(crate) mod deep;\nmod inline { }\n#[path = \"alt/x.rs\"]\nmod over;\ninclude!(\"data/table.rs\");\n";
        let targets = declared_targets(code);
        let labels: Vec<String> = targets
            .iter()
            .map(|t| match t {
                DeclTarget::Mod(n) => format!("mod:{n}"),
                DeclTarget::Path(p) => format!("path:{p}"),
            })
            .collect();
        assert_eq!(
            labels,
            vec![
                "mod:helpers".to_string(),
                "mod:deep".to_string(),
                "path:alt/x.rs".to_string(),
                "path:data/table.rs".to_string(),
            ]
        );
    }

    #[test]
    fn nested_mod_dir_is_followed_recursively() {
        let dir = tmp("scan");
        std::fs::create_dir_all(dir.join("helpers")).unwrap();
        std::fs::write(
            dir.join("hash.rs"),
            "// fitshc: profile = rv64im\nmod helpers;\npub fn hash(_: &[u8], _: &mut [u8]) -> usize { 0 }",
        )
        .unwrap();
        std::fs::write(
            dir.join("helpers/mod.rs"),
            "mod util;\ninclude!(\"tbl.txt\");",
        )
        .unwrap();
        std::fs::write(dir.join("helpers/util.rs"), "pub const A: u8 = 1;").unwrap();
        std::fs::write(dir.join("helpers/tbl.txt"), "1,2,3").unwrap();
        let found = scan_rust_deps(&dir.join("hash.rs"));
        let names: BTreeSet<String> = found
            .iter()
            .map(|p| p.strip_prefix(&dir).unwrap().display().to_string())
            .collect();
        assert_eq!(
            names,
            BTreeSet::from([
                "helpers/mod.rs".to_string(),
                "helpers/util.rs".to_string(),
                "helpers/tbl.txt".to_string(),
            ])
        );
    }

    #[test]
    fn missing_mod_targets_are_skipped() {
        let dir = tmp("scan-missing");
        std::fs::write(
            dir.join("hash.rs"),
            "#[cfg(test)]\nmod tests;\npub fn hash(_: &[u8], _: &mut [u8]) -> usize { 0 }",
        )
        .unwrap();
        assert!(scan_rust_deps(&dir.join("hash.rs")).is_empty());
    }

    #[test]
    fn sources_entry_first_then_sorted_and_outside_rejected() {
        let dir = tmp("manifest");
        let entry = dir.join("zz.fitsh");
        std::fs::write(&entry, "pragma").unwrap();
        std::fs::write(dir.join("a.fi"), "a").unwrap();
        std::fs::write(dir.join("m.fi"), "m").unwrap();
        let kernel = dir.join("k.rs");
        std::fs::write(&kernel, "mod helpers;\nfn k() {}").unwrap();
        std::fs::write(dir.join("helpers.rs"), "pub const V: u8 = 1;").unwrap();

        let sources =
            collect_sources(&entry, &[dir.join("a.fi"), dir.join("m.fi")], &[kernel]).unwrap();
        let paths: Vec<&str> = sources.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(
            paths,
            vec!["zz.fitsh", "a.fi", "helpers.rs", "k.rs", "m.fi"]
        );
        assert_eq!(sources[0].sha256, sha256_file(&entry).unwrap());

        // A body file outside the entry directory is rejected.
        let outside = tmp("outside");
        let ext = outside.join("x.fi");
        std::fs::write(&ext, "x").unwrap();
        let err = collect_sources(&entry, &[ext], &[]).unwrap_err();
        assert!(err.contains("outside the entry directory"), "{err}");
    }

    #[test]
    fn first_difference_sections_in_plan_order() {
        let a = ContractSto::default();
        let mut b = ContractSto::default();
        assert_eq!(first_code_difference(&a, &b, |_| None), None);
        b.metas.revision = field::Uint2::from(3);
        assert!(
            first_code_difference(&a, &b, |_| None)
                .unwrap()
                .contains("metas")
        );
        let mut c = ContractSto::default();
        c.morextend = field::Uint8::from(9);
        assert!(
            first_code_difference(&a, &c, |_| None)
                .unwrap()
                .contains("tail")
        );
    }
}
