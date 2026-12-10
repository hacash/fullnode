//! Kernel build engine: generated wrapper crate → cargo/rustc → ELF →
//! packed, verified container.
//!
//! Shared-cache path (default): validate `<cache_root>/k-<key>/` via
//! `cache.key` + `deps.json` + `verify_container_with_cap`; on miss, build
//! in a private wrapper dir and publish atomically into that entry.
//! `CARGO_TARGET_DIR` for shared builds is `<cache_root>/target/<recipe_id>/`
//! so build-std `core` increments across runs. `--no-cache` / a truthy
//! `FITSHC_NO_CACHE` (`1`/`true`/`TRUE`/`yes`/`YES`) keep a private
//! throwaway tree (no read/write of the shared root).
//!
//! Layout of a private wrapper directory:
//!
//! ```text
//! <tmp>/fitshc-build-k-<key>-<pid>-<nanos>/   (or retained cache entry)
//!   Cargo.toml            wrapper crate manifest (fixed template)
//!   src/main.rs           generated wrapper (`#[path]` → user's file)
//!   container.ld          fixed linker script
//!   <target>.json         custom target spec (build-std recipes)
//!   target/               cargo target dir (private / --no-cache only)
//!   out/kernel.elf        linked ELF
//!   out/kernel.hcf1       packed container
//!   out/cache.key         the key this build ran under
//!   out/deps.json         transitive source dependencies + hashes
//!   out/manifest.json     toolchain + image record
//! ```
//!
//! The *key* covers the primary source, metadata, recipes, wrapper
//! template, flags, toolchain versions and the packing `SpaceCap` snapshot.
//! Transitive dependencies (`mod helpers;`, `include!`, …) cannot feed the
//! key without building first; every build records `out/deps.json` (parsed
//! from rustc's dep-info) and the shared-cache hit path re-validates those
//! hashes. The freshly packed container is verified via
//! `verify_container_with_cap` before it is injected.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;

use vm::calc::SpaceCap;
use vm::calc::container::CalcContainer;
use vm::calc::verify::verify_container_with_cap;
use vm::calc::{pack_elf, pack_elf_min_mem, sha256_bytes};

use crate::meta::{KernelMeta, MemSpec};
use crate::recipe::{
    RECIPE_VERSION, Recipe, WRAPPER_CARGO_TOML, base_rustflags, cargo_extra_args, wrapper_source,
};

/// Everything the builder needs for one kernel.
pub struct KernelBuildRequest<'a> {
    /// fitsh function name (also the Rust function name users must define).
    pub name: &'a str,
    /// Absolute path of the user's Rust source (`<name>.rs`).
    pub source_path: &'a Path,
    /// Parsed `// fitshc:` metadata (container-format limits are checked
    /// at pack/verify, not here — T7 C8 removed the build-time precheck).
    pub meta: &'a KernelMeta,
    /// Whether the fitsh declaration passes call data (`kernel(data: bytes)`).
    pub has_input: bool,
    pub cap: &'a SpaceCap,
    /// Rebuild core/compiler_builtins even for the C profiles (drops the
    /// prebuilt-`+A` core caveat of the builtin target).
    pub strict: bool,
    pub cache_root: Option<PathBuf>,
    /// Skip the cache entirely: build in a throwaway temp dir, never read or
    /// write a shared entry (release pipelines, untrusted cache roots).
    pub no_cache: bool,
    /// `[toolchain] rustc` from fitsh.toml: exact `major.minor.patch`. When
    /// set, the cargo build runs under `RUSTUP_TOOLCHAIN=<version>` and the
    /// probed rustc (`FITSHC_RUSTC` still selects the binary) must report
    /// exactly that version.
    pub rustc_pin: Option<String>,
    /// Pre-probed `(rustc --version, cargo --version)` for this command
    /// (B10). When `Some`, `build_at` skips `probe_versions`.
    pub versions: Option<(String, String)>,
}

/// Result of a kernel build.
pub struct KernelBuildResult {
    pub container: CalcContainer,
    pub container_bytes: Vec<u8>,
    pub elf: Vec<u8>,
    pub elf_sha256: String,
    pub mem_kib: u32,
    pub cache_key: String,
    pub cache_hit: bool,
    /// T9: the exact `rustc --version` / `cargo --version` lines this build
    /// ran under (identical for cache hits — the key covers them), for the
    /// `<unit>.build.json` kernels list.
    pub versions: (String, String),
    /// Location of the build record (shared cache entry when retained).
    pub build_dir: PathBuf,
    /// True when `build_dir` is a shared-cache entry that outlives the call.
    pub build_dir_retained: bool,
    /// Transitive source deps recorded from rustc dep-info (path + sha256).
    pub deps: Vec<(PathBuf, String)>,
}

/// Default cache root: `$FITSHC_CACHE`, else `$XDG_CACHE_HOME/fitshc`, else
/// `~/.cache/fitshc`, else the system temp dir + `fitshc`.
pub fn default_cache_root() -> PathBuf {
    if let Ok(v) = std::env::var("FITSHC_CACHE") {
        let t = v.trim();
        if !t.is_empty() {
            return PathBuf::from(t);
        }
    }
    if let Ok(v) = std::env::var("XDG_CACHE_HOME") {
        let t = v.trim();
        if !t.is_empty() {
            return PathBuf::from(t).join("fitshc");
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".cache").join("fitshc");
    }
    std::env::temp_dir().join("fitshc")
}

/// The `FITSHC_NO_CACHE` gate (B1): a truthy value — exactly `1`, `true`,
/// `TRUE`, `yes` or `YES` (compared after trimming) — takes the same
/// private-tree branch as the `--no-cache` flag; every other value (or the
/// variable
/// unset) keeps the shared cache on. Sole env reader: `build_at`'s
/// `effective_no_cache`.
fn env_forces_no_cache() -> bool {
    matches!(
        std::env::var("FITSHC_NO_CACHE")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1") | Some("true") | Some("TRUE") | Some("yes") | Some("YES")
    )
}

/// Probe ambient (or pinned) rustc/cargo `--version` lines once for a command.
pub fn probe_toolchain_versions(rustc_pin: Option<&str>) -> Result<(String, String), String> {
    let rustc_prog = rustc_tool()?;
    match rustc_pin {
        Some(pin) => {
            let rv = version_of(std::slice::from_ref(&rustc_prog), "rustc", Some(pin))
                .map_err(|e| format!("{e}; run `rustup toolchain install {pin}` first"))?;
            check_rustc_pin(pin, &rv)?;
            let cv = tool_version("FITSHC_CARGO", "cargo", Some(pin))
                .map_err(|e| format!("{e}; run `rustup toolchain install {pin}` first"))?;
            Ok((rv, cv))
        }
        None => Ok((
            version_of(std::slice::from_ref(&rustc_prog), "rustc", None)?,
            cargo_version()?,
        )),
    }
}

/// Tool binary with env override; the value may carry arguments, e.g.
/// `FITSHC_CARGO='cargo +nightly'`. This splitting is only sound for
/// `FITSHC_CARGO` — `FITSHC_RUSTC` goes through [`rustc_tool`], because
/// cargo receives its value as one verbatim program path.
fn tool(bin_env: &str, default: &str) -> Vec<String> {
    match std::env::var(bin_env) {
        Ok(v) if !v.trim().is_empty() => v.split_whitespace().map(String::from).collect(),
        _ => vec![default.to_string()],
    }
}

fn env_raw(bin_env: &str) -> String {
    std::env::var(bin_env)
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// The rustc program the kernel build uses, as one verbatim program path.
/// Unlike `FITSHC_CARGO`, `FITSHC_RUSTC` cannot carry arguments: the value
/// is handed to cargo as its `RUSTC`, and cargo executes that value as a
/// single program path — `rustc -Copt-level=3` used to pass the probe (which
/// split on whitespace) and then fail the build with a bare
/// "No such file or directory" that never mentioned the variable. A value
/// containing whitespace is therefore only accepted when it names one
/// existing file (a path with spaces); otherwise the error points at
/// `FITSHC_RUSTC`.
fn rustc_tool() -> Result<String, String> {
    let raw = env_raw("FITSHC_RUSTC");
    if raw.is_empty() {
        return Ok("rustc".to_string());
    }
    if raw.split_whitespace().count() == 1 || Path::new(&raw).is_file() {
        return Ok(raw);
    }
    Err(format!(
        "FITSHC_RUSTC=\"{raw}\" must name a single rustc executable: cargo runs the value \
         as one program path and cannot carry arguments (the build would fail with \
         \"No such file or directory\"). Extra rustc flags are not supported for kernels."
    ))
}

fn run_tool(cmd: &mut Command, what: &str) -> Result<String, String> {
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run {what}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{what} failed (exit {}):\n{}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).trim_end()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Test helper: probe the default rustc (`build_at` probes the validated
/// `rustc_prog` through [`version_of`] directly).
#[cfg(test)]
fn rustc_version() -> Result<String, String> {
    version_of(std::slice::from_ref(&rustc_tool()?), "rustc", None)
}

fn cargo_version() -> Result<String, String> {
    tool_version("FITSHC_CARGO", "cargo", None)
}

/// `<bin> --version`, optionally under `RUSTUP_TOOLCHAIN=<pin>` so the probe
/// sees the same toolchain the cargo build will use.
fn tool_version(bin_env: &str, default: &str, pin: Option<&str>) -> Result<String, String> {
    version_of(&tool(bin_env, default), default, pin)
}

fn version_of(prog: &[String], what: &str, pin: Option<&str>) -> Result<String, String> {
    let mut cmd = Command::new(&prog[0]);
    cmd.args(&prog[1..]).arg("--version");
    if let Some(pin) = pin {
        cmd.env("RUSTUP_TOOLCHAIN", pin);
    }
    run_tool(&mut cmd, &format!("{what} --version"))
}

/// The version segment of a `rustc 1.85.0 (hash date)` version line.
fn version_segment(version_line: &str) -> Option<&str> {
    version_line.split_whitespace().nth(1)
}

/// `[toolchain] rustc` gate: the first segment of the probed version line
/// must equal the pinned version. The failure names the required version,
/// the actual one and the install command.
pub fn check_rustc_pin(pin: &str, version_line: &str) -> Result<(), String> {
    match version_segment(version_line) {
        Some(seg) if seg == pin => Ok(()),
        Some(seg) => Err(format!(
            "fitsh.toml [toolchain] rustc requires {pin}, but the rustc in use reports {seg}; \
             run `rustup toolchain install {pin}` first (fitshc builds with RUSTUP_TOOLCHAIN={pin})"
        )),
        None => Err(format!(
            "cannot read a version out of `{version_line}` while checking the [toolchain] \
             rustc = \"{pin}\" requirement"
        )),
    }
}

fn unique_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{}", std::process::id(), nanos)
}

/// Deletes the private kernel build directory when dropped, unless
/// disarmed. Materializing the wrapper crate, running cargo, reading the
/// ELF, packing, encoding and writing the entry all `?`-return through one
/// scope; the guard makes every failure path delete the tree (previously
/// cargo/pack failures were cleaned manually while ELF read / encode /
/// out-dir write failures leaked `<tmp>/fitshc-build-k-*`).
struct BuildDirGuard(PathBuf);

impl BuildDirGuard {
    fn disarm(&mut self) {
        self.0 = PathBuf::new();
    }
}

impl Drop for BuildDirGuard {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

// ---------------------------------------------------------------------------
// Transitive dependency tracking (cache-hit validation)
// ---------------------------------------------------------------------------

/// One recorded dependency: absolute path + SHA-256 at build time.
fn hash_of(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(hex::encode(sha256_bytes(&bytes)))
}

/// Parse a makefile-style rustc dep-info file into absolute dependency
/// paths (unquoting escaped paths, resolving relatives against `base`).
fn parse_dep_info(text: &str, base: &Path) -> Vec<PathBuf> {
    // Join line continuations first.
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    // Drop the target rule ("out: deps..."); find the first ':' outside quotes.
    let bytes = joined.as_bytes();
    let mut in_quotes = false;
    let mut colon = None;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'"' => in_quotes = !in_quotes,
            // The target/deps separator is `:` followed by whitespace. On
            // Windows the first colon is the drive in `C:\...`; requiring
            // the following byte to be whitespace keeps it out of the split.
            b':' if !in_quotes && bytes.get(i + 1).is_none_or(|c| c.is_ascii_whitespace()) => {
                colon = Some(i);
                break;
            }
            _ => {}
        }
    }
    let deps_part = match colon {
        Some(i) => &joined[i + 1..],
        None => joined.as_str(),
    };
    let mut out = Vec::new();
    let mut token = String::new();
    let mut chars = deps_part.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                // Quoted path: take until the closing quote, honoring escapes.
                let mut q = String::new();
                while let Some(qc) = chars.next() {
                    if qc == '\\' {
                        if let Some(esc) = chars.next() {
                            // Makefile escapes: \  \" \\ \# etc.
                            q.push(esc);
                        }
                    } else if qc == '"' {
                        break;
                    } else {
                        q.push(qc);
                    }
                }
                token.push_str(&q);
            }
            '\\' => {
                if let Some(esc) = chars.next() {
                    if esc == ' ' || esc == '"' || esc == '\\' || esc == '#' {
                        token.push(esc);
                    } else {
                        token.push('\\');
                        token.push(esc);
                    }
                }
            }
            c if c.is_whitespace() => {
                if !token.is_empty() {
                    out.push(PathBuf::from(std::mem::take(&mut token)));
                }
            }
            c => token.push(c),
        }
    }
    if !token.is_empty() {
        out.push(PathBuf::from(token));
    }
    out.into_iter()
        .map(|p| if p.is_absolute() { p } else { base.join(p) })
        .collect()
}

/// Collect the source dependencies of a finished build. Primary source is
/// rustc's dep-info (`target/<triple>/release/calc_kernel.d`); files inside
/// the build dir (wrapper, target artifacts) are excluded — they are covered
/// by the key. Fallback when dep-info is unreadable: every `*.rs` under the
/// kernel's directory (over-invalidation, but never stale).
fn collect_deps(
    dep_info: Option<&Path>,
    build_dir: &Path,
    source_path: &Path,
) -> Vec<(PathBuf, String)> {
    // Candidates are canonicalized below; the build dir must be too, or a
    // symlinked cache root makes the exclusion test miss (and the wrapper
    // source is then recorded as a user dependency).
    let build_dir = build_dir
        .canonicalize()
        .unwrap_or_else(|_| build_dir.to_path_buf());
    let candidates: Vec<PathBuf> = match dep_info
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|text| parse_dep_info(&text, &build_dir))
    {
        Some(list) if !list.is_empty() => list,
        _ => scan_kernel_dir(source_path.parent().unwrap_or(Path::new("."))),
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for p in candidates {
        let p = p.canonicalize().unwrap_or(p);
        if p.starts_with(&build_dir) || !p.is_file() {
            continue;
        }
        if let Some(sha) = hash_of(&p)
            && seen.insert(p.clone())
        {
            out.push((p, sha));
        }
    }
    out
}

/// Recursively list `*.rs` files under `dir`, skipping hidden and build dirs.
fn scan_kernel_dir(dir: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => return,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                if name.starts_with('.') || name == "target" || name == "node_modules" {
                    continue;
                }
                walk(&path, out);
            } else if name.ends_with(".rs") {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, &mut out);
    out
}

fn write_deps_json(path: &Path, deps: &[(PathBuf, String)]) -> Result<(), String> {
    let doc = json!({ "deps": deps
        .iter()
        .map(|(p, sha)| json!({"path": p.display().to_string(), "sha256": sha}))
        .collect::<Vec<_>>() });
    write_file(path, serde_json::to_string_pretty(&doc).unwrap_or_default())
}

/// True when every recorded dependency still hashes to its recorded value.
fn read_deps_json(path: &Path) -> Option<Vec<(PathBuf, String)>> {
    let text = std::fs::read_to_string(path).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let arr = v.as_array()?;
    let mut out = Vec::new();
    for item in arr {
        let path = PathBuf::from(item.get("path")?.as_str()?);
        let sha = item.get("sha256")?.as_str()?.to_string();
        out.push((path, sha));
    }
    Some(out)
}

fn deps_unchanged(path: &Path) -> bool {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return false,
    };
    let doc: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let Some(list) = doc.get("deps").and_then(|v| v.as_array()) else {
        return false;
    };
    if list.is_empty() {
        return false; // never recorded → cannot validate → rebuild
    }
    list.iter().all(|e| {
        e.get("path")
            .and_then(|p| p.as_str())
            .and_then(|p| hash_of(Path::new(p)))
            .is_some_and(|sha| Some(sha.as_str()) == e.get("sha256").and_then(|s| s.as_str()))
    })
}

// ---------------------------------------------------------------------------
// Build
// ---------------------------------------------------------------------------

impl KernelBuildRequest<'_> {
    fn expected_signature(&self) -> String {
        if self.has_input {
            format!(
                "pub fn {}(input: &[u8], out: &mut [u8]) -> usize",
                self.name
            )
        } else {
            format!("pub fn {}(out: &mut [u8]) -> usize", self.name)
        }
    }

    /// Placeholder module path so the wrapper template hash is stable no
    /// matter where the kernel lives (the `#[path]` string itself never
    /// reaches the image).
    fn wrapper_template(&self) -> String {
        wrapper_source("<kernel>", self.name, self.has_input)
    }

    fn cache_key(&self, recipe: &Recipe, flags: &str, versions: &(String, String)) -> String {
        let source = std::fs::read(self.source_path).unwrap_or_default();
        let mut key = Vec::new();
        key.extend_from_slice(b"fitshc-kernel-v1\0");
        key.extend_from_slice(
            format!(
                "recipe={RECIPE_VERSION} meta_schema={} strict={} name={} has_input={}\0",
                crate::meta::META_SCHEMA_VERSION,
                self.strict,
                self.name,
                self.has_input
            )
            .as_bytes(),
        );
        key.extend_from_slice(self.meta.cache_key_text().as_bytes());
        key.push(0);
        key.extend_from_slice(&sha256_bytes(&source));
        key.push(0);
        // Wrapper template: hashed directly so a template edit can never
        // reuse a stale entry even if the manual version bump is forgotten.
        key.extend_from_slice(&sha256_bytes(self.wrapper_template().as_bytes()));
        key.push(0);
        key.extend_from_slice(recipe.id.as_bytes());
        key.push(0);
        key.extend_from_slice(flags.as_bytes());
        key.push(0);
        key.extend_from_slice(crate::recipe::CONTAINER_LD.as_bytes());
        key.push(0);
        if let Some((name, spec)) = recipe.target_json.as_ref() {
            key.extend_from_slice(name.as_bytes());
            key.extend_from_slice(spec.as_bytes());
        }
        key.push(0);
        key.extend_from_slice(crate::recipe::WRAPPER_CARGO_TOML.as_bytes());
        key.push(0);
        key.extend_from_slice(versions.0.as_bytes());
        key.push(b'/');
        key.extend_from_slice(versions.1.as_bytes());
        // Tool selection envs: `cargo +nightly` / a wrapped rustc select a
        // different toolchain than the probed defaults must suggest. The
        // wrapper envs are scrubbed from the cargo child environment (they
        // must not interpose a foreign rustc), but they are recorded here so
        // a changed ambient wrapper still yields a different key.
        key.push(0);
        key.extend_from_slice(
            format!(
                "cargo_env={} rustc_env={} rustc_wrapper={} rustc_workspace_wrapper={}\0",
                env_raw("FITSHC_CARGO"),
                env_raw("FITSHC_RUSTC"),
                env_raw("RUSTC_WRAPPER"),
                env_raw("RUSTC_WORKSPACE_WRAPPER")
            )
            .as_bytes(),
        );
        key.extend_from_slice(
            format!(
                "mem_kib_max={} image_max={} call_data={} value={}\0",
                self.cap.calc_mem_kib_max,
                self.cap.calc_image_max,
                self.cap.call_data_size,
                self.cap.value_size
            )
            .as_bytes(),
        );
        hex::encode(&sha256_bytes(&key)[..8])
    }

    /// Validate a finished cache entry against the current request: key
    /// match, all transitive deps unchanged, container decodes and verifies
    /// under the live cap.
    fn try_cache_hit(
        &self,
        entry: &Path,
        key: &str,
        versions: &(String, String),
    ) -> Option<KernelBuildResult> {
        let out_dir = entry.join("out");
        let stored = std::fs::read_to_string(out_dir.join("cache.key")).ok()?;
        if stored != key {
            return None;
        }
        if !deps_unchanged(&out_dir.join("deps.json")) {
            return None;
        }
        let bytes = std::fs::read(out_dir.join("kernel.hcf1")).ok()?;
        let (c, used) = CalcContainer::decode(&bytes).ok()?;
        if used != bytes.len() || verify_container_with_cap(&c, self.cap).is_err() {
            return None;
        }
        let elf = std::fs::read(out_dir.join("kernel.elf")).unwrap_or_default();
        let mem_kib = c.mem_kib;
        let deps = read_deps_json(&out_dir.join("deps.json")).unwrap_or_default();
        Some(KernelBuildResult {
            elf_sha256: hex::encode(sha256_bytes(&elf)),
            container_bytes: bytes,
            container: c,
            elf,
            mem_kib,
            cache_key: key.to_string(),
            cache_hit: true,
            versions: versions.clone(),
            build_dir: entry.to_path_buf(),
            build_dir_retained: true,
            deps,
        })
    }

    /// Build (or fetch from cache) the kernel container.
    pub fn build(&self) -> Result<KernelBuildResult, String> {
        self.build_at(
            &self
                .source_path
                .canonicalize()
                .map_err(|e| format!("resolve kernel path {}: {e}", self.source_path.display()))?,
        )
    }

    /// The rustc/cargo version probe of one build: under `[toolchain] rustc`
    /// both tools answer under `RUSTUP_TOOLCHAIN=<pin>` (the recorded
    /// versions and the cache key match what the build uses) and the rustc
    /// must report exactly the pin; otherwise the ambient defaults answer.
    /// The rustc probe runs the exact program path the cargo build will run
    /// (`rustc_prog`).
    fn probe_versions(&self, rustc_prog: &String) -> Result<(String, String), String> {
        match &self.rustc_pin {
            Some(pin) => {
                let rv = version_of(std::slice::from_ref(rustc_prog), "rustc", Some(pin))
                    .map_err(|e| format!("{e}; run `rustup toolchain install {pin}` first"))?;
                check_rustc_pin(pin, &rv)?;
                let cv = tool_version("FITSHC_CARGO", "cargo", Some(pin))
                    .map_err(|e| format!("{e}; run `rustup toolchain install {pin}` first"))?;
                Ok((rv, cv))
            }
            None => Ok((
                version_of(std::slice::from_ref(rustc_prog), "rustc", None)?,
                cargo_version()?,
            )),
        }
    }

    /// Materialize the wrapper crate in the private build directory: the
    /// generated `src/main.rs` (`#[path]`-pointing at the user's file),
    /// `Cargo.toml`, the linker script and — for build-std recipes — the
    /// custom target JSON. Returns the `--target` argument.
    fn materialize_wrapper(
        &self,
        build_dir: &Path,
        source_path: &Path,
        recipe: &Recipe,
        ld_path: &Path,
    ) -> Result<String, String> {
        // The user's file is referenced by
        // absolute `#[path]`, never copied, so `mod helpers;` and rustc
        // diagnostics keep pointing at the original file.
        let src_dir = build_dir.join("src");
        std::fs::create_dir_all(&src_dir)
            .map_err(|e| format!("create {}: {e} (cache root writable?)", src_dir.display()))?;
        let wrapper = wrapper_source(
            &source_path.display().to_string(),
            self.name,
            self.has_input,
        );
        write_file(&src_dir.join("main.rs"), &wrapper)?;
        write_file(&build_dir.join("Cargo.toml"), WRAPPER_CARGO_TOML)?;
        write_file(ld_path, crate::recipe::CONTAINER_LD)?;
        if let Some((name, spec)) = recipe.target_json.as_ref() {
            write_file(&build_dir.join(name), spec)?;
            Ok(build_dir.join(name).display().to_string())
        } else {
            Ok(recipe.target.clone())
        }
    }

    /// Run the cargo build of the wrapper crate (the crate's only process
    /// spawn besides the version probes). Hermetic: the flag/toolchain env
    /// vars listed below are scrubbed/overridden so ambient RUSTFLAGS or a
    /// foreign rustc wrapper cannot reach the kernel build.
    #[allow(clippy::too_many_arguments)]
    fn run_cargo(
        &self,
        build_dir: &Path,
        cargo_target_dir: &Path,
        source_path: &Path,
        recipe: &Recipe,
        rustc_prog: &str,
        target_arg: &str,
        rustflags: &str,
    ) -> Result<(), String> {
        let mut argv = tool("FITSHC_CARGO", "cargo");
        let mut cmd = Command::new(argv.remove(0));
        cmd.args(&argv)
            .arg("build")
            .arg("--release")
            .arg("--target")
            .arg(target_arg)
            .args(cargo_extra_args(recipe))
            // Hermetic flag/toolchain environment: ambient RUSTFLAGS /
            // CARGO_ENCODED_RUSTFLAGS / RUSTC would override ours and break
            // the layout (`-T` lost) or the cache-key/toolchain agreement;
            // RUSTC_WRAPPER / RUSTC_WORKSPACE_WRAPPER would interpose a
            // foreign rustc wrapper into the kernel build (recorded in the
            // key above, scrubbed here).
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env_remove("RUSTC")
            .env_remove("RUSTC_WRAPPER")
            .env_remove("RUSTC_WORKSPACE_WRAPPER")
            .env("CARGO_ENCODED_RUSTFLAGS", rustflags)
            .env("CARGO_TARGET_DIR", cargo_target_dir)
            .current_dir(build_dir);
        // [toolchain] rustc pin: make cargo resolve rustc through the pinned
        // toolchain. FITSHC_RUSTC (validated as one program path above)
        // still selects the binary; the probe ran the exact value cargo
        // will execute.
        if let Some(pin) = &self.rustc_pin {
            cmd.env("RUSTUP_TOOLCHAIN", pin);
        }
        if !env_raw("FITSHC_RUSTC").is_empty() {
            cmd.env("RUSTC", rustc_prog);
        }
        if recipe.build_std {
            cmd.env("RUSTC_BOOTSTRAP", "1");
        }
        let out = cmd
            .output()
            .map_err(|e| format!("failed to run cargo: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "rustc failed building kernel '{}' from {} — it must define `{}`:\n{}",
                self.name,
                source_path.display(),
                self.expected_signature(),
                String::from_utf8_lossy(&out.stderr).trim_end()
            ));
        }
        Ok(())
    }

    /// Pack the linked ELF into its container and verify it under the
    /// caller's packing cap (the container format's own ceiling; deploy-time
    /// capacity is decided elsewhere). Returns the container and its encoded
    /// bytes.
    fn pack_and_verify(&self, elf: &[u8]) -> Result<(CalcContainer, Vec<u8>), String> {
        let container = match self.meta.mem_kib {
            MemSpec::Auto => pack_elf_min_mem(
                self.cap,
                elf,
                self.meta.profile_byte(),
                self.meta.input_max,
                self.meta.output_max,
            ),
            MemSpec::KiB(kib) => pack_elf(
                self.cap,
                elf,
                self.meta.profile_byte(),
                kib,
                self.meta.input_max,
                self.meta.output_max,
            ),
        }
        .map_err(|e| self.translate_pack_error(e.to_string()))?;
        verify_container_with_cap(&container, self.cap)
            .map_err(|e| self.translate_pack_error(e.to_string()))?;
        let container_bytes = container
            .encode()
            .map_err(|e| format!("encode container: {e}"))?;
        Ok((container, container_bytes))
    }

    /// Record the build entry inside the private build dir (`out/`: the
    /// container, the ELF, the cache key, the dep list and the toolchain +
    /// image manifest) — published atomically by the caller's cache logic.
    #[allow(clippy::too_many_arguments)]
    fn write_out_entry(
        &self,
        build_dir: &Path,
        release_dir: &Path,
        source_path: &Path,
        elf: &[u8],
        container: &CalcContainer,
        container_bytes: &[u8],
        key: &str,
        versions: &(String, String),
        recipe: &Recipe,
    ) -> Result<Vec<(PathBuf, String)>, String> {
        let out_dir = build_dir.join("out");
        std::fs::create_dir_all(&out_dir)
            .map_err(|e| format!("create {}: {e}", out_dir.display()))?;
        let deps = collect_deps(
            Some(&release_dir.join("calc_kernel.d")),
            build_dir,
            source_path,
        );
        write_file(&out_dir.join("kernel.hcf1"), container_bytes)?;
        write_file(&out_dir.join("kernel.elf"), elf)?;
        write_file(&out_dir.join("cache.key"), key)?;
        write_deps_json(&out_dir.join("deps.json"), &deps)?;
        let manifest = json!({
            "kernel": self.name,
            "wrapper_abi": 1,
            "recipe": recipe.id,
            "toolchain": { "rustc": versions.0.clone(), "cargo": versions.1.clone() },
            "meta": manifest_meta(self.meta),
            "profile_byte": self.meta.profile_byte(),
            "source_sha256": hex::encode(sha256_bytes(&std::fs::read(source_path).unwrap_or_default())),
            "elf_sha256": hex::encode(sha256_bytes(elf)),
            "deps": deps.iter().map(|(p, s)| json!({"path": p.display().to_string(), "sha256": s})).collect::<Vec<_>>(),
            "image": {
                "mem_kib": container.mem_kib,
                "code": container.exec_filesz(),
                "rodata": container.ro_filesz(),
                "init": container.rw_filesz(),
                "total": container_bytes.len(),
                "id": hex::encode(container.image_id()),
            },
        });
        write_file(
            &out_dir.join("manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap_or_default(),
        )?;
        Ok(deps)
    }

    /// [`Self::build`] with an already-canonical source path.
    fn build_at(&self, source_path: &Path) -> Result<KernelBuildResult, String> {
        // Golden T7 C8: no metadata pre-check here — the declared sizes (and
        // the hash profile) ride into packing, and the pack/verify stage at
        // the end of this function rejects out-of-range declarations
        // deterministically.
        let recipe = self.meta.profile.recipe(self.strict);
        // FITSHC_RUSTC validation happens before anything else so a
        // value cargo could never run fails with the explicit error.
        let rustc_prog = rustc_tool()?;
        let versions = match &self.versions {
            Some(v) => v.clone(),
            None => self.probe_versions(&rustc_prog)?,
        };

        // Flags are passed to cargo through CARGO_ENCODED_RUSTFLAGS (\x1f
        // separated) so paths with spaces survive and ambient RUSTFLAGS
        // cannot leak in (both are scrubbed from the child env).
        let ld_path = PathBuf::from("container.ld");
        let mut flags = base_rustflags(&ld_path, source_path);
        if let Some(tf) = recipe.target_features {
            flags.push(format!("-Ctarget-feature={tf}"));
        }
        let flags = flags.join("\x1f");
        let key = self.cache_key(&recipe, &flags, &versions);

        let effective_no_cache = self.no_cache || env_forces_no_cache();
        let cache_root = if effective_no_cache {
            None
        } else {
            let root = self.cache_root.clone().unwrap_or_else(default_cache_root);
            let root = root.canonicalize().unwrap_or(root);
            std::fs::create_dir_all(&root)
                .map_err(|e| format!("create cache root {}: {e}", root.display()))?;
            Some(root)
        };
        let publish_to = cache_root
            .as_ref()
            .map(|root| root.join(format!("k-{key}")));

        if let Some(entry) = &publish_to {
            if let Some(hit) = self.try_cache_hit(entry, &key, &versions) {
                return Ok(hit);
            }
        }

        let build_dir =
            std::env::temp_dir().join(format!("fitshc-build-k-{key}-{}", unique_suffix()));
        // Every failure path below (materialize, cargo, ELF read, pack,
        // encode, entry write) must leave no private tree behind; the success
        // paths disarm the guard and hand ownership to the explicit
        // cleanup/publish logic.
        let mut guard = BuildDirGuard(build_dir.clone());
        // Shared-cache builds put cargo's target dir under
        // `<cache_root>/target/<recipe_id>/` so build-std increments reuse
        // across wrapper dirs; --no-cache keeps target inside the private tree.
        let cargo_target_dir = match &cache_root {
            Some(root) => {
                let td = root.join("target").join(recipe.id);
                std::fs::create_dir_all(&td)
                    .map_err(|e| format!("create cargo target dir {}: {e}", td.display()))?;
                td
            }
            None => build_dir.join("target"),
        };
        // The `-T` script path must be absolute for the child cargo run; it
        // never reaches the image bytes (kept out of the key on purpose —
        // moving the cache root only relocates entries).
        let ld_path = build_dir.join("container.ld");
        let rustflags = flags.replace(
            "-Clink-arg=-Tcontainer.ld",
            &format!("-Clink-arg=-T{}", ld_path.display()),
        );

        let target_arg = self.materialize_wrapper(&build_dir, source_path, &recipe, &ld_path)?;
        self.run_cargo(
            &build_dir,
            &cargo_target_dir,
            source_path,
            &recipe,
            &rustc_prog,
            &target_arg,
            &rustflags,
        )?;

        // cargo names the output dir after the target triple / JSON stem.
        let triple_dir = target_stem(&target_arg, &recipe.target);
        let release_dir = cargo_target_dir.join(&triple_dir).join("release");
        // The target is always a bare-metal RISC-V triple/spec (empty exe
        // suffix), so cargo emits `calc_kernel` even on a Windows host.
        let elf_path = release_dir.join("calc_kernel");
        let elf = std::fs::read(&elf_path).map_err(|e| {
            format!(
                "read built ELF {}: {e} (cargo target dir was {triple_dir})",
                elf_path.display()
            )
        })?;

        let (container, container_bytes) = self.pack_and_verify(&elf)?;
        let container_mem = container.mem_kib;

        let deps = self.write_out_entry(
            &build_dir,
            &release_dir,
            source_path,
            &elf,
            &container,
            &container_bytes,
            &key,
            &versions,
            &recipe,
        )?;

        // Publish atomically. If another process completed the same key in
        // the meantime, prefer their validated entry; a corrupt incumbent is
        // replaced. Rename failure of any other kind keeps our private dir —
        // the build result is already complete there.
        let mut final_dir = build_dir.clone();
        if let Some(entry) = &publish_to {
            // Ensure parent exists; entry itself must not exist for rename.
            if let Some(parent) = entry.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            match std::fs::rename(&build_dir, entry) {
                Ok(()) => final_dir = entry.clone(),
                Err(_) => {
                    if let Some(hit) = self.try_cache_hit(entry, &key, &versions) {
                        guard.disarm();
                        let _ = std::fs::remove_dir_all(&build_dir);
                        return Ok(hit);
                    }
                    let _ = std::fs::remove_dir_all(entry);
                    if std::fs::rename(&build_dir, entry).is_ok() {
                        final_dir = entry.clone();
                    }
                }
            }
        }

        let retained = match &publish_to {
            Some(entry) => final_dir == *entry,
            None => false,
        };
        let result = KernelBuildResult {
            elf_sha256: hex::encode(sha256_bytes(&elf)),
            container_bytes,
            container,
            elf,
            mem_kib: container_mem,
            cache_key: key,
            cache_hit: false,
            versions,
            build_dir: final_dir.clone(),
            build_dir_retained: retained,
            deps,
        };
        if !retained {
            let _ = std::fs::remove_dir_all(&final_dir);
        }
        guard.disarm();
        Ok(result)
    }

    /// Wrap pack/verify failures with actionable hints (see `recipe.rs` for
    /// the known hazard classes).
    fn translate_pack_error(&self, msg: String) -> String {
        let profile = self.meta.profile;
        let hint = if msg.contains("unknown allocated section") {
            "the linked image carries an extra allocated section (e.g. `.eh_frame` from the \
                 prebuilt core's panic paths); the generated linker script discards it — rebuild \
                 with an up-to-date fitshc, or use `// fitshc: profile = rv64im` / --strict"
                .to_string()
        } else if msg.contains("missing .text")
            || msg.contains("does not start at")
            || msg.contains("relocation section")
        {
            "the ELF layout does not match the container map — the `-T container.ld` link \
                 argument was not applied (check that no ambient RUSTFLAGS/CARGO_ENCODED_RUSTFLAGS \
                 reaches the build; fitshc scrubs them) or an orphan section displaced `.text`; \
                 rebuild with an up-to-date fitshc"
                .to_string()
        } else if msg.contains("reserved imm 0") {
            format!(
                "the linked image contains a 2-byte all-zero `unimp` filler, which profile {} \
                 rejects at decode; switch to `// fitshc: profile = rv64im`, build with --strict, \
                 or avoid unreachable code paths",
                profile.as_str()
            )
        } else if msg.contains("unknown opcode") || msg.contains("length not in profile") {
            format!(
                "the linked image contains an instruction outside profile {} (often A-extension \
                 atomics from the prebuilt core); use --strict, `// fitshc: profile = rv64im`, or \
                 avoid `core::sync::atomic`",
                profile.as_str()
            )
        } else if msg.contains("image cannot fit") || msg.contains("mem_kib") {
            format!(
                "the image does not fit the admitted memory (cap {} KiB); shrink statics or \
                 adjust `// fitshc: mem_kib`",
                self.cap.calc_mem_kib_max
            )
        } else if msg.contains("size overflow") {
            format!(
                "the encoded container exceeds calc_image_max ({} B); shrink the kernel or split \
                 it across sibling calc functions",
                self.cap.calc_image_max
            )
        } else {
            String::new()
        };
        let hint = if hint.is_empty() {
            String::new()
        } else {
            format!("\nhint: {hint}")
        };
        format!("kernel '{}': {msg}{hint}", self.name)
    }
}

/// Directory name cargo builds into for a `--target` argument: the file
/// name of a custom JSON spec (`/abs/riscv64im_zicclsm.json` →
/// `riscv64im_zicclsm`), or the triple itself. Path-separator agnostic.
fn target_stem(target_arg: &str, fallback: &str) -> String {
    let file = Path::new(target_arg)
        .file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_else(|| target_arg.to_string());
    let stem = file.strip_suffix(".json").unwrap_or(&file);
    if stem.is_empty() {
        fallback.trim_end_matches(".json").to_string()
    } else {
        stem.to_string()
    }
}

fn manifest_meta(meta: &KernelMeta) -> serde_json::Value {
    json!({
        "profile": meta.profile.as_str(),
        "input_max": meta.input_max,
        "output_max": meta.output_max,
        "mem_kib": match meta.mem_kib {
            MemSpec::Auto => "auto".to_string(),
            MemSpec::KiB(k) => k.to_string(),
        },
        "hash": meta.hash,
    })
}

fn write_file<C: AsRef<[u8]>>(path: &Path, content: C) -> Result<(), String> {
    let mut f =
        std::fs::File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    f.write_all(content.as_ref())
        .map_err(|e| format!("write {}: {e}", path.display()))
}

#[cfg(test)]
mod build_tests {
    use super::*;
    use crate::meta::ProfileName;

    fn key_of(
        name: &str,
        meta: &KernelMeta,
        strict: bool,
        has_input: bool,
        source: &[u8],
    ) -> String {
        let cap = SpaceCap::new(0);
        let dir = std::env::temp_dir().join(format!("fitshc-keytest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join(format!("{name}.rs"));
        std::fs::write(&src, source).unwrap();
        let req = KernelBuildRequest {
            name,
            source_path: &src,
            meta,
            has_input,
            cap: &cap,
            strict,
            cache_root: None,
            no_cache: false,
            rustc_pin: None,
            versions: None,
        };
        let recipe = meta.profile.recipe(strict);
        let mut flags = base_rustflags(Path::new("container.ld"), &src);
        if let Some(tf) = recipe.target_features {
            flags.push(format!("-Ctarget-feature={tf}"));
        }
        req.cache_key(
            &recipe,
            &flags.join("\x1f"),
            &("rustc 1.92.0".into(), "cargo 1.92.0".into()),
        )
    }

    #[test]
    fn cache_key_moves_with_every_input() {
        let meta = KernelMeta::default();
        let src: &[u8] = b"pub fn kernel(_: &[u8], _: &mut [u8]) -> usize { 0 }";
        let base = key_of("kernel", &meta, false, true, src);

        assert_ne!(
            base,
            key_of(
                "kernel",
                &KernelMeta {
                    input_max: 64,
                    ..KernelMeta::default()
                },
                false,
                true,
                src
            ),
            "metadata change must change the key"
        );
        assert_ne!(
            base,
            key_of("kernel", &meta, true, true, src),
            "strict must change the key"
        );
        assert_ne!(
            base,
            key_of("other", &meta, false, true, src),
            "kernel name must change the key"
        );
        assert_ne!(
            base,
            key_of("kernel", &meta, false, false, src),
            "has_input must change the key (wrapper ABI differs)"
        );
        assert_ne!(
            base,
            key_of(
                "kernel",
                &meta,
                false,
                true,
                b"pub fn kernel(_: &[u8], _: &mut [u8]) -> usize { 1 }"
            ),
            "source change must change the key"
        );
        assert_ne!(
            base,
            key_of(
                "kernel",
                &KernelMeta {
                    profile: ProfileName::Rv64imc,
                    ..KernelMeta::default()
                },
                false,
                true,
                src
            ),
            "profile change must change the key"
        );
    }

    #[test]
    fn cache_key_tracks_ambient_wrapper_envs() {
        // The wrapper envs are scrubbed from the cargo child (they must not
        // reach the build), but a changed ambient wrapper still has to move
        // the key (audit A1 IA-BUILD-07).
        let meta = KernelMeta::default();
        let src: &[u8] = b"pub fn kernel(_: &[u8], _: &mut [u8]) -> usize { 0 }";
        // SAFETY: no other test in this process reads or writes
        // RUSTC_WRAPPER / RUSTC_WORKSPACE_WRAPPER.
        unsafe {
            std::env::remove_var("RUSTC_WRAPPER");
            std::env::remove_var("RUSTC_WORKSPACE_WRAPPER");
        }
        let base = key_of("kernel", &meta, false, true, src);
        // SAFETY: as above.
        unsafe {
            std::env::set_var("RUSTC_WRAPPER", "/bin/false");
        }
        let with_wrapper = key_of("kernel", &meta, false, true, src);
        // SAFETY: as above.
        unsafe {
            std::env::set_var("RUSTC_WORKSPACE_WRAPPER", "/usr/bin/other-wrapper");
        }
        let with_both = key_of("kernel", &meta, false, true, src);
        // SAFETY: as above; restore the ambient state for later tests.
        unsafe {
            std::env::remove_var("RUSTC_WRAPPER");
            std::env::remove_var("RUSTC_WORKSPACE_WRAPPER");
        }
        assert_ne!(
            base, with_wrapper,
            "RUSTC_WRAPPER must be part of the build key"
        );
        assert_ne!(
            with_wrapper, with_both,
            "RUSTC_WORKSPACE_WRAPPER must be part of the build key"
        );
    }

    #[test]
    fn dep_info_parser_handles_quoting_and_continuations() {
        // Makefile dep-info quotes paths that contain spaces; unquoted
        // entries never contain whitespace.
        let dir = Path::new("/build");
        let text = "/build/out.elf: src/main.rs \\\n  \"/path with space/kernel.rs\" \\\n  \"/quoted path/helpers.rs\" \\\n  /build/target/x/release/libcore.rlib\n";
        let deps = parse_dep_info(text, dir);
        let names: Vec<String> = deps.iter().map(|p| p.display().to_string()).collect();
        assert!(
            names.contains(&"/build/src/main.rs".to_string()),
            "{names:?}"
        );
        assert!(
            names.contains(&"/path with space/kernel.rs".to_string()),
            "{names:?}"
        );
        assert!(
            names.contains(&"/quoted path/helpers.rs".to_string()),
            "{names:?}"
        );
        assert!(
            names.contains(&"/build/target/x/release/libcore.rlib".to_string()),
            "{names:?}"
        );
    }

    #[test]
    fn deps_json_roundtrip_detects_change() {
        let dir = std::env::temp_dir().join(format!("fitshc-depstest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let helper = dir.join("helpers.rs");
        std::fs::write(&helper, b"pub const V: u8 = 1;").unwrap();
        let deps = vec![(helper.clone(), hash_of(&helper).unwrap())];
        let dj = dir.join("deps.json");
        write_deps_json(&dj, &deps).unwrap();
        assert!(deps_unchanged(&dj), "unchanged deps must hit");
        std::fs::write(&helper, b"pub const V: u8 = 2;").unwrap();
        assert!(!deps_unchanged(&dj), "changed dep must miss");
        std::fs::remove_file(&helper).unwrap();
        assert!(!deps_unchanged(&dj), "deleted dep must miss");
        assert!(
            !deps_unchanged(&dir.join("missing.json")),
            "no record must miss"
        );
    }

    #[test]
    fn dep_info_parser_skips_drive_and_filename_colons() {
        // Only `:` followed by whitespace separates target from deps. With an
        // empty base every absolute dependency is returned verbatim (also on
        // a non-Windows host).
        let deps = parse_dep_info(
            "C:\\build\\calc_kernel: C:\\build\\main.rs C:\\src\\helpers.rs\n",
            Path::new(""),
        );
        let names: Vec<String> = deps.iter().map(|p| p.display().to_string()).collect();
        assert_eq!(
            names,
            vec![
                "C:\\build\\main.rs".to_string(),
                "C:\\src\\helpers.rs".to_string()
            ]
        );

        // A colon inside a Unix file name is not the rule separator.
        let deps = parse_dep_info("/b/out: /s/a:b.rs /s/helpers.rs\n", Path::new(""));
        let names: Vec<String> = deps.iter().map(|p| p.display().to_string()).collect();
        assert_eq!(
            names,
            vec!["/s/a:b.rs".to_string(), "/s/helpers.rs".to_string()]
        );
    }

    #[test]
    fn target_stem_trims_json_and_separators() {
        assert_eq!(
            target_stem("/abs/dir/riscv64im_zicclsm.json", "x"),
            "riscv64im_zicclsm"
        );
        assert_eq!(
            target_stem("riscv64imac-unknown-none-elf", "x"),
            "riscv64imac-unknown-none-elf"
        );
        assert_eq!(target_stem("", "fallback.json"), "fallback");
    }

    #[test]
    fn rustc_pin_check_names_versions_and_install_command() {
        assert!(check_rustc_pin("1.85.0", "rustc 1.85.0 (hash 2025-01-01)").is_ok());
        let err = check_rustc_pin("1.85.0", "rustc 1.86.0 (hash 2025-01-01)").unwrap_err();
        assert!(err.contains("requires 1.85.0"), "{err}");
        assert!(err.contains("1.86.0"), "{err}");
        assert!(err.contains("rustup toolchain install 1.85.0"), "{err}");
        let err = check_rustc_pin("1.85.0", "garbage").unwrap_err();
        assert!(err.contains("cannot read a version"), "{err}");
    }

    /// The live gate: probe this machine's rustc (dynamically — never hard
    /// -code a version), pin it exactly, then demand a mismatching bump.
    #[test]
    fn rustc_pin_probe_accepts_local_and_rejects_bumped_version() {
        let line = rustc_version().expect("rustc --version runs");
        let local = version_segment(&line).expect("version segment").to_string();
        // The pin must be exact major.minor.patch — the local one is.
        assert_eq!(local.split('.').count(), 3, "local rustc {local}");
        assert!(check_rustc_pin(&local, &line).is_ok());
        // Probing under RUSTUP_TOOLCHAIN=<local> (the installed default)
        // finds the same toolchain.
        let pinned = tool_version("FITSHC_RUSTC", "rustc", Some(&local))
            .expect("probing the installed toolchain works");
        assert!(check_rustc_pin(&local, &pinned).is_ok());
        // A bumped patch version is refused with all three facts.
        let mut parts = local.split('.').map(str::to_string).collect::<Vec<_>>();
        let patch = parts[2].parse::<u32>().unwrap();
        parts[2] = (patch + 1).to_string();
        let bumped = parts.join(".");
        let err = check_rustc_pin(&bumped, &line).unwrap_err();
        assert!(err.contains(&format!("requires {bumped}")), "{err}");
        assert!(err.contains(&local), "{err}");
        assert!(
            err.contains(&format!("rustup toolchain install {bumped}")),
            "{err}"
        );
    }

    #[test]
    fn scan_kernel_dir_finds_nested_rs_only() {
        let dir = std::env::temp_dir().join(format!("fitshc-scantest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::create_dir_all(dir.join("target")).unwrap();
        std::fs::write(dir.join("hash.rs"), b"").unwrap();
        std::fs::write(dir.join("sub/helpers.rs"), b"").unwrap();
        std::fs::write(dir.join(".git/x.rs"), b"").unwrap();
        std::fs::write(dir.join("target/y.rs"), b"").unwrap();
        std::fs::write(dir.join("notes.txt"), b"").unwrap();
        let found = scan_kernel_dir(&dir);
        let names: Vec<String> = found
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert!(names.contains(&"hash.rs".to_string()));
        assert!(names.contains(&"helpers.rs".to_string()));
        assert!(!names.iter().any(|n| n == "x.rs" || n == "y.rs"));
    }

    // ---- B1 cache gate: the FITSHC_NO_CACHE value set, the shared-entry
    // hit path and the private rebuild faces. ONE test: it is this
    // process's sole FITSHC_NO_CACHE mutator and the only test that runs
    // builds (which read the variable), so the ambient-env race the SAFETY
    // comments below name is closed by construction.

    /// A plain-Rust kernel with only lexer-friendly tokens (no `#`, no
    /// `..` — the file is scanned for its `// fitshc:` header) on the
    /// builtin-target profile (`rv64imc`, non-strict — no build-std), so
    /// the probe build compiles just the wrapper crate.
    const CACHE_PROBE_KERNEL: &str = "\
// fitshc: profile = rv64imc
pub fn kernel(input: &[u8], out: &mut [u8]) -> usize {
    let n = if input.len() < out.len() { input.len() } else { out.len() };
    let mut i = 0;
    while i < n {
        out[i] = input[i];
        i += 1;
    }
    n
}
";

    /// The build cap the real kernel path uses (`format_space_cap`):
    /// engine-max memory, u16 IO ceilings.
    fn probe_cap() -> SpaceCap {
        let mut cap = SpaceCap::new(0);
        cap.calc_mem_kib_max = vm::calc::container::CALC_MEM_KIB_ENGINE_MAX;
        cap.calc_image_max = u16::MAX as usize;
        cap.call_data_size = u16::MAX as usize;
        cap.value_size = u16::MAX as usize;
        cap
    }

    fn probe_request<'a>(
        src: &'a Path,
        cap: &'a SpaceCap,
        meta: &'a KernelMeta,
        cache_root: Option<PathBuf>,
        no_cache: bool,
    ) -> KernelBuildRequest<'a> {
        KernelBuildRequest {
            name: "kernel",
            source_path: src,
            meta,
            has_input: true,
            cap,
            strict: false,
            cache_root,
            no_cache,
            rustc_pin: None,
            versions: None,
        }
    }

    #[test]
    fn cache_gate_env_values_second_build_hits_and_flag_rebuilds_privately() {
        // The env value set (the `--no-cache` twin): exactly the truthy
        // spellings gate, everything else (incl. `0`/`false`/empty) does
        // not — and an unset variable leaves the shared cache on.
        let meta = KernelMeta {
            profile: ProfileName::Rv64imc,
            ..KernelMeta::default()
        };
        // SAFETY: this test is the process's only FITSHC_NO_CACHE mutator;
        // each value is restored before the build faces below run.
        unsafe {
            std::env::remove_var("FITSHC_NO_CACHE");
        }
        assert!(!env_forces_no_cache(), "unset must keep the cache on");
        for v in ["1", "true", "TRUE", "yes", "YES", " true "] {
            // SAFETY: sole mutator (see above).
            unsafe {
                std::env::set_var("FITSHC_NO_CACHE", v);
            }
            assert!(
                env_forces_no_cache(),
                "truthy {v:?} must gate (value is trimmed)"
            );
        }
        for v in ["0", "false", "", "True", "Yes", "on", "  "] {
            // SAFETY: sole mutator (see above).
            unsafe {
                std::env::set_var("FITSHC_NO_CACHE", v);
            }
            assert!(!env_forces_no_cache(), "non-truthy {v:?} must not gate");
        }
        // SAFETY: sole mutator (see above) — cleared for the build faces.
        unsafe {
            std::env::remove_var("FITSHC_NO_CACHE");
        }

        // One real build trio over one cache root: cold miss publishes the
        // entry, the second build hits it byte-identically, and the
        // `--no-cache` flag rebuilds in a private throwaway tree (no hit,
        // nothing published — the env gate rides the same branch).
        let root = std::env::temp_dir().join(format!("fitshc-b1-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let src_dir = std::env::temp_dir().join(format!("fitshc-b1-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&src_dir);
        std::fs::create_dir_all(&src_dir).unwrap();
        let src = src_dir.join("kernel.rs");
        std::fs::write(&src, CACHE_PROBE_KERNEL).unwrap();
        let cap = probe_cap();

        let first = probe_request(&src, &cap, &meta, Some(root.clone()), false)
            .build()
            .expect("cold kernel build runs");
        assert!(!first.cache_hit, "cold build must miss");
        assert!(first.build_dir_retained, "the entry is published");
        let entry = root.join(format!("k-{}", first.cache_key));
        assert!(entry.join("out").join("cache.key").is_file());
        assert!(entry.join("out").join("deps.json").is_file());
        assert!(entry.join("out").join("kernel.hcf1").is_file());
        assert!(
            root.join("target").is_dir(),
            "shared target dir lives in the cache root"
        );

        let second = probe_request(&src, &cap, &meta, Some(root.clone()), false)
            .build()
            .expect("warm kernel build runs");
        assert!(
            second.cache_hit,
            "the second build must hit the shared entry"
        );
        assert_eq!(
            second.elf_sha256, first.elf_sha256,
            "hit returns the stored image"
        );
        assert_eq!(second.cache_key, first.cache_key);
        assert_eq!(
            second.build_dir, entry,
            "the hit resolves to the shared entry"
        );

        let flagged = probe_request(&src, &cap, &meta, Some(root.clone()), true)
            .build()
            .expect("no-cache build runs");
        assert!(
            !flagged.cache_hit,
            "--no-cache must not read the shared entry"
        );
        assert!(
            !flagged.build_dir_retained,
            "--no-cache keeps a private throwaway tree"
        );
        assert_ne!(
            flagged.build_dir, entry,
            "the private build never resolves to the shared entry"
        );
        assert!(
            flagged.build_dir.starts_with(std::env::temp_dir()),
            "the throwaway tree lives under the system temp dir"
        );

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&src_dir);
    }
}
