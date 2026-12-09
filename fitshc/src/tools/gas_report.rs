//! F9.6 (REQ-27) — gas aggregation over test lock files.
//!
//! `fitshc gas-report <lock|dir>... [--json] [--segments]` reads the lock
//! files **only** (never writes, never runs a test) and aggregates the
//! `gas = compute A resource B storage C` triplet:
//!
//! - per segment: one row per `[section::root]` / `[section::root#N]` block;
//! - per entry root: `section::root` with the `#N` blocks summed;
//! - per file and grand total.
//!
//! Lock parsing is deliberately tolerant so this tool survives the parallel
//! lock-v2 work: the magic may be `v1` or `v2`, header chunks it does not
//! know are ignored (never an error), and every entry line except `gas` is
//! ignored. A `gas` line may carry extra `key value` pairs after the three
//! pinned buckets; unknown pairs are ignored as well.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// One lock file's gas buckets (all counters are u64 sums; accumulation
/// across entries is checked — IA-TESTRT-03).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Gas {
    pub compute: u64,
    pub resource: u64,
    pub storage: u64,
}

impl Gas {
    /// Checked accumulation (IA-TESTRT-03): this read-only tool aggregates
    /// lock files it does not control, and legal u64 gas values can sum
    /// past u64. That is a directed error naming the bucket — never the
    /// old `attempt to add with overflow` panic, and never a silently
    /// saturated (wrong) total either: a report's numbers must be true.
    /// The tool's "tolerant parsing" law is about lock CONTENT (unknown
    /// lines and keys are ignored), not about papering over overflow.
    pub fn add(&mut self, other: Gas) -> Result<(), String> {
        let compute = self
            .compute
            .checked_add(other.compute)
            .ok_or_else(|| gas_overflow("compute", self.compute, other.compute))?;
        let resource = self
            .resource
            .checked_add(other.resource)
            .ok_or_else(|| gas_overflow("resource", self.resource, other.resource))?;
        let storage = self
            .storage
            .checked_add(other.storage)
            .ok_or_else(|| gas_overflow("storage", self.storage, other.storage))?;
        self.compute = compute;
        self.resource = resource;
        self.storage = storage;
        Ok(())
    }

    /// Display total: saturating (IA-TESTRT-03). A single lock line may
    /// legally carry buckets whose sum exceeds u64; the renderer must not
    /// panic on it. Cross-entry accumulation stays checked in [`Gas::add`]
    /// — saturation here is only ever reachable for ONE segment's own
    /// line, where there is nothing to accumulate against.
    pub fn total(&self) -> u64 {
        self.compute
            .saturating_add(self.resource)
            .saturating_add(self.storage)
    }
}

fn gas_overflow(bucket: &str, a: u64, b: u64) -> String {
    format!(
        "gas sum overflow: {bucket} {a} + {b} exceeds the u64 maximum {}",
        u64::MAX
    )
}

/// One lock `[id]` block (one execution segment).
#[derive(Debug, Clone)]
pub struct SegmentGas {
    pub id: String,
    pub gas: Gas,
    /// Whether the block carried a `gas = ...` line at all (settings-only
    /// segments carry none — they contribute zero, which is not the same as
    /// a missing measurement).
    pub has_gas_line: bool,
}

/// Aggregated figures of one entry root (`section::root`, `#N` summed).
#[derive(Debug, Clone)]
pub struct RootGas {
    pub id: String,
    pub segments: usize,
    pub gas: Gas,
}

#[derive(Debug, Clone)]
pub struct FileGas {
    pub path: PathBuf,
    pub roots: Vec<RootGas>,
    pub segments: Vec<SegmentGas>,
    pub totals: Gas,
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub files: Vec<FileGas>,
    pub totals: Gas,
}

impl Report {
    pub fn segment_count(&self) -> usize {
        self.files.iter().map(|f| f.segments.len()).sum()
    }

    pub fn root_count(&self) -> usize {
        self.files.iter().map(|f| f.roots.len()).sum()
    }
}

/// One parsed lock file, reduced to what the aggregator needs.
#[derive(Debug, Clone)]
pub struct ParsedLock {
    /// `v1`, `v2`, ... (the digits of the magic line).
    pub version: String,
    pub segments: Vec<SegmentGas>,
}

/// Parse a lock file tolerantly (v1/v2, unknown header chunks and unknown
/// entry lines are ignored). Errors are limited to "this is not a lock file"
/// and malformed numbers on a `gas = ...` line.
pub fn parse_lock(text: &str) -> Result<ParsedLock, String> {
    let mut lines = text.lines();
    let magic = lines.next().unwrap_or("").trim_end();
    let version = magic
        .strip_prefix("# fitshc test lock v")
        .ok_or_else(|| format!("not a fitshc lock file: first line is '{magic}'"))?;
    if version.is_empty() || !version.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!(
            "not a fitshc lock file: unrecognized magic version '{magic}'"
        ));
    }
    // The environment header (`# fitshc …`) is not a gas carrier and is
    // ignored like any other non-`gas`/non-entry line — deliberately not
    // consumed blindly, so a lock without a header still yields its entries.
    let mut segments: Vec<SegmentGas> = Vec::new();
    let mut current: Option<SegmentGas> = None;
    for (lineno, line) in lines.enumerate() {
        let lineno = lineno + 2; // 1-based, magic already consumed
        if line.is_empty() {
            continue;
        }
        if let Some(id) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            if id.is_empty() {
                return Err(format!("line {lineno}: empty entry id"));
            }
            if let Some(seg) = current.take() {
                segments.push(seg);
            }
            current = Some(SegmentGas {
                id: id.to_string(),
                gas: Gas::default(),
                has_gas_line: false,
            });
        } else if let Some(rest) = line.strip_prefix("gas ") {
            let seg = current
                .as_mut()
                .ok_or_else(|| format!("line {lineno}: gas line before first [entry]"))?;
            let triplet =
                parse_gas_line(rest).map_err(|e| format!("line {lineno}: {e} (line: '{line}')"))?;
            seg.gas
                .add(triplet)
                .map_err(|e| format!("line {lineno}: {e} (line: '{line}')"))?;
            seg.has_gas_line = true;
        }
        // Every other line (result/log/change/setting/height/revert) is not
        // a gas carrier — ignored by design.
    }
    if let Some(seg) = current.take() {
        segments.push(seg);
    }
    Ok(ParsedLock {
        version: version.to_string(),
        segments,
    })
}

/// Parse the tail of `gas = compute A resource B storage C`. Unknown tokens
/// are ignored; a known key with a non-numeric value is an error.
fn parse_gas_line(rest: &str) -> Result<Gas, String> {
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
    let mut gas = Gas::default();
    let mut it = rest.split_whitespace();
    while let Some(key) = it.next() {
        let value = match key {
            "compute" => &mut gas.compute,
            "resource" => &mut gas.resource,
            "storage" => &mut gas.storage,
            _ => continue, // v2 may append more pairs; ignore them
        };
        let raw = it
            .next()
            .ok_or_else(|| format!("gas key '{key}' has no value"))?;
        *value = raw
            .parse::<u64>()
            .map_err(|_| format!("gas key '{key}': '{raw}' is not a u64"))?;
    }
    Ok(gas)
}

fn base_id(id: &str) -> &str {
    id.rsplit_once('#').map(|(b, _)| b).unwrap_or(id)
}

/// Aggregate one parsed lock into per-root rows (first-seen id order, which
/// is the lock's sorted `section::root` order). Errors when the gas sums
/// overflow u64 (IA-TESTRT-03 — directed, never a panic).
pub fn aggregate(parsed: &ParsedLock) -> Result<(Vec<RootGas>, Gas), String> {
    let mut order: Vec<String> = Vec::new();
    let mut acc: BTreeMap<String, RootGas> = BTreeMap::new();
    let mut totals = Gas::default();
    for seg in &parsed.segments {
        totals.add(seg.gas)?;
        let base = base_id(&seg.id).to_string();
        match acc.get_mut(&base) {
            Some(root) => {
                root.segments += 1;
                root.gas.add(seg.gas)?;
            }
            None => {
                order.push(base.clone());
                acc.insert(
                    base.clone(),
                    RootGas {
                        id: base,
                        segments: 1,
                        gas: seg.gas,
                    },
                );
            }
        }
    }
    // Preserve first-seen order (lock files are already sorted).
    let roots: Vec<RootGas> = order.into_iter().filter_map(|id| acc.remove(&id)).collect();
    Ok((roots, totals))
}

/// Load one lock file into a [`FileGas`].
pub fn load_file(path: &Path) -> Result<FileGas, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let parsed = parse_lock(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let (roots, totals) = aggregate(&parsed).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(FileGas {
        path: path.to_path_buf(),
        roots,
        segments: parsed.segments,
        totals,
    })
}

/// A directory argument expands to every `*.lock` file that looks like a
/// fitshc test lock (`<...>.test.*.lock` / `<...>.test.lock`), recursively.
pub fn collect_lock_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
            .map_err(|e| format!("reading {}: {e}", dir.display()))?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                walk(&p, out)?;
            } else if is_lock_name(&p) {
                out.push(p);
            }
        }
        Ok(())
    }
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !path.exists() {
        return Err(format!(
            "no such lock file or directory: {}",
            path.display()
        ));
    }
    let mut out = Vec::new();
    walk(path, &mut out)?;
    Ok(out)
}

fn is_lock_name(p: &Path) -> bool {
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name.ends_with(".lock") && name.contains(".test.")
}

/// Build the full report over a list of lock files.
pub fn build_report(paths: &[PathBuf]) -> Result<Report, String> {
    let mut report = Report::default();
    for p in paths {
        let file = load_file(p)?;
        report
            .totals
            .add(file.totals)
            .map_err(|e| format!("{}: {e}", p.display()))?;
        report.files.push(file);
    }
    Ok(report)
}

fn gas_cells(g: &Gas) -> (String, String, String, String) {
    (
        g.compute.to_string(),
        g.resource.to_string(),
        g.storage.to_string(),
        g.total().to_string(),
    )
}

/// Text rendering (the default surface; `--json` is the machine one).
pub fn render_text(report: &Report, show_segments: bool) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "gas report: {} file(s), {} root(s), {} segment(s)\n",
        report.files.len(),
        report.root_count(),
        report.segment_count()
    ));
    for file in &report.files {
        out.push_str(&format!("\n{}\n", file.path.display()));
        out.push_str(&format!(
            "  {:<48} {:>5} {:>10} {:>10} {:>10} {:>10}\n",
            "root", "segs", "compute", "resource", "storage", "total"
        ));
        for root in &file.roots {
            let (c, r, s, t) = gas_cells(&root.gas);
            out.push_str(&format!(
                "  {:<48} {:>5} {:>10} {:>10} {:>10} {:>10}\n",
                truncate(&root.id, 48),
                root.segments,
                c,
                r,
                s,
                t
            ));
        }
        let (c, r, s, t) = gas_cells(&file.totals);
        out.push_str(&format!(
            "  {:<48} {:>5} {:>10} {:>10} {:>10} {:>10}\n",
            "TOTAL",
            file.segments.len(),
            c,
            r,
            s,
            t
        ));
        if show_segments {
            out.push_str(&format!(
                "  {:<48} {:>5} {:>10} {:>10} {:>10} {:>10}\n",
                "segment", "", "compute", "resource", "storage", "total"
            ));
            for seg in &file.segments {
                let (c, r, s, t) = gas_cells(&seg.gas);
                let id = if seg.has_gas_line {
                    seg.id.clone()
                } else {
                    format!("{} [no gas line]", seg.id)
                };
                out.push_str(&format!(
                    "  {:<48} {:>5} {:>10} {:>10} {:>10} {:>10}\n",
                    truncate(&id, 48),
                    "",
                    c,
                    r,
                    s,
                    t
                ));
            }
        }
    }
    let (c, r, s, t) = gas_cells(&report.totals);
    out.push_str(&format!(
        "\n{:<50} {:>5} {:>10} {:>10} {:>10} {:>10}\n",
        "ALL FILES", "", c, r, s, t
    ));
    out
}

fn truncate(s: &str, width: usize) -> String {
    if s.chars().count() <= width {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(width.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

fn gas_json(g: &Gas) -> serde_json::Value {
    serde_json::json!({
        "compute": g.compute,
        "resource": g.resource,
        "storage": g.storage,
        "total": g.total(),
    })
}

pub fn render_json(report: &Report, show_segments: bool) -> String {
    let files: Vec<serde_json::Value> = report
        .files
        .iter()
        .map(|f| {
            let roots: Vec<serde_json::Value> = f
                .roots
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "id": r.id,
                        "segments": r.segments,
                        "compute": r.gas.compute,
                        "resource": r.gas.resource,
                        "storage": r.gas.storage,
                        "total": r.gas.total(),
                    })
                })
                .collect();
            let mut doc = serde_json::json!({
                "path": f.path.display().to_string(),
                "roots": roots,
                "totals": gas_json(&f.totals),
            });
            if show_segments {
                let segs: Vec<serde_json::Value> = f
                    .segments
                    .iter()
                    .map(|s| {
                        serde_json::json!({
                            "id": s.id,
                            "has_gas_line": s.has_gas_line,
                            "compute": s.gas.compute,
                            "resource": s.gas.resource,
                            "storage": s.gas.storage,
                            "total": s.gas.total(),
                        })
                    })
                    .collect();
                doc["segments"] = serde_json::json!(segs);
            }
            doc
        })
        .collect();
    let doc = serde_json::json!({
        "files": files,
        "totals": gas_json(&report.totals),
        "segments": report.segment_count(),
        "roots": report.root_count(),
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

/// CLI entry point (`fitshc gas-report ...`).
pub fn cmd(args: &[String]) -> Result<(), String> {
    let mut json = false;
    let mut show_segments = false;
    let mut paths: Vec<PathBuf> = Vec::new();
    for a in args {
        match a.as_str() {
            "--json" => json = true,
            "--segments" => show_segments = true,
            "-h" | "--help" => {
                println!(
                    "usage: fitshc gas-report <lock-file-or-dir>... [--json] [--segments]\n\
                     \n\
                     Read-only aggregation of the lock files' gas buckets:\n\
                     \x20   gas = compute A resource B storage C\n\
                     A directory expands to every *.test.* lock below it.\n\
                     \x20   --json      print one JSON document instead of the table\n\
                     \x20   --segments  also list one row per lock segment (section::root#N)"
                );
                return Ok(());
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown flag '{other}' for `fitshc gas-report`"));
            }
            _ => paths.push(PathBuf::from(a)),
        }
    }
    if paths.is_empty() {
        return Err(
            "usage: fitshc gas-report <lock-file-or-dir>... [--json] [--segments]".to_string(),
        );
    }
    let mut files: Vec<PathBuf> = Vec::new();
    for p in &paths {
        for f in collect_lock_files(p)? {
            if !files.contains(&f) {
                files.push(f);
            }
        }
    }
    if files.is_empty() {
        return Err(format!(
            "no lock files found under: {}",
            paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let report = build_report(&files)?;
    if json {
        println!("{}", render_json(&report, show_segments));
    } else {
        print!("{}", render_text(&report, show_segments));
    }
    Ok(())
}

#[cfg(test)]
mod gas_report_tests {
    use super::*;

    const V1: &str = "\
# fitshc test lock v1
# fitshc 1.0.0  params mainnet deadbeef  height 100000  kernels 

[s::a]
gas = compute 10 resource 20 storage 30
result = ok

[s::a#2]
gas = compute 1 resource 2 storage 3
result = ok

[s::b]
hac alice = 1:248
result = ok
";

    #[test]
    fn parses_v1_and_aggregates_segments_per_root() {
        let p = parse_lock(V1).unwrap();
        assert_eq!(p.version, "1");
        assert_eq!(p.segments.len(), 3);
        let (roots, totals) = aggregate(&p).unwrap();
        assert_eq!(roots.len(), 2);
        assert_eq!(roots[0].id, "s::a");
        assert_eq!(roots[0].segments, 2);
        assert_eq!(
            roots[0].gas,
            Gas {
                compute: 11,
                resource: 22,
                storage: 33
            }
        );
        assert_eq!(roots[1].id, "s::b");
        assert!(!p.segments[2].has_gas_line);
        assert_eq!(
            totals,
            Gas {
                compute: 11,
                resource: 22,
                storage: 33
            }
        );
        assert_eq!(totals.total(), 66);
    }

    #[test]
    fn tolerates_v2_headers_and_unknown_fields() {
        let v2 = "\
# fitshc test lock v2
# fitshc 1.1.0  params mainnet deadbeef  height 100000  kernels aabb  flavor release  extra chunk

[s::a]
gas = compute 5 resource 6 storage 7 priority 9
revert = require failed: 401
result = ok
";
        let p = parse_lock(v2).unwrap();
        assert_eq!(p.version, "2");
        assert_eq!(p.segments.len(), 1);
        assert_eq!(
            p.segments[0].gas,
            Gas {
                compute: 5,
                resource: 6,
                storage: 7
            }
        );
    }

    #[test]
    fn headerless_lock_still_yields_entries() {
        let text = "# fitshc test lock v1\n[s::a]\ngas = compute 2 resource 3 storage 4\n";
        let p = parse_lock(text).unwrap();
        assert_eq!(p.segments.len(), 1);
        assert_eq!(
            p.segments[0].gas,
            Gas {
                compute: 2,
                resource: 3,
                storage: 4
            }
        );
    }

    #[test]
    fn rejects_non_lock_and_bad_gas_numbers() {
        assert!(parse_lock("hello\n").is_err());
        assert!(parse_lock("# fitshc test lock vX\n# x\n").is_err());
        let bad = "# fitshc test lock v1\n# fitshc 1.0.0  params mainnet x  height 1  kernels \n[s::a]\ngas = compute NaN resource 1 storage 1\n";
        assert!(parse_lock(bad).is_err());
        let orphan = "# fitshc test lock v1\n# fitshc 1.0.0  params mainnet x  height 1  kernels \ngas = compute 1 resource 1 storage 1\n";
        assert!(parse_lock(orphan).is_err());
    }

    // ------------------------------------------------------------------
    // IA-TESTRT-03: aggregation of LEGAL u64 gas values used to panic
    // ("attempt to add with overflow") — a read-only report tool must
    // never abort on its input. Cross-entry accumulation is a directed
    // error naming the bucket; the per-segment display total saturates.
    // The "tolerant parsing" law is about lock CONTENT (unknown lines and
    // keys are ignored), not about printing silently wrong sums.
    // ------------------------------------------------------------------

    /// Two full-value u64 triplets (the A2 `overflow.lock` probe): the
    /// file-level report must be a directed overflow error, not a panic.
    #[test]
    fn full_value_buckets_error_instead_of_overflowing() {
        let dir =
            std::env::temp_dir().join(format!("fitshc-gas-report-overflow-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("overflow.test.fitsh.lock");
        std::fs::write(
            &lock,
            "\
# fitshc test lock v1
# fitshc 1.0.0  params mainnet deadbeef  height 100000  kernels

[s::a]
gas = compute 18446744073709551615 resource 18446744073709551615 storage 18446744073709551615
result = ok

[s::b]
gas = compute 1 resource 1 storage 1
result = ok
",
        )
        .unwrap();
        let err = build_report(&[lock]).expect_err("must be a directed overflow error");
        assert!(err.contains("overflow"), "{err}");
        assert!(err.contains("compute"), "{err}");
        assert!(err.contains("u64"), "{err}");
    }

    /// A single gas line whose buckets are individually legal but sum
    /// above u64 cannot panic the renderer either — the display total
    /// saturates (per-entry accumulation is still checked).
    #[test]
    fn display_total_saturates_instead_of_panicking() {
        let g = Gas {
            compute: u64::MAX,
            resource: 1,
            storage: 0,
        };
        assert_eq!(g.total(), u64::MAX);
        // Sanity: ordinary totals stay exact.
        assert_eq!(
            Gas {
                compute: 10,
                resource: 20,
                storage: 30
            }
            .total(),
            60
        );
    }
}
