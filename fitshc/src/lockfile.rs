//! T6: `<stem>.test.lock` — text lock file, sorted by `<section>::<test>` (and by
//! step index for multi-step tests), byte-stable across runs.
//!
//! Layout (PLAN lock file, **v2** since FIX WP4 / C-3):
//!
//! ```text
//! # fitshc test lock v2
//! # fitshc 0.1.0  params mainnet <params hash>  height 100000  kernels <id, ..>
//!
//! [in_or_out::do_swap]
//! gas = compute 900 resource 34 storage 300
//! revert = require failed: 401
//! log Pool 0x01 0x0a
//! hac alice 100:248 -> 99:248
//! storage Pool 0x01 = 1000 -> 900
//! result = ok
//! ```
//!
//! Version v2 (FIX WP4, decision C-3) adds exactly one line kind — `revert` —
//! written only for a segment whose submission receipt failed (the error text
//! the test itself sees as `r["error"]`, newlines escaped as `\n`). A passing
//! segment has no `revert` line, so positive segments are byte-identical
//! between v1 and v2 apart from the magic line. Writing always emits v2;
//! **v1 files remain readable** (read-only compatibility — they parse, but any
//! rewrite upgrades the file to v2).
//!
//! Line grammar pinned here (see the pinned-semantics section of PLAN T6):
//! - `result = ok` or the full error text (newlines escaped as `\n`)
//! - `gas = compute A resource B storage C` — transaction steps only
//! - `revert = <receipt error text>` — failed submits only, right after `gas`
//! - `log <emitter> <topic> <values..>` in emission order
//! - changes: `hac|sat|hacd|asset <who> [serial] <from> -> <to>` and
//!   `storage <contract> <key> = <from> -> <to>`; `edition <contract>
//!   <from> -> <to>` for contract version bumps
//! - direct settings (balance/storage steps): `hac carol = 8:248`,
//!   `storage Pool 0x01 = 10` (no `->`)
//! - `height <N>` — execution height of the step
//! - non-transaction steps (advance / balance / storage) carry no `gas`
//!   and no `log` lines

/// Lock parse mode (T16): Strict = test compare; Tolerant = gas_report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Strict,
    Tolerant,
}

use std::cmp::Ordering;
use std::collections::BTreeSet;

/// Written magic (FIX WP4 / C-3: the failed-receipt `revert` line bumped the
/// format to v2).
pub const MAGIC: &str = "# fitshc test lock v2";

/// The retired magic, still accepted on read (read-only compatibility: a v1
/// file parses, and the next rewrite upgrades it to [`MAGIC`]).
pub const MAGIC_V1: &str = "# fitshc test lock v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockHeader {
    pub fitshc_version: String,
    pub params_hash: String,
    pub height: u64,
    pub kernels: Vec<String>,
    /// CHANGES C4 (ruling IV-3): the guard level that produced the pinned
    /// bytes. Levels are policy — the same source at different levels
    /// compiles to DIFFERENT artifacts, so a lock that did not pin the level
    /// would be ambiguous across levels. Rendered as a `guard L<N>` header
    /// chunk; older locks without the chunk read back as the compiler
    /// default L2 (read-only compatibility — the next rewrite pins it).
    pub guard_level: vm::lang::syntax::GuardLevel,
    /// C9 wire-B (plan task 10): the run's burn records (rendered as `# burn
    /// ...` header lines — unit, template/relocation/output hashes,
    /// burned|recompiled + reason). Provenance only: `compare` ignores them
    /// (the entries pin the behavior — a binding that changes the artifact
    /// changes its receipts and the mismatch surfaces there). Empty on every
    /// pre-wire-B lock, so render and compare stay byte-neutral for them.
    pub burn: Vec<String>,
}

impl LockHeader {
    pub fn render(&self) -> String {
        format!(
            "# fitshc {}  params mainnet {}  height {}  kernels {}  guard {}",
            self.fitshc_version,
            self.params_hash,
            self.height,
            self.kernels.join(", "),
            self.guard_level.name()
        )
    }
}

/// One `[id]` block; `lines` are the body lines in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockEntry {
    pub id: String,
    pub lines: Vec<String>,
}

impl LockEntry {
    pub fn new(id: String) -> Self {
        LockEntry {
            id,
            lines: Vec::new(),
        }
    }

    pub fn push(&mut self, line: String) {
        self.lines.push(line);
    }

    pub fn result_ok(&mut self) {
        self.push("result = ok".to_string());
    }

    pub fn result_err(&mut self, err: &str) {
        let flat = err.replace('\n', "\\n");
        self.push(format!("result = {flat}"));
    }

    /// FIX WP4 / C-3: the failed submission receipt's error text — what the
    /// test observes as `r["error"]`. Newlines are escaped exactly like `result`
    /// so one lock line always means one receipt.
    pub fn revert(&mut self, err: &str) {
        let flat = err.replace('\n', "\\n");
        self.push(format!("revert = {flat}"));
    }

    pub fn gas(&mut self, compute: u64, resource: u64, storage: u64) {
        self.push(format!(
            "gas = compute {compute} resource {resource} storage {storage}"
        ));
    }

    pub fn log(&mut self, emitter: &str, parts: &[String]) {
        let mut line = format!("log {emitter}");
        for p in parts {
            line.push(' ');
            line.push_str(p);
        }
        self.push(line);
    }

    pub fn height(&mut self, h: u64) {
        self.push(format!("height {h}"));
    }

    /// `hac alice 100:248 -> 99:248` — change of a HAC balance.
    pub fn change(&mut self, kind: &str, who: &str, from: &str, to: &str) {
        self.push(format!("{kind} {who} {from} -> {to}"));
    }

    pub fn change_asset(&mut self, who: &str, serial: &str, from: &str, to: &str) {
        self.push(format!("asset {who} {serial} {from} -> {to}"));
    }

    pub fn change_storage(&mut self, contract: &str, key: &str, from: &str, to: &str) {
        self.push(format!("storage {contract} {key} = {from} -> {to}"));
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockFile {
    pub header: LockHeader,
    pub entries: Vec<LockEntry>,
}

impl LockFile {
    pub fn new(header: LockHeader) -> Self {
        LockFile {
            header,
            entries: Vec::new(),
        }
    }

    /// Sort entries by `(<section>::<test> base, step index)` — the PLAN-required
    /// order that parallel execution must not disturb.
    pub fn sort(&mut self) {
        self.entries
            .sort_by(|a, b| match (split_id(&a.id), split_id(&b.id)) {
                ((ab, Some(ai)), (bb, Some(bi))) => ab.cmp(&bb).then(ai.cmp(&bi)),
                ((ab, None), (bb, None)) => ab.cmp(&bb),
                ((ab, Some(_)), (bb, None)) => ab.cmp(&bb).then(Ordering::Greater),
                ((ab, None), (bb, Some(_))) => ab.cmp(&bb).then(Ordering::Less),
            });
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(MAGIC);
        out.push('\n');
        out.push_str(&self.header.render());
        out.push('\n');
        // C9 wire-B (plan task 10): the burn records ride under the header
        // line (provenance only; `compare` ignores them).
        for line in &self.header.burn {
            out.push_str(line);
            out.push('\n');
        }
        for e in &self.entries {
            out.push('\n');
            out.push('[');
            out.push_str(&e.id);
            out.push_str("]\n");
            for line in &e.lines {
                out.push_str(line);
                out.push('\n');
            }
        }
        out
    }

    pub fn parse(text: &str) -> Result<LockFile, String> {
        Self::parse_with(text, Mode::Strict)
    }

    /// T16: one parser, two modes. Strict = test compare (v1/v2 magic, full
    /// header required, unknown header chunks error). Tolerant = gas_report
    /// (any `vN` magic, unknown header chunks skipped, headerless ok).
    pub fn parse_with(text: &str, mode: Mode) -> Result<LockFile, String> {
        let all: Vec<&str> = text.lines().collect();
        let mut idx = 0usize;
        let first = all.get(idx).copied().unwrap_or("");
        idx += 1;
        let magic = first.trim_end();
        match mode {
            Mode::Strict => {
                // FIX WP4: v1 stays readable (read-only compatibility), v2 is
                // the written format; anything else is rejected loudly.
                if magic != MAGIC && magic != MAGIC_V1 {
                    return Err(format!(
                        "lock file: first line must be '{MAGIC}' (read-only v1 accepted as '{MAGIC_V1}'), got '{first}'"
                    ));
                }
            }
            Mode::Tolerant => {
                let ver = magic
                    .strip_prefix("# fitshc test lock v")
                    .ok_or_else(|| format!("not a fitshc lock file: first line is '{magic}'"))?;
                if ver.is_empty() || !ver.chars().all(|c| c.is_ascii_digit()) {
                    return Err(format!(
                        "not a fitshc lock file: unrecognized magic version '{magic}'"
                    ));
                }
            }
        }
        let mut header = match mode {
            Mode::Strict => {
                let header_line = all.get(idx).copied().unwrap_or("");
                idx += 1;
                parse_header(header_line)?
            }
            Mode::Tolerant => {
                // Header is optional; a bare `# fitshc …` line is parsed
                // tolerantly (unknown chunks skipped). Anything else before
                // the first `[entry]` is ignored except orphan `gas` lines.
                if let Some(line) = all.get(idx).copied() {
                    if line.starts_with("# fitshc ") {
                        idx += 1;
                        parse_header_tolerant(line)
                    } else {
                        default_tolerant_header()
                    }
                } else {
                    default_tolerant_header()
                }
            }
        };
        // C9 wire-B (plan task 10): `# burn ...` lines ride under the header
        // (provenance only). Older locks have none.
        while let Some(line) = all.get(idx) {
            if line.starts_with("# burn ") {
                header.burn.push((*line).to_string());
                idx += 1;
            } else {
                break;
            }
        }
        let mut entries = Vec::new();
        let mut current: Option<LockEntry> = None;
        for line in &all[idx..] {
            if line.is_empty() {
                continue;
            }
            if let Some(id) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                if let Some(entry) = current.take() {
                    entries.push(entry);
                }
                if id.is_empty() {
                    return Err(format!("lock file: duplicate or empty entry id '{id}'"));
                }
                if mode == Mode::Strict && entries.iter().any(|e| e.id == id) {
                    return Err(format!("lock file: duplicate or empty entry id '{id}'"));
                }
                current = Some(LockEntry::new(id.to_string()));
            } else if current.is_none() {
                match mode {
                    Mode::Strict => {
                        return Err(format!("lock file: content before first [entry]: '{line}'"));
                    }
                    Mode::Tolerant => {
                        // gas_report: orphan gas before an entry is an error;
                        // every other preamble line (comments, junk) is skipped.
                        if line.starts_with("gas ") {
                            return Err(format!(
                                "lock file: gas line before first [entry]: '{line}'"
                            ));
                        }
                    }
                }
            } else if let Some(entry) = current.as_mut() {
                entry.lines.push((*line).to_string());
            }
        }
        if let Some(entry) = current.take() {
            entries.push(entry);
        }
        Ok(LockFile { header, entries })
    }
}

fn parse_header(line: &str) -> Result<LockHeader, String> {
    parse_header_ex(line, Mode::Strict)
}

fn default_tolerant_header() -> LockHeader {
    LockHeader {
        fitshc_version: String::new(),
        params_hash: String::new(),
        height: 0,
        kernels: Vec::new(),
        guard_level: vm::lang::syntax::GuardLevel::L2,
        burn: Vec::new(),
    }
}

fn parse_header_tolerant(line: &str) -> LockHeader {
    parse_header_ex(line, Mode::Tolerant).unwrap_or_else(|_| default_tolerant_header())
}

fn parse_header_ex(line: &str, mode: Mode) -> Result<LockHeader, String> {
    let rest = line
        .strip_prefix("# fitshc ")
        .ok_or_else(|| format!("lock file: header must start with '# fitshc ', got '{line}'"))?;
    let mut fitshc_version = String::new();
    let mut params_hash = String::new();
    let mut height = None;
    let mut kernels = Vec::new();
    // CHANGES C4: absent on pre-C4 locks — reads back as the compiler
    // default L2 (read-only compatibility; the next rewrite pins it).
    let mut guard_level = vm::lang::syntax::GuardLevel::L2;
    // Split runs of two spaces, then key-value by single space.
    for chunk in rest.split("  ") {
        let chunk = chunk.trim();
        if chunk.is_empty() {
            continue;
        }
        if let Some(v) = chunk.strip_prefix("params mainnet ") {
            params_hash = v.trim().to_string();
        } else if let Some(v) = chunk.strip_prefix("height ") {
            match v.trim().parse::<u64>() {
                Ok(n) => height = Some(n),
                Err(_) if mode == Mode::Tolerant => {}
                Err(_) => {
                    return Err(format!("lock file: header height '{v}' is not an integer"));
                }
            }
        } else if let Some(v) = chunk
            .strip_prefix("kernels ")
            .or_else(|| (chunk == "kernels").then_some(""))
        {
            kernels = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        } else if let Some(v) = chunk.strip_prefix("guard ") {
            match vm::lang::syntax::GuardLevel::parse(v) {
                Some(l) => guard_level = l,
                None if mode == Mode::Tolerant => {}
                None => {
                    return Err(format!(
                        "lock file: header guard level '{v}' is not 0-3/L0-L3"
                    ));
                }
            }
        } else if height.is_none() && params_hash.is_empty() && fitshc_version.is_empty() {
            // The version is the first bare chunk.
            fitshc_version = chunk.to_string();
        } else if fitshc_version.is_empty() {
            fitshc_version = chunk.to_string();
        } else if mode == Mode::Strict {
            return Err(format!("lock file: unknown header chunk '{chunk}'"));
        }
        // Tolerant: unknown chunks are skipped (gas_report law).
    }
    if mode == Mode::Strict {
        if fitshc_version.is_empty() {
            return Err("lock file: header missing the fitshc version".to_string());
        }
        if params_hash.is_empty() {
            return Err("lock file: header missing 'params mainnet <hash>'".to_string());
        }
        let height = height.ok_or_else(|| "lock file: header missing 'height <N>'".to_string())?;
        Ok(LockHeader {
            fitshc_version,
            params_hash,
            height,
            kernels,
            guard_level,
            burn: Vec::new(),
        })
    } else {
        Ok(LockHeader {
            fitshc_version,
            params_hash,
            height: height.unwrap_or(0),
            kernels,
            guard_level,
            burn: Vec::new(),
        })
    }
}

/// Split `<section>::<test>` / `<section>::<test>#3` into base and step index.
fn split_id(id: &str) -> (String, Option<u32>) {
    match id.rsplit_once('#') {
        Some((base, idx)) => match idx.parse::<u32>() {
            Ok(n) => (base.to_string(), Some(n)),
            Err(_) => (id.to_string(), None),
        },
        None => (id.to_string(), None),
    }
}

/// Compare a fresh run against the locked file. Returns the list of
/// problems (empty = pass). `reject_new`: entries missing from the locked
/// file are failures (`--locked`); otherwise they are new tests.
///
/// BUILD-TEST-PLAN T7 (§10.9): `fitshc_version` no longer participates in
/// the comparison (both headers still render in full, so a mismatch report
/// shows the version like before) — a fitshc upgrade alone must not stale
/// every lock. `params_hash`, `height` and `kernels` still compare.
pub fn compare(current: &LockFile, locked: &LockFile, reject_new: bool) -> Vec<String> {
    compare_ex(current, locked, reject_new, false)
}

/// Like [`compare`], with optional height skip (T15 `--ignore-lock-height`).
pub fn compare_ex(
    current: &LockFile,
    locked: &LockFile,
    reject_new: bool,
    ignore_height: bool,
) -> Vec<String> {
    let mut problems = Vec::new();
    // (C9 wire-B: `header.burn` deliberately does not compare — the burn
    // records are provenance; the entries pin the behavior.)
    let height_same = ignore_height || current.header.height == locked.header.height;
    let header_same = current.header.params_hash == locked.header.params_hash
        && height_same
        && current.header.kernels == locked.header.kernels;
    if ignore_height && current.header.height != locked.header.height {
        problems.push(format!(
            "note: lock header height differs (was {}, now {}) — ignored by --ignore-lock-height",
            locked.header.height, current.header.height
        ));
        // notes are not failures — strip later? Plan: surface them in the
        // report. Keep as
        // non-failing by using a prefix that callers filter, OR push to a
        // separate channel. Simpler: print note via eprintln and don't
        // push to problems.
        problems.pop();
        eprintln!(
            "note: lock header height differs (was {}, now {}) — ignored by --ignore-lock-height",
            locked.header.height, current.header.height
        );
    }
    if !header_same {
        problems.push(format!(
            "lock header changed:\n  was: {}\n  now: {}",
            locked.header.render(),
            current.header.render()
        ));
    }
    for entry in &current.entries {
        match locked.entries.iter().find(|e| e.id == entry.id) {
            None => {
                if reject_new {
                    problems.push(format!(
                        "[{}] not in the lock file (--locked rejects new tests)",
                        entry.id
                    ));
                }
            }
            Some(old) => {
                if old.lines != entry.lines {
                    problems.push(format!(
                        "[{}] changed:\n{}",
                        entry.id,
                        diff_lines(&old.lines, &entry.lines)
                    ));
                }
            }
        }
    }
    for entry in &locked.entries {
        if !current.entries.iter().any(|e| e.id == entry.id) {
            problems.push(format!(
                "[{}] is locked but this run produced no result (stale entry?)",
                entry.id
            ));
        }
    }
    problems
}

/// WP3 F3.3 — merged bless, generalized by BUILD-TEST-PLAN T7 (§10.9): the
/// lock is the union of rule sets over BASE ids (`section::root` from
/// `section::root#3`, step-count changes re-key `#N` blocks cleanly):
///
/// 1. every base that ran and PASSED contributes the fresh run's entries;
/// 2. every base whose root FAILED this run never blesses — its fresh
///    entries are withheld, and unless `prune` the old lock's entries for
///    that base survive byte for byte (`prune = true`: the failed root
///    vanishes from the lock, old entry included);
/// 3. a selector-scoped bless WITHOUT `--prune` (`selected_bases = Some`,
///    `prune = false`) additionally keeps every unselected old base the run
///    did not touch, byte for byte. `--prune` restores the whole-write law
///    for the unselected rest; a full run (`selected_bases = None`) sweeps
///    every old base the run re-ran — all minus the failed bases of rule 2.
///
/// The header always comes from the current run (the environment
/// fingerprint of the run that produced the selected entries). Sort order
/// is re-established over the union.
pub fn merge_selected(
    current: &LockFile,
    old: &LockFile,
    selected_bases: Option<&BTreeSet<String>>,
    failed_bases: &BTreeSet<String>,
    prune: bool,
) -> LockFile {
    let base = |id: &str| -> String {
        match id.rsplit_once('#') {
            Some((b, _)) => b.to_string(),
            None => id.to_string(),
        }
    };
    let current_bases: BTreeSet<String> = current.entries.iter().map(|e| base(&e.id)).collect();
    let mut merged = LockFile::new(current.header.clone());
    for entry in &old.entries {
        let b = base(&entry.id);
        if failed_bases.contains(&b) {
            if !prune {
                // T7 rule 2: the root failed, its old locked result survives
                // (unless --prune drops it with the rest).
                merged.entries.push(entry.clone());
            }
        } else if !prune
            && let Some(sel) = selected_bases
            && !sel.contains(&b)
            && !current_bases.contains(&b)
        {
            // WP3 F3.3 rule 3: unselected and not re-run — untouched.
            merged.entries.push(entry.clone());
        }
    }
    for entry in &current.entries {
        if failed_bases.contains(&base(&entry.id)) {
            continue; // rule 2: a failed root's fresh entries never bless
        }
        merged.entries.push(entry.clone());
    }
    merged.sort();
    merged
}

fn diff_lines(old: &[String], new: &[String]) -> String {
    let mut out = String::new();
    for (i, o) in old.iter().enumerate() {
        match new.get(i) {
            Some(n) if n == o => {}
            Some(n) => {
                out.push_str(&format!("  - {o}\n"));
                out.push_str(&format!("  + {n}\n"));
            }
            None => out.push_str(&format!("  - {o}\n")),
        }
    }
    for n in new.iter().skip(old.len()) {
        out.push_str(&format!("  + {n}\n"));
    }
    out
}

#[cfg(test)]
mod lockfile_tests {
    use super::*;

    fn header() -> LockHeader {
        LockHeader {
            fitshc_version: "0.1.0".to_string(),
            params_hash: "abcd1234abcd1234".to_string(),
            height: 100000,
            kernels: vec!["aabb".to_string(), "ccdd".to_string()],
            guard_level: vm::lang::syntax::GuardLevel::L2,
            burn: Vec::new(),
        }
    }

    #[test]
    fn render_parse_roundtrip_is_stable() {
        let mut lf = LockFile::new(header());
        let mut e = LockEntry::new("in_or_out::do_swap".to_string());
        e.result_ok();
        e.gas(900, 34, 300);
        e.log("Pool", &["0x01".to_string(), "0x0a".to_string()]);
        e.change("hac", "alice", "100:248", "99:248");
        e.change_storage("Pool", "0x01", "1000", "900");
        lf.entries.push(e);
        let mut e2 = LockEntry::new("in_or_out::do_swap#2".to_string());
        e2.result_err("require failed: 401");
        e2.height(100002);
        e2.revert("require failed: 401");
        lf.entries.push(e2);
        lf.sort();
        let text = lf.render();
        let back = LockFile::parse(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
        assert_eq!(back.render(), text);
        assert_eq!(back.entries, lf.entries);
        assert!(text.starts_with("# fitshc test lock v2\n# fitshc 0.1.0  params mainnet abcd1234abcd1234  height 100000  kernels aabb, ccdd  guard L2\n"));
    }

    /// FIX WP4 / C-3: the failed-receipt `revert` line is the exact error text
    /// the test sees as `r["error"]`; newlines escape so one lock line = one receipt.
    #[test]
    fn revert_line_roundtrips_and_escapes_newlines() {
        let mut lf = LockFile::new(header());
        let mut e = LockEntry::new("s::neg".to_string());
        e.gas(0, 0, 0);
        e.revert("VM return failed: nil\nsecond line");
        e.result_ok();
        lf.entries.push(e);
        let text = lf.render();
        assert!(
            text.contains("revert = VM return failed: nil\\nsecond line"),
            "{text}"
        );
        let back = LockFile::parse(&text).unwrap();
        assert_eq!(back.entries, lf.entries);
        assert_eq!(
            back.entries[0].lines[1],
            "revert = VM return failed: nil\\nsecond line"
        );
    }

    /// FIX WP4: v1 is read-only compatible — it parses, and rendering upgrades
    /// the magic to v2 without touching a single body line.
    #[test]
    fn v1_locks_parse_read_only_and_upgrade_on_render() {
        let v1 = "\
# fitshc test lock v1
# fitshc 0.1.0  params mainnet abcd1234abcd1234  height 100000  kernels aabb, ccdd

[s::pos]
gas = compute 1 resource 2 storage 3
hac alice 100:248 -> 99:248
result = ok

[s::neg]
gas = compute 0 resource 0 storage 0
height 100000
result = ok
";
        let lf = LockFile::parse(v1).expect("v1 must stay readable");
        assert_eq!(lf.entries.len(), 2);
        let rendered = lf.render();
        assert!(
            rendered.starts_with("# fitshc test lock v2\n"),
            "{rendered}"
        );
        // CHANGES C4: the rewrite also PINS the guard level (ruling IV-3) —
        // a pre-C4 lock (no `guard` chunk, parsed back as the default L2)
        // upgrades to a header that names the level. The body lines stay
        // byte-identical; only the header line grows the `guard L2` chunk.
        let v1_headerless = v1
            .strip_prefix("# fitshc test lock v1\n")
            .unwrap()
            .replacen(
                "  kernels aabb, ccdd\n",
                "  kernels aabb, ccdd  guard L2\n",
                1,
            );
        assert_eq!(
            rendered.strip_prefix("# fitshc test lock v2\n").unwrap(),
            v1_headerless,
            "the v1→v2 upgrade changes only the magic line + pins the guard level"
        );
        // A v1 file without the `revert` lines compares as-is against a v2
        // rendering of identical entries (the magic is not part of the header
        // fingerprint), so old locks keep their diagnostic value.
        let current = LockFile::parse(&rendered).unwrap();
        assert!(compare(&current, &lf, true).is_empty());
    }

    #[test]
    fn sort_puts_steps_in_numeric_order_and_sections_lexicographic() {
        let mut lf = LockFile::new(header());
        for id in ["b::t#10", "b::t#2", "a::z", "b::t", "a::t#1"] {
            lf.entries.push(LockEntry::new(id.to_string()));
        }
        lf.sort();
        let ids: Vec<&str> = lf.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["a::t#1", "a::z", "b::t", "b::t#2", "b::t#10"]);
    }

    #[test]
    fn compare_reports_header_entry_and_line_changes() {
        let mut locked = LockFile::new(header());
        locked.entries.push({
            let mut e = LockEntry::new("s::t".to_string());
            e.result_ok();
            e.gas(1, 2, 3);
            e
        });
        let same = LockFile::parse(&locked.render()).unwrap();
        assert!(compare(&same, &locked, true).is_empty());

        // gas changed
        let mut changed = locked.clone();
        changed.entries[0].lines[1] = "gas = compute 1 resource 2 storage 4".to_string();
        let problems = compare(&changed, &locked, false);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("[s::t] changed"), "{problems:?}");

        // header change counts
        let mut h = locked.clone();
        h.header.height = 200000;
        assert!(compare(&h, &locked, false)[0].contains("header changed"));

        // new entry: ok by default, failure with --locked
        let mut with_new = locked.clone();
        with_new.entries.push(LockEntry::new("s::u".to_string()));
        assert!(compare(&with_new, &locked, false).is_empty());
        assert!(!compare(&with_new, &locked, true).is_empty());

        // stale entry in lock
        let mut missing = locked.clone();
        missing.entries.clear();
        let problems = compare(&missing, &locked, false);
        assert!(
            problems[0].contains("locked but this run produced no result"),
            "{problems:?}"
        );
    }

    #[test]
    fn parse_rejects_bad_magic_and_orphan_lines() {
        assert!(LockFile::parse("nope\n").is_err());
        // Expired/unknown version numbers are rejected loudly (v1 and v2 only).
        let err = LockFile::parse("# fitshc test lock v3\n# fitshc 0.1.0\n").unwrap_err();
        assert!(err.contains("v2") && err.contains("v1"), "{err}");
        // The read-only v1 magic still validates the rest of the content.
        assert!(LockFile::parse("# fitshc test lock v1\n# fitshc 0.1.0\n").is_err());
        assert!(LockFile::parse("# fitshc test lock v2\n# fitshc 0.1.0  params mainnet h  height 1  kernels \nresult = ok\n").is_err());
    }

    /// WP3 F3.3: a selector-scoped bless keeps the unselected entries byte
    /// for byte and replaces the selected base ids wholesale (a step-count
    /// change re-keys the `#N` blocks cleanly).
    #[test]
    fn merge_selected_keeps_unselected_and_replaces_selected() {
        let mut old = LockFile::new(header());
        let mk = |id: &str, line: &str, lf: &mut LockFile| {
            let mut e = LockEntry::new(id.to_string());
            e.push(line.to_string());
            e.result_ok();
            lf.entries.push(e);
        };
        mk("s::a", "gas = compute 1 resource 1 storage 1", &mut old);
        mk("s::b#1", "gas = compute 2 resource 2 storage 2", &mut old);
        mk("s::b#2", "gas = compute 3 resource 3 storage 3", &mut old);
        mk("t::c", "hac alice = 5:248", &mut old);
        old.sort();

        // Fresh run covers only s::a and s::b (b now one step, not two).
        let mut current = LockFile::new({
            let mut h = header();
            h.height = 200000;
            h
        });
        mk("s::a", "gas = compute 9 resource 9 storage 9", &mut current);
        mk("s::b", "gas = compute 8 resource 8 storage 8", &mut current);
        current.sort();

        let sel: BTreeSet<String> = ["s::a".to_string(), "s::b".to_string()].into();
        let merged = merge_selected(&current, &old, Some(&sel), &BTreeSet::new(), false);
        // Header from the current run.
        assert_eq!(merged.header.height, 200000);
        // Selected base ids replaced wholesale.
        assert_eq!(merged.entries.iter().filter(|e| e.id == "s::a").count(), 1);
        assert_eq!(merged.entries.iter().filter(|e| e.id == "s::b").count(), 1);
        assert!(
            merged
                .entries
                .iter()
                .all(|e| e.id != "s::b#1" && e.id != "s::b#2"),
            "old step blocks must not survive: {:?}",
            merged.entries.iter().map(|e| &e.id).collect::<Vec<_>>()
        );
        // Unselected entries byte for byte.
        let c = merged
            .entries
            .iter()
            .find(|e| e.id == "t::c")
            .expect("t::c kept");
        assert_eq!(
            c.lines,
            old.entries.iter().find(|e| e.id == "t::c").unwrap().lines
        );
        // Sorted union order.
        let ids: Vec<&str> = merged.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["s::a", "s::b", "t::c"]);

        // An empty selection degrades to the additive merge: old entries
        // survive only where the current run has no entry for their base id
        // (the union never duplicates; `t::c` was not in this run).
        let full = merge_selected(
            &current,
            &old,
            Some(&BTreeSet::new()),
            &BTreeSet::new(),
            false,
        );
        let ids2: Vec<&str> = full.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids2, ["s::a", "s::b", "t::c"]);
    }

    /// BUILD-TEST-PLAN T7 (§10.9): a failed root never blesses — its fresh
    /// entries are withheld and the old lock's entry for that base survives
    /// byte for byte, or vanishes under `--prune`.
    #[test]
    fn merge_keeps_old_entries_for_failed_bases() {
        let mut old = LockFile::new(header());
        let mk = |id: &str, line: &str, lf: &mut LockFile| {
            let mut e = LockEntry::new(id.to_string());
            e.push(line.to_string());
            e.result_ok();
            lf.entries.push(e);
        };
        mk("s::green", "gas = compute 1 resource 1 storage 1", &mut old);
        mk("s::red", "gas = compute 2 resource 2 storage 2", &mut old);
        old.sort();

        // Fresh run: green passes (new gas), red FAILED (its own shape).
        let mut current = LockFile::new(header());
        mk(
            "s::green",
            "gas = compute 9 resource 9 storage 9",
            &mut current,
        );
        let mut red = LockEntry::new("s::red".to_string());
        red.push("gas = compute 0 resource 0 storage 0".to_string());
        red.result_err("require failed: 401");
        current.entries.push(red);
        current.sort();

        let failed: BTreeSet<String> = ["s::red".to_string()].into();

        // Without --prune: the failed root's old entry survives untouched.
        let merged = merge_selected(&current, &old, None, &failed, false);
        let ids: Vec<&str> = merged.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["s::green", "s::red"]);
        let red_kept = merged.entries.iter().find(|e| e.id == "s::red").unwrap();
        assert_eq!(
            red_kept.lines,
            old.entries.iter().find(|e| e.id == "s::red").unwrap().lines,
            "the failed root's old entry must survive byte for byte"
        );
        let green = merged.entries.iter().find(|e| e.id == "s::green").unwrap();
        assert_eq!(green.lines[0], "gas = compute 9 resource 9 storage 9");

        // --prune: the failed root vanishes (old entry not kept either).
        let pruned = merge_selected(&current, &old, None, &failed, true);
        let ids3: Vec<&str> = pruned.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids3, ["s::green"]);

        // Selector-scoped: only the failed base selected — nothing new is
        // written for it (one red entry, the old one) while the run's green
        // entry stays (the WP3 F3.3 merge keeps every current entry).
        let sel: BTreeSet<String> = ["s::red".to_string()].into();
        let scoped = merge_selected(&current, &old, Some(&sel), &failed, false);
        assert_eq!(
            scoped.entries.iter().filter(|e| e.id == "s::red").count(),
            1,
            "no fresh entry may appear for the failed base: {:?}",
            scoped.entries.iter().map(|e| &e.id).collect::<Vec<_>>()
        );
        let red2 = scoped.entries.iter().find(|e| e.id == "s::red").unwrap();
        assert_eq!(
            red2.lines,
            old.entries.iter().find(|e| e.id == "s::red").unwrap().lines
        );
        assert!(scoped.entries.iter().any(|e| e.id == "s::green"));
    }

    /// BUILD-TEST-PLAN T7 (§10.9): the lock header's `fitshc_version` no
    /// longer participates in `compare` (params / height / kernels still
    /// do). A version bump alone must not stale-lock a file.
    #[test]
    fn version_difference_is_not_a_mismatch() {
        let mut locked = LockFile::new(header());
        let mut e = LockEntry::new("s::t".to_string());
        e.result_ok();
        e.gas(1, 2, 3);
        locked.entries.push(e);

        // Same everything, different fitshc version → no problems.
        let mut bumped = locked.clone();
        bumped.header.fitshc_version = "9.9.9".to_string();
        assert!(compare(&bumped, &locked, true).is_empty());

        // params_hash still compares.
        let mut params = locked.clone();
        params.header.params_hash = "ffffffffffffffff".to_string();
        let problems = compare(&params, &locked, false);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("header changed"), "{problems:?}");
        assert!(
            problems[0].contains("mainnet ffffffffffffffff"),
            "{problems:?}"
        );

        // height and kernels still compare.
        let mut height = locked.clone();
        height.header.height = 1;
        assert!(compare(&height, &locked, false)[0].contains("header changed"));
        let mut kernels = locked.clone();
        kernels.header.kernels = vec!["eeee".to_string()];
        assert!(compare(&kernels, &locked, false)[0].contains("header changed"));
    }
}
