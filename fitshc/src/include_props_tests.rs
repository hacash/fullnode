//! Deterministic, seeded property-based tests for the include interaction law
//! documented in `crate::include`.
//!
//! No external crates: uses a tiny inline xorshift64 PRNG and verifies every
//! generated graph against both an independent Kahn topological-peeling cycle
//! detector and an explicit reference model of the 3-part precedence law:
//! 1. Back-edge on the current expansion stack → `include cycle: A -> B -> A`
//!    (checked FIRST, before any dedup consideration).
//! 2. Per-scope dedup otherwise (file top / each contract-lockscript block /
//!    each debug segment; transitive depth-0 includes inherit the root scope;
//!    repeat = no-op; existence always checked).
//! 3. Independent scopes (same fragment splices once into each scope).

use std::collections::{BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use vm::lang::TokenSpan;
use vm::{KwTy, Token};

use crate::include::{LoadedSource, load_source};
use crate::testrt_front::prepare_file_in_flavor;

// ---------------------------------------------------------------------------
// Tiny inline seeded PRNG (xorshift64)
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9e37_79b9_7f4a_7c15)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = if self.0 == 0 {
            0x517c_c1b7_2722_0a95
        } else {
            self.0
        };
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn chance(&mut self, num: u64, den: u64) -> bool {
        (self.next_u64() % den) < num
    }
}

// ---------------------------------------------------------------------------
// Scratch-dir & graph model helpers
// ---------------------------------------------------------------------------

fn scratch_dir(tag: &str) -> PathBuf {
    let raw =
        std::env::temp_dir().join(format!("fitshc-include-props-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&raw);
    std::fs::create_dir_all(&raw).unwrap();
    lexical_norm(&raw)
}

fn write_file(dir: &Path, rel: &str, text: &str) -> PathBuf {
    let p = dir.join(rel);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&p, text).unwrap();
    p
}

fn lexical_norm(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Target {
    Frag(usize),
    Entry,
}

#[derive(Clone, Debug)]
enum ScopeKind {
    FileTop,
    Debug(String),
    Contract(String),
    Lockscript(String),
}

#[derive(Clone, Debug)]
struct ScopeSpec {
    kind: ScopeKind,
    roots: Vec<Target>,
}

struct GraphCase {
    seed: u64,
    dir: PathBuf,
    entry_name: String,
    frag_names: Vec<String>,
    /// Ordered outgoing includes for each fragment `0..n`.
    frag_edges: Vec<Vec<Target>>,
    scopes: Vec<ScopeSpec>,
    entry_src: String,
    frag_srcs: Vec<String>,
}

impl GraphCase {
    fn materialize(
        tag: &str,
        seed: u64,
        frag_edges: Vec<Vec<Target>>,
        scopes: Vec<ScopeSpec>,
        with_pragma_flags: &[bool],
    ) -> Self {
        let dir = scratch_dir(tag);
        let entry_name = "entry.test.fitsh".to_string();
        let n = frag_edges.len();
        let frag_names: Vec<String> = (0..n).map(|i| format!("f{i}.frag")).collect();

        let target_file = |t: Target| -> &str {
            match t {
                Target::Frag(i) => &frag_names[i],
                Target::Entry => &entry_name,
            }
        };

        let mut frag_srcs = Vec::with_capacity(n);
        for (i, edges) in frag_edges.iter().enumerate() {
            let mut src = String::new();
            if with_pragma_flags.get(i).copied().unwrap_or(false) {
                src.push_str("pragma fitsh 1.0.0\n");
            }
            for &t in edges {
                let _ = writeln!(src, "include \"{}\"", target_file(t));
            }
            let _ = writeln!(src, "const M_{i} = {}", 100 + i);
            write_file(&dir, &frag_names[i], &src);
            frag_srcs.push(src);
        }

        let mut entry_src = String::from("pragma fitsh 1.0.0\n");
        for scope in &scopes {
            match &scope.kind {
                ScopeKind::FileTop => {
                    for &t in &scope.roots {
                        let _ = writeln!(entry_src, "include \"{}\"", target_file(t));
                    }
                }
                ScopeKind::Debug(name) => {
                    let _ = writeln!(entry_src, "debug {name} {{");
                    for &t in &scope.roots {
                        let _ = writeln!(entry_src, "    include \"{}\"", target_file(t));
                    }
                    entry_src.push_str("}\n");
                }
                ScopeKind::Contract(name) => {
                    let _ = writeln!(entry_src, "contract {name} {{");
                    for &t in &scope.roots {
                        let _ = writeln!(entry_src, "    include \"{}\"", target_file(t));
                    }
                    entry_src.push_str("}\n");
                }
                ScopeKind::Lockscript(name) => {
                    let _ = writeln!(entry_src, "lockscript {name} {{");
                    for &t in &scope.roots {
                        let _ = writeln!(entry_src, "    include \"{}\"", target_file(t));
                    }
                    entry_src.push_str("}\n");
                }
            }
        }
        write_file(&dir, &entry_name, &entry_src);

        Self {
            seed,
            dir,
            entry_name,
            frag_names,
            frag_edges,
            scopes,
            entry_src,
            frag_srcs,
        }
    }

    fn entry_path(&self) -> PathBuf {
        self.dir.join(&self.entry_name)
    }

    fn target_name(&self, t: Target) -> &str {
        match t {
            Target::Frag(i) => &self.frag_names[i],
            Target::Entry => &self.entry_name,
        }
    }

    fn dump(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "=== seed={} dir={} ===", self.seed, self.dir.display());
        let _ = writeln!(out, "scopes:");
        for scope in &self.scopes {
            let roots: Vec<&str> = scope.roots.iter().map(|&t| self.target_name(t)).collect();
            let _ = writeln!(out, "  {:?} -> [{}]", scope.kind, roots.join(", "));
        }
        let _ = writeln!(out, "edges:");
        for (i, edges) in self.frag_edges.iter().enumerate() {
            let ns: Vec<&str> = edges.iter().map(|&t| self.target_name(t)).collect();
            let _ = writeln!(out, "  {} -> [{}]", self.frag_names[i], ns.join(", "));
        }
        let _ = writeln!(out, "--- {} ---\n{}", self.entry_name, self.entry_src);
        for (name, src) in self.frag_names.iter().zip(self.frag_srcs.iter()) {
            let _ = writeln!(out, "--- {name} ---\n{src}");
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Reference oracle + independent Kahn cycle detector
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum OracleOutcome {
    Ok {
        /// Markers spliced at file top (depth 0), in token order.
        file_top_markers: Vec<usize>,
        /// For each block scope (depth 1), `(block_name, markers_in_token_order)`.
        block_markers: Vec<(String, Vec<usize>)>,
        /// Global first-seen order of actually-loaded fragment indices.
        global_includes: Vec<usize>,
        /// Total `load_one` invocations: 1 (entry) + total non-deduped splices.
        total_files_loaded: usize,
    },
    Cycle {
        /// Exact sequence of file names on the cycle suffix: `[A, ..., A]`.
        cycle_names: Vec<String>,
    },
}

fn oracle_load(case: &GraphCase) -> OracleOutcome {
    fn visit(
        case: &GraphCase,
        target: Target,
        stack: &mut Vec<Target>,
        scope_set: &mut BTreeSet<usize>,
        scope_markers: &mut Vec<usize>,
        global_includes: &mut Vec<usize>,
        total_files_loaded: &mut usize,
    ) -> Result<(), Vec<String>> {
        // Rule 1: stack back-edge check runs FIRST (before dedup).
        if let Some(pos) = stack.iter().position(|&t| t == target) {
            let mut cycle: Vec<String> = stack[pos..]
                .iter()
                .map(|&t| case.target_name(t).to_string())
                .collect();
            cycle.push(case.target_name(target).to_string());
            return Err(cycle);
        }
        let Target::Frag(idx) = target else {
            unreachable!("Entry is always on stack[0], so rule 1 catches it above");
        };
        // Rule 2: per-scope dedup.
        if !scope_set.insert(idx) {
            return Ok(());
        }
        if !global_includes.contains(&idx) {
            global_includes.push(idx);
        }
        *total_files_loaded += 1;
        stack.push(Target::Frag(idx));
        for &child in &case.frag_edges[idx] {
            visit(
                case,
                child,
                stack,
                scope_set,
                scope_markers,
                global_includes,
                total_files_loaded,
            )?;
        }
        // Marker sits after includes in each fragment.
        scope_markers.push(idx);
        stack.pop();
        Ok(())
    }

    let mut stack = vec![Target::Entry];
    let mut top_scope = BTreeSet::new();
    let mut file_top_markers = Vec::new();
    let mut block_markers = Vec::new();
    let mut global_includes = Vec::new();
    let mut total_files_loaded = 1usize; // entry

    for scope in &case.scopes {
        match &scope.kind {
            ScopeKind::FileTop => {
                for &root in &scope.roots {
                    if let Err(cycle_names) = visit(
                        case,
                        root,
                        &mut stack,
                        &mut top_scope,
                        &mut file_top_markers,
                        &mut global_includes,
                        &mut total_files_loaded,
                    ) {
                        return OracleOutcome::Cycle { cycle_names };
                    }
                }
            }
            ScopeKind::Debug(name) | ScopeKind::Contract(name) | ScopeKind::Lockscript(name) => {
                // Rule 3: independent scope set per block/segment.
                let mut block_scope = BTreeSet::new();
                let mut markers = Vec::new();
                for &root in &scope.roots {
                    if let Err(cycle_names) = visit(
                        case,
                        root,
                        &mut stack,
                        &mut block_scope,
                        &mut markers,
                        &mut global_includes,
                        &mut total_files_loaded,
                    ) {
                        return OracleOutcome::Cycle { cycle_names };
                    }
                }
                block_markers.push((name.clone(), markers));
            }
        }
    }

    OracleOutcome::Ok {
        file_top_markers,
        block_markers,
        global_includes,
        total_files_loaded,
    }
}

/// Independent pure graph-theory check (BFS reachability + Kahn topological
/// peeling): returns `true` iff the subgraph reachable from `Entry` contains
/// at least one directed cycle. Shares no logic with `oracle_load`.
fn reachable_has_directed_cycle(case: &GraphCase) -> bool {
    let n = case.frag_edges.len();
    let entry_id = n;
    let total = n + 1;
    let to_id = |t: Target| match t {
        Target::Frag(i) => i,
        Target::Entry => entry_id,
    };

    let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); total];
    for scope in &case.scopes {
        for &r in &scope.roots {
            adj[entry_id].insert(to_id(r));
        }
    }
    for (i, edges) in case.frag_edges.iter().enumerate() {
        for &e in edges {
            adj[i].insert(to_id(e));
        }
    }

    // BFS from entry_id to collect reachable nodes.
    let mut reachable = vec![false; total];
    let mut q = VecDeque::new();
    reachable[entry_id] = true;
    q.push_back(entry_id);
    while let Some(u) = q.pop_front() {
        for &v in &adj[u] {
            if !reachable[v] {
                reachable[v] = true;
                q.push_back(v);
            }
        }
    }

    // Kahn's algorithm on the induced reachable subgraph.
    let mut indeg = vec![0usize; total];
    let mut reach_count = 0usize;
    for u in 0..total {
        if !reachable[u] {
            continue;
        }
        reach_count += 1;
        for &v in &adj[u] {
            if reachable[v] {
                indeg[v] += 1;
            }
        }
    }

    let mut zero = VecDeque::new();
    for u in 0..total {
        if reachable[u] && indeg[u] == 0 {
            zero.push_back(u);
        }
    }
    let mut peeled = 0usize;
    while let Some(u) = zero.pop_front() {
        peeled += 1;
        for &v in &adj[u] {
            if reachable[v] {
                indeg[v] -= 1;
                if indeg[v] == 0 {
                    zero.push_back(v);
                }
            }
        }
    }
    peeled < reach_count
}

// ---------------------------------------------------------------------------
// LoadedSource inspection & invariant assertions
// ---------------------------------------------------------------------------

struct ExtractedMarkers {
    file_top: Vec<(usize, TokenSpan)>,
    blocks: Vec<(String, Vec<(usize, TokenSpan)>)>,
}

fn extract_markers(loaded: &LoadedSource, case: &GraphCase) -> ExtractedMarkers {
    assert_eq!(
        loaded.tokens.len(),
        loaded.spans.len(),
        "tokens/spans length mismatch\n{}",
        case.dump()
    );
    assert_eq!(
        loaded.files.len(),
        loaded.file_lines.len(),
        "files/file_lines length mismatch\n{}",
        case.dump()
    );

    let mut file_top = Vec::new();
    let mut blocks: Vec<(String, Vec<(usize, TokenSpan)>)> = Vec::new();
    let mut depth = 0usize;
    let mut current_block: Option<usize> = None;

    for (i, tok) in loaded.tokens.iter().enumerate() {
        match tok {
            Token::Partition('{') => {
                if depth == 0 {
                    let name = match loaded.tokens.get(i.wrapping_sub(1)) {
                        Some(Token::Identifier(w)) => w.clone(),
                        other => panic!(
                            "expected block name before `{{`, got {other:?}\n{}",
                            case.dump()
                        ),
                    };
                    blocks.push((name, Vec::new()));
                    current_block = Some(blocks.len() - 1);
                }
                depth += 1;
            }
            Token::Partition('}') => {
                depth = depth.checked_sub(1).unwrap_or_else(|| {
                    panic!("unbalanced closing brace\n{}", case.dump());
                });
                if depth == 0 {
                    current_block = None;
                }
            }
            Token::Keyword(KwTy::Include) if depth < 2 => {
                panic!(
                    "unexpanded `include` survived at depth {depth} (token index {i})\n{}",
                    case.dump()
                );
            }
            Token::Identifier(ident) if depth < 2 => {
                if let Some(rest) = ident.strip_prefix("M_")
                    && let Ok(id) = rest.parse::<usize>()
                {
                    let span = loaded.spans[i];
                    if depth == 0 {
                        file_top.push((id, span));
                    } else if let Some(bi) = current_block {
                        blocks[bi].1.push((id, span));
                    }
                }
            }
            _ => {}
        }
    }

    ExtractedMarkers { file_top, blocks }
}

fn assert_marker_spans(loaded: &LoadedSource, markers: &[(usize, TokenSpan)], case: &GraphCase) {
    for &(id, span) in markers {
        let fid = span.file as usize;
        assert!(
            fid < loaded.files.len(),
            "span file id {fid} out of bounds (files.len()={})\n{}",
            loaded.files.len(),
            case.dump()
        );
        let expected_suffix = &case.frag_names[id];
        assert!(
            loaded.files[fid].ends_with(expected_suffix),
            "marker M_{id} points to wrong file '{}' (expected suffix '{expected_suffix}')\n{}",
            loaded.files[fid],
            case.dump()
        );
        assert!(
            span.line >= 1 && (span.line as usize) <= loaded.file_lines[fid].len(),
            "marker M_{id} line {} out of bounds for file '{}' ({} lines)\n{}",
            span.line,
            loaded.files[fid],
            loaded.file_lines[fid].len(),
            case.dump()
        );
        let line_text = &loaded.file_lines[fid][span.line as usize - 1];
        let col0 = span.col.saturating_sub(1) as usize;
        let expected_ident = format!("M_{id}");
        assert!(
            col0 < line_text.len() && line_text[col0..].starts_with(&expected_ident),
            "marker {expected_ident} span {}:{} does not match line text '{line_text}'\n{}",
            span.line,
            span.col,
            case.dump()
        );
    }
}

fn assert_no_dups(ids: &[usize], label: &str, case: &GraphCase) {
    let mut seen = BTreeSet::new();
    for &id in ids {
        assert!(
            seen.insert(id),
            "scope {label} spliced fragment f{id} more than once (markers={ids:?})\n{}",
            case.dump()
        );
    }
}

fn parse_cycle_names(err: &str, case: &GraphCase) -> Vec<String> {
    let rest = err.strip_prefix("include cycle: ").unwrap_or_else(|| {
        panic!(
            "cycle error missing 'include cycle: ' prefix: {err}\n{}",
            case.dump()
        )
    });
    let parts: Vec<&str> = rest.split(" -> ").collect();
    assert!(
        parts.len() >= 2,
        "cycle path must render `A -> ... -> A` shape, got: {err}\n{}",
        case.dump()
    );
    assert_eq!(
        parts.first(),
        parts.last(),
        "cycle path must start and end at the repeated file: {err}\n{}",
        case.dump()
    );
    parts
        .into_iter()
        .map(|p| {
            Path::new(p)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_else(|| {
                    panic!(
                        "invalid path component '{p}' in error '{err}'\n{}",
                        case.dump()
                    )
                })
                .to_string()
        })
        .collect()
}

/// Runs `load_source` on `case` and asserts complete agreement with both
/// `oracle_load` and the independent `reachable_has_directed_cycle` check.
/// Returns `true` if the case loaded (`Ok`), `false` if it errored as a cycle.
fn assert_matches_law(case: &GraphCase) -> bool {
    let oracle = oracle_load(case);
    let has_cycle = reachable_has_directed_cycle(case);
    match &oracle {
        OracleOutcome::Ok { .. } => assert!(
            !has_cycle,
            "internal test invariant broken: oracle said Ok but Kahn found a cycle\n{}",
            case.dump()
        ),
        OracleOutcome::Cycle { .. } => assert!(
            has_cycle,
            "internal test invariant broken: oracle said Cycle but Kahn found no cycle\n{}",
            case.dump()
        ),
    }

    let result = load_source(&case.entry_path(), &case.entry_src);
    match (oracle, result) {
        (
            OracleOutcome::Ok {
                file_top_markers,
                block_markers,
                global_includes,
                total_files_loaded,
            },
            Ok(loaded),
        ) => {
            let extracted = extract_markers(&loaded, case);

            // File-top markers: exact order, no duplicates, exact spans.
            let got_top: Vec<usize> = extracted.file_top.iter().map(|&(id, _)| id).collect();
            assert_no_dups(&got_top, "FileTop", case);
            assert_eq!(
                got_top,
                file_top_markers,
                "file-top splice order/set mismatch\n{}",
                case.dump()
            );
            assert_marker_spans(&loaded, &extracted.file_top, case);

            // Each block/segment scope: exact order, no duplicates, exact spans.
            assert_eq!(
                extracted.blocks.len(),
                block_markers.len(),
                "block scope count mismatch\n{}",
                case.dump()
            );
            for ((got_name, got_list), (exp_name, exp_list)) in
                extracted.blocks.iter().zip(block_markers.iter())
            {
                assert_eq!(got_name, exp_name, "block name mismatch\n{}", case.dump());
                let got_ids: Vec<usize> = got_list.iter().map(|&(id, _)| id).collect();
                assert_no_dups(&got_ids, got_name, case);
                assert_eq!(
                    &got_ids,
                    exp_list,
                    "scope '{got_name}' splice order/set mismatch\n{}",
                    case.dump()
                );
                assert_marker_spans(&loaded, got_list, case);
            }

            // Global `includes` list: exact first-seen PathBuf order.
            let expected_includes: Vec<PathBuf> = global_includes
                .iter()
                .map(|&i| case.dir.join(&case.frag_names[i]))
                .collect();
            assert_eq!(
                loaded.includes,
                expected_includes,
                "LoadedSource.includes first-seen order mismatch\n{}",
                case.dump()
            );

            // `files` gains one entry per non-deduped load_one invocation.
            assert_eq!(
                loaded.files.len(),
                total_files_loaded,
                "LoadedSource.files count mismatch (expected 1 + total non-deduped splices)\n{}",
                case.dump()
            );

            true
        }
        (OracleOutcome::Ok { .. }, Err(err)) => {
            panic!(
                "DAG/acyclic include graph must succeed (never false cycle), got error: {err}\n{}",
                case.dump()
            );
        }
        (OracleOutcome::Cycle { cycle_names }, Ok(loaded)) => {
            panic!(
                "BUG-1 regression: graph has stack cycle {:?} but load_source succeeded (text len={}, includes={:?})\n{}",
                cycle_names,
                loaded.text.len(),
                loaded.includes,
                case.dump()
            );
        }
        (OracleOutcome::Cycle { cycle_names }, Err(err)) => {
            let got_cycle = parse_cycle_names(&err, case);
            assert_eq!(
                got_cycle,
                cycle_names,
                "cycle stack path mismatch (raw err: {err})\n{}",
                case.dump()
            );
            false
        }
    }
}

// ---------------------------------------------------------------------------
// Random graph generators
// ---------------------------------------------------------------------------

/// Random DAG on `n` files (`n` in `5..=12`): file `i` only includes files
/// with strictly smaller index `0..i` (guarantees acyclicity), with occasional
/// duplicate edges to exercise same-scope dedup.
fn gen_dag_edges(rng: &mut Rng, n: usize) -> Vec<Vec<Target>> {
    let mut edges = Vec::with_capacity(n);
    for i in 0..n {
        let mut out = Vec::new();
        if i > 0 {
            let deg = rng.gen_range(4); // 0..=3 includes per file
            for _ in 0..deg {
                let target = rng.gen_range(i);
                out.push(Target::Frag(target));
            }
            // Occasionally inject a direct repeat inside the fragment itself.
            if !out.is_empty() && rng.chance(1, 3) {
                let dup = out[rng.gen_range(out.len())];
                out.push(dup);
            }
        }
        edges.push(out);
    }
    edges
}

fn gen_nonempty_roots(rng: &mut Rng, n: usize, max_roots: usize) -> Vec<Target> {
    let count = 1 + rng.gen_range(max_roots.max(1));
    let mut roots = Vec::with_capacity(count);
    for _ in 0..count {
        roots.push(Target::Frag(rng.gen_range(n)));
    }
    roots
}

fn gen_pragma_flags(rng: &mut Rng, n: usize) -> Vec<bool> {
    (0..n).map(|_| rng.chance(1, 3)).collect()
}

// ---------------------------------------------------------------------------
// 1. Random DAG properties (64 seeds each)
// ---------------------------------------------------------------------------

#[test]
fn prop_random_dag_single_scope_64_seeds() {
    for seed in 0..64u64 {
        let mut rng = Rng::new(seed);
        let n = 5 + rng.gen_range(8); // 5..=12
        let edges = gen_dag_edges(&mut rng, n);
        let roots = gen_nonempty_roots(&mut rng, n, 5);
        let pragmas = gen_pragma_flags(&mut rng, n);
        let scopes = vec![ScopeSpec {
            kind: ScopeKind::Debug("S".to_string()),
            roots,
        }];
        let case = GraphCase::materialize("dag-single", seed, edges, scopes, &pragmas);
        assert!(
            assert_matches_law(&case),
            "random DAG must succeed\n{}",
            case.dump()
        );
    }
}

#[test]
fn prop_random_dag_cross_scope_two_segments_64_seeds() {
    for seed in 100..164u64 {
        let mut rng = Rng::new(seed);
        let n = 5 + rng.gen_range(8); // 5..=12
        let edges = gen_dag_edges(&mut rng, n);
        let shared = rng.gen_range(n);

        let mut s1_roots = gen_nonempty_roots(&mut rng, n, 4);
        let mut s2_roots = gen_nonempty_roots(&mut rng, n, 4);
        // Guarantee `shared` is included by BOTH segments (inserted at random
        // positions so order varies across seeds).
        let p1 = rng.gen_range(s1_roots.len() + 1);
        s1_roots.insert(p1, Target::Frag(shared));
        let p2 = rng.gen_range(s2_roots.len() + 1);
        s2_roots.insert(p2, Target::Frag(shared));

        let pragmas = gen_pragma_flags(&mut rng, n);
        let scopes = vec![
            ScopeSpec {
                kind: ScopeKind::Debug("S1".to_string()),
                roots: s1_roots,
            },
            ScopeSpec {
                kind: ScopeKind::Debug("S2".to_string()),
                roots: s2_roots,
            },
        ];
        let case = GraphCase::materialize("dag-two-seg", seed, edges, scopes, &pragmas);
        assert!(assert_matches_law(&case));

        // Explicit cross-scope independence check: `shared` appears once in S1
        // AND once in S2 (total count 2 across the two segments).
        let loaded = load_source(&case.entry_path(), &case.entry_src).unwrap();
        let extracted = extract_markers(&loaded, &case);
        assert_eq!(extracted.blocks.len(), 2);
        let c1 = extracted.blocks[0]
            .1
            .iter()
            .filter(|&&(id, _)| id == shared)
            .count();
        let c2 = extracted.blocks[1]
            .1
            .iter()
            .filter(|&&(id, _)| id == shared)
            .count();
        assert_eq!(
            (c1, c2),
            (1, 1),
            "shared fragment f{shared} must splice once in S1 and once in S2\n{}",
            case.dump()
        );
    }
}

#[test]
fn prop_random_dag_mixed_scopes_32_seeds() {
    for seed in 200..232u64 {
        let mut rng = Rng::new(seed);
        let n = 5 + rng.gen_range(8); // 5..=12
        let edges = gen_dag_edges(&mut rng, n);
        let shared = rng.gen_range(n);
        let pragmas = gen_pragma_flags(&mut rng, n);

        let mut top_roots = gen_nonempty_roots(&mut rng, n, 3);
        let mut c_roots = gen_nonempty_roots(&mut rng, n, 3);
        let mut l_roots = gen_nonempty_roots(&mut rng, n, 3);
        let mut d_roots = gen_nonempty_roots(&mut rng, n, 3);
        top_roots.push(Target::Frag(shared));
        c_roots.push(Target::Frag(shared));
        l_roots.push(Target::Frag(shared));
        d_roots.push(Target::Frag(shared));

        let scopes = vec![
            ScopeSpec {
                kind: ScopeKind::FileTop,
                roots: top_roots,
            },
            ScopeSpec {
                kind: ScopeKind::Contract("C0".to_string()),
                roots: c_roots,
            },
            ScopeSpec {
                kind: ScopeKind::Lockscript("L0".to_string()),
                roots: l_roots,
            },
            ScopeSpec {
                kind: ScopeKind::Debug("S0".to_string()),
                roots: d_roots,
            },
        ];
        let case = GraphCase::materialize("dag-mixed-scopes", seed, edges, scopes, &pragmas);
        assert!(assert_matches_law(&case));

        // Verify `shared` appears once in ALL FOUR scopes (total 4).
        let loaded = load_source(&case.entry_path(), &case.entry_src).unwrap();
        let extracted = extract_markers(&loaded, &case);
        let in_top = extracted
            .file_top
            .iter()
            .filter(|&&(id, _)| id == shared)
            .count();
        let in_blocks: Vec<usize> = extracted
            .blocks
            .iter()
            .map(|(_, ms)| ms.iter().filter(|&&(id, _)| id == shared).count())
            .collect();
        assert_eq!(
            (in_top, in_blocks),
            (1, vec![1, 1, 1]),
            "shared f{shared} must splice once in file top, contract, lockscript, and debug\n{}",
            case.dump()
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Random cyclic graphs + explicit cycle / diamond shape properties
// ---------------------------------------------------------------------------

#[test]
fn prop_random_cyclic_graphs_64_seeds() {
    let mut ok_count = 0usize;
    let mut cycle_count = 0usize;
    let mut higher_index_dedup_ok_count = 0usize;

    for seed in 300..364u64 {
        let mut rng = Rng::new(seed);
        let n = 5 + rng.gen_range(8); // 5..=12
        let mut edges = Vec::with_capacity(n);
        let mut has_higher_edge = false;

        for i in 0..n {
            let deg = rng.gen_range(3); // 0..=2 outgoing edges
            let mut out = Vec::with_capacity(deg);
            for _ in 0..deg {
                // With probability p ≈ 1/4, pick an equal-or-higher-index file
                // (or occasionally entry); otherwise pick a lower-index file.
                if i == 0 || rng.chance(1, 4) {
                    if rng.chance(1, 12) {
                        out.push(Target::Entry);
                    } else {
                        let target = i + rng.gen_range(n - i);
                        if target > i {
                            has_higher_edge = true;
                        }
                        out.push(Target::Frag(target));
                    }
                } else {
                    out.push(Target::Frag(rng.gen_range(i)));
                }
            }
            edges.push(out);
        }

        let roots = gen_nonempty_roots(&mut rng, n, 4);
        let pragmas = gen_pragma_flags(&mut rng, n);
        let scopes = match seed % 4 {
            0 => vec![ScopeSpec {
                kind: ScopeKind::Debug("S".to_string()),
                roots,
            }],
            1 => vec![ScopeSpec {
                kind: ScopeKind::Contract("C".to_string()),
                roots,
            }],
            2 => vec![ScopeSpec {
                kind: ScopeKind::FileTop,
                roots,
            }],
            _ => {
                let roots2 = gen_nonempty_roots(&mut rng, n, 3);
                vec![
                    ScopeSpec {
                        kind: ScopeKind::Debug("S1".to_string()),
                        roots,
                    },
                    ScopeSpec {
                        kind: ScopeKind::Debug("S2".to_string()),
                        roots: roots2,
                    },
                ]
            }
        };
        let case = GraphCase::materialize("cyclic-rand", seed, edges, scopes, &pragmas);

        if assert_matches_law(&case) {
            ok_count += 1;
            if has_higher_edge {
                higher_index_dedup_ok_count += 1;
            }
        } else {
            cycle_count += 1;
        }
    }

    assert!(
        ok_count >= 10 && cycle_count >= 10,
        "random cyclic generator must exercise both Ok and Cycle outcomes (ok={ok_count}, cycle={cycle_count})"
    );
    assert!(
        higher_index_dedup_ok_count > 0,
        "generator must produce acyclic graphs containing higher-index cross-edges (count={higher_index_dedup_ok_count})"
    );
}

#[test]
fn prop_planted_two_cycle_always_errors_32_seeds() {
    for seed in 400..432u64 {
        let mut rng = Rng::new(seed);
        let n = 5 + rng.gen_range(8); // 5..=12
        let mut edges = gen_dag_edges(&mut rng, n);

        // Pick two distinct nodes `a` and `b` and plant `a -> b` and `b -> a`.
        let a = rng.gen_range(n);
        let b = (a + 1 + rng.gen_range(n - 1)) % n;
        edges[a].push(Target::Frag(b));
        edges[b].push(Target::Frag(a));

        // Ensure `a` is reached from the scope (so `a` enters `scope_set` AND
        // `stack` before `b -> a` fires — the exact BUG-1 trap).
        let mut roots = gen_nonempty_roots(&mut rng, n, 3);
        roots.push(Target::Frag(a));

        let scope_kind = match seed % 3 {
            0 => ScopeKind::Debug("S".to_string()),
            1 => ScopeKind::Contract("C".to_string()),
            _ => ScopeKind::FileTop,
        };
        let pragmas = gen_pragma_flags(&mut rng, n);
        let case = GraphCase::materialize(
            "planted-2cycle",
            seed,
            edges,
            vec![ScopeSpec {
                kind: scope_kind,
                roots,
            }],
            &pragmas,
        );
        assert!(
            !assert_matches_law(&case),
            "planted 2-cycle f{a} <-> f{b} must error with include cycle\n{}",
            case.dump()
        );
    }
}

#[test]
fn prop_planted_three_cycle_always_errors_32_seeds() {
    for seed in 500..532u64 {
        let mut rng = Rng::new(seed);
        let n = 5 + rng.gen_range(8); // 5..=12
        let mut edges = gen_dag_edges(&mut rng, n);

        // Pick three distinct nodes `a -> b -> c -> a`.
        let a = rng.gen_range(n);
        let b = (a + 1) % n;
        let c = (a + 2) % n;
        edges[a].push(Target::Frag(b));
        edges[b].push(Target::Frag(c));
        edges[c].push(Target::Frag(a));

        let mut roots = gen_nonempty_roots(&mut rng, n, 3);
        roots.push(Target::Frag(a));

        let scope_kind = match seed % 3 {
            0 => ScopeKind::Debug("S".to_string()),
            1 => ScopeKind::Contract("C".to_string()),
            _ => ScopeKind::FileTop,
        };
        let pragmas = gen_pragma_flags(&mut rng, n);
        let case = GraphCase::materialize(
            "planted-3cycle",
            seed,
            edges,
            vec![ScopeSpec {
                kind: scope_kind,
                roots,
            }],
            &pragmas,
        );
        assert!(
            !assert_matches_law(&case),
            "planted 3-cycle f{a} -> f{b} -> f{c} -> f{a} must error\n{}",
            case.dump()
        );
    }
}

#[test]
fn prop_diamond_closing_back_edge_always_errors_32_seeds() {
    for seed in 600..632u64 {
        let mut rng = Rng::new(seed);
        let extra = rng.gen_range(6); // 0..=5 extra DAG nodes (total 4..=9 -> keep 5..=10)
        let n = 5 + extra;
        // Nodes 0=D, 1=B, 2=C, 3=A; extra nodes 4..n have random lower-index edges.
        let mut edges: Vec<Vec<Target>> = vec![Vec::new(); n];
        // A -> B, A -> C, B -> D, C -> D, and closing back-edge D -> A.
        edges[3].push(Target::Frag(1));
        edges[3].push(Target::Frag(2));
        edges[1].push(Target::Frag(0));
        edges[2].push(Target::Frag(0));
        edges[0].push(Target::Frag(3));
        for i in 4..n {
            let deg = rng.gen_range(3);
            for _ in 0..deg {
                edges[i].push(Target::Frag(rng.gen_range(i)));
            }
        }

        let roots = vec![Target::Frag(3)];
        let pragmas = gen_pragma_flags(&mut rng, n);
        let case = GraphCase::materialize(
            "diamond-back-edge",
            seed,
            edges,
            vec![ScopeSpec {
                kind: ScopeKind::Debug("S".to_string()),
                roots,
            }],
            &pragmas,
        );
        assert!(
            !assert_matches_law(&case),
            "diamond A->B->D, A->C->D with closing D->A must error\n{}",
            case.dump()
        );

        // Pin exact rendered cycle path: f3 -> f1 -> f0 -> f3.
        let err = load_source(&case.entry_path(), &case.entry_src).unwrap_err();
        let cycle = parse_cycle_names(&err, &case);
        assert_eq!(
            cycle,
            vec!["f3.frag", "f1.frag", "f0.frag", "f3.frag"],
            "expected exact diamond back-edge cycle\n{}",
            case.dump()
        );
    }
}

#[test]
fn prop_diamond_without_back_edge_always_succeeds_32_seeds() {
    for seed in 700..732u64 {
        let mut rng = Rng::new(seed);
        let n = 5 + rng.gen_range(7); // 5..=11
        let mut edges = gen_dag_edges(&mut rng, n);

        // Guarantee a diamond: 3=A -> 1=B -> 0=D and 3=A -> 2=C -> 0=D (all
        // strictly lower-indexed, so guaranteed acyclic).
        edges[3].push(Target::Frag(1));
        edges[3].push(Target::Frag(2));
        edges[1].push(Target::Frag(0));
        edges[2].push(Target::Frag(0));

        let pragmas = gen_pragma_flags(&mut rng, n);
        // Alternate single-scope diamond and cross-scope diamond across seeds.
        let scopes = if seed % 2 == 0 {
            vec![ScopeSpec {
                kind: ScopeKind::Debug("S".to_string()),
                roots: vec![Target::Frag(3)],
            }]
        } else {
            vec![
                ScopeSpec {
                    kind: ScopeKind::Debug("S1".to_string()),
                    roots: vec![Target::Frag(3)],
                },
                ScopeSpec {
                    kind: ScopeKind::Debug("S2".to_string()),
                    roots: vec![Target::Frag(1), Target::Frag(2)],
                },
            ]
        };
        let case = GraphCase::materialize("diamond-clean", seed, edges, scopes, &pragmas);
        assert!(
            assert_matches_law(&case),
            "diamond without back-edge must succeed\n{}",
            case.dump()
        );

        let loaded = load_source(&case.entry_path(), &case.entry_src).unwrap();
        let extracted = extract_markers(&loaded, &case);
        for (name, markers) in &extracted.blocks {
            let d_count = markers.iter().filter(|&&(id, _)| id == 0).count();
            assert_eq!(
                d_count,
                1,
                "diamond leaf f0 must appear exactly once in scope {name}\n{}",
                case.dump()
            );
        }
    }
}

#[test]
fn prop_self_loop_and_entry_back_edge_always_error() {
    // 16 seeds: self-loop `f_k -> f_k` inside one scope (f_k is already in
    // scope_set when the self-edge runs).
    for seed in 800..816u64 {
        let mut rng = Rng::new(seed);
        let n = 5 + rng.gen_range(6);
        let mut edges = gen_dag_edges(&mut rng, n);
        let k = rng.gen_range(n);
        edges[k].push(Target::Frag(k));
        let scope_kind = match seed % 3 {
            0 => ScopeKind::Debug("S".to_string()),
            1 => ScopeKind::Contract("C".to_string()),
            _ => ScopeKind::FileTop,
        };
        let pragmas = gen_pragma_flags(&mut rng, n);
        let case = GraphCase::materialize(
            "self-loop",
            seed,
            edges,
            vec![ScopeSpec {
                kind: scope_kind,
                roots: vec![Target::Frag(k)],
            }],
            &pragmas,
        );
        assert!(
            !assert_matches_law(&case),
            "self-loop f{k} -> f{k} must error\n{}",
            case.dump()
        );
    }

    // 16 seeds: transitive back-edge to the entry file `entry -> ... -> entry`.
    for seed in 850..866u64 {
        let mut rng = Rng::new(seed);
        let n = 5 + rng.gen_range(6);
        let mut edges = gen_dag_edges(&mut rng, n);
        // Chain `n-1 -> ... -> 0 -> Entry` guaranteed reachable from root `n-1`.
        edges[0].push(Target::Entry);
        for i in 1..n {
            if !edges[i].contains(&Target::Frag(i - 1)) {
                edges[i].push(Target::Frag(i - 1));
            }
        }
        let pragmas = gen_pragma_flags(&mut rng, n);
        let case = GraphCase::materialize(
            "entry-back-edge",
            seed,
            edges,
            vec![ScopeSpec {
                kind: ScopeKind::Debug("S".to_string()),
                roots: vec![Target::Frag(n - 1)],
            }],
            &pragmas,
        );
        assert!(
            !assert_matches_law(&case),
            "entry back-edge must error\n{}",
            case.dump()
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Scope-shape, nested-block, path-normalization & depth-guard pins
// ---------------------------------------------------------------------------

#[test]
fn scope_shape_pin_file_top_segment_contract_and_lockscript() {
    // f0 = leaf, f1 = shared -> f0. Include `f1` TWICE in each of the four
    // scopes: file top, debug segment, contract block, lockscript block.
    let edges = vec![vec![], vec![Target::Frag(0)]];
    let scopes = vec![
        ScopeSpec {
            kind: ScopeKind::FileTop,
            roots: vec![Target::Frag(1), Target::Frag(1)],
        },
        ScopeSpec {
            kind: ScopeKind::Debug("S".to_string()),
            roots: vec![Target::Frag(1), Target::Frag(1)],
        },
        ScopeSpec {
            kind: ScopeKind::Contract("C".to_string()),
            roots: vec![Target::Frag(1), Target::Frag(1)],
        },
        ScopeSpec {
            kind: ScopeKind::Lockscript("L".to_string()),
            roots: vec![Target::Frag(1), Target::Frag(1)],
        },
    ];
    let case = GraphCase::materialize("scope-pin-4way", 900, edges, scopes, &[false, true]);
    assert!(assert_matches_law(&case));

    let loaded = load_source(&case.entry_path(), &case.entry_src).unwrap();
    let extracted = extract_markers(&loaded, &case);
    let top_ids: Vec<usize> = extracted.file_top.iter().map(|&(id, _)| id).collect();
    assert_eq!(top_ids, vec![0, 1], "file top gets leaf then shared once");
    assert_eq!(extracted.blocks.len(), 3);
    for (name, ms) in &extracted.blocks {
        let ids: Vec<usize> = ms.iter().map(|&(id, _)| id).collect();
        assert_eq!(ids, vec![0, 1], "scope {name} gets leaf then shared once");
    }
    assert_eq!(
        loaded.includes,
        vec![case.dir.join("f1.frag"), case.dir.join("f0.frag")],
        "global includes records first-seen order once"
    );
    assert_eq!(
        loaded.files.len(),
        1 + 4 * 2,
        "entry + 2 files per independent scope = 9 loaded file entries"
    );
}

#[test]
fn nested_block_inside_included_file_respects_stack_and_scope_law() {
    // Part A: a debug segment declared inside a top-level included file has its
    // own scope, independent of the entry's file-top scope.
    let dir = scratch_dir("nested-block-scope");
    write_file(&dir, "shared.frag", "const M_SHARED = 7\n");
    write_file(
        &dir,
        "outer.frag",
        "include \"shared.frag\"\ndebug Inner {\n    include \"shared.frag\"\n    include \"shared.frag\"\n}\n",
    );
    let entry = write_file(
        &dir,
        "entry.test.fitsh",
        "pragma fitsh 1.0.0\ninclude \"outer.frag\"\ninclude \"shared.frag\"\n",
    );
    let src = std::fs::read_to_string(&entry).unwrap();
    let loaded = load_source(&entry, &src).unwrap_or_else(|e| panic!("unexpected error: {e}"));
    // File top got shared.frag once (from outer.frag's depth 0; entry's repeat
    // deduped). Inner block got its own independent copy once (second deduped).
    assert_eq!(
        loaded.text.matches("M_SHARED").count(),
        2,
        "file top once + Inner block once:\n{}",
        loaded.text
    );

    // Part B: even though Inner has a fresh scope_set, including `outer.frag`
    // from inside Inner STILL hits the active expansion stack (rule 1 first).
    let dir_cyc = scratch_dir("nested-block-cycle");
    write_file(
        &dir_cyc,
        "outer.frag",
        "debug Inner {\n    include \"outer.frag\"\n}\n",
    );
    let entry_cyc = write_file(
        &dir_cyc,
        "entry.test.fitsh",
        "pragma fitsh 1.0.0\ninclude \"outer.frag\"\n",
    );
    let src_cyc = std::fs::read_to_string(&entry_cyc).unwrap();
    let err = load_source(&entry_cyc, &src_cyc).unwrap_err();
    assert!(
        err.starts_with("include cycle: ") && err.contains("outer.frag -> "),
        "nested block back-edge to enclosing file must error as cycle: {err}"
    );
}

#[test]
fn path_normalization_nonexistent_and_depth_guard_pins() {
    // 1. Lexical normalization dedups `./shared.frag` and `sub/../shared.frag`
    //    against `shared.frag` in the same scope.
    let dir = scratch_dir("norm-dedup");
    write_file(&dir, "shared.frag", "const M_NORM = 1\n");
    write_file(&dir, "sub/keep.txt", "");
    let entry = write_file(
        &dir,
        "entry.test.fitsh",
        "pragma fitsh 1.0.0\ndebug S {\n    include \"shared.frag\"\n    include \"./shared.frag\"\n    include \"sub/../shared.frag\"\n}\n",
    );
    let src = std::fs::read_to_string(&entry).unwrap();
    let loaded = load_source(&entry, &src).unwrap();
    assert_eq!(loaded.text.matches("M_NORM").count(), 1, "{}", loaded.text);
    assert_eq!(loaded.includes.len(), 1);

    // 2. Lexical normalization detects a stack cycle across `sub/b.frag` -> `../a.frag`.
    let dir_cyc = scratch_dir("norm-cycle");
    write_file(&dir_cyc, "a.frag", "include \"sub/b.frag\"\n");
    write_file(&dir_cyc, "sub/b.frag", "include \"../a.frag\"\n");
    let entry_cyc = write_file(
        &dir_cyc,
        "entry.test.fitsh",
        "pragma fitsh 1.0.0\ndebug S {\n    include \"a.frag\"\n}\n",
    );
    let src_cyc = std::fs::read_to_string(&entry_cyc).unwrap();
    let err = load_source(&entry_cyc, &src_cyc).unwrap_err();
    assert!(
        err.starts_with("include cycle: ")
            && err.contains("a.frag")
            && err.contains("b.frag")
            && err.contains(" -> "),
        "normalized back-edge must report cycle: {err}"
    );

    // 3. Existence check always runs first: a missing file errors even after
    //    valid deduped includes in the same scope.
    let dir_miss = scratch_dir("norm-missing");
    write_file(&dir_miss, "ok.frag", "const M_OK = 1\n");
    let entry_miss = write_file(
        &dir_miss,
        "entry.test.fitsh",
        "pragma fitsh 1.0.0\ndebug S {\n    include \"ok.frag\"\n    include \"ok.frag\"\n    include \"ghost.frag\"\n}\n",
    );
    let src_miss = std::fs::read_to_string(&entry_miss).unwrap();
    let err_miss = load_source(&entry_miss, &src_miss).unwrap_err();
    assert!(
        err_miss.contains("ghost.frag") && err_miss.contains("not found"),
        "missing path must error: {err_miss}"
    );

    // 4. Depth >= 2 (function body inside a contract/debug block) is never
    //    spliced and never triggers a cycle even if it names a file currently
    //    on the expansion stack.
    let dir_d2 = scratch_dir("norm-depth2");
    write_file(
        &dir_d2,
        "a.frag",
        "contract Inner {\n    function f() {\n        include \"a.frag\"\n    }\n}\n",
    );
    let entry_d2 = write_file(
        &dir_d2,
        "entry.test.fitsh",
        "pragma fitsh 1.0.0\ninclude \"a.frag\"\ncontract Outer {\n    function g() {\n        include \"entry.test.fitsh\"\n    }\n}\n",
    );
    let src_d2 = std::fs::read_to_string(&entry_d2).unwrap();
    let loaded_d2 = load_source(&entry_d2, &src_d2).unwrap();
    assert!(
        loaded_d2.text.contains("include \"a.frag\"")
            && loaded_d2.text.contains("include \"entry.test.fitsh\""),
        "depth-2 includes must remain unexpanded: {}",
        loaded_d2.text
    );
    assert_eq!(loaded_d2.includes.len(), 1);
}

#[test]
fn cross_edge_dedup_vs_stack_back_edge_minimal_contrast() {
    // Minimal contrast between rule 2 (dedup on a finished sibling) and rule 1
    // (cycle error on an active stack back-edge):
    // Case A (no cycle): S includes f2, then f0; f2 -> f1, f0 -> f2 (higher
    // index!). f2 finishes and pops off the stack before f0 runs, so f0 -> f2
    // is a cross-edge absorbed by rule 2.
    let edges_ok = vec![
        vec![Target::Frag(2)], // f0 -> f2 (higher-index cross-edge, no cycle)
        vec![],                // f1
        vec![Target::Frag(1)], // f2 -> f1
    ];
    let case_ok = GraphCase::materialize(
        "contrast-cross-ok",
        950,
        edges_ok,
        vec![ScopeSpec {
            kind: ScopeKind::Debug("S".to_string()),
            roots: vec![Target::Frag(2), Target::Frag(0)],
        }],
        &[false, false, false],
    );
    assert!(assert_matches_law(&case_ok));

    // Case B (stack back-edge): same files, add f1 -> f0 (or swap so f0 -> f2
    // -> f0 closes the stack while f0 is still active). Rule 1 fires BEFORE
    // rule 2 even though f0 is already in S's scope set.
    let edges_cyc = vec![
        vec![Target::Frag(2)], // f0 -> f2
        vec![Target::Frag(0)], // f1 -> f0 (closes back-edge on active stack!)
        vec![Target::Frag(1)], // f2 -> f1
    ];
    let case_cyc = GraphCase::materialize(
        "contrast-back-err",
        951,
        edges_cyc,
        vec![ScopeSpec {
            kind: ScopeKind::Debug("S".to_string()),
            roots: vec![Target::Frag(0)],
        }],
        &[false, false, false],
    );
    assert!(!assert_matches_law(&case_cyc));
    let err = load_source(&case_cyc.entry_path(), &case_cyc.entry_src).unwrap_err();
    assert_eq!(
        parse_cycle_names(&err, &case_cyc),
        vec!["f0.frag", "f2.frag", "f1.frag", "f0.frag"]
    );
}

// ---------------------------------------------------------------------------
// 4. Full `prepare_file_in_flavor` compile over seeded random DAGs (BUG-2 guard)
// ---------------------------------------------------------------------------

#[test]
fn prop_seeded_random_dags_prepare_file_in_flavor_full_compile() {
    // Run 3 diverse seeded random DAGs through full `prepare_file_in_flavor`
    // compilation (valid debug segments with `lib main = 255`, `lib test = 254`,
    // `test.height()`, diamonds, cross-scope sharing, and multi-line/comment-only
    // fragments creating non-zero line deltas — catching BUG-2 span-sidecar
    // regressions alongside the include law).
    for &seed in &[7u64, 23, 51] {
        let mut rng = Rng::new(seed);
        let n = 5 + rng.gen_range(8); // 5..=12
        let edges = gen_dag_edges(&mut rng, n);
        let shared = rng.gen_range(n);

        let mut s1_roots = gen_nonempty_roots(&mut rng, n, 4);
        let mut s2_roots = gen_nonempty_roots(&mut rng, n, 4);
        s1_roots.push(Target::Frag(shared));
        s2_roots.push(Target::Frag(shared));

        let dir = scratch_dir(&format!("full-compile-seed-{seed}"));
        let frag_names: Vec<String> = (0..n).map(|i| format!("f{i}.frag")).collect();

        // Dedicated comment-only prelude fragment (negative net line delta,
        // no tokens — exact BUG-2 stress shape).
        write_file(&dir, "comment_prelude.frag", "// spliced prelude comment\n");

        let mut dump = format!("=== full-compile seed={seed} dir={} ===\n", dir.display());
        for (i, es) in edges.iter().enumerate() {
            let mut src = String::new();
            if i % 3 == 0 {
                // Multi-line comment padding adds positive line deltas.
                src.push_str("// multi-line fragment header\n// line 2\n\n");
            }
            for &t in es {
                let Target::Frag(j) = t else { unreachable!() };
                let _ = writeln!(src, "include \"{}\"", frag_names[j]);
            }
            let _ = writeln!(src, "const M_{i} = {}", 100 + i);
            write_file(&dir, &frag_names[i], &src);
            let _ = writeln!(dump, "--- {} ---\n{src}", frag_names[i]);
        }

        // Compute expected reachable const set per segment using the oracle.
        let model_case = GraphCase {
            seed,
            dir: dir.clone(),
            entry_name: "entry.test.fitsh".to_string(),
            frag_names: frag_names.clone(),
            frag_edges: edges.clone(),
            scopes: vec![
                ScopeSpec {
                    kind: ScopeKind::Debug("S1".to_string()),
                    roots: s1_roots.clone(),
                },
                ScopeSpec {
                    kind: ScopeKind::Debug("S2".to_string()),
                    roots: s2_roots.clone(),
                },
            ],
            entry_src: String::new(),
            frag_srcs: Vec::new(),
        };
        let OracleOutcome::Ok { block_markers, .. } = oracle_load(&model_case) else {
            panic!("DAG oracle must return Ok\n{dump}");
        };

        let mut entry_src = String::from("pragma fitsh 1.0.0\n");
        for ((seg_name, roots), (_, reachable_ids)) in [("S1", &s1_roots), ("S2", &s2_roots)]
            .iter()
            .zip(block_markers.iter())
        {
            let _ = writeln!(entry_src, "debug {seg_name} {{");
            entry_src.push_str("    include \"comment_prelude.frag\"\n\n");
            entry_src.push_str("    lib main = 255\n");
            entry_src.push_str("    lib test = 254\n");
            for &t in *roots {
                let Target::Frag(j) = t else { unreachable!() };
                let _ = writeln!(entry_src, "    include \"{}\"", frag_names[j]);
            }
            let _ = writeln!(entry_src, "    function root_{seg_name}() {{");
            entry_src.push_str("        test.height()\n");
            for &id in reachable_ids {
                let _ = writeln!(entry_src, "        assert M_{id} == {}", 100 + id);
            }
            entry_src.push_str("    }\n}\n");
        }
        let entry_path = write_file(&dir, "entry.test.fitsh", &entry_src);
        let _ = writeln!(dump, "--- entry.test.fitsh ---\n{entry_src}");

        let prepared = prepare_file_in_flavor(
            &entry_path,
            "{}",
            false,
            false,
            false,
            vm::lang::syntax::GuardLevel::L2,
            &Default::default(),
        )
        .unwrap_or_else(|e| {
            panic!("seeded DAG full compile failed: {e}\n{dump}");
        });
        assert_eq!(
            prepared.sections.len(),
            2,
            "both debug sections must prepare\n{dump}"
        );
        assert_eq!(prepared.sections[0].section, "S1");
        assert_eq!(prepared.sections[1].section, "S2");
        assert_eq!(prepared.sections[0].roots.len(), 1);
        assert_eq!(prepared.sections[1].roots.len(), 1);

        // BUG-2 span-sidecar guard on the same seeded DAG: omitting
        // `lib test = 254` in a spliced segment with a comment-only prelude
        // must surface the directed missing-slot error, NEVER a bogus bounds
        // diagnostic.
        let bad_src = entry_src.replacen("    lib test = 254\n", "", 1);
        let bad_path = write_file(&dir, "entry_missing_lib.test.fitsh", &bad_src);
        let err = match prepare_file_in_flavor(
            &bad_path,
            "{}",
            false,
            false,
            false,
            vm::lang::syntax::GuardLevel::L2,
            &Default::default(),
        ) {
            Ok(_) => {
                panic!("segment using test.height() without lib test = 254 must fail\n{dump}")
            }
            Err(e) => e,
        };
        assert!(
            !err.contains("bounds inverted") && !err.contains("out of range"),
            "BUG-2 regression: spliced segment reported bogus bounds error: {err}\n{dump}"
        );
        assert!(
            err.contains("lib test = 254"),
            "expected directed missing-slot error, got: {err}\n{dump}"
        );
    }
}
