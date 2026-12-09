//! Compile-time `include "path"` loading — the SINGLE include entry point
//! (plan §preprocess). One reader for file-top splices, `contract`/`lockscript`
//! block bodies and `debug` section bodies. Each file keeps its own line
//! numbers; `TokenSpan::file` indexes `LoadedSource::files`. The vm stays
//! filesystem-free.
//!
//! `include` is a language hard keyword (`KwTy::Include`), written
//! `include "path"` — never a function call. Splice scopes (file top,
//! contract/lockscript block, debug section) are recognized by brace depth:
//! depth 0 is the file top, depth 1 is a block/section body; depth ≥ 2 is a
//! nested block (a function body, a macro body) — `include` there is NEVER
//! spliced and fails later as keyword misuse.
//!
//! # Include Interaction Law (Single Source of Truth)
//!
//! Paths are resolved relative to the including file and lexically normalized
//! (`.` / `..`). Existence is always checked first at every splice site — a
//! nonexistent path ALWAYS errors (`include file '…' not found`), even on a
//! repeated or otherwise deduped site. Thereafter, precedence is strict:
//!
//! 1. **Stack back-edge → error (checked FIRST).** If the normalized path is
//!    already on the CURRENT expansion stack, loading fails immediately with
//!    `include cycle: A -> B -> A` (rendering the active stack suffix through
//!    the closing repeat). This check runs BEFORE any per-scope dedup lookup,
//!    so a stack-resident path is never silently absorbed as a no-op.
//! 2. **Per-scope dedup (otherwise).** If not on the current stack, the same
//!    normalized path splices at most once per scope: the file top, each
//!    `contract`/`lockscript` block, or each `debug` segment. Transitive
//!    top-level includes inside an included file inherit the root include's
//!    scope. A repeat in the same scope is a no-op (the `include` statement is
//!    dropped, nothing splices, and `LoadedSource::includes` is unchanged).
//! 3. **Scope independence.** Distinct scopes keep independent dedup sets: the
//!    same fragment can be included separately by file top, multiple `debug`
//!    segments, and multiple `contract`/`lockscript` blocks, splicing once
//!    into each.
//!
//! ## Distinguished Shapes
//!
//! - **Diamond (no stack back-edge) → OK:**
//!   - Across scopes: `debug S1 { include "b" }` and `debug S2 { include "c" }`
//!     with `b -> d`, `c -> d`. `S1` and `S2` are independent (rule 3), so each
//!     splices its own `d`.
//!   - Within one scope: `debug S { include "b"; include "c" }` with `b -> d`,
//!     `c -> d`. `d` finishes and pops off the stack before `c` reaches it, so
//!     rule 1 passes and rule 2 merges `d` once.
//! - **Back-edge closing a cycle in one scope → `include cycle` error:**
//!   - `debug S { include "a" }` with `a -> b` and `b -> a` (or a diamond
//!     `a -> b -> d`, `a -> c -> d` where `d -> a`): when the closing edge
//!     reaches `a`, `a` is both in `S`'s scope set AND on the current stack;
//!     rule 1 fires first and errors with `include cycle: …/a -> …/b -> …/a`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use vm::lang::{TokenSpan, Tokenizer};
use vm::{KwTy, Token};

/// One loaded compilation: tokens from every spliced file, each retaining its
/// original per-file line numbers.
///
/// Under the module's include interaction law:
/// - `includes` lists every actually-loaded normalized path ONCE in global
///   first-seen order (the entry is omitted; dedup no-ops add nothing).
/// - `files` / `file_lines` gain an entry per non-deduped splice (entry is
///   index 0); a fragment spliced into two independent scopes therefore gets
///   two `file_id`s, while a same-scope repeat adds none.
/// - `tokens` and `spans` stay 1:1, with each `TokenSpan::file` indexing
///   `files` and `file_lines`.
#[derive(Clone, Debug)]
pub struct LoadedSource {
    /// Display paths. Index 0 is the entry. `TokenSpan::file` indexes this.
    pub files: Vec<String>,
    /// Source lines of `files`, for diagnostics and assert-text lookup.
    pub file_lines: Vec<Vec<String>>,
    /// Included files in first-seen order (the entry is not in this list).
    /// A per-scope dedup no-op does not add an entry (nothing loaded).
    pub includes: Vec<PathBuf>,
    /// Spliced text. Inspect and string-based tools still read this.
    pub text: String,
    pub tokens: Vec<Token>,
    pub spans: Vec<TokenSpan>,
}

/// Load `entry`, splicing `include "path"` at file top (depth 0) and inside
/// `contract`/`lockscript` blocks and `debug` segments (depth 1).
///
/// Enforces the module's strict precedence law at every splice site:
/// 0. Resolve & lexically normalize path; nonexistent files always error.
/// 1. Stack back-edge check FIRST → `include cycle: A -> B -> A` error.
/// 2. Per-scope dedup otherwise (file top / per block / per segment;
///    transitive includes inherit the root include's scope; repeat = no-op).
/// 3. Scopes are independent (same fragment splices once per scope).
///
/// `include` at brace depth ≥ 2 (function or macro body) is never spliced and
/// fails later as keyword misuse. Included files drop a leading `pragma fitsh`.
pub fn load_source(entry: &Path, source: &str) -> Result<LoadedSource, String> {
    let mut stack = Vec::new();
    let mut files = Vec::new();
    let mut file_lines = Vec::new();
    let mut includes = Vec::new();
    // The entry compilation's file-top scope: every include spliced at top
    // level — in the entry or in any file reached from a top-level include —
    // dedups against this one set.
    let mut top_scope = BTreeSet::new();
    let piece = load_one(
        entry,
        source,
        &mut stack,
        &mut files,
        &mut file_lines,
        &mut includes,
        &mut top_scope,
    )?;
    Ok(LoadedSource {
        files,
        file_lines,
        includes,
        text: piece.text,
        tokens: piece.tokens,
        spans: piece.spans,
    })
}

/// Text form of [`load_source`] for callers that only need the splice.
pub fn expand_includes(entry: &Path, source: &str) -> Result<(String, Vec<PathBuf>), String> {
    let loaded = load_source(entry, source)?;
    Ok((loaded.text, loaded.includes))
}

struct Piece {
    text: String,
    tokens: Vec<Token>,
    spans: Vec<TokenSpan>,
}

/// The `include cycle: A -> B -> A` error for `stack` from the closing
/// repeat's position (`from` = index of the first occurrence; the repeated
/// path is already pushed). Both cycle sites render through here so the
/// message stays one law.
fn cycle_error(stack: &[PathBuf], from: usize) -> String {
    let cycle = stack[from..]
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(" -> ");
    format!("include cycle: {cycle}")
}

/// One splice site found during the scan. `block_open` is the token index of
/// the enclosing block's `{` when the site sits at depth 1 (a
/// contract/lockscript block or debug section) — each such block is its own
/// dedup scope; `None` marks a file-top site (the inherited scope).
struct Site {
    start_i: usize,
    end_i: usize,
    rel: String,
    block_open: Option<usize>,
}

#[allow(clippy::too_many_arguments)]
fn load_one(
    file: &Path,
    source: &str,
    stack: &mut Vec<PathBuf>,
    files: &mut Vec<String>,
    file_lines: &mut Vec<Vec<String>>,
    includes: &mut Vec<PathBuf>,
    scope: &mut BTreeSet<PathBuf>,
) -> Result<Piece, String> {
    let canon = lexical(file);
    if let Some(i) = stack.iter().position(|p| p == &canon) {
        stack.push(canon);
        return Err(cycle_error(stack, i));
    }
    stack.push(canon.clone());
    let file_id = u16::try_from(files.len())
        .map_err(|_| format!("{}: too many included files", file.display()))?;
    files.push(file.display().to_string());
    file_lines.push(source.lines().map(|l| l.to_string()).collect());

    let (tokens, mut spans) = Tokenizer::new(source.as_bytes())
        .parse_with_spans()
        .map_err(|e| format!("{}:{e}", file.display()))?;
    for span in &mut spans {
        span.file = file_id;
    }
    let line_starts = line_starts(source);
    // Dedup sets of THIS file's own block scopes, keyed by the opening
    // brace's token index. File-top sites reuse the inherited `scope`.
    let mut block_sets: Vec<(usize, BTreeSet<PathBuf>)> = Vec::new();
    let mut sites: Vec<Site> = Vec::new();
    let mut depth = 0i32;
    let mut block_open: Option<usize> = None;
    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            Token::Partition('{') => {
                if depth == 0 {
                    block_open = Some(i);
                }
                depth += 1;
            }
            Token::Partition('}') => {
                depth -= 1;
                if depth == 0 {
                    block_open = None;
                }
            }
            // `include` is a hard keyword. Only depth < 2 (file top /
            // contract / lockscript / debug bodies) is a splice scope; at
            // depth ≥ 2 (a function body, a macro body) the statement is
            // left in the stream and the function compiler fails it as
            // keyword misuse.
            Token::Keyword(KwTy::Include) => {
                if depth < 2 {
                    let at = spans.get(i).copied().unwrap_or(TokenSpan::NONE);
                    let loc = format!("{}:{}:{}", file.display(), at.line, at.col);
                    let Some(Token::Bytes(b)) = tokens.get(i + 1) else {
                        stack.pop();
                        return Err(format!("{loc}: include expects a \"path\" string"));
                    };
                    let path = String::from_utf8(b.clone())
                        .map_err(|_| format!("{loc}: include path must be valid UTF-8"))?;
                    sites.push(Site {
                        start_i: i,
                        end_i: i + 1,
                        rel: path,
                        block_open,
                    });
                }
                i += 2;
                continue;
            }
            _ => {}
        }
        i += 1;
    }

    if sites.is_empty() {
        stack.pop();
        return Ok(Piece {
            text: source.to_string(),
            tokens,
            spans,
        });
    }

    let mut text = String::new();
    let mut out_tokens = Vec::new();
    let mut out_spans = Vec::new();
    let mut pos = 0usize;
    let mut tok_pos = 0usize;
    for site in sites {
        let Site {
            start_i,
            end_i,
            rel,
            block_open,
        } = site;
        let start = span_off(&line_starts, spans.get(start_i), source.len());
        let end = spans
            .get(end_i + 1)
            .and_then(|s| span_off_opt(&line_starts, s, source.len()))
            .unwrap_or_else(|| end_of_string_token(source, &line_starts, spans.get(end_i)));
        if start >= pos {
            text.push_str(&source[pos..start]);
        }
        out_tokens.extend(tokens[tok_pos..start_i].iter().cloned());
        out_spans.extend_from_slice(&spans[tok_pos..start_i]);
        let inc_path = resolve_include(file, &rel);
        if !inc_path.is_file() {
            stack.pop();
            let at = spans.get(start_i).copied().unwrap_or(TokenSpan::NONE);
            return Err(format!(
                "{}:{}:{}: include file '{rel}' not found",
                file.display(),
                at.line,
                at.col
            ));
        }
        // A back-edge on the CURRENT expansion stack is a cycle (plan
        // §preprocess). The check runs BEFORE the per-scope dedup: a stack-resident
        // path must error even when it is already in the scope set — the
        // dedup no-op used to absorb the closing edge of `A → B → A` inside
        // one scope, so the file compiled green instead of failing.
        if let Some(i) = stack.iter().position(|p| p == &inc_path) {
            stack.push(inc_path);
            return Err(cycle_error(stack, i));
        }
        // Per-scope dedup: pick the site's scope set — the inherited one for
        // a file-top site, the enclosing block's own set otherwise (created
        // on first use) — and make a repeat a no-op (drop the statement,
        // splice nothing). Siblings are never a cycle: they are not on the
        // stack any more once their own expansion finished, so a diamond
        // still merges exactly once below.
        let scope_set: &mut BTreeSet<PathBuf> = match block_open {
            None => scope,
            Some(open) => {
                let found = block_sets.iter().position(|(idx, _)| *idx == open);
                let at = match found {
                    Some(at) => at,
                    None => {
                        block_sets.push((open, BTreeSet::new()));
                        block_sets.len() - 1
                    }
                };
                &mut block_sets[at].1
            }
        };
        if !scope_set.insert(inc_path.clone()) {
            pos = end;
            tok_pos = end_i + 1;
            continue;
        }
        if !includes.iter().any(|p| p == &inc_path) {
            includes.push(inc_path.clone());
        }
        let inc_text = std::fs::read_to_string(&inc_path)
            .map_err(|e| format!("reading {}: {e}", inc_path.display()))?;
        let stripped = strip_pragma(&inc_text).to_string();
        // The recursion inherits this site's scope set: everything the child
        // splices at ITS top level belongs to the same scope.
        let expanded = load_one(
            &inc_path, &stripped, stack, files, file_lines, includes, scope_set,
        )?;
        text.push_str(&expanded.text);
        if !text.ends_with('\n') {
            text.push('\n');
        }
        out_tokens.extend(expanded.tokens);
        out_spans.extend(expanded.spans);
        pos = end;
        tok_pos = end_i + 1;
    }
    text.push_str(&source[pos..]);
    out_tokens.extend(tokens[tok_pos..].iter().cloned());
    out_spans.extend_from_slice(&spans[tok_pos..]);
    stack.pop();
    Ok(Piece {
        text,
        tokens: out_tokens,
        spans: out_spans,
    })
}

fn strip_pragma(text: &str) -> &str {
    let t = text.trim_start();
    // Exact directive only (`pragma fitsh <version>`, parse_top.rs grammar):
    // the word after `pragma` must be `fitsh`. A bare `pragma` prefix used
    // to swallow unrelated first lines (`pragma_x = 7` vanished silently and
    // the definition below was reported as missing).
    let matches_directive = t
        .strip_prefix("pragma")
        .and_then(|rest| rest.split_whitespace().next())
        .is_some_and(|word| word == "fitsh");
    if !matches_directive {
        return text;
    }
    match t.find('\n') {
        Some(i) => t[i + 1..].trim_start_matches('\r'),
        None => "",
    }
}

fn resolve_include(from: &Path, rel: &str) -> PathBuf {
    let p = Path::new(rel);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        from.parent().unwrap_or_else(|| Path::new(".")).join(p)
    };
    lexical(&joined)
}

fn lexical(path: &Path) -> PathBuf {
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

fn line_starts(source: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (i, b) in source.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

fn span_off(starts: &[usize], span: Option<&TokenSpan>, max: usize) -> usize {
    span.and_then(|s| span_off_opt(starts, s, max)).unwrap_or(0)
}

fn span_off_opt(starts: &[usize], span: &TokenSpan, max: usize) -> Option<usize> {
    if span.line == 0 || (span.line as usize) > starts.len() {
        return None;
    }
    let off = starts[span.line as usize - 1] + span.col.saturating_sub(1) as usize;
    (off <= max).then_some(off)
}

fn end_of_string_token(source: &str, starts: &[usize], span: Option<&TokenSpan>) -> usize {
    let start = span_off(starts, span, source.len());
    let rest = &source[start..];
    if rest.starts_with('"')
        && let Some(rel) = rest[1..].find('"')
    {
        return start + rel + 2;
    }
    source.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fitshc-include-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }

    #[test]
    fn splices_contract_include_and_strips_pragma() {
        let dir = tmp("splice");
        write(
            &dir,
            "Lib.fitsh",
            "pragma fitsh 1.0.0\nfunction helper() -> u64 { return 1 }\n",
        );
        let entry = write(
            &dir,
            "App.fitsh",
            "pragma fitsh 1.0.0\ncontract App {\n    include \"Lib.fitsh\"\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let (out, files) = expand_includes(&entry, &src).unwrap();
        assert!(out.contains("function helper()"), "{out}");
        assert!(!out.contains("include \"Lib.fitsh\""), "{out}");
        assert!(
            !out.contains("pragma fitsh 1.0.0\nfunction helper"),
            "{out}"
        );
        assert_eq!(files.len(), 1);
    }

    #[test]
    fn expands_debug_section_include_with_its_own_lines() {
        let dir = tmp("debug-inc");
        write(&dir, "frag.fitsh", "function root_ok() { assert true }\n");
        let entry = write(
            &dir,
            "t.test.fitsh",
            "pragma fitsh 1.0.0\ndebug S {\n    include \"frag.fitsh\"\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let loaded = load_source(&entry, &src).unwrap();
        assert!(
            loaded.text.contains("function root_ok()"),
            "{}",
            loaded.text
        );
        assert!(
            !loaded.text.contains("include \"frag.fitsh\""),
            "{}",
            loaded.text
        );
        assert!(loaded.includes.iter().any(|p| p.ends_with("frag.fitsh")));
        let frag = loaded
            .spans
            .iter()
            .zip(loaded.tokens.iter())
            .find(|(_, t)| matches!(t, Token::Identifier(w) if w == "root_ok"))
            .map(|(s, _)| *s)
            .expect("root_ok token");
        assert_eq!(frag.line, 1, "included token keeps the fragment line");
        assert_ne!(frag.file, 0);
        assert!(loaded.files[frag.file as usize].ends_with("frag.fitsh"));
    }

    #[test]
    fn strips_only_the_pragma_fitsh_directive() {
        let dir = tmp("pragma-exact");
        // `pragma_x` is an ordinary identifier, not the directive: the line
        // must survive the splice (it used to be swallowed whole, so the
        // definition below reported "not found: pragma_x").
        write(
            &dir,
            "Lib.fitsh",
            "pragma_x = 7\nfunction helper() -> u64 { return 1 }\n",
        );
        let entry = write(
            &dir,
            "App.fitsh",
            "pragma fitsh 1.0.0\ncontract App {\n    include \"Lib.fitsh\"\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let (out, _) = expand_includes(&entry, &src).unwrap();
        assert!(out.contains("pragma_x = 7"), "{out}");

        // Same for a non-directive token glued to `pragma`.
        write(
            &dir,
            "Pxy.fitsh",
            "pragmaXYZ fitsh 1.0.0\nfunction p() -> u64 { return 2 }\n",
        );
        let entry = write(
            &dir,
            "App2.fitsh",
            "pragma fitsh 1.0.0\ncontract App2 {\n    include \"Pxy.fitsh\"\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let (out, _) = expand_includes(&entry, &src).unwrap();
        assert!(out.contains("pragmaXYZ"), "{out}");
    }

    #[test]
    fn reports_cycle() {
        let dir = tmp("cycle");
        write(&dir, "A.fitsh", "include \"B.fitsh\"\n");
        write(&dir, "B.fitsh", "include \"A.fitsh\"\n");
        let a = dir.join("A.fitsh");
        let src = std::fs::read_to_string(&a).unwrap();
        let err = expand_includes(&a, &src).unwrap_err();
        assert!(err.contains("include cycle"), "{err}");
        assert!(err.contains("A.fitsh"), "{err}");
        assert!(err.contains("B.fitsh"), "{err}");
    }

    /// Golden T7 C10 (load-face proof): an `include` inside a function body
    /// (depth ≥ 2) is NOT expanded and NO directed error fires at load time —
    /// the tokens survive verbatim into the spliced stream (now as the hard
    /// keyword plus its path string).
    #[test]
    fn t7_c10_function_body_include_stays_unexpanded_at_load() {
        let dir = tmp("t7c10-load");
        write(
            &dir,
            "frag.fitsh",
            "function injected() -> u64 { return 1 }\n",
        );
        let entry = write(
            &dir,
            "App.fitsh",
            "pragma fitsh 1.0.0\ncontract App {\n    function f() -> u64 {\n        include \"frag.fitsh\"\n        return 2\n    }\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let loaded =
            load_source(&entry, &src).expect("a function-body include must not error at load");
        assert!(
            loaded.text.contains("include \"frag.fitsh\""),
            "the include must stay unexpanded: {}",
            loaded.text
        );
        assert!(
            !loaded.text.contains("function injected"),
            "the fragment must not splice in: {}",
            loaded.text
        );
        assert!(
            loaded.includes.is_empty(),
            "no file loads for an unexpanded include"
        );
    }

    /// Golden T7 C10 (compile-face proof): with `include` a hard keyword, the
    /// unexpanded function-body include fails the compile deterministically
    /// as a keyword-misuse diagnostic — the function body's expression parser
    /// answers `unsupported token 'include'` (the old unknown-function
    /// wording answered only while `include` was an ordinary identifier).
    #[test]
    fn t7_c10_unexpanded_include_fails_as_keyword_misuse() {
        let dir = tmp("t7c10-compile");
        write(
            &dir,
            "frag.fitsh",
            "function injected() -> u64 { return 1 }\n",
        );
        let entry = write(
            &dir,
            "App.fitsh",
            "pragma fitsh 1.0.0\ncontract App {\n    function f() -> u64 {\n        include \"frag.fitsh\"\n        return 2\n    }\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let loaded = load_source(&entry, &src).expect("load face");
        let err = match vm::fitshc::compile_with_names(&loaded.text, &[]) {
            Ok(_) => panic!("an unexpanded function-body include must fail the compile"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("unsupported token 'include'"), "{err}");
    }

    /// Golden T7 C10 (raw-bytecode face, audit §6b): an unexpanded include in
    /// a `function bytecode` body rides the assembler, which reads the
    /// keyword as the mnemonic word `include` and answers its deterministic
    /// unknown-word error (never a splice, never a silent pass).
    #[test]
    fn t7_c10_bytecode_body_include_fails_as_unknown_mnemonic() {
        let dir = tmp("t7c10-bytecode");
        write(
            &dir,
            "frag.fitsh",
            "function injected() -> u64 { return 1 }\n",
        );
        let entry = write(
            &dir,
            "App.fitsh",
            "pragma fitsh 1.0.0\ncontract App {\n    function bytecode f() {\n        include \"frag.fitsh\"\n    }\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let loaded = load_source(&entry, &src).expect("load face");
        let err = match vm::fitshc::compile_with_names(&loaded.text, &[]) {
            Ok(_) => panic!("a bytecode-body include must fail the compile"),
            Err(e) => e.to_string(),
        };
        // asm_pretty: the keyword renders as the mnemonic word `include`,
        // which no Bytecode::parse_intro matches.
        assert!(err.contains("bytecode include not found"), "{err}");
    }

    // ------------------------------------------------------------------
    // Per-scope dedup (plan §preprocess)
    // ------------------------------------------------------------------

    /// Same file, one debug section, twice: the second include is a no-op —
    /// the fragment splices once.
    #[test]
    fn repeat_include_in_one_scope_is_a_noop() {
        let dir = tmp("dedup-repeat");
        write(&dir, "frag.fitsh", "const FROM_FRAG = 1\n");
        let entry = write(
            &dir,
            "t.test.fitsh",
            "pragma fitsh 1.0.0\ndebug S {\n    include \"frag.fitsh\"\n    include \"frag.fitsh\"\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let loaded = load_source(&entry, &src).unwrap();
        assert_eq!(
            loaded.text.matches("FROM_FRAG").count(),
            1,
            "the fragment splices exactly once: {}",
            loaded.text
        );
        assert_eq!(loaded.includes.len(), 1, "one load");
    }

    /// Two debug sections each including the same fragment: the scopes are
    /// independent — each section gets its own splice.
    #[test]
    fn two_sections_each_get_the_fragment() {
        let dir = tmp("dedup-two-segments");
        write(&dir, "frag.fitsh", "function shared() { }\n");
        let entry = write(
            &dir,
            "t.test.fitsh",
            "pragma fitsh 1.0.0\ndebug S1 {\n    include \"frag.fitsh\"\n}\ndebug S2 {\n    include \"frag.fitsh\"\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let loaded = load_source(&entry, &src).unwrap();
        assert_eq!(
            loaded.text.matches("function shared").count(),
            2,
            "each section splices the fragment: {}",
            loaded.text
        );
    }

    /// Diamond inside ONE scope: the section includes B and C, and B and C
    /// each include D — D splices once (all of it is the section's scope).
    #[test]
    fn diamond_inside_one_scope_merges_once() {
        let dir = tmp("dedup-diamond-one-scope");
        write(&dir, "d.frag", "const FROM_D = 1\n");
        write(&dir, "b.frag", "include \"d.frag\"\nconst FROM_B = 1\n");
        write(&dir, "c.frag", "include \"d.frag\"\nconst FROM_C = 1\n");
        let entry = write(
            &dir,
            "t.test.fitsh",
            "pragma fitsh 1.0.0\ndebug S {\n    include \"b.frag\"\n    include \"c.frag\"\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let loaded = load_source(&entry, &src).unwrap();
        assert_eq!(
            loaded.text.matches("FROM_D").count(),
            1,
            "D merges once through the diamond: {}",
            loaded.text
        );
        assert!(loaded.text.contains("FROM_B"));
        assert!(loaded.text.contains("FROM_C"));
    }

    /// Diamond across DIFFERENT scopes: two sections sharing the same B/C/D
    /// fragments each assemble their own copy — fine, not a cycle.
    #[test]
    fn diamond_across_scopes_is_fine() {
        let dir = tmp("dedup-diamond-two-scopes");
        write(&dir, "d.frag", "const FROM_D = 1\n");
        write(&dir, "b.frag", "include \"d.frag\"\nconst FROM_B = 1\n");
        write(&dir, "c.frag", "include \"d.frag\"\nconst FROM_C = 1\n");
        let entry = write(
            &dir,
            "t.test.fitsh",
            "pragma fitsh 1.0.0\ndebug S1 {\n    include \"b.frag\"\n}\ndebug S2 {\n    include \"c.frag\"\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let loaded = load_source(&entry, &src).unwrap();
        assert!(loaded.text.contains("FROM_B"), "{}", loaded.text);
        assert!(loaded.text.contains("FROM_C"), "{}", loaded.text);
        assert_eq!(
            loaded.text.matches("FROM_D").count(),
            2,
            "each scope assembles its own D: {}",
            loaded.text
        );
    }

    /// A back-edge inside one scope (A → B → A) is a cycle, reported
    /// `A -> B -> A`.
    #[test]
    fn back_edge_inside_one_scope_is_a_cycle() {
        let dir = tmp("dedup-cycle");
        write(
            &dir,
            "t.test.fitsh",
            "pragma fitsh 1.0.0\ndebug S {\n    include \"b.frag\"\n}\n",
        );
        write(&dir, "b.frag", "include \"t.test.fitsh\"\n");
        let entry = dir.join("t.test.fitsh");
        let src = std::fs::read_to_string(&entry).unwrap();
        let err = load_source(&entry, &src).unwrap_err();
        assert!(err.contains("include cycle"), "{err}");
        assert!(err.contains("->"), "{err}");
    }

    /// A two-file back-edge INSIDE one debug-section scope (A → B → A, the
    /// corpus `cyc.test.fitsh` shape) is a cycle: the expansion-stack check
    /// runs before the per-scope dedup, so the scope set must not absorb the
    /// closing edge as a no-op (that used to compile green).
    #[test]
    fn two_file_cycle_inside_one_scope_errors() {
        let dir = tmp("dedup-cycle-two-file");
        write(&dir, "frag_a.frag", "include \"frag_b.frag\"\n");
        write(&dir, "frag_b.frag", "include \"frag_a.frag\"\n");
        let entry = write(
            &dir,
            "t.test.fitsh",
            "pragma fitsh 1.0.0\ndebug S {\n    include \"frag_a.frag\"\n    function root_y() { }\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let err = load_source(&entry, &src).unwrap_err();
        assert!(err.contains("include cycle"), "{err}");
        assert!(err.contains("frag_a"), "{err}");
        assert!(err.contains("frag_b"), "{err}");
        assert!(err.contains("->"), "{err}");
    }

    /// The same shape WITHOUT the closing back-edge is still per-scope
    /// dedup: the section includes A (which splices B), then includes B
    /// directly — B merges once and no cycle fires (B is no longer on the
    /// expansion stack when the repeat arrives).
    #[test]
    fn repeat_after_chain_without_back_edge_still_dedups() {
        let dir = tmp("dedup-chain-repeat");
        write(
            &dir,
            "frag_a.frag",
            "include \"frag_b.frag\"\nconst FROM_A = 1\n",
        );
        write(&dir, "frag_b.frag", "const FROM_B = 1\n");
        let entry = write(
            &dir,
            "t.test.fitsh",
            "pragma fitsh 1.0.0\ndebug S {\n    include \"frag_a.frag\"\n    include \"frag_b.frag\"\n    function root_y() { }\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let loaded = load_source(&entry, &src).unwrap();
        assert_eq!(
            loaded.text.matches("FROM_B").count(),
            1,
            "B merges once: {}",
            loaded.text
        );
        assert!(loaded.text.contains("FROM_A"), "{}", loaded.text);
    }

    /// The same fragment under two contract blocks: each block is its own
    /// scope and gets the splice; a repeat within ONE block is a no-op.
    #[test]
    fn contract_block_scopes_are_independent() {
        let dir = tmp("dedup-blocks");
        write(
            &dir,
            "frag.fitsh",
            "function helper() -> u64 { return 1 }\n",
        );
        let entry = write(
            &dir,
            "App.fitsh",
            "pragma fitsh 1.0.0\ncontract A {\n    include \"frag.fitsh\"\n}\ncontract B {\n    include \"frag.fitsh\"\n    include \"frag.fitsh\"\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let loaded = load_source(&entry, &src).unwrap();
        assert_eq!(
            loaded.text.matches("function helper").count(),
            2,
            "each block splices the fragment once: {}",
            loaded.text
        );
    }

    /// File-top dedup: the whole top level of the compilation is one scope —
    /// a file reached through two different top-level chains merges once
    /// (the file-level diamond).
    #[test]
    fn file_top_diamond_merges_once() {
        let dir = tmp("dedup-top-diamond");
        write(&dir, "d.frag", "function d() { }\n");
        write(&dir, "b.frag", "include \"d.frag\"\nfunction b() { }\n");
        write(&dir, "c.frag", "include \"d.frag\"\nfunction c() { }\n");
        let entry = write(
            &dir,
            "App.fitsh",
            "pragma fitsh 1.0.0\ninclude \"b.frag\"\ninclude \"c.frag\"\ncontract App {\n    function f() -> u64 { return 1 }\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let loaded = load_source(&entry, &src).unwrap();
        assert_eq!(
            loaded.text.matches("function d").count(),
            1,
            "the file-top diamond merges D once: {}",
            loaded.text
        );
        assert!(loaded.text.contains("function b"));
        assert!(loaded.text.contains("function c"));
    }

    /// A fragment included at file top AND inside a debug section: different
    /// scopes — both splices happen.
    #[test]
    fn file_top_and_section_scopes_are_independent() {
        let dir = tmp("dedup-top-vs-section");
        write(&dir, "frag.fitsh", "function shared() { }\n");
        let entry = write(
            &dir,
            "t.test.fitsh",
            "pragma fitsh 1.0.0\ninclude \"frag.fitsh\"\ndebug S {\n    include \"frag.fitsh\"\n}\n",
        );
        let src = std::fs::read_to_string(&entry).unwrap();
        let loaded = load_source(&entry, &src).unwrap();
        assert_eq!(
            loaded.text.matches("function shared").count(),
            2,
            "{}",
            loaded.text
        );
    }

    // ------------------------------------------------------------------
    // Splice span sidecar vs section body bounds (corpus C2a BUG-2)
    // ------------------------------------------------------------------

    /// A debug segment that SPLICES a fragment and then fails a
    /// declaration-area check reports the DIRECTED error — the missing
    /// `lib test = 254` slot — never a bogus bounds diagnostic. Spliced
    /// tokens keep their original per-file spans, so the vm's bounds
    /// extraction must not derive them by mapping those spans through the
    /// spliced text's line starts: on a net line delta (here the comment-only
    /// fragment plus the blank line shrink the body by one line, so the
    /// body's first entry-owned token and the closing brace land out of
    /// order) the old derivation failed the whole compile with `section body
    /// bounds inverted` / `end position out of range` and masked the real
    /// error.
    #[test]
    fn spliced_segment_missing_lib_slot_reports_the_directed_error() {
        let dir = tmp("splice-missing-lib");
        write(&dir, "frag.frag", "// segment prelude comment\n");
        let entry = write(
            &dir,
            "t.test.fitsh",
            "pragma fitsh 1.0.0\ndebug S {\n    include \"frag.frag\"\n\n    function root_y() { test.height() }\n}\n",
        );
        let err = match crate::testrt_front::prepare_file(&entry, "{}") {
            Ok(_) => panic!("a segment using `test.` without `lib test = 254` must fail"),
            Err(e) => e,
        };
        assert!(
            !err.contains("bounds inverted"),
            "the splice must not invert the section bounds: {err}"
        );
        assert!(
            !err.contains("out of range"),
            "the splice must not misplace the section bounds: {err}"
        );
        assert!(err.contains("lib test = 254"), "{err}");
    }

    /// The law that stays: a spliced segment WITH the `lib main` / `lib test`
    /// pair present still prepares green (the splice itself never breaks a
    /// valid section), on the same line-delta shape as the directed-error
    /// pin above.
    #[test]
    fn spliced_segment_with_lib_pair_prepares_green() {
        let dir = tmp("splice-with-lib-pair");
        write(&dir, "frag.frag", "// segment prelude comment\n");
        let entry = write(
            &dir,
            "t.test.fitsh",
            "pragma fitsh 1.0.0\ndebug S {\n    lib main = 255\n    lib test = 254\n    include \"frag.frag\"\n\n    function root_y() { test.height() }\n}\n",
        );
        let pf = crate::testrt_front::prepare_file(&entry, "{}").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(pf.sections.len(), 1);
        assert_eq!(pf.sections[0].section, "S");
    }
}
