//! Compile-time `include "path"` loading. One reader for contract bodies,
//! lockscript bodies, top-level splices and `debug` sections. Each file keeps
//! its own line numbers; `TokenSpan::file` indexes `LoadedSource::files`.
//! The vm stays filesystem-free.

use std::path::{Path, PathBuf};

use vm::Token;
use vm::lang::{TokenSpan, Tokenizer};

/// One loaded compilation: tokens from every included file, original lines.
#[derive(Clone)]
pub struct LoadedSource {
    /// Display paths. Index 0 is the entry. `TokenSpan::file` indexes this.
    pub files: Vec<String>,
    /// Source lines of `files`, for diagnostics and assert-text lookup.
    pub file_lines: Vec<Vec<String>>,
    /// Included files in first-seen order (the entry is not in this list).
    pub includes: Vec<PathBuf>,
    /// Spliced text. Inspect and string-based tools still read this.
    pub text: String,
    pub tokens: Vec<Token>,
    pub spans: Vec<TokenSpan>,
}

/// Load `entry`, splicing `include "path"` at file top, inside
/// `contract`/`lockscript` blocks, and inside `debug` sections. Golden T7
/// C10: an `include` inside a function body (depth ≥ 2) is left unexpanded —
/// no directed error; the body compiler then fails deterministically on the
/// unknown `include` function. Included files drop a leading `pragma fitsh`.
/// Cycles report `A -> B -> A`.
pub fn load_source(entry: &Path, source: &str) -> Result<LoadedSource, String> {
    let mut stack = Vec::new();
    let mut files = Vec::new();
    let mut file_lines = Vec::new();
    let mut includes = Vec::new();
    let piece = load_one(
        entry,
        source,
        &mut stack,
        &mut files,
        &mut file_lines,
        &mut includes,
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

fn load_one(
    file: &Path,
    source: &str,
    stack: &mut Vec<PathBuf>,
    files: &mut Vec<String>,
    file_lines: &mut Vec<Vec<String>>,
    includes: &mut Vec<PathBuf>,
) -> Result<Piece, String> {
    let canon = lexical(file);
    if let Some(i) = stack.iter().position(|p| p == &canon) {
        stack.push(canon);
        let cycle = stack[i..]
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(" -> ");
        return Err(format!("include cycle: {cycle}"));
    }
    stack.push(canon.clone());
    let file_id = u16::try_from(files.len())
        .map_err(|_| format!("{}: too many included files", file.display()))?;
    files.push(file.display().to_string());
    file_lines.push(source.lines().map(|l| l.to_string()).collect());

    let (tokens, mut spans) = Tokenizer::new(source.as_bytes())
        .parse_with_spans()
        .map_err(|e| format!("{}: {e}", file.display()))?;
    for span in &mut spans {
        span.file = file_id;
    }
    let line_starts = line_starts(source);
    // (token index of `include`, token index of the path, relative path)
    let mut sites: Vec<(usize, usize, String)> = Vec::new();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            Token::Partition('{') => depth += 1,
            Token::Partition('}') => depth -= 1,
            Token::Identifier(w) if w == "include" => {
                // Golden T7 C10: an include at depth >= 2 (inside a function
                // body / any nested block) is NOT expanded and carries NO
                // directed error — it stays in the token stream, and the
                // function body's compiler answers with the deterministic
                // unknown-function error for `include`. Only depth < 2 (file
                // top / contract block / debug section) is a splice site.
                if depth < 2 {
                    let at = spans.get(i).copied().unwrap_or(TokenSpan::NONE);
                    let loc = format!("{}:{}:{}", file.display(), at.line, at.col);
                    let Some(Token::Bytes(b)) = tokens.get(i + 1) else {
                        stack.pop();
                        return Err(format!("{loc}: include expects a \"path\" string"));
                    };
                    let path = String::from_utf8(b.clone())
                        .map_err(|_| format!("{loc}: include path must be valid UTF-8"))?;
                    sites.push((i, i + 1, path));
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
    for (start_i, end_i, rel) in sites {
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
        if !includes.iter().any(|p| p == &inc_path) {
            includes.push(inc_path.clone());
        }
        let inc_text = std::fs::read_to_string(&inc_path)
            .map_err(|e| format!("reading {}: {e}", inc_path.display()))?;
        let stripped = strip_pragma(&inc_text).to_string();
        let expanded = load_one(&inc_path, &stripped, stack, files, file_lines, includes)?;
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
        let dir = std::env::temp_dir().join(format!("fitshc-include-{tag}"));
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
        // definition below reported "not find: pragma_x").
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
    /// the tokens survive verbatim into the spliced stream.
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

    /// Golden T7 C10 (compile-face proof): the unexpanded function-body
    /// include then fails the compile deterministically as the unified
    /// unknown-name diagnostic (`not find: include`) — the referenced
    /// function's error, with no directed "not expanded" wording.
    #[test]
    fn t7_c10_unexpanded_include_fails_as_unknown_function() {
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
        assert!(err.contains("not find: include"), "{err}");
        assert!(
            !err.contains("not expanded"),
            "no directed wording may remain: {err}"
        );
    }
}
