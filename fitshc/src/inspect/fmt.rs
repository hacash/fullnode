//! `fitshc fmt`: comment-preserving token-scan formatter with normalized
//! spacing and stable indentation (idempotent by construction).

use std::path::PathBuf;

use serde_json::json;

// =====================================================================
// fitshc fmt
// =====================================================================

/// One scanned item of the fmt tokenizer. Comments and literals keep their
/// source text verbatim; everything else normalizes to a class that decides
/// the spacing rules.
#[derive(Debug, Clone, PartialEq)]
struct FTok {
    line: u32,
    col: u32,
    text: String,
    class: FClass,
    /// Block comments span several lines; `end_line` is the last one.
    end_line: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FClass {
    /// identifier / keyword / number / literal — words separate by spaces
    Word,
    /// `,` `)` `]` `:` `.` `::` — attach to the previous token
    Attach,
    /// `(` `[` — hug word-ish tokens and nest after an opening bracket;
    /// `[` keeps its space after the `inherit` / `library` keywords
    Open,
    /// `{` `}` — structural
    Brace,
    /// operators (`+` `->` `==` ...) — spaces on both sides
    Op,
    /// `// ...` or `/* ... */` — kept verbatim
    Comment,
}

pub fn cmd_fmt(args: &[String]) -> Result<(), String> {
    let mut rest: Vec<String> = Vec::new();
    let mut check = false;
    let mut tab = false;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--check" => check = true,
            "--tab" => tab = true,
            "--indent" => {}
            "--json" => json = true,
            other if other.starts_with("--") => {
                return Err(format!("unknown flag '{other}' for `fmt` (try --help)"));
            }
            other => rest.push(other.to_string()),
        }
        i += 1;
    }
    if rest.len() != 1 {
        return Err("fitshc fmt requires exactly one <file.fitsh|file.fi>".into());
    }
    let file = rest.remove(0);
    let path = PathBuf::from(&file);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if ext != "fitsh" && ext != "fi" {
        return Err(format!(
            "fitshc fmt expects a .fitsh or .fi source, got '{file}'"
        ));
    }
    let source = std::fs::read_to_string(&path).map_err(|e| format!("read {file}: {e}"))?;
    let formatted = format_source(&source, tab)?;
    let changed = formatted != source;
    if check {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "file": file, "changed": changed,
                }))
                .unwrap()
            );
        } else if changed {
            println!("{file}: needs formatting");
        }
        // exit code: 0 clean, 1 would change
        if changed {
            std::process::exit(1);
        }
        return Ok(());
    }
    if changed {
        std::fs::write(&path, &formatted).map_err(|e| format!("write {file}: {e}"))?;
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "file": file, "changed": changed,
            }))
            .unwrap()
        );
    } else if changed {
        println!("formatted {file}");
    } else {
        println!("{file} already formatted");
    }
    Ok(())
}

/// The stable source printer (T5). Spacing follows `render_sig_tokens`:
/// `,` `)` `]` `:` `.` `::` attach to the left; `.` / `::` also glue right
/// (`a.b`, `Lib::f`) and `:` glues right only into a plain decimal number
/// after a plain decimal number (`100:248` amount:asset — annotation colons
/// like `n: u64` keep their space); `(` `[` hug word-ish tokens, nest after
/// an opening bracket (`signers([a])`, `((x))`) and `[` keeps its space
/// after the `inherit` / `library` keywords; the unary prefix `!` glues
/// right (`!r[0]`); other operators keep one space on each side. Line
/// structure (breaks and blank lines, normalized to at most
/// one blank line between rows) and comments/literals are preserved
/// verbatim; indentation is `unit` per brace depth.
pub fn format_source(source: &str, tab: bool) -> Result<String, String> {
    let toks = scan_fmt_tokens(source)?;
    let unit = if tab { "\t" } else { "    " };
    // group by starting line, in order
    let mut rows: Vec<(u32, Vec<&FTok>)> = Vec::new();
    for tok in &toks {
        match rows.last_mut() {
            Some((line, toks)) if *line == tok.line => toks.push(tok),
            _ => rows.push((tok.line, vec![tok])),
        }
    }
    let Some(&(last_line, _)) = rows.last() else {
        return Ok(String::new());
    };
    let block_cover: Vec<(u32, u32)> = toks
        .iter()
        .filter(|t| t.class == FClass::Comment && t.end_line > t.line)
        .map(|t| (t.line, t.end_line))
        .collect();
    let is_covered = |l: u32| block_cover.iter().any(|(a, b)| l > *a && l <= *b);

    let mut out = String::new();
    let mut depth = 0usize;
    let mut prev_blank = true; // suppress a blank at the very top
    let mut next_line = 1u32;
    for &(line, ref row) in &rows {
        // blank-line normalization: a gap of >=2 lines becomes one blank row
        while next_line < line {
            if !is_covered(next_line) && !prev_blank {
                out.push('\n');
                prev_blank = true;
            }
            next_line += 1;
        }
        next_line = line + 1;
        let text = render_fmt_row(row);
        if text.trim().is_empty() {
            continue;
        }
        // indentation: leading `}` close their level first
        let opens = row
            .iter()
            .filter(|t| t.class == FClass::Brace && t.text == "{")
            .count();
        let closes = row
            .iter()
            .filter(|t| t.class == FClass::Brace && t.text == "}")
            .count();
        let mut leading_closes = 0usize;
        for t in row.iter() {
            if t.class == FClass::Comment {
                continue;
            }
            if t.class == FClass::Brace && t.text == "}" {
                leading_closes += 1;
            } else {
                break;
            }
        }
        let level = depth.saturating_sub(leading_closes);
        for _ in 0..level {
            out.push_str(unit);
        }
        out.push_str(&text);
        out.push('\n');
        prev_blank = false;
        depth = depth.saturating_add(opens).saturating_sub(closes);
    }
    let _ = last_line;
    Ok(out)
}

fn render_fmt_row(row: &[&FTok]) -> String {
    let mut out = String::new();
    let mut prev_is_wordish = false;
    // `.` / `::` glue to the *following* token too (`a.b`, `self::f`)
    let mut prev_is_path_sep = false;
    // the token right after an opening `(` / `[` hugs it (`(a`, `[1`,
    // `signers([a])`, `((x))`) — opening brackets included
    let mut prev_is_open = false;
    // `:` right after a plain decimal number keeps gluing into the next
    // plain decimal number (`100:248` amount:asset); annotation colons
    // (`n: u64`) keep their space on the right
    let mut prev_is_num = false;
    let mut prev_is_amt_sep = false;
    // `inherit` / `library` declaration lists keep their space
    // (`inherit [A, B]`) — the corpus hugs every other `[`
    let mut prev_is_decl_list_kw = false;
    // prefix `!` glues right (`!r[0]`) — always unary in this grammar;
    // `!=` is its own operator run and keeps one space on each side
    let mut prev_is_not = false;
    for (i, t) in row.iter().enumerate() {
        if t.class == FClass::Comment {
            if i == 0 {
                out.push_str(&t.text);
            } else {
                out.push_str("  ");
                out.push_str(&t.text);
            }
            prev_is_wordish = false;
            prev_is_path_sep = false;
            prev_is_open = false;
            prev_is_num = false;
            prev_is_amt_sep = false;
            prev_is_decl_list_kw = false;
            prev_is_not = false;
            continue;
        }
        let plain_num = t.class == FClass::Word
            && !t.text.is_empty()
            && t.text.bytes().all(|b| b.is_ascii_digit());
        let attach = match t.class {
            FClass::Attach => true,
            FClass::Open => {
                prev_is_open
                    || prev_is_not
                    || (prev_is_wordish && !(t.text == "[" && prev_is_decl_list_kw))
            }
            _ => prev_is_path_sep || prev_is_open || prev_is_not || (prev_is_amt_sep && plain_num),
        };
        if !out.is_empty() && !attach {
            out.push(' ');
        }
        out.push_str(&t.text);
        prev_is_wordish = matches!(t.class, FClass::Word)
            || (t.class == FClass::Attach && (t.text == ")" || t.text == "]"));
        prev_is_path_sep = t.class == FClass::Attach && (t.text == "." || t.text == "::");
        prev_is_open = t.class == FClass::Open;
        // read the previous token's number state before overwriting it
        prev_is_amt_sep = t.class == FClass::Attach && t.text == ":" && prev_is_num;
        prev_is_num = plain_num;
        prev_is_decl_list_kw =
            t.class == FClass::Word && matches!(t.text.as_str(), "inherit" | "library");
        prev_is_not = t.class == FClass::Op && t.text == "!";
    }
    out
}

/// Comment- and literal-preserving token scan (a fmt-side twin of the vm
/// `Tokenizer`: same character classes, but comments and the original
/// spellings of literals are kept).
fn scan_fmt_tokens(text: &str) -> Result<Vec<FTok>, String> {
    let bytes = text.as_bytes();
    let mut toks = Vec::new();
    let (mut line, mut col) = (1u32, 0u32);
    let mut i = 0usize;
    let (mut tl, mut tc); // token start (set at each token head)
    macro_rules! bump {
        ($n:expr) => {
            for _ in 0..$n {
                if bytes[i] == b'\n' {
                    line += 1;
                    col = 0;
                } else {
                    col += 1;
                }
                i += 1;
            }
        };
    }
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c == ' ' || c == '\n' || c == '\r' || c == '\t' {
            bump!(1);
            continue;
        }
        tl = line;
        tc = col;
        // comments
        if c == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                bump!(1);
            }
            toks.push(FTok {
                line: tl,
                col: tc + 1,
                text: text[start..i].to_string(),
                class: FClass::Comment,
                end_line: tl,
            });
            continue;
        }
        if c == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            bump!(2);
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    bump!(2);
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    bump!(2);
                } else {
                    bump!(1);
                }
            }
            if depth != 0 {
                return Err(format!("{}:{}: unterminated block comment", tl, tc + 1));
            }
            toks.push(FTok {
                line: tl,
                col: tc + 1,
                text: text[start..i].to_string(),
                class: FClass::Comment,
                end_line: line,
            });
            continue;
        }
        // bytes literal "..."
        if c == '"' {
            let start = i;
            bump!(1);
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    bump!(2);
                } else {
                    bump!(1);
                }
            }
            if i >= bytes.len() {
                return Err(format!("{}:{}: unterminated bytes literal", tl, tc + 1));
            }
            bump!(1);
            toks.push(FTok {
                line: tl,
                col: tc + 1,
                text: text[start..i].to_string(),
                class: FClass::Word,
                end_line: tl,
            });
            continue;
        }
        // char literal '...'
        if c == '\'' {
            let start = i;
            bump!(1);
            while i < bytes.len() && bytes[i] != b'\'' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    bump!(2);
                } else {
                    bump!(1);
                }
            }
            if i >= bytes.len() {
                return Err(format!("{}:{}: unterminated char literal", tl, tc + 1));
            }
            bump!(1);
            toks.push(FTok {
                line: tl,
                col: tc + 1,
                text: text[start..i].to_string(),
                class: FClass::Word,
                end_line: tl,
            });
            continue;
        }
        // numbers / identifiers (same runs as the vm tokenizer)
        if c.is_ascii_digit() || c.is_ascii_alphabetic() || c == '_' || c == '$' {
            let start = i;
            while i < bytes.len() {
                let d = bytes[i] as char;
                if d.is_ascii_alphanumeric() || d == '_' || d == '$' {
                    bump!(1);
                } else {
                    break;
                }
            }
            toks.push(FTok {
                line: tl,
                col: tc + 1,
                text: text[start..i].to_string(),
                class: FClass::Word,
                end_line: tl,
            });
            continue;
        }
        // partitions
        if matches!(c, '{' | '}' | '(' | ')' | '[' | ']' | '?' | ',' | ';') {
            let text_ch = if c == ';' { "," } else { &c.to_string() };
            let class = match c {
                '{' | '}' => FClass::Brace,
                '(' | '[' => FClass::Open,
                ')' | ']' | ',' => FClass::Attach,
                _ => FClass::Op, // `?`
            };
            let t = text_ch.to_string();
            toks.push(FTok {
                line: tl,
                col: tc + 1,
                text: t,
                class,
                end_line: tl,
            });
            bump!(1);
            continue;
        }
        // operator runs (the vm tokenizer greedily consumes these)
        if matches!(
            c,
            '+' | '-' | '*' | '/' | '=' | '!' | '.' | ':' | '>' | '<' | '|' | '&' | '%' | '^'
        ) {
            let start = i;
            while i < bytes.len() {
                let d = bytes[i] as char;
                if matches!(
                    d,
                    '+' | '-'
                        | '*'
                        | '/'
                        | '='
                        | '!'
                        | '.'
                        | ':'
                        | '>'
                        | '<'
                        | '|'
                        | '&'
                        | '%'
                        | '^'
                ) {
                    bump!(1);
                } else {
                    break;
                }
            }
            let run = &text[start..i];
            let class = match run {
                ":" | "::" | "." => FClass::Attach,
                _ => FClass::Op,
            };
            toks.push(FTok {
                line: tl,
                col: tc + 1,
                text: run.to_string(),
                class,
                end_line: tl,
            });
            continue;
        }
        return Err(format!("{}:{}: unsupported char [{}]", tl, tc + 1, c));
    }
    Ok(toks)
}
