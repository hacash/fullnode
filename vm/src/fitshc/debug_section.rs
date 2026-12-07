//! T6: top-level `debug <name> { .. }` test sections and `include` lines.
//!
//! `parse_top` records them as token ranges and skips their content, so the
//! compiled contract (the release artifact) is byte-identical to a source with
//! the sections removed. This module turns the records into source slices for
//! the test runner: the section body text is cut from the original file with
//! the tokenizer span table (1-based `line:col`, col counted in bytes), so
//! runner diagnostics keep real file positions.

use sys::{Ret, errf};

use super::state::ParseState;

/// One top-level debug section, ready for the CLI's DSL parser.
#[derive(Debug, Clone)]
pub struct DebugSection {
    pub name: String,
    /// Byte-exact body text: from the first token inside `{` up to (not
    /// including) the matching `}`. Empty when the body was taken from
    /// pretokenized spans that do not share one source buffer.
    pub body_text: String,
    /// Line of the `debug` keyword that opens the section (1-based, file).
    pub header_line: u32,
    /// File line of the first token inside the body (1-based). DSL-level
    /// positions inside `body_text` map to file lines through this offset.
    pub body_start_line: u32,
    /// Body tokens with original per-file spans. Non-empty after a compile
    /// that recorded the section; the test parsers prefer these over
    /// re-tokenizing `body_text`.
    pub body_tokens: Vec<crate::rt::Token>,
    pub body_spans: Vec<crate::rt::TokenSpan>,
    /// Loader file table (`TokenSpan::file` indexes both).
    pub files: Vec<String>,
    pub file_lines: Vec<Vec<String>>,
}

/// One top-level `include "path"` line.
#[derive(Debug, Clone)]
pub struct IncludeRef {
    pub path: String,
    pub line: u32,
}

/// Everything the test runner needs from one source file.
#[derive(Clone, Default)]
pub struct TopLevelTests {
    /// `None` for tests-only files (no `contract` block).
    pub contract_name: Option<String>,
    /// Every contract block in file order (T6: one file may carry several;
    /// `deploy <name>` without a path may target any of them by name).
    pub contracts: Vec<(String, crate::contract::Contract)>,
    pub sections: Vec<DebugSection>,
    pub includes: Vec<IncludeRef>,
    /// `library [<name>]` / `inherit [<name>]` entries that carried no address and
    /// no runner override: `(kind, name)`. The runner resolves each (deploy
    /// or `.code` load) and recompiles with real addresses.
    pub unresolved_addrs: Vec<(String, String)>,
    /// File-level consts (contract consts included): call bodies may
    /// reference them (PLAN.exp: `pack_asset(SERIAL, 5)`).
    pub consts: Vec<(String, Box<dyn crate::IRNode>)>,
    /// Compiled `lockscript` blocks of this flavor (source order).
    pub lockscripts: Vec<super::lockscript::CompiledLockscript>,
    /// Source-order principals (`contract` / `lockscript`).
    pub units_order: Vec<super::state::Principal>,
    /// Per-contract source maps of this flavor.
    pub contract_source_maps: Vec<(String, Vec<(String, crate::rt::SourceMap)>)>,
}

/// Byte offset of the first byte of each line (line 1 → 0), for span →
/// offset conversion. `col` in spans counts bytes, so the table is exact.
fn line_start_offsets(source: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (i, b) in source.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

fn span_offset(line_starts: &[usize], line: u32, col: u32, max: usize) -> Option<usize> {
    if line == 0 || (line as usize) > line_starts.len() {
        return None;
    }
    let off = line_starts[line as usize - 1] + col.saturating_sub(1) as usize;
    (off <= max).then_some(off)
}

/// Cut the debug sections and includes out of `source` per the parse state.
/// Called after `parse_top_level` succeeded with the span sidecar present.
pub(super) fn extract_top_level_tests(source: &str, state: &ParseState) -> Ret<TopLevelTests> {
    let line_starts = line_start_offsets(source);
    let max = source.len();
    // Bounds spans must address `source` — the SPLICED text. `state.spans`
    // carry the original per-file lines the include loader kept for
    // diagnostics, so after a splice they no longer map through `source`'s
    // line starts: a net line delta inverted the derived bounds and masked
    // the section's real error behind `section body bounds inverted`. When a
    // fresh tokenization of `source` reproduces the parsed stream token for
    // token (always the case when the flavor strip is token-identical), its
    // spans ARE `source`-exact and carry the bounds; the original mapping
    // stays only for the marker-shifted streams.
    let local = (!state.debug_sections.is_empty())
        .then(|| {
            crate::lang::Tokenizer::new(source.as_bytes())
                .parse_with_spans()
                .ok()
        })
        .flatten();
    let local_exact = local.as_ref().is_some_and(|(toks, _)| {
        toks.len() == state.tokens.len()
            && toks.iter().zip(state.tokens.iter()).all(|(a, b)| a == b)
    });
    let mut sections = Vec::with_capacity(state.debug_sections.len());
    for rec in &state.debug_sections {
        let start = state.spans.get(rec.body_start).copied();
        let end = state.spans.get(rec.body_end).copied();
        let (Some(start), Some(end)) = (start, end) else {
            return errf!(
                "debug section '{}': span table missing (built through the spanless path)",
                rec.name
            );
        };
        let (start_span, end_span) = if local_exact {
            let (_, lspans) = local
                .as_ref()
                .expect("local_exact implies a local tokenization");
            (
                lspans.get(rec.body_start).copied().unwrap_or(start),
                lspans.get(rec.body_end).copied().unwrap_or(end),
            )
        } else {
            (start, end)
        };
        let start_off = span_offset(&line_starts, start_span.line, start_span.col, max)
            .ok_or_else(|| format!("debug section '{}': start position out of range", rec.name))?;
        let end_off = span_offset(&line_starts, end_span.line, end_span.col, max)
            .ok_or_else(|| format!("debug section '{}': end position out of range", rec.name))?;
        // Only the marker-shifted fallback can still land here out of order
        // (the sidecar spans do not address this text). Degrade to the
        // documented empty-`body_text` mode instead of a bogus error:
        // `body_tokens` below still carry the section, so every test parser
        // keeps its input and the section's own directed error surfaces.
        let inverted = end_off < start_off;
        let body_text = if inverted {
            String::new()
        } else {
            // The body text must be valid UTF-8: it is a slice of the source file.
            source[start_off..end_off].to_string()
        };
        let body_tokens = state.tokens[rec.body_start..rec.body_end].to_vec();
        let body_spans = if state.spans.len() >= rec.body_end {
            state.spans[rec.body_start..rec.body_end].to_vec()
        } else {
            Vec::new()
        };
        sections.push(DebugSection {
            name: rec.name.clone(),
            body_text,
            header_line: rec.header_line,
            body_start_line: start.line,
            body_tokens,
            body_spans,
            files: state.files.clone(),
            file_lines: state.file_lines.clone(),
        });
    }
    let includes = state
        .includes
        .iter()
        .map(|rec| IncludeRef {
            path: rec.path.clone(),
            line: rec.line,
        })
        .collect();
    let unresolved_addrs = state.unresolved_addr_names.clone();
    let consts = state
        .consts
        .iter()
        .map(|(n, node)| (n.clone(), dyn_clone::clone_box(node.as_ref())))
        .collect();
    Ok(TopLevelTests {
        contract_name: (!state.contract_name.is_empty()).then(|| state.contract_name.clone()),
        contracts: state.all_contracts.clone(),
        sections,
        includes,
        unresolved_addrs,
        consts,
        lockscripts: state.all_lockscripts.clone(),
        units_order: state.units_order.clone(),
        contract_source_maps: state.all_source_maps.clone(),
    })
}

#[cfg(test)]
mod debug_section_tests {
    use super::super::compiler::{
        LoadedCompile, compile_with_rv64im, compile_with_rv64im_and_tests_at,
        compile_with_rv64im_flavor_loaded,
    };

    const SRC: &str = r#"pragma fitsh 1.0.0

contract Pool {
    function swap(n: u64) -> u64 {
        return n + 1
    }
}

debug basic {
    account alice = "alice-pass"

    function one() {
        assert Pool:swap(1) == 2
    }
}

include "tests/extra.fitsh"

debug empty { }
"#;

    #[test]
    fn extracts_sections_and_includes() {
        let (_, tests, _) =
            compile_with_rv64im_and_tests_at(Some("c.fitsh"), SRC, &[], &[], &[], &[])
                .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(tests.contract_name.as_deref(), Some("Pool"));
        let names: Vec<&str> = tests.sections.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["basic", "empty"]);
        let basic = &tests.sections[0];
        assert!(
            basic.body_text.contains("account alice = \"alice-pass\""),
            "body: {:?}",
            basic.body_text
        );
        assert!(
            basic.body_text.starts_with("account") && basic.body_text.trim_end().ends_with('}'),
            "body must be cut from first token to before the closing brace: {:?}",
            basic.body_text
        );
        assert_eq!(basic.header_line, 9);
        assert_eq!(basic.body_start_line, 10);
        assert_eq!(tests.sections[1].body_text.trim(), "");
        assert_eq!(tests.includes.len(), 1);
        assert_eq!(tests.includes[0].path, "tests/extra.fitsh");
    }

    /// The release artifact must be byte-identical to the same source with
    /// the debug sections and include lines removed.
    #[test]
    fn artifact_is_byte_identical_to_stripped_source() {
        let stripped = r#"pragma fitsh 1.0.0

contract Pool {
    function swap(n: u64) -> u64 {
        return n + 1
    }
}

"#;
        let with_tests = compile_with_rv64im(SRC, &[]).unwrap_or_else(|e| panic!("{e}"));
        let without = compile_with_rv64im(stripped, &[]).unwrap_or_else(|e| panic!("{e}"));
        let a = with_tests.0.into_sto();
        let b = without.0.into_sto();
        assert_eq!(
            field::Encode::encode(&a),
            field::Encode::encode(&b),
            "debug sections must not affect the compiled contract"
        );
    }

    #[test]
    fn tests_only_file_needs_the_tests_entry() {
        let src = "pragma fitsh 1.0.0\ndebug only {\n    function t() { }\n}\n";
        assert!(
            compile_with_rv64im(src, &[]).is_err(),
            "legacy entry must keep requiring a contract"
        );
        let (_, tests, _) =
            compile_with_rv64im_and_tests_at(Some("tests/x.fitsh"), src, &[], &[], &[], &[])
                .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(tests.contract_name, None);
        assert_eq!(tests.sections.len(), 1);
    }

    #[test]
    fn sim_addrlist_accepts_bare_names_and_overrides() {
        use field::Address;
        let src =
            "pragma fitsh 1.0.0\ncontract Pool {\n    library [AmmBase]\n    inherit [Base]\n}\n";
        // Normal build: missing address is an error.
        let err = match compile_with_rv64im(src, &[]) {
            Ok(_) => panic!("expected missing-address error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("no address for library 'AmmBase'"), "{err}");
        // Simulation pass 1: placeholders, unresolved names recorded.
        let (_, tests, _) =
            compile_with_rv64im_and_tests_at(Some("c.fitsh"), src, &[], &[], &[], &[])
                .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            tests.unresolved_addrs,
            vec![
                ("library".to_string(), "AmmBase".to_string()),
                ("inherit".to_string(), "Base".to_string()),
            ]
        );
        // Pass 2 with overrides: no unresolved left, compiles.
        let mut bytes = [1u8; Address::SIZE];
        bytes[9] = 7;
        let amm = Address::from(bytes);
        let (_, tests2, _) = compile_with_rv64im_and_tests_at(
            Some("c.fitsh"),
            src,
            &[],
            &[],
            &[],
            &[("AmmBase".to_string(), amm), ("Base".to_string(), amm)],
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(tests2.unresolved_addrs.is_empty());
    }

    #[test]
    fn source_colon_address_compiles_as_inline_slot() {
        let src = "pragma fitsh 1.0.0\ncontract Pool {\n    library [AmmBase: Qo9NqVzymnbkpEw2SwxEtmXbwrMYhbis9]\n}\n";
        let (_, tests, _) =
            compile_with_rv64im_and_tests_at(Some("c.fitsh"), src, &[], &[], &[], &[])
                .unwrap_or_else(|e| panic!("{e}"));
        // The inline address is a concrete source-level default: nothing is
        // left unresolved for the runner to fill in.
        assert!(
            tests.unresolved_addrs.is_empty(),
            "{:?}",
            tests.unresolved_addrs
        );
    }

    #[test]
    fn duplicate_section_name_is_an_error() {
        let src = "pragma fitsh 1.0.0\ncontract C { }\ndebug a { }\ndebug a { }\n";
        let err = match compile_with_rv64im_and_tests_at(Some("c.fitsh"), src, &[], &[], &[], &[]) {
            Ok(_) => panic!("expected duplicate section error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("duplicate debug section 'a'"), "{err}");
    }

    #[test]
    fn unclosed_section_is_an_error() {
        let src = "pragma fitsh 1.0.0\ncontract C { }\ndebug a {\n    test t { }\n";
        let err = match compile_with_rv64im_and_tests_at(Some("c.fitsh"), src, &[], &[], &[], &[]) {
            Ok(_) => panic!("expected unclosed section error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("not closed"), "{err}");
    }

    /// Splice span-sidecar pin (corpus C2a BUG-2): after the include loader
    /// splices a fragment, the sidecar spans keep the ENTRY's original lines
    /// while `code` is the spliced text with a net line delta. The old
    /// bounds derivation mapped those spans through the spliced text's line
    /// starts and inverted the bounds (`section body bounds inverted`),
    /// masking the section's real error. Bounds now come from a token-exact
    /// re-tokenization of `code`, so the section extracts with byte-exact
    /// text while the sidecar keeps the original spans for diagnostics.
    #[test]
    fn spliced_line_shift_keeps_body_bounds_extractable() {
        use crate::lang::Tokenizer;
        // The spliced text exactly as include.rs leaves it: the section's
        // one-line `include "frag_a"` became two fragment lines plus the
        // include line's indentation remnant, so every entry token after the
        // splice sits one line LOWER than its original span says.
        let code = "pragma fitsh 1.0.0\ndebug inccyc {\n    \n\n    function root_y() { test.height() }\n}\n";
        let (tokens, mut spans) = Tokenizer::new(code.as_bytes()).parse_with_spans().unwrap();
        // Rewrite the sidecar to the entry's ORIGINAL numbering: the lines
        // after the splice point shift up by one line number.
        for s in &mut spans {
            if s.line >= 4 {
                s.line -= 1;
            }
        }
        let fc = compile_with_rv64im_flavor_loaded(
            Some("cyc2.test.fitsh"),
            code,
            LoadedCompile {
                files: vec!["cyc2.test.fitsh".to_string()],
                file_lines: vec![vec![
                    "pragma fitsh 1.0.0".to_string(),
                    "debug inccyc {".to_string(),
                    "    include \"frag_a.fitsh\"".to_string(),
                    "    function root_y() { test.height() }".to_string(),
                    "}".to_string(),
                ]],
                tokens,
                spans,
                only: None,
                header_checks_enabled: false,
            },
            &[],
            &[],
            &[],
            true,
            &[],
            false,
            crate::lang::syntax::GuardLevel::L2,
            false,
            &[],
        )
        .unwrap_or_else(|e| panic!("the spliced section must extract: {e}"));
        let sec = &fc.tests_debug.sections[0];
        assert_eq!(sec.name, "inccyc");
        assert!(
            sec.body_text.starts_with("function root_y"),
            "byte-exact body text: {:?}",
            sec.body_text
        );
        assert!(
            !sec.body_tokens.is_empty(),
            "the section body tokens carry the parse"
        );
        assert_eq!(
            sec.body_spans[0].line, 4,
            "the sidecar keeps the entry's original spans"
        );
    }

    /// The marker-shifted fallback degrades instead of erroring: when flavor
    /// markers make the parsed stream differ from a fresh tokenization AND
    /// the sidecar spans cannot address the text in order, the section's
    /// `body_text` empties (the documented pretokenized mode) while
    /// `body_tokens` keep the parse — never the bogus `bounds inverted`
    /// error.
    #[test]
    fn marker_shifted_fallback_degrades_body_text_instead_of_erroring() {
        use crate::lang::Tokenizer;
        let code = "pragma fitsh 1.0.0\ncontract C {\nfunction f() -> u64 { debug log('x', 1) return 1 }\n}\ndebug s {\n    function root_y() { }\n}\n";
        let (tokens, mut spans) = Tokenizer::new(code.as_bytes()).parse_with_spans().unwrap();
        // Sidecar spans that cannot address `code` in order: the body's
        // first token maps deeper into its line than the closing brace that
        // follows it. With the `debug` marker present the parsed stream is
        // not token-identical to `code`, so the exact-bounds path cannot
        // fire and the original mapping runs — it used to hard-error
        // `bounds inverted` here.
        let last = spans.len() - 1;
        for (i, s) in spans.iter_mut().enumerate() {
            if i == last {
                s.line = 6;
                s.col = 1;
            } else if s.line >= 5 {
                s.line = 6;
                s.col = 20;
            }
        }
        let fc = compile_with_rv64im_flavor_loaded(
            Some("m.test.fitsh"),
            code,
            LoadedCompile {
                files: vec!["m.test.fitsh".to_string()],
                file_lines: vec![vec![]],
                tokens,
                spans,
                only: None,
                header_checks_enabled: false,
            },
            &[],
            &[],
            &[],
            false,
            &[],
            false,
            crate::lang::syntax::GuardLevel::L2,
            false,
            &[],
        )
        .unwrap_or_else(|e| panic!("a non-addressable sidecar must degrade, not error: {e}"));
        let sec = &fc.tests_debug.sections[0];
        assert_eq!(sec.name, "s");
        assert!(
            sec.body_text.is_empty(),
            "degraded mode empties body_text: {:?}",
            sec.body_text
        );
        assert!(
            !sec.body_tokens.is_empty(),
            "body_tokens still carry the parse"
        );
    }
}
