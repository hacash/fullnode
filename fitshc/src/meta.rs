//! `// fitshc:` header metadata for auto-built rv64im kernels.
//!
//! The user's `<name>.rs` is a plain Rust *module* (the build tool wraps it
//! in a generated crate), so crate-level attributes and proc-macros are not
//! available for metadata; a sidecar TOML file would drift from the source.
//! The header comment block is inert to rustc, sits next to the code it
//! describes, and has a strict five-key schema: unknown keys, duplicate keys
//! and malformed values are errors carrying the file name and line number.
//!
//! Metadata only steers the **build** (target recipe, IO regions, memory
//! admission). The runtime source of truth is always the container header.

use std::path::Path;

use vm::calc::container::{CALC_PROFILE_BITMANIP, CALC_PROFILE_COMPRESSED, CALC_PROFILE_HASH};

/// Bump when the meaning of a key or its default changes; part of the build
/// cache key so a schema change never reuses stale containers.
pub const META_SCHEMA_VERSION: u32 = 3;

/// Kernel ISA profile names accepted by `// fitshc: profile = ...`. The fitsh
/// keyword stays `rv64im` (the engine family); the profile only decides how
/// the kernel is compiled and which container-profile bit is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileName {
    Rv64im,
    Rv64imb,
    Rv64imc,
    Rv64imcb,
}

impl ProfileName {
    pub const ALL: [ProfileName; 4] = [
        ProfileName::Rv64im,
        ProfileName::Rv64imb,
        ProfileName::Rv64imc,
        ProfileName::Rv64imcb,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            ProfileName::Rv64im => "rv64im",
            ProfileName::Rv64imb => "rv64imb",
            ProfileName::Rv64imc => "rv64imc",
            ProfileName::Rv64imcb => "rv64imcb",
        }
    }

    pub fn parse(word: &str) -> Option<ProfileName> {
        ProfileName::ALL.into_iter().find(|p| p.as_str() == word)
    }

    /// Container profile bits without the HASH opt-in.
    pub fn profile_bits(&self) -> u8 {
        match self {
            ProfileName::Rv64im => 0,
            ProfileName::Rv64imb => CALC_PROFILE_BITMANIP,
            ProfileName::Rv64imc => CALC_PROFILE_COMPRESSED,
            ProfileName::Rv64imcb => CALC_PROFILE_BITMANIP | CALC_PROFILE_COMPRESSED,
        }
    }

    pub fn has_bitmanip(&self) -> bool {
        self.profile_bits() & CALC_PROFILE_BITMANIP != 0
    }

    pub fn has_compressed(&self) -> bool {
        self.profile_bits() & CALC_PROFILE_COMPRESSED != 0
    }
}

/// `mem_kib` admission: the smallest memory that fits the image plus the
/// 2 KiB minimum stack (`pack_elf_min_mem`), or an explicit value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemSpec {
    Auto,
    KiB(u32),
}

/// Parsed `// fitshc:` header of a kernel source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelMeta {
    pub profile: ProfileName,
    pub input_max: u16,
    pub output_max: u16,
    pub mem_kib: MemSpec,
    pub hash: bool,
}

impl Default for KernelMeta {
    fn default() -> Self {
        KernelMeta {
            profile: ProfileName::Rv64im,
            input_max: 1024,
            output_max: 1024,
            mem_kib: MemSpec::Auto,
            hash: false,
        }
    }
}

impl KernelMeta {
    /// Final container profile byte (ISA bits plus the optional HASH bit).
    pub fn profile_byte(&self) -> u8 {
        let mut b = self.profile.profile_bits();
        if self.hash {
            b |= CALC_PROFILE_HASH;
        }
        b
    }

    // Golden T7 C8: the former `validate` compile-time pre-check of the
    // declared sizes (and the hash profile) is retired — every build path
    // packs under the format cap and the pack/verify stage rejects
    // out-of-range declarations deterministically (`mem_kib out of range`,
    // `io size invalid`, `isa profile not admitted (hash is not in v1)`).

    /// Canonical text form used in the cache key (stable across map
    /// iteration order and comment formatting).
    pub fn cache_key_text(&self) -> String {
        let mem = match self.mem_kib {
            MemSpec::Auto => "auto".to_string(),
            MemSpec::KiB(k) => k.to_string(),
        };
        format!(
            "profile={} input_max={} output_max={} mem_kib={} hash={}",
            self.profile.as_str(),
            self.input_max,
            self.output_max,
            mem,
            self.hash
        )
    }
}

/// Parse the `// fitshc:` header of a kernel source. Only the leading comment
/// block is scanned: blank lines may interleave, `/* ... */` block comments
/// (license headers) are skipped whole, and the first line that is neither
/// blank nor a comment ends the header. Returns the metadata with defaults
/// applied for absent keys.
pub fn parse_kernel_meta(file: &Path, source: &str) -> Result<KernelMeta, String> {
    let mut meta = KernelMeta::default();
    let mut seen: Vec<String> = Vec::new();
    let mut in_block_comment = false;
    for (idx, raw) in source.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        // Inside a block comment: stay until the closing `*/`.
        if in_block_comment {
            if line.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if line.starts_with("/*") {
            if !line.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        let Some(comment) = line.strip_prefix("//") else {
            break; // first code line ends the header block
        };
        let body = comment.trim();
        // The legacy `// calc:` marker (pre-T10 name) is a hard error that
        // names the replacement; there is no compatibility window.
        if body.starts_with("calc:") {
            return Err(format!(
                "{}:{}: legacy kernel metadata marker '// calc:' is no longer \
                 accepted; write '// fitshc:' instead (e.g. '// fitshc: profile = rv64im')",
                file.display(),
                idx + 1
            ));
        }
        let Some(kv) = body.strip_prefix("fitshc:") else {
            continue; // ordinary comment line
        };
        let (key, value) = split_kv(kv).ok_or_else(|| {
            format!(
                "{}:{}: malformed '// fitshc:' line: {:?}",
                file.display(),
                idx + 1,
                raw
            )
        })?;
        let line_no = idx + 1;
        if seen.iter().any(|k| k == key) {
            return Err(format!(
                "{}:{}: duplicate '// fitshc:' key '{}'",
                file.display(),
                line_no,
                key
            ));
        }
        match key {
            "profile" => {
                meta.profile = ProfileName::parse(value).ok_or_else(|| {
                    format!(
                        "{}:{}: unknown profile '{}' (expected one of {})",
                        file.display(),
                        line_no,
                        value,
                        ProfileName::ALL
                            .iter()
                            .map(|p| p.as_str())
                            .collect::<Vec<_>>()
                            .join("/")
                    )
                })?;
            }
            "input_max" => {
                meta.input_max = parse_u16(file, line_no, key, value, 0)?;
            }
            "output_max" => {
                meta.output_max = parse_u16(file, line_no, key, value, 1)?;
            }
            "mem_kib" => {
                meta.mem_kib = if value == "auto" {
                    MemSpec::Auto
                } else {
                    let n: u32 = value.parse().map_err(|_| {
                        format!(
                            "{}:{}: mem_kib must be 'auto' or an integer, got {:?}",
                            file.display(),
                            line_no,
                            value
                        )
                    })?;
                    MemSpec::KiB(n)
                };
            }
            "hash" => {
                meta.hash = match value {
                    "true" => true,
                    "false" => false,
                    _ => {
                        return Err(format!(
                            "{}:{}: hash must be true/false, got {:?}",
                            file.display(),
                            line_no,
                            value
                        ));
                    }
                };
            }
            _ => {
                return Err(format!(
                    "{}:{}: unknown '// fitshc:' key '{}' (schema: profile, input_max, output_max, mem_kib, hash)",
                    file.display(),
                    line_no,
                    key
                ));
            }
        }
        seen.push(key.to_string());
    }
    Ok(meta)
}

fn split_kv(kv: &str) -> Option<(&str, &str)> {
    let (k, v) = kv.split_once('=')?;
    let k = k.trim();
    let v = v.trim();
    if k.is_empty() || v.is_empty() {
        return None;
    }
    Some((k, v))
}

fn parse_u16(file: &Path, line_no: usize, key: &str, value: &str, min: u16) -> Result<u16, String> {
    value
        .parse::<u16>()
        .map_err(|_| {
            format!(
                "{}:{}: {} must be an integer in [{}, 65535], got {:?}",
                file.display(),
                line_no,
                key,
                min,
                value
            )
        })
        .and_then(|n| {
            if n < min {
                Err(format!(
                    "{}:{}: {} must be at least {}, got {}",
                    file.display(),
                    line_no,
                    key,
                    min,
                    n
                ))
            } else {
                Ok(n)
            }
        })
}

/// Infer whether a kernel source defines the with-input or the zero-arg
/// form of its entry function (`fitshc run` has no fitsh declaration to
/// ask). This is a light textual scan for the *two accepted shapes* —
/// `fn name(input: &[u8], out: &mut [u8])` and `fn name(out: &mut [u8])` —
/// not a Rust parser; anything else is an error telling the user the two
/// supported signatures (and rustc remains the authority on the build).
pub fn infer_kernel_has_input(source: &str, name: &str) -> Result<bool, String> {
    let Some(params) = find_fn_params(source, name) else {
        return Err(format!(
            "no `fn {name}` found in the kernel source; define \
             `pub fn {name}(input: &[u8], out: &mut [u8]) -> usize` or \
             `pub fn {name}(out: &mut [u8]) -> usize`"
        ));
    };
    let parts = split_top_level_commas(&params);
    let norm = |p: &str| p.replace(char::is_whitespace, "");
    match parts.len() {
        2 => {
            let (a, b) = (norm(&parts[0]), norm(&parts[1]));
            if a.contains("&[u8]") && !a.contains("mut") && b.contains("&mut[u8]") {
                Ok(true)
            } else {
                Err(two_shapes_error(name))
            }
        }
        1 => {
            if norm(&parts[0]).contains("&mut[u8]") {
                Ok(false)
            } else {
                Err(two_shapes_error(name))
            }
        }
        _ => Err(two_shapes_error(name)),
    }
}

fn two_shapes_error(name: &str) -> String {
    format!(
        "kernel function `{name}` does not match a supported signature; expected \
         `pub fn {name}(input: &[u8], out: &mut [u8]) -> usize` or \
         `pub fn {name}(out: &mut [u8]) -> usize`"
    )
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Text of the parameter list of the first `fn <name>(...)` in `source`.
///
/// This is deliberately a small scanner, not a Rust parser: it only has to
/// avoid being fooled by `fn <name>` appearing inside a comment or literal
/// (doc comments are the common case) and must never panic on truncated
/// input. rustc remains the authority on whether the source compiles.
fn find_fn_params(source: &str, name: &str) -> Option<String> {
    let b = source.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i = skip_block_comment(b, i + 2);
                continue;
            }
            b'"' => {
                i = skip_quoted(b, i + 1, b'"');
                continue;
            }
            b'\'' => {
                if let Some(end) = char_literal_end(b, i) {
                    i = end;
                    continue;
                }
                i += 1;
                continue;
            }
            b'r' if b.get(i + 1) == Some(&b'"') || b.get(i + 1) == Some(&b'#') => {
                if let Some(end) = raw_string_end(b, i) {
                    i = end;
                    continue;
                }
            }
            _ => {}
        }
        if b[i] == b'f' && b.get(i + 1) == Some(&b'n') {
            let after = i + 2;
            let keyword_ok = i == 0 || !is_ident_byte(b[i - 1]);
            let name_ok = b.get(after).is_none_or(|&c| !is_ident_byte(c));
            if keyword_ok && name_ok {
                let mut j = after;
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if b.get(j..)
                    .is_some_and(|rest| rest.starts_with(name.as_bytes()))
                {
                    let end = j + name.len();
                    if b.get(end).is_none_or(|&c| !is_ident_byte(c)) {
                        let mut k = end;
                        while k < b.len() && b[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        if b.get(k) == Some(&b'(') {
                            return capture_params(source, k);
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn capture_params(source: &str, open: usize) -> Option<String> {
    let b = source.as_bytes();
    let start = open + 1;
    let mut k = start;
    let mut depth = 1usize;
    while k < b.len() && depth > 0 {
        match b[k] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
        k += 1;
    }
    (depth == 0).then(|| source[start..k - 1].to_string())
}

fn skip_block_comment(b: &[u8], mut i: usize) -> usize {
    let mut depth = 1usize;
    while i < b.len() && depth > 0 {
        if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            depth += 1;
            i += 2;
        } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

fn skip_quoted(b: &[u8], mut i: usize, quote: u8) -> usize {
    while i < b.len() {
        if b[i] == b'\\' {
            i = (i + 2).min(b.len());
        } else if b[i] == quote {
            return i + 1;
        } else {
            i += 1;
        }
    }
    b.len()
}

/// End of a character literal at `start`, or `None` when the quote starts a
/// lifetime (no closing quote within a scalar's width).
fn char_literal_end(b: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    if b.get(j) == Some(&b'\\') {
        j += 2;
        while j < b.len() && b[j] != b'\'' && b[j] != b'\n' {
            j += 1;
        }
    } else {
        // One scalar value is 1..=4 bytes; an escape is wider.
        let limit = (start + 12).min(b.len());
        j += 1;
        while j < limit && b[j] != b'\'' && b[j] != b'\n' {
            j += 1;
        }
    }
    (b.get(j) == Some(&b'\'')).then_some(j + 1)
}

/// End of a raw string starting at the `r` in `r"..."` / `r#"..."#`.
fn raw_string_end(b: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    let mut hashes = 0usize;
    while b.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    if b.get(j) != Some(&b'"') {
        return None; // `r#ident` raw identifier, not a string
    }
    j += 1;
    while j < b.len() {
        if b[j] == b'"' {
            let mut k = j + 1;
            let mut n = 0usize;
            while n < hashes && b.get(k) == Some(&b'#') {
                n += 1;
                k += 1;
            }
            if n == hashes {
                return Some(k);
            }
        }
        j += 1;
    }
    Some(b.len())
}

/// Split a parameter list on commas that are not nested in brackets.
fn split_top_level_commas(params: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in params.chars() {
        match c {
            '(' | '[' | '{' | '<' => {
                depth += 1;
                cur.push(c);
            }
            ')' | ']' | '}' | '>' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth == 0 => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod meta_tests {
    use super::*;

    fn parse(src: &str) -> Result<KernelMeta, String> {
        parse_kernel_meta(Path::new("kernel.rs"), src)
    }

    #[test]
    fn defaults_apply_when_no_header() {
        let m = parse("pub fn kernel(input: &[u8], out: &mut [u8]) -> usize { 0 }").unwrap();
        assert_eq!(m, KernelMeta::default());
        assert_eq!(m.profile, ProfileName::Rv64im);
        assert_eq!(m.profile_byte(), 0);
    }

    #[test]
    fn parses_all_keys_and_blank_lines() {
        let m = parse(
            "// fitshc: profile = rv64imb\n\n// some prose\n\n// fitshc: input_max = 64\n//   fitshc: output_max = 32\n//fitshc:mem_kib=16\n// fitshc: hash = true\n",
        )
        .unwrap();
        assert_eq!(m.profile, ProfileName::Rv64imb);
        assert_eq!(m.input_max, 64);
        assert_eq!(m.output_max, 32);
        assert_eq!(m.mem_kib, MemSpec::KiB(16));
        assert!(m.hash);
        assert_eq!(m.profile_byte(), 0b101);
        // Golden T7 C8: the HASH profile's rejection lives at pack/verify
        // (`isa profile not admitted`), no meta-level pre-check anymore.
    }

    #[test]
    fn header_ends_at_first_code_line() {
        // A `// fitshc:` line after code must be ignored, not parsed.
        let m = parse(
            "pub fn kernel(_: &[u8], _: &mut [u8]) -> usize { 0 }\n// fitshc: profile = rv64im\n",
        )
        .unwrap();
        assert_eq!(m.profile, ProfileName::Rv64im);
    }

    #[test]
    fn legacy_calc_marker_is_a_directed_error() {
        // T10: the pre-rename `// calc:` marker is rejected outright and the
        // error names the `// fitshc:` replacement (no compatibility window).
        let err = parse("// calc: profile = rv64im\n").unwrap_err();
        assert!(
            err.contains("legacy kernel metadata marker '// calc:'"),
            "{err}"
        );
        assert!(err.contains("write '// fitshc:'"), "{err}");
        assert!(err.contains("kernel.rs:1"), "{err}");

        // Any legacy line in the leading block errors, including one riding
        // below valid `// fitshc:` lines — and it carries the line number.
        let err = parse("// fitshc: profile = rv64im\n// calc: input_max = 8\n").unwrap_err();
        assert!(err.contains("legacy kernel metadata marker"), "{err}");
        assert!(err.contains("kernel.rs:2"), "{err}");

        // After the first code line the header is over: a legacy-shaped
        // comment stays inert prose (the directed error is header-scoped,
        // exactly like the old parser's ignore-after-code rule).
        let m = parse(
            "pub fn kernel(_: &[u8], _: &mut [u8]) -> usize { 0 }\n// calc: profile = rv64im\n",
        )
        .unwrap();
        assert_eq!(m, KernelMeta::default());
    }

    #[test]
    fn fitsh_body_meta_reads_the_fitshc_marker() {
        // Dual-parser check, inline-body front end: `function rv64im` body
        // metadata rides the same `// fitshc:` schema as the .rs kernels.
        let src = "contract K {\n    function rv64im f(data: bytes) -> bytes {\n        // fitshc: profile = rv64im\n        // fitshc: input_max = 128\n        return data\n    }\n}\n";
        let meta = fitsh_body_meta(Path::new("k.fitsh"), src, "f").unwrap();
        assert_eq!(meta.mode, vm::ir::rv64::Rv64Mode::Im);
        assert_eq!(meta.input_max, 128);

        // The legacy marker inside an inline body is the same directed error.
        let src = "contract K {\n    function rv64im f(data: bytes) -> bytes {\n        // calc: profile = rv64im\n        return data\n    }\n}\n";
        let err = fitsh_body_meta(Path::new("k.fitsh"), src, "f").unwrap_err();
        assert!(
            err.contains("legacy kernel metadata marker '// calc:'"),
            "{err}"
        );
        assert!(err.contains("write '// fitshc:'"), "{err}");
        assert!(err.contains("k.fitsh:2"), "{err}");
    }

    #[test]
    fn rejects_unknown_duplicate_and_malformed() {
        assert!(
            parse("// fitshc: turbo = 1\n")
                .unwrap_err()
                .contains("unknown")
        );
        assert!(
            parse("// fitshc: profile = rv64im\n// fitshc: profile = rv64imc\n")
                .unwrap_err()
                .contains("duplicate")
        );
        assert!(
            parse("// fitshc: profile = avx512\n")
                .unwrap_err()
                .contains("unknown profile")
        );
        assert!(
            parse("// fitshc: input_max = big\n")
                .unwrap_err()
                .contains("input_max")
        );
        assert!(
            parse("// fitshc: output_max = 0\n")
                .unwrap_err()
                .contains("output_max")
        );
        assert!(
            parse("// fitshc: mem_kib = soon\n")
                .unwrap_err()
                .contains("mem_kib")
        );
        assert!(
            parse("// fitshc: hash = maybe\n")
                .unwrap_err()
                .contains("hash")
        );
        assert!(
            parse("// fitshc: broken\n")
                .unwrap_err()
                .contains("malformed")
        );
    }

    #[test]
    fn errors_carry_file_and_line() {
        let err = parse_kernel_meta(
            Path::new("/x/hash.rs"),
            "// fitshc: profile = rv64imc\n// fitshc: turbo = 1\n",
        )
        .unwrap_err();
        assert!(err.contains("/x/hash.rs:2"), "{err}");
    }

    #[test]
    fn block_comment_license_header_is_skipped() {
        let src = "/*\n * Copyright (c) 2026 nobody\n * SPDX-License-Identifier: MIT\n */\n// fitshc: profile = rv64imb\npub fn kernel(_: &[u8], _: &mut [u8]) -> usize { 0 }\n";
        let m = parse(src).unwrap();
        assert_eq!(m.profile, ProfileName::Rv64imb);
        // Single-line block comment + same-line close.
        let m2 = parse("/* header */\n// fitshc: input_max = 8\npub fn kernel(_: &[u8], _: &mut [u8]) -> usize { 0 }").unwrap();
        assert_eq!(m2.input_max, 8);
        assert_eq!(m2.profile, ProfileName::Rv64im);
    }

    #[test]
    fn infer_kernel_has_input_matches_both_shapes() {
        assert_eq!(
            infer_kernel_has_input(
                "// fitshc: profile = rv64im\npub fn hash(input: &[u8], out: &mut [u8]) -> usize { 0 }",
                "hash"
            )
            .unwrap(),
            true
        );
        assert_eq!(
            infer_kernel_has_input("pub fn tick( out : & mut [u8] ) -> usize { 0 }", "tick")
                .unwrap(),
            false
        );
        // `_input: &[u8]` counts as the input form (name is arbitrary).
        assert_eq!(
            infer_kernel_has_input(
                "pub fn hash(_input: &[u8], out: &mut [u8]) -> usize { 0 }",
                "hash"
            )
            .unwrap(),
            true
        );
        // Prefixed names must not match (`fn hashing` is not `fn hash`).
        assert!(
            infer_kernel_has_input(
                "pub fn hashing(input: &[u8], out: &mut [u8]) -> usize { 0 }",
                "hash"
            )
            .is_err()
        );
        // Wrong shapes error with the expected signatures.
        let err = infer_kernel_has_input("pub fn hash(x: u32) -> u32 { x }", "hash").unwrap_err();
        assert!(err.contains("input: &[u8]"), "{err}");
        assert!(infer_kernel_has_input("pub fn other() {}", "hash").is_err());
    }

    #[test]
    fn infer_ignores_fn_mentions_in_comments_and_literals() {
        // A doc comment before the real definition must not shadow it.
        let src = "/// Usage: `fn hash()` is not this one.\n\
                   // fn hash(x: u32)\n\
                   /* fn hash(y: u32) */\n\
                   const NOTE: &str = \"fn hash(z: u32)\";\n\
                   pub fn hash(input: &[u8], out: &mut [u8]) -> usize { 0 }";
        assert_eq!(infer_kernel_has_input(src, "hash").unwrap(), true);

        // Raw strings and char literals are skipped too.
        let src = "const A: &str = r#\"fn hash(q: u32)\"#;\n\
                   const B: char = 'f';\n\
                   pub fn tick(out: &mut [u8]) -> usize { 0 }";
        assert_eq!(infer_kernel_has_input(src, "tick").unwrap(), false);

        // Truncated input must not panic (used to index past `fn`).
        for src in ["fn", "fn hash", "pub fn hash(", "/* fn hash", "'"] {
            assert!(infer_kernel_has_input(src, "hash").is_err(), "{src:?}");
        }
    }
}

/// Extract the raw source text of `function rv64im <name>(...) { ... }`'s
/// body from a contract source (comment- and string-aware raw scan — the
/// tokenizer drops comments, and the `// fitshc:` metadata lives in them).
pub fn fitsh_body_source(source: &str, name: &str) -> Option<String> {
    let b = source.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    let decl = format!("rv64im {name}");
    while i < n {
        // skip comments
        if i + 1 < n && b[i] == b'/' && b[i + 1] == b'/' {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < n && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            continue;
        }
        // skip string literals
        if b[i] == b'"' {
            i += 1;
            while i < n && b[i] != b'"' {
                i += if b[i] == b'\\' { 2 } else { 1 };
            }
            i += 1;
            continue;
        }
        // match the word `function` at a boundary
        if i + 8 <= n
            && &b[i..i + 8] == b"function"
            && (i == 0 || !is_word(b[i - 1]))
            && (i + 8 >= n || !is_word(b[i + 8]))
        {
            let rest = &source[i + 8..];
            let trimmed = rest.trim_start();
            if trimmed.starts_with(&decl) {
                let after = &trimmed[decl.len()..];
                if let Some((open, close)) = scan_balanced_braces(after) {
                    // the body text strictly between the braces, so the
                    // leading `// fitshc:` block is the first thing
                    // `parse_kernel_meta` sees
                    return Some(after[open + 1..close].to_string());
                }
            }
        }
        i += 1;
    }
    None
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Byte indexes `(open, close)` of the first top-level `{`..`}` pair in
/// `s`, or None.
fn scan_balanced_braces(s: &str) -> Option<(usize, usize)> {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() && b[i] != b'{' {
        if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    if i == b.len() {
        return None;
    }
    let open = i;
    let mut depth = 1usize;
    i += 1;
    while i < b.len() {
        match b[i] {
            b'/' if i + 1 < b.len() && b[i + 1] == b'/' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < b.len() && b[i + 1] == b'*' => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i += 1;
            }
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((open, i));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Keys present in a source's leading `// fitshc:` comment block.
fn body_comment_keys(body: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for raw in body.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let Some(comment) = line.strip_prefix("//") else {
            break;
        };
        if let Some(kv) = comment.trim().strip_prefix("fitshc:")
            && let Some((key, _)) = kv.split_once('=')
        {
            keys.push(key.trim().to_string());
        }
    }
    keys
}

/// Build metadata for a native fitsh kernel body: the body's leading
/// `// fitshc:` comment block (same schema as the rust kernels) mapped onto
/// the lowering metadata. Profiles: `rv64im` → uncompressed profile 0,
/// `rv64imc` → the register-banked compressed lowering (profile 2).
pub fn fitsh_body_meta(
    file: &Path,
    source: &str,
    name: &str,
) -> Result<vm::fitshc::Rv64imBodyMeta, String> {
    let mut meta = vm::fitshc::Rv64imBodyMeta::default();
    let Some(body) = fitsh_body_source(source, name) else {
        return Err(format!(
            "{}: rv64im function '{name}' body not found for metadata scan",
            file.display()
        ));
    };
    let km = parse_kernel_meta(file, &body)?;
    // absent `profile` keeps the fitsh-body default (the register-banked
    // compressed lowering); an explicit key maps to the lowering mode
    let has_profile_key = body_comment_keys(&body).contains(&"profile".to_string());
    if has_profile_key {
        meta.mode = match km.profile {
            ProfileName::Rv64im => vm::ir::rv64::Rv64Mode::Im,
            ProfileName::Rv64imc => vm::ir::rv64::Rv64Mode::ImcRemap,
            other => {
                return Err(format!(
                    "{}: fitsh kernel bodies support profiles rv64im/rv64imc (got '{}'); \
                     bitmanip extensions need the rust toolchain",
                    file.display(),
                    other.as_str()
                ));
            }
        };
    }
    meta.input_max = km.input_max;
    meta.output_max = km.output_max;
    meta.mem_kib = match km.mem_kib {
        MemSpec::Auto => 64,
        MemSpec::KiB(n) => n,
    };
    Ok(meta)
}
