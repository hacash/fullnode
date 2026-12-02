use std::collections::{HashMap, HashSet};

use crate::IRNode;
use crate::Token::*;
use crate::contract::Contract;
use crate::rt::SourceMap;
use crate::rt::*;
use field::Address;
use sys::Ret;

pub struct ParseState {
    pub tokens: Vec<Token>,
    pub idx: usize,
    pub max: usize,
    /// Parallel to `tokens` (P2-D03 T1 sidecar). Empty (or per-entry
    /// `TokenSpan::NONE`) when built through the spanless path.
    pub spans: Vec<TokenSpan>,
    /// Source file name for `{file}:{line}:{col}` error prefixes; `None` in
    /// the library path (errors then carry `{line}:{col}: ` only).
    /// When `files` is non-empty, `TokenSpan::file` selects the entry.
    pub file: Option<String>,
    /// Loader file table, parallel to `file_lines`. Empty on the single-file path.
    pub files: Vec<String>,
    /// Source lines of `files`, for debug-section assert text.
    pub file_lines: Vec<Vec<String>>,
    pub contract: Contract,
    pub contract_name: String,
    pub libs: Vec<(String, Address)>,
    pub source_maps: Vec<(String, SourceMap)>,
    /// Top-level constants injected into each compiled body.
    pub consts: Vec<(String, Box<dyn IRNode>)>,
    pub macros: Vec<MacroDef>,
    pub warnings: Vec<String>,
    pub version: Option<FitshVersion>,
    pub userfunc_signs: HashSet<[u8; 4]>,
    /// Container or ELF bytes supplied by `compile_with_rv64im`.
    pub external_rv64im: HashMap<String, Vec<u8>>,
    pub abst_signs: HashSet<u8>,
    pub library_addrs: HashSet<Address>,
    pub inherit_addrs: HashSet<Address>,
    /// T2: bodies of bodyless entry declarations (`function foo(...) -> T`
    /// without `{ ... }`), supplied by the build tool as plain text keyed by
    /// function name. The vm never touches the file system: reading the
    /// `.fi` files (and `--body name=path` overrides) is the CLI's job, so
    /// wasm/SDK callers stay usable.
    pub external_bodies: HashMap<String, ExternalBody>,
    /// T6: top-level `debug <name> { .. }` test sections, in source order.
    pub debug_sections: Vec<DebugSectionRecord>,
    /// T6: top-level `include "path"` lines, in source order.
    pub includes: Vec<IncludeRecord>,
    /// T6: permit files that carry only debug sections (no contract). The
    /// legacy entry points keep requiring one.
    pub allow_tests_only: bool,
    /// T6: every contract block in file order (`contract A { .. } contract
    /// B { .. }`). The legacy single-contract output `contract`/
    /// `contract_name` keeps the **last** block (last-wins, decision C-9):
    /// each block reassigns those fields while it is parsed and nothing
    /// restores earlier ones, so after a multi-block file the fields hold
    /// the final block. Pinned by `contract_multi_block_legacy_output_is_last_wins`.
    pub all_contracts: Vec<(String, crate::contract::Contract)>,
    /// T6 simulation path: `library [<name>]` / `inherit [<name>]` without addresses
    /// are accepted; addresses come from `addr_overrides` or placeholders.
    pub sim_addrlist: bool,
    /// T6: runner-supplied name → address table for the simulation path.
    pub addr_overrides: Vec<(String, Address)>,
    /// T6: names that resolved to placeholder addresses this pass, in source
    /// order: `(kind, name)` with kind `"library"` / `"inherit"`.
    pub unresolved_addr_names: Vec<(String, String)>,
    /// T3: parsed signature tables of the external header files
    /// (`<Name>.fitsh`) the CLI loaded for the entry's inherit / library
    /// references. Built once from `external_headers` at the compile entry;
    /// `parse_top_level` turns them into the call-check table below.
    pub header_tables: HashMap<String, crate::rt::HeaderSigTable>,
    /// Audit A1 IA-BUILD-04: master switch for the whole header/call-check
    /// feature. `false` (`fitshc build --no-header-check`) disables it
    /// entirely — including the own-function, parent and library name/shape
    /// checks that used to stay armed with no headers loaded. Defaults to
    /// `true`, so every entry that does not thread the flag compiles exactly
    /// as before.
    pub header_checks_enabled: bool,
    /// T3: what a call site checks a named selector against — this
    /// contract's own functions (rv64im included), the direct parents and
    /// the direct libraries that have headers. Empty (disabled) on every
    /// path that does not go through `parse_top_level`.
    pub call_table: crate::rt::HeaderCallTable,
    /// T5 inspection mode: when set, only the named function's body is
    /// compiled. Every other `function`/`abstract`/rv64im declaration is
    /// skipped whole (its signature is already registered by the T3
    /// pre-scan tables), so a contract with errors elsewhere still compiles
    /// for `fitshc fn`. Set through `compile_only_fn_at`.
    pub only_fn: Option<String>,
    /// T5: once the only_fn target has been parsed, the 1-based inclusive
    /// line range of its declaration in the entry file (first token of
    /// `function ...` through the closing `}` of the body; for a bodyless
    /// declaration the range of the declaration itself). None without
    /// spans or before the target is reached.
    pub only_fn_lines: Option<(u32, u32)>,
    /// T7: which artifact this parse builds. The token stream arriving here
    /// is already stripped for that flavor (`debug_flavor::strip_for_flavor`);
    /// externally supplied body texts (`.fi` files) are raw, so they are
    /// stripped with the same flavor before their signature is compared and
    /// their body compiled. Default `Debug` (pass 1 semantics: debug code
    /// stays).
    pub flavor: super::debug_flavor::Flavor,
    /// T7: an external body (.fi text) carried `debug`/`release` markers when
    /// it was stripped during this pass. The two-pass flavor compile must not
    /// reuse pass 1 as the release artifact when only the bodies carry the
    /// markers — the entry token stream alone cannot see them.
    pub external_body_markers: bool,
    /// WP-C (TESTRT §3.2.6): the current compilation unit's spliceable
    /// functions — every plain `function` of the contract block plus its
    /// `function inline` helpers (`function external` / `function rv64im` /
    /// bodyless declarations excluded: they have no spliceable statement
    /// body here). Filled by a block pre-scan when the contract block opens,
    /// so forward references splice; each function-body compile injects the
    /// same list (unit composition decided by the driver, §3.2.6).
    pub unit_fns: Vec<crate::lang::SpliceFn>,
    /// WP5 (C-2): opt-in `assert`/`abort` source-line receipts. False on
    /// every build/legacy entry (byte-identical output); the fitshc test
    /// path sets it from `BuildConfig::assert_lines` (`--assert-lines` /
    /// `[test] assert_lines`).
    pub assert_lines: bool,
    /// Size switch: compile `require <code>, cond` as `assert cond`.
    pub require_as_assert: bool,
    /// Const name → fixed-length scalar override (`[const]`, lockscript instantiation).
    pub const_overrides: Vec<(String, ConstOverride)>,
    /// Parsing a `lockscript` block (leaves, not contract userfuncs).
    pub in_lockscript: bool,
    pub lockscript_name: String,
    pub lockscript_leaves: Vec<super::lockscript::PendingLockscriptLeaf>,
    /// Libraries referenced by the leaf currently being compiled (trimmed).
    pub lockscript_last_libs: Vec<Address>,
    pub all_lockscripts: Vec<super::lockscript::CompiledLockscript>,
    /// Source-order `contract` / `lockscript` principals (build emits the
    /// last one unless `--unit` / toml names another).
    pub units_order: Vec<Principal>,
    /// Per-contract source maps, captured when each contract block closes.
    pub all_source_maps: Vec<(String, Vec<(String, SourceMap)>)>,
}

/// A const overlay value (PLAN §value): the fixed-length scalars bool /
/// integer / address plus `bytes`. Every override source (`fitsh.toml
/// [const]`, `state.json` `const` / `addr` contract entries, CLI
/// `--const NAME=VAL`) parses its raw text through ONE literal-form
/// grammar (the `ArgLiteral` / `construct_argv` law) into this shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConstOverride {
    Bool(bool),
    Int(u128),
    Address(Address),
    /// `0x`-prefixed hex (bare `0x` = the empty byte string).
    Bytes(Vec<u8>),
}

impl ConstOverride {
    /// Canonical, hashable byte form (cache keys, lock fingerprints):
    /// tag byte + payload.
    pub fn key_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            ConstOverride::Bool(b) => {
                out.push(1);
                out.push(*b as u8);
            }
            ConstOverride::Int(n) => {
                out.push(2);
                out.extend_from_slice(&n.to_be_bytes());
            }
            ConstOverride::Address(a) => {
                out.push(3);
                out.extend_from_slice(a.as_bytes());
            }
            ConstOverride::Bytes(b) => {
                out.push(4);
                out.extend_from_slice(&(b.len() as u64).to_be_bytes());
                out.extend_from_slice(b);
            }
        }
        out
    }
}

/// One top-level `contract` or `lockscript` in a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Principal {
    Contract(String),
    Lockscript(String),
}

impl Principal {
    pub fn name(&self) -> &str {
        match self {
            Self::Contract(n) | Self::Lockscript(n) => n,
        }
    }

    pub fn is_lockscript(&self) -> bool {
        matches!(self, Self::Lockscript(_))
    }
}

/// T6: a top-level `debug <name> { .. }` section as raw token-range record;
/// `compiler::extract_top_level_tests` turns these into source slices.
#[derive(Debug, Clone)]
pub struct DebugSectionRecord {
    pub name: String,
    /// Token index of the first token inside the section body.
    pub body_start: usize,
    /// Token index of the section's closing `}`.
    pub body_end: usize,
    /// Line of the section header (`debug` keyword line).
    pub header_line: u32,
}

/// T6: one top-level `include "path"` line.
#[derive(Debug, Clone)]
pub struct IncludeRecord {
    pub path: String,
    pub line: u32,
}

/// One externally supplied function body (T2). `file` is only the display
/// name used for `{file}:{line}:{col}` error prefixes; the vm reads nothing.
#[derive(Debug, Clone)]
pub struct ExternalBody {
    /// Function name the entry declaration must have for this body to apply.
    pub name: String,
    /// Display path of the body source (typically the `.fi` file).
    pub file: String,
    /// Full text of the body source: `function foo(...) -> T { ... }`.
    pub text: String,
}

/// One externally supplied header file (T3): the sibling `<Name>.fitsh` of
/// the entry for an inherit / library reference, as plain text. Same layering
/// as [`ExternalBody`] — the CLI finds and reads the files, the vm only
/// scans signatures (contract name, function shapes, library references) and
/// never compiles the header's bodies.
#[derive(Debug, Clone)]
pub struct ExternalHeader {
    /// The name the entry references (`inherit [X]` / `library [X]`);
    /// the header's `contract` declaration must match it.
    pub name: String,
    /// Display path of the header (typically `<Name>.fitsh`).
    pub file: String,
    /// Full text of the header source.
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct MacroDef {
    pub name: String,
    pub params: Vec<String>,
    pub body: Vec<Token>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FitshVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

impl FitshVersion {
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl std::fmt::Display for FitshVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

pub const FITSH_CURRENT_VERSION: FitshVersion = FitshVersion::new(1, 0, 0);

impl ParseState {
    pub fn new(tokens: Vec<Token>) -> Self {
        Self::with_spans(tokens, Vec::new(), None)
    }

    /// P2-D03 T1: build with the tokenizer's parallel span table and an
    /// optional source-file name for error prefixes. Tokens and their
    /// behavior are identical to [`ParseState::new`].
    pub fn with_spans(tokens: Vec<Token>, spans: Vec<TokenSpan>, file: Option<String>) -> Self {
        let max = tokens.len();
        Self {
            tokens,
            idx: 0,
            max,
            spans,
            file,
            files: Vec::new(),
            file_lines: Vec::new(),
            contract: Contract::new(),
            contract_name: String::new(),
            libs: Vec::new(),
            source_maps: Vec::new(),
            consts: Vec::new(),
            macros: Vec::new(),
            warnings: Vec::new(),
            version: None,
            userfunc_signs: HashSet::new(),
            external_rv64im: HashMap::new(),
            abst_signs: HashSet::new(),
            library_addrs: HashSet::new(),
            inherit_addrs: HashSet::new(),
            external_bodies: HashMap::new(),
            debug_sections: Vec::new(),
            includes: Vec::new(),
            allow_tests_only: false,
            all_contracts: Vec::new(),
            sim_addrlist: false,
            addr_overrides: Vec::new(),
            unresolved_addr_names: Vec::new(),
            header_tables: HashMap::new(),
            header_checks_enabled: true,
            call_table: Default::default(),
            only_fn: None,
            only_fn_lines: None,
            flavor: super::debug_flavor::Flavor::Debug,
            external_body_markers: false,
            unit_fns: Vec::new(),
            assert_lines: false,
            require_as_assert: false,
            const_overrides: Vec::new(),
            in_lockscript: false,
            lockscript_name: String::new(),
            lockscript_leaves: Vec::new(),
            lockscript_last_libs: Vec::new(),
            all_lockscripts: Vec::new(),
            units_order: Vec::new(),
            all_source_maps: Vec::new(),
        }
    }

    pub fn current(&self) -> Option<&Token> {
        if self.idx >= self.max {
            None
        } else {
            Some(&self.tokens[self.idx])
        }
    }

    pub fn advance(&mut self) {
        self.idx += 1;
    }

    pub fn skip_soft_separators(&mut self) {
        while matches!(self.current(), Some(Partition(','))) {
            self.advance();
        }
    }

    // ---------- P2-D03 T1: position-aware error construction ----------

    /// Span of token `idx` from the sidecar table; `None` when the table is
    /// absent, the index is out of range, or the token is synthesized
    /// (line 0). Falls back to the last known span so EOF errors still point
    /// at the end of the last real token.
    pub fn span_at(&self, idx: usize) -> Option<TokenSpan> {
        if idx < self.spans.len() && self.spans[idx].known() {
            return Some(self.spans[idx]);
        }
        self.spans.iter().rev().find(|s| s.known()).copied()
    }

    /// `{file}:{line}:{col}: ` (or `{line}:{col}: ` without a file, or empty
    /// when no span is known) prefix for error messages.
    pub fn pos_prefix(&self, idx: usize) -> String {
        match self.span_at(idx) {
            Some(span) => {
                let named = self
                    .files
                    .get(span.file as usize)
                    .cloned()
                    .or_else(|| self.file.clone());
                match named {
                    Some(file) => format!("{file}:{span}: "),
                    None => format!("{span}: "),
                }
            }
            None => String::new(),
        }
    }

    /// Build a position-prefixed fault error (the `errf_at!` helper).
    pub fn errf_at(&self, idx: usize, msg: impl std::fmt::Display) -> sys::Error {
        sys::Error::fault(format!("{}{}", self.pos_prefix(idx), msg))
    }

    /// Position prefix at the current lookahead token.
    pub fn pos_here(&self) -> String {
        self.pos_prefix(self.idx)
    }

    /// Error anchored at the current lookahead token.
    pub fn err_here(&self, msg: impl std::fmt::Display) -> sys::Error {
        self.errf_at(self.idx, msg)
    }

    pub fn eat_partition(&mut self, char: char) -> Ret<()> {
        if self.idx >= self.max {
            return Err(self.err_here(format!("expected '{char}' but got EOF")));
        }
        if let Partition(c) = self.tokens[self.idx]
            && c == char
        {
            self.idx += 1;
            return Ok(());
        }
        Err(self.err_here(format!(
            "expected '{}' but got {}",
            char,
            crate::lang::token_desc_opt(self.tokens.get(self.idx))
        )))
    }
}

/// Count `'{'` vs `'}'` partition tokens over a token stream (P2-D03 T7:
/// brace-balance diagnostics for EOF-class errors).
pub fn brace_balance(tokens: &[Token]) -> (usize, usize) {
    let mut open = 0usize;
    let mut close = 0usize;
    for t in tokens {
        match t {
            Partition('{') => open += 1,
            Partition('}') => close += 1,
            _ => {}
        }
    }
    (open, close)
}

#[cfg(test)]
mod contract_last_wins_tests {
    /// Decision C-9: a source with several `contract` blocks keeps the
    /// **last** block in the legacy single-contract output
    /// (`contract` / `contract_name`). Each block reassigns those fields
    /// while it is parsed and nothing restores earlier ones. Pinned so the
    /// last-wins semantics cannot drift silently.
    #[test]
    fn contract_multi_block_legacy_output_is_last_wins() {
        let src = "pragma fitsh 1.0.0\n\
                   contract Alpha {\n\
                       function external alpha_fn() -> u8 {\n\
                           return 1\n\
                       }\n\
                   }\n\
                   contract Beta {\n\
                       function external beta_fn() -> u8 {\n\
                           return 2\n\
                       }\n\
                   }\n";
        let (contract, _, contract_name) = crate::fitshc::compile(src).expect("compile");
        assert_eq!(contract_name, "Beta", "legacy name must be the last block");
        let sto = contract.into_sto();
        let beta = crate::rt::calc_func_sign("beta_fn");
        let alpha = crate::rt::calc_func_sign("alpha_fn");
        assert!(
            sto.userfuncs.iter().any(|f| f.sign.0 == beta),
            "legacy output must carry the last block's function"
        );
        assert!(
            !sto.userfuncs.iter().any(|f| f.sign.0 == alpha),
            "legacy output must not carry an earlier block's function"
        );
    }
}
