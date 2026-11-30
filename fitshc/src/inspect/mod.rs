//! T5 inspection tools: `fitshc fn` / `fitshc show` / `fitshc fmt`.
//!
//! `fn` compiles exactly one function of a contract (`vm::fitshc::
//! compile_only_fn_at`): every other declaration only registers its
//! signature, so a contract with errors elsewhere can still be inspected
//! function by function. Nothing is written, no rust toolchain is invoked.
//!
//! `show` picks a default view by file type (see `show_views_for`): sources
//! (.fitsh/.fi) render token streams, IR text, disassembly and decompilation;
//! bytecode/IR blobs render hex, raw disassembly, mnemonic disassembly and a
//! pc map; .hcf1/.elf containers render header/sections/memory/image/hex;
//! compiled contracts (.code, optionally combined with the sibling
//! contractmap.json) render a function size table, the ABI and the source
//! map.
//!
//! `fmt` rebuilds the source from a comment-preserving token scan with
//! normalized spacing (the `render_sig_tokens` style) and stable indentation
//! — idempotent by construction.

// Subcommand modules: one per tool (`fitshc fn` / `fitshc show` / `fitshc
// fmt`). `mod.rs` keeps the shared single-function inspection model (the
// `FnInspect`/`FnFail` pair); the subcommands reach it through `use super::`.
mod fmt;
mod func;
mod show;

// Public surface — the paths the pre-split file exposed stay identical
// (`bin/fitshc` dispatches through here).
pub use fmt::{cmd_fmt, format_source};
pub use func::cmd_fn;
pub use show::cmd_show;

use vm::fitshc::FuncDecl;

// =====================================================================
// shared: single-function inspection through compile_only_fn_at
// =====================================================================

/// Everything `fitshc fn` can report about one compiled function.
struct FnInspect {
    decl: FuncDecl,
    selector: [u8; 4],
    /// "ircode" | "bytecode"
    encoding: &'static str,
    ir_bytes: Option<usize>,
    code_bytes: usize,
    instructions: usize,
    slots: usize,
    params: usize,
    lines: Option<(u32, u32)>,
    /// IRNode encoding (ircode functions only) for the IR views.
    ircodes: Option<Vec<u8>>,
    /// Runtime bytecode (converted for ircode functions).
    runtime: Vec<u8>,
    smap: Option<vm::SourceMap>,
}

/// Why a function could not be inspected.
enum FnFail {
    /// No such function in the contract.
    NotFound(Vec<String>),
    /// rv64im kernel: no fitsh body to compile.
    Rv64im,
    /// The target's own compile error (position-prefixed text).
    Error(String),
}
