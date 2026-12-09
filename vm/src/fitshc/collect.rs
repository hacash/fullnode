//! Pure token-level pre-scans over `.fitsh` sources — the build-tool and
//! cross-check face of the compiler. The scans are intentionally cheap and
//! lenient: they never fail on shapes they do not understand (the full parse
//! in `parse_top` / `parse_func` stays the authority for signatures,
//! duplicates and every grammar error), and like the rest of `fitshc` they
//! touch no file system and spawn no process, so the library stays usable
//! from wasm/SDK builds.
//!
//! Phase submodules:
//! - [`calc_request`] — the `function rv64im` kernel pre-scan (which
//!   declarations need external kernel bytes; the build tool resolves them
//!   before calling [`crate::fitshc::compile_with_rv64im`]).
//! - [`decl_scan`] — the shared declaration cursor grammar (`function` /
//!   `abstract` / rv64im recognition, parameter lists, type tails, balanced
//!   bracket walks) plus the function inventory ([`FuncDecl`],
//!   [`collect_func_decls`]). COUPLING: the cursor walks must keep agreeing
//!   with the full parser's signature grammar — see
//!   `grammar_consistency_tests`; do not merge them with the parser's logic.
//! - [`units`] — spliceable unit functions ([`scan_unit_functions`]) and
//!   bodyless declarations ([`collect_bodyless_functions`], T2 external
//!   bodies) with signature rendering ([`render_sig_tokens`]).
//! - [`headers`] — contract/lockscript block structure, inherit/library
//!   reference collection, the struct pre-scan (D-S20) and the T3
//!   cross-contract header / call-check tables.
//!
//! This file is the facade: every name below keeps its historical
//! `fitshc::collect::*` path and visibility.

mod calc_request;
#[cfg(test)]
mod collect_tests;
mod decl_scan;
mod headers;
mod units;

// Test-side glob (`use super::*` in collect_tests) picks up the pre-scan
// vocabulary through these imports.
#[cfg(test)]
use crate::lang::Tokenizer;
#[cfg(test)]
use crate::rt::{FnParamShape, TokenSpan, calc_func_sign};
#[cfg(test)]
use std::collections::HashMap;

// --- rv64im calc-kernel pre-scan (build-tool face) ---
pub use calc_request::{CalcRequest, collect_calc_requests, collect_calc_requests_tokens};

// --- declaration cursor grammar + function inventory ---
pub(crate) use decl_scan::is_unit_helper_head;
#[cfg(test)]
pub(crate) use decl_scan::scan_func_shapes_with_rv64im;
pub use decl_scan::{FuncDecl, collect_func_decls};
pub(super) use decl_scan::{
    peek_plain_func_name, peek_rv64im_func_name, skip_abstract_decl, skip_balanced_braces,
    skip_parens, skip_plain_func_decl, skip_rv64im_decl,
};

// --- spliceable units + bodyless declarations ---
pub(crate) use units::ends_bodyless_decl;
pub use units::{
    BodylessFunc, collect_bodyless_functions, collect_bodyless_functions_tokens, render_sig_tokens,
    scan_unit_functions,
};

// --- block structure + cross-contract check tables ---
#[cfg(test)]
pub(crate) use headers::contract_block_ranges;
pub use headers::{
    StructDeclRange, StructScan, build_call_table, build_header_tables, collect_contract_refs,
    scan_func_container_sigs, scan_header_signatures, scan_unit_structs,
};
pub(crate) use headers::{build_contract_call_tables, scan_block_struct_decls};
pub(super) use headers::{check_struct_dup, check_struct_shadow};
