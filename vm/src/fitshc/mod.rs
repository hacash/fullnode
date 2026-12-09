//! FitSH source compiler frontend: `.fitsh` source → contract tree + source
//! maps. Ported from fullnodedev `vm/src/fitshc` (synced
//! at fullnodedev 4de8acc); the IR→bytecode helpers below keep the pre-port
//! `vm::fitshc` tooling surface (IR payload compilation without source).
//!
//! Compile pipeline and module layout (dependency direction top → down):
//! - [`compiler`] — the pipeline entry: flavor passes, the parse funnel and
//!   the C9 burn relocation phase (`compiler::relocate`), plus the compile
//!   wrapper surface re-exported below.
//! - [`parse_top`] / [`parse_func`] — the sequential contract parse (the
//!   error authority for every grammar question the pre-scans leave open).
//! - [`collect`] — the lenient token-level pre-scans the build tool and the
//!   cross-contract checks are built on (`calc_request` / `decl_scan` /
//!   `units` / `headers` phase submodules behind a facade).
//! - [`macro_expand`] / [`call_body`] / [`compile_body`] — statement macro
//!   hygiene, call-site body splicing and the final IR → bytecode lowering.
//! - [`debug_flavor`] / [`debug_section`] — the debug/release flavor strip
//!   and the top-level test-section carving (T6/T7).
//! - [`burn`] / [`lockscript`] / [`kernel`] — the burn wiring consumers of
//!   the relocation tables, the lockscript compile and the rv64im kernel.
//! - [`state`] — the parse-session state and the external body/header
//!   inputs threaded through the pipeline.
//!
//! The `pub use` surface below is the frozen cross-crate API (fitshc crate
//! and the sim/test tooling consume it): names and paths stay put.

pub mod burn;
pub mod call_body;
pub mod collect;
pub mod compile_body;
pub mod compiler;
pub mod debug_flavor;
pub mod debug_section;
pub mod kernel;
pub mod lockscript;
pub mod macro_expand;
pub mod parse_func;
pub mod parse_top;
pub mod state;

#[cfg(test)]
mod burn_tests;
#[cfg(test)]
mod c2_checks_tests;
#[cfg(test)]
mod c3_fold_tests;
#[cfg(test)]
mod c8_const_tests;
#[cfg(test)]
mod c9_wire_tests;
#[cfg(test)]
mod characterization_assert_lines_runtime_tests;
#[cfg(test)]
mod container_type_tests;
#[cfg(test)]
mod grammar_consistency_tests;
#[cfg(test)]
mod guard_level_tests;
#[cfg(test)]
mod header_gate_tests;
#[cfg(test)]
mod keyword_byte_stability_tests;
#[cfg(test)]
mod keyword_gate_tests;
#[cfg(test)]
mod l1_modeling_tests;
#[cfg(test)]
mod min_cast_tests;
#[cfg(test)]
mod struct_value_tests;
/// Shared test-helper layer for the suites above (see the module doc).
#[cfg(test)]
pub(crate) mod tests_common;
#[cfg(test)]
mod unit_splice_tests;
#[cfg(test)]
mod untyped_params_tests;
#[cfg(test)]
mod var_pin_tests;
#[cfg(test)]
mod wp5_assert_lines_tests;

pub use collect::{
    BodylessFunc, CalcRequest, FuncDecl, StructDeclRange, collect_bodyless_functions,
    collect_bodyless_functions_tokens, collect_calc_requests, collect_calc_requests_tokens,
    collect_contract_refs, collect_func_decls, render_sig_tokens, scan_header_signatures,
    scan_unit_functions, scan_unit_structs,
};
pub use compile_body::{LibSlotEntry, compile_unit_body};

// ---------------------------------------------------------------------------
// plan §domain-table — the lib slot bands (the compiler-wide law; the test frontend
// re-exports these, the contract parse path and the lib statement parser
// enforce them directly).
// ---------------------------------------------------------------------------

/// Injected lib slot of the `test` hook binding: injected slots count DOWN
/// from 255; `test` is fixed at 254. The slot never enters an on-chain
/// lib/addr table — the harness redirect answers before any lookup.
pub const TEST_LIB_SLOT: u8 = 254;

/// Injected lib slot of the `main` submit binding (the top of the injected
/// band, fixed at 255). Same redirect law as [`TEST_LIB_SLOT`].
pub const MAIN_LIB_SLOT: u8 = 255;

/// The injected band's low end: 200..=255 may only ever be WRITTEN in
/// `lib <name> = <slot>` lines (a debug segment's declaration area) and
/// never enters an on-chain lib/addr table; link lines may not name these
/// slots.
pub const INJECTED_SLOT_MIN: u8 = 200;

/// The user band's top end: projected user slots ascend 0..=199 (200 slots
/// — the compiler cap; the chain's own caps `SpaceCap::library = 64` and
/// the tx `AddrOrList` limit stay tighter). Exceeding it is a compile
/// error.
pub const USER_SLOT_MAX: u8 = 199;

pub use compile_body::{BodyStats, CompiledCode, compile_body, runtime_bytecode_stats};
pub use compiler::{
    FlavorCompile, LoadedCompile, compile, compile_only_fn_at, compile_with_names,
    compile_with_rv64im, compile_with_rv64im_and_tests_at, compile_with_rv64im_and_warnings,
    compile_with_rv64im_and_warnings_at, compile_with_rv64im_flavor_at,
    compile_with_rv64im_flavor_at_opts, compile_with_rv64im_flavor_loaded,
    compile_with_rv64im_flavor_loaded_template, compile_with_warnings,
};
pub use debug_flavor::{Flavor, FlavorInfo};
pub use debug_section::{DebugSection, IncludeRef, TopLevelTests};
pub use kernel::{Rv64imBodyMeta, compile_rv64im_body_kernel, compile_rv64im_body_kernel_at};
pub use lockscript::{CompiledLockscript, CompiledLockscriptLeaf};
pub use state::{ConstOverride, ExternalBody, ExternalHeader, Principal};

pub use crate::ir::{
    convert_ir_to_bytecode, convert_ir_to_runtime_bytecode, runtime_irs_to_exec_bytecodes,
};
