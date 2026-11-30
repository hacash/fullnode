//! FitSH source compiler frontend: `.fitsh` source → contract tree + source
//! maps. Ported from fullnodedev `vm/src/fitshc` (synced
//! at fullnodedev 4de8acc); the IR→bytecode helpers below keep the pre-port
//! `vm::fitshc` tooling surface (IR payload compilation without source).

pub mod call_body;
pub mod collect;
pub mod compile_body;
pub mod compiler;
pub mod debug_flavor;
pub mod debug_section;
pub mod kernel;
pub mod lockscript;
mod macro_expand;
pub mod parse_func;
pub mod parse_top;
pub mod state;

#[cfg(test)]
mod unit_splice_tests;
#[cfg(test)]
mod untyped_params_tests;
#[cfg(test)]
mod wp5_assert_lines_tests;

pub use collect::{
    BodylessFunc, CalcRequest, FuncDecl, collect_bodyless_functions,
    collect_bodyless_functions_tokens, collect_calc_requests, collect_calc_requests_tokens,
    collect_contract_refs, collect_func_decls, render_sig_tokens, scan_contract_refs,
    scan_header_signatures, scan_unit_functions,
};
pub use compile_body::{compile_body_optlibs, compile_unit_body};

/// Clone a boxed IR node (pub wrapper over `dyn_clone::clone_box` for
/// external consumers such as the fitshc runner).
pub fn clone_ir_node(node: &(dyn crate::IRNode + 'static)) -> Box<dyn crate::IRNode> {
    dyn_clone::clone_box(node)
}
pub use compile_body::{BodyStats, CompiledCode, compile_body, runtime_bytecode_stats};
pub use compiler::{
    FlavorCompile, LoadedCompile, compile, compile_only_fn_at, compile_with_names,
    compile_with_rv64im, compile_with_rv64im_and_tests_at, compile_with_rv64im_and_warnings,
    compile_with_rv64im_and_warnings_at, compile_with_rv64im_flavor_at,
    compile_with_rv64im_flavor_at_opts, compile_with_rv64im_flavor_loaded, compile_with_warnings,
};
pub use debug_flavor::{Flavor, FlavorInfo};
pub use debug_section::{DebugSection, IncludeRef, TopLevelTests};
pub use kernel::{Rv64imBodyMeta, compile_rv64im_body_kernel, compile_rv64im_body_kernel_at};
pub use lockscript::{CompiledLockscript, CompiledLockscriptLeaf};
pub use state::{ConstOverride, ExternalBody, ExternalHeader, Principal};

pub use crate::ir::{
    convert_ir_to_bytecode, convert_ir_to_runtime_bytecode, runtime_irs_to_exec_bytecodes,
};
