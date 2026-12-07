//! Hacash VM wire types, contract actions, execution engine, and tooling. Codec-only consumers
//! compile without the `execute` feature; fullnodes install the native VM via `register_exec`.

#![allow(unused_macros)]

#[macro_use]
extern crate sys;

#[macro_export]
macro_rules! s {
    ("") => {
        String::new()
    };
    ($v:expr) => {
        ($v).to_string()
    };
}

#[macro_export]
macro_rules! never {
    () => {
        panic!("never call this")
    };
}

#[macro_export]
macro_rules! debug_println {
    ($($arg:tt)*) => {
        #[cfg(debug_assertions)]
        {
            println!($($arg)*);
        }
    };
}

pub mod action;
#[cfg(feature = "execute")]
pub mod api;
#[macro_use]
#[allow(dead_code)] // Shared wire types retain execution helpers in codec-only builds.
pub(crate) mod rt;
// Contract wire types plus the FitSH compiler builders (`Contract`/`Func`/`Abst`);
// `ContractSto` is the deploy payload type, so the module is public for tooling
// that assembles deploy actions (e.g. the `fitshc` CLI binary).
#[allow(dead_code)] // Contract editing helpers are consumed only by selected VM entry paths.
pub mod contract;
#[cfg(feature = "execute")]
pub mod fitshc;
// FitSH token stream (shared with `lang`); re-exported at the root for the
// compiler frontend (`vm::fitshc`) which imports `crate::Token::*`.
// These wire/tooling types are intentionally re-exported instead of exposing
// `rt` itself: external SDKs and test chains need to construct P2SH and
// inspect bytecode, while the VM runtime remains an internal module.
// `OpTy` joins the set for the fitshc CLI drivers (the testrt frontend's
// const-expression parser matches the `++` concat operator token).
pub use rt::{
    Bytecode, CodeConf, CodePkg, CodeType, DecodedInst, ItrErrCode, KwTy, OpTy, Token,
    calc_func_sign, decode_bytecode, is_burnable_jump,
};
// C9 task 7 corpus gates (fsr/c9g): the shape-invariant mask compares the
// decoded instruction stream of the template against the burned artifact, so
// the corpus-gate probe (an external test crate) needs the same two rt
// helpers the table builder uses. Read-only additions; no behavior change.
// Pure-compute subset extension (T9): the XLG mark codec — the fitsh
// frontend never emits XLG, so the rv64 differential tests build the node
// by hand and need the canonical (op, idx) -> mark encoding.
#[cfg(feature = "execute")]
pub use rt::{LxLg, encode_local_logic_mark};
// Execution engine: compiled only with `execute`. Codec stays on
// `action` / `contract` / `rt` (wire types) / `value` (`ContractAddress`).
#[cfg(feature = "execute")]
#[allow(dead_code)] // Internal frame API also backs the optional compiler/tooling surface.
pub(crate) mod frame;
// Structured exit observation for failed VM entries (plan §4.3–§4.6): per-instance
// diagnosis level + records, written by the VM and read once by tooling through
// `base::Vm::take_exit_observation`. Only compiled with `execute`; codec-only
// builds are untouched.
#[cfg(feature = "execute")]
pub mod diag;
// fitsh language front-end: source parser, formatter/decompiler (IR or
// bytecode to readable text) and source-map-aware rendering. Codec-safe —
// the SDK/wasm boundary consumes the decompiler; compiled in codec-only builds.
#[cfg(feature = "execute")]
#[allow(dead_code)] // Instruction helpers intentionally expose the complete VM opcode surface.
pub(crate) mod interpreter;
pub mod lang;
// IR node model and serialized parse: codec-safe, consumed by the fitsh
// decompiler (`lang`) in codec-only (SDK) builds; IR builders are
// re-exported selectively through `fitshc`.
/// Calc func channel: RV64IMC container, verifier and interpreter.
/// Pure-compute kernels isolated from
/// contract state; only the hash builtins behind `ecall` are reachable.
#[cfg(feature = "execute")]
pub mod calc;
pub mod ir;
#[cfg(feature = "execute")]
#[allow(dead_code)] // The VM service owns lifecycle methods not all used by the fullnode path.
pub(crate) mod machine;
#[cfg(feature = "execute")]
#[allow(dead_code)] // Native opcode catalog includes compiler-visible operations.
pub(crate) mod native;
#[cfg(feature = "execute")]
mod setup;
#[cfg(feature = "execute")]
#[allow(dead_code)] // Space containers expose reset/introspection hooks for VM tooling.
pub(crate) mod space;
#[cfg(feature = "execute")]
#[allow(dead_code)] // State debug and lifecycle hooks are not all used in production assembly.
pub(crate) mod state;
#[allow(dead_code)] // Value conversion helpers are execution-only in codec-only builds.
pub(crate) mod value;
mod wire;

#[cfg(feature = "execute")]
pub use machine::peek_vm_runtime_limits;
#[cfg(feature = "execute")]
pub use machine::{
    SandboxResult, SandboxSpec, build_call_codes, parse_sandbox_params, sandbox_call,
};
/// Execute arbitrary main-entry code through the installed VM and preserve its
/// return value.  This is intended for trusted in-process tooling and tests;
/// public HTTP callers should use [`sandbox_call`] instead.
///
/// Unlike a `ContractMainCall` action this does not require a zero return
/// value, so callers can inspect a program result directly.
#[cfg(feature = "execute")]
pub fn main_call(
    ctx: &mut dyn base::Context,
    code_type: CodeType,
    codes: std::sync::Arc<[u8]>,
) -> sys::Ret<(base::GasBuckets, Value)> {
    let (gas_use, value) = ctx.vm_call(base::VmEntry::Raw(Box::new(
        machine::VmRequest::SandboxMain { code_type, codes },
    )))?;
    let value = value
        .downcast::<Value>()
        .map_err(|_| sys::Error::fault("vm main call return type mismatch"))?;
    Ok((gas_use, *value))
}
#[cfg(feature = "execute")]
pub use setup::register_exec;
#[cfg(feature = "execute")]
pub use state::{
    ContractKvVerdict, StorageDebug, VMState, VMStateRead, VmLog, is_contract_state_key,
};
pub use value::{CompoItem, ContractAddress, TupleItem, Value, ValueTy};
// ACTENV / ACTVIEW / EXTACTION host display tables (defined in `rt` via
// `include!`), exported for cross-crate sync verification (app asserts them
// against the registered host defs); not part of the codec/wire surface.
pub use ir::{IRNode, IRNodeArray};
pub use lang::SourceMap;
pub use rt::{ACTION_DEFS, ACTION_ENV_DEFS, ACTION_VIEW_DEFS};
pub use wire::{ACTION_CODECS, STRUCT_SCHEMAS, register_wire};

pub const MAX_FUNC_PARAM_LEN: usize = 15;
