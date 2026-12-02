//! Native VM adapter, entered through `base::VmEntry`. Raw entries carry VM-owned request data;
//! Call-path ACTION transfers are driven by the recursive interpreter; Top/Ast keep the dispatcher bridge.

use std::sync::Arc;
use std::time::Instant;

use base::{GasBuckets, IntentScope};
use field::Address;

use crate::diag::DiagState;
use crate::rt::{AbstCall, CodeType, EntryKind};
use crate::value::{ContractAddress, Value};

#[cfg(test)]
pub(crate) mod bench_calc_research;
#[cfg(test)]
mod calc_gas_tests;
#[cfg(test)]
mod characterization_exit_tests;
mod deferred;
#[cfg(test)]
mod diag_tests;
mod entry;
#[cfg(test)]
mod external_seam_tests;
mod host;
mod intent;
mod interpreter;
mod limits;
mod loader;
mod runtime;
mod sandbox;
mod service;
#[cfg(test)]
pub(crate) mod test_ctx;
mod transfer;

pub use deferred::DeferredRegistry;
pub use host::VmHost;
pub use intent::{IntentRuntime, IntentRuntimeLimits};
pub(crate) use interpreter::VmMachine;
pub use limits::peek_vm_runtime_limits;
pub(crate) use loader::ResolvedCallPlan;
pub use runtime::{Runtime, VolatileState};
pub use sandbox::{
    SANDBOX_TX_FEE, SandboxSpec, parse_sandbox_params, resolve_sandbox_gas, sandbox_call,
};
#[allow(unused_imports)]
pub use sandbox::{SandboxResult, build_call_codes};

pub enum VmRequest {
    Main {
        code_type: CodeType,
        codes: Arc<[u8]>,
    },
    SandboxMain {
        code_type: CodeType,
        codes: Arc<[u8]>,
    },
    Abst {
        kind: AbstCall,
        contract_addr: ContractAddress,
        intent_scope: IntentScope,
        param: Value,
    },
}

#[derive(Clone, Copy)]
struct EntryFrame {
    kind: EntryKind,
    gas_base: GasBuckets,
    call_base: i64,
    /// Entry target address for the failure-chain hop: the called contract for
    /// Abst entries, the script address for P2sh, `None` for Main.
    target: Option<Address>,
}

pub struct NativeVm {
    runtime: Runtime,
    entries: Vec<EntryFrame>,
    deadline: Option<Instant>,
    /// Per-instance exit-observation diagnosis (level + capture scratch); default
    /// `Off`, set once after creation, never touched by consensus paths.
    diag: DiagState,
}
