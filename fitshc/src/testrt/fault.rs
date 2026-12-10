//! Context-layer stubs for the orchestration host: the faulting state
//! layer, the `view` read layer, the transaction stub, the guards and the
//! `view` hook's own `Context`.

use std::collections::BTreeMap;
use std::sync::Arc;

use base::{
    ActOut, Context, Env, ExecFrom, ExecutionServices, LogEntry, P2sh, StateLayer, StateRead,
    TexLedger, Transaction, Vm,
};
use field::{Address, Amount, Encode};
use sys::{Ret, errf};

// ---------------------------------------------------------------------------
// Context stubs: faulting layer, tx stub, view layer
// ---------------------------------------------------------------------------

/// The orchestration host's state layer: every read faults (P1: the
/// orchestration VM has no chain state view; read demand is served by the
/// `test.*` hooks). Writes are unreachable from the FitSH statement surface.
///
/// GP-T456 T6: a read of the contract object / edition namespaces from this
/// layer can only come from a contract CALL issued outside the chain side —
/// a test root calling a contract directly instead of going through a
/// `main.<fn>()` submit. That misuse gets the directed message naming the
/// rule and the reason; every other key keeps the plain no-chain-view text
/// (chain-read natives and any other StateReadFailed surface are
/// unaffected).
#[derive(Default)]
pub struct FaultLayer;

impl StateRead for FaultLayer {
    fn get(&self, key: &[u8]) -> Ret<Option<Vec<u8>>> {
        if vm::is_contract_state_key(key) {
            return errf!(
                "orchestration VM has no chain state view (§3.3.5) — contract state is \
                 readable only on the chain side: a test root must reach contracts \
                 indirectly through a main.<fn>() submit, never by calling the \
                 contract directly"
            );
        }
        errf!("orchestration VM has no chain state view (§3.3.5)")
    }
}

impl StateLayer for FaultLayer {
    fn set(&mut self, _key: &[u8], _val: Vec<u8>) {}
    fn del(&mut self, _key: &[u8]) {}
}

/// The `view` hook's read-only layer (BUILD-TEST-PLAN T7, §10.9): the
/// fork's settled disk through `SimChain::read_view()` — a frozen root the
/// layer only borrows, no full-disk copy — plus a view-local write overlay
/// (a view function that writes state writes HERE, and nowhere else; no
/// transaction, no segment, no disk write).
pub struct ViewLayer {
    /// Frozen read-only root over the settled disk (`read_view()`).
    base: base::StateChunkRef,
    /// Write overlay: `Some(v)` = set, `None` = del — view-local only.
    overlay: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl ViewLayer {
    /// Layer over the chain's settled disk (no copy).
    pub fn new(base: base::StateChunkRef) -> Self {
        ViewLayer {
            base,
            overlay: BTreeMap::new(),
        }
    }
}

impl StateRead for ViewLayer {
    fn get(&self, key: &[u8]) -> Ret<Option<Vec<u8>>> {
        match self.overlay.get(key) {
            Some(v) => Ok(v.clone()),
            None => StateRead::get(&self.base, key),
        }
    }
}

impl StateLayer for ViewLayer {
    fn set(&mut self, key: &[u8], val: Vec<u8>) {
        self.overlay.insert(key.to_vec(), Some(val));
    }
    fn del(&mut self, key: &[u8]) {
        self.overlay.insert(key.to_vec(), None);
    }
}

/// Sandbox non-transaction handle (orchestration / view Context; not a chain tx).
#[derive(Debug, Clone)]
pub struct SandboxTx(pub Address);

impl Encode for SandboxTx {
    fn size(&self) -> usize {
        0
    }
    fn encode_to(&self, _out: &mut Vec<u8>) {}
}

impl Transaction for SandboxTx {
    fn ty(&self) -> u8 {
        // V12: SandboxTx is NOT a chain transaction; the numeric 3 is only
        // the VM entry floor (`main_call` requires ty >= 3). The type name
        // is the explicit non-transaction Context — no "disguised tx" claim.
        3
    }
    fn main(&self) -> Address {
        self.0
    }
    fn fee(&self) -> &Amount {
        Amount::zero_ref()
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

// ---------------------------------------------------------------------------
// Guards (§3.4.8) — all configurable, all error-not-truncate
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct GuardConfig {
    /// Orchestration-VM instruction budget (the sandbox gas).
    pub gas_budget: i64,
    /// message size cap (wire BytesW1 ceiling).
    pub message_max: usize,
    /// blob size cap (wire BytesW2 ceiling).
    pub blob_max: usize,
    /// Total external-dispatch cap (counts every hook dispatch, run/deploy
    /// included — the transaction-count backstop, §3.4.8).
    pub dispatch_cap: u64,
}

impl Default for GuardConfig {
    fn default() -> Self {
        GuardConfig {
            gas_budget: 1 << 30,
            message_max: u8::MAX as usize,
            blob_max: u16::MAX as usize,
            dispatch_cap: 10_000,
        }
    }
}

/// V4: shared sandbox Context stubs — gas no-ops / tex ledger / non-tx
/// handle. `TestRtHost` and `ViewCtx` only specialize layer / logs /
/// external_call.
pub(super) fn sandbox_gas_remaining_unlimited() -> i64 {
    i64::MAX / 4
}

pub(super) fn sandbox_gas_noop() -> sys::Rerr {
    Ok(())
}

/// The `view` hook's Context: a read-only view of the fork (frozen disk
/// root + write overlay, no chain side, no external seam — the
/// CALLEXTVIEW resolves through the layer).
pub(super) struct ViewCtx {
    pub(super) services: Arc<dyn ExecutionServices>,
    pub(super) vm: Option<Box<dyn Vm>>,
    pub(super) layer: ViewLayer,
    pub(super) tx_stub: SandboxTx,
    pub(super) exec_from: ExecFrom,
    pub(super) tex: TexLedger,
    pub(super) env: Env,
}

impl Context for ViewCtx {
    fn services(&self) -> Arc<dyn ExecutionServices> {
        self.services.clone()
    }
    fn env(&self) -> &Env {
        &self.env
    }
    fn tx(&self) -> &dyn Transaction {
        &self.tx_stub
    }
    fn exec_from(&self) -> ExecFrom {
        self.exec_from
    }
    fn exec_from_set(&mut self, from: ExecFrom) {
        self.exec_from = from;
    }
    fn check_sign(&mut self, _adr: &Address) -> sys::Rerr {
        Ok(())
    }
    fn layer(&mut self) -> &mut dyn StateLayer {
        &mut self.layer
    }
    fn emit_log(&mut self, _entry: LogEntry) {}
    fn gas_remaining(&self) -> i64 {
        sandbox_gas_remaining_unlimited()
    }
    fn gas_charge(&mut self, _gas: i64) -> sys::Rerr {
        sandbox_gas_noop()
    }
    fn gas_rebate(&mut self, _gas: i64) -> sys::Rerr {
        sandbox_gas_noop()
    }
    fn gas_initialize(&mut self, _budget: i64) -> sys::Rerr {
        sandbox_gas_noop()
    }
    fn gas_refund(&mut self) -> sys::Rerr {
        sandbox_gas_noop()
    }
    fn snapshot_volatile(&self) -> Box<dyn std::any::Any> {
        Box::new(())
    }
    fn restore_volatile(&mut self, _snap: Box<dyn std::any::Any>) {}
    fn action_call(&mut self, kind: u16, _body: Vec<u8>) -> sys::Ret<ActOut> {
        errf!("view context: action {kind:04x} has no chain side")
    }
    fn vm_take(&mut self) -> Option<Box<dyn Vm>> {
        self.vm.take()
    }
    fn vm_put(&mut self, vm: Box<dyn Vm>) {
        self.vm = Some(vm);
    }
    fn as_context_mut(&mut self) -> &mut dyn Context {
        self
    }
    fn tex_ledger(&self) -> &TexLedger {
        &self.tex
    }
    fn p2sh_set(&mut self, _addr: Address, _p2sh: Box<dyn P2sh>) -> sys::Rerr {
        Ok(())
    }
}
