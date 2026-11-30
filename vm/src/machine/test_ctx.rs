//! Shared minimal `Context` + `ExecutionServices` stubs for machine-level tests.

#![cfg(test)]

use std::collections::HashMap;
use std::sync::Arc;

use base::{
    ActOut, ActionRef, BinaryCodecs, BlockHasherFn, BlockRef, Context, Env, ExecFrom,
    ExecutionServices, JsonCodecs, LogEntry, P2sh, StateChunkRef, StateLayer, StateRead, TexLedger,
    Transaction, TxRef, Vm, VmExecutionParams, VmHostActionDef, VmHostCallKind,
};
use field::{Address, Amount, Encode, Hash};
use sys::{Rerr, Ret, errf};

use crate::value::Value;

/// TESTRT §3.3: scripted external-lib registry overriding the Context seam
/// for the isolation-matrix / redirection tests. `libs` = the idxs this host
/// claims; every redirect is recorded in `calls` as `(lib, selector, effect
/// code, param)`; `ret` is the value answered; `err` makes `external_call`
/// fail like a host-internal fault.
#[derive(Default)]
pub struct ExtLibBook {
    pub libs: std::collections::HashSet<u8>,
    pub calls: Vec<(u8, [u8; 4], u8, Value)>,
    pub ret: Value,
    pub err: Option<String>,
}

/// In-memory KV layer backing `TestCtx::layer`.
#[derive(Default)]
pub struct MemLayer(pub HashMap<Vec<u8>, Vec<u8>>);

impl StateRead for MemLayer {
    fn get(&self, key: &[u8]) -> Ret<Option<Vec<u8>>> {
        Ok(self.0.get(key).cloned())
    }
}

impl StateLayer for MemLayer {
    fn set(&mut self, key: &[u8], val: Vec<u8>) {
        self.0.insert(key.to_vec(), val);
    }
    fn del(&mut self, key: &[u8]) {
        self.0.remove(key);
    }
}

fn stub_block_hasher(_height: u64, _stuff: &[u8]) -> [u8; base::HASH_SIZE] {
    [0u8; base::HASH_SIZE]
}

/// Registry-less services stub: no host defs, no VM assignment. Enough for
/// bytecode verification that does not reference ACTION/ACTENV/ACTVIEW ids.
/// Carries the VM execution params so tests can install height-gated schedules.
#[derive(Clone, Copy, Default)]
pub struct StubServices {
    pub params: VmExecutionParams,
}

impl StubServices {
    pub fn new(params: VmExecutionParams) -> Self {
        Self { params }
    }
}

/// Default VM execution params for stub services. No fee-purity schedule
/// reductions: the initial floor applies at every height. The floor is in the
/// chain pricing unit (u232): 5×10¹⁰ ≡ the legacy 50,000 u238/byte. The storage
/// discount schedule stays disabled by default (legacy fixed-period rule); tests
/// that exercise it override `TestCtx::vm_params`.
pub(crate) static STUB_VM_PARAMS: VmExecutionParams = VmExecutionParams {
    contract_store_perm_periods: 10_000,
    contract_storage_fee: base::ContractStorageFeeParams::disabled(),
    initial_fee_purity_floor: 50_000_000_000,
    fee_purity_reductions: &[],
    gas_budget_lookup: &base::GAS_BUDGET_LOOKUP_NONE,
    tx_gas_budget_cap_byte: 0,
    compute_limit_byte: 0,
    resource_limit_byte: 0,
    storage_limit_byte: 0,
};

impl BinaryCodecs for StubServices {
    fn decode_action(&self, _buf: &[u8]) -> Ret<(ActionRef, usize)> {
        errf!("stub services: decode_action")
    }
    fn decode_transaction(&self, _buf: &[u8]) -> Ret<(TxRef, usize)> {
        errf!("stub services: decode_transaction")
    }
    fn decode_block(&self, _buf: &[u8]) -> Ret<(BlockRef, usize)> {
        errf!("stub services: decode_block")
    }
    fn peek_block_size(&self, _buf: &[u8]) -> Ret<usize> {
        errf!("stub services: peek_block_size")
    }
    fn block_hash(&self, _height: u64, _stuff: &[u8]) -> [u8; base::HASH_SIZE] {
        [0u8; base::HASH_SIZE]
    }
    fn block_hasher_fn(&self) -> BlockHasherFn {
        stub_block_hasher
    }
}

impl JsonCodecs for StubServices {
    fn decode_action_json(&self, _json: &str) -> Ret<ActionRef> {
        errf!("stub services: decode_action_json")
    }
}

impl ExecutionServices for StubServices {
    fn assign_vm(&self, _height: u64) -> Option<Box<dyn Vm>> {
        None
    }
    fn vm_host_def(&self, _kind: VmHostCallKind, _id: u8) -> Option<&VmHostActionDef> {
        None
    }
    fn vm_params(&self) -> Ret<&VmExecutionParams> {
        Ok(&self.params)
    }
    fn execution_profile(&self) -> Ret<&'static dyn base::ExecutionProfile> {
        errf!("stub services: execution_profile")
    }
    fn create_context(
        self: Arc<Self>,
        _env: Env,
        _chunk: StateChunkRef,
        _tx: TxRef,
    ) -> Ret<Box<dyn Context>> {
        errf!("stub services: create_context")
    }
}

/// Type-3 transaction stub carrying only a main address.
#[derive(Debug, Clone, Default)]
pub struct DummyTx(pub Address);

impl Encode for DummyTx {
    fn size(&self) -> usize {
        0
    }
    fn encode_to(&self, _out: &mut Vec<u8>) {}
}

impl Transaction for DummyTx {
    fn ty(&self) -> u8 {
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

impl base::TransactionSign for DummyTx {
    fn hash(&self) -> Hash {
        Hash::default()
    }
    fn verify_signature(&self) -> Rerr {
        Ok(())
    }

    #[cfg(feature = "execute")]
    fn as_execute(&self) -> Option<&dyn base::TransactionExecute> {
        Some(self)
    }
}

#[cfg(feature = "execute")]
impl base::TransactionExecute for DummyTx {
    fn execute(&self, _ctx: &mut dyn Context) -> Rerr {
        errf!("stub tx: execute")
    }
}

/// Test context tracking `exec_from` explicitly so entry semantics can assert
/// the VM executes under `ExecFrom::Call` and restores the caller's value.
pub struct TestCtx {
    pub env: Env,
    pub tx: DummyTx,
    pub layer: MemLayer,
    pub exec_from: ExecFrom,
    pub tex: TexLedger,
    pub gas: i64,
    pub vm_params: VmExecutionParams,
    /// TESTRT §3.3: `Some` claims external bindings through the Context
    /// seam (orchestration-harness shape); `None` keeps the production
    /// defaults (chain-context shape).
    pub ext: Option<ExtLibBook>,
    vm: Option<Box<dyn Vm>>,
    vm_active: bool,
}

impl TestCtx {
    /// Install a real `NativeVm` so action bodies that dispatch VM entries (e.g. the
    /// Change/Append update hooks) execute instead of hitting an `EmptyVm`.
    pub fn install_native_vm(&mut self) {
        self.vm = Some(Box::new(crate::machine::NativeVm::new(
            self.env.block.height,
            self.vm_params,
        )));
    }

    pub fn new() -> Self {
        let mut env = Env::default();
        env.tx.ty = 3;
        let tx = DummyTx(Address::default());
        env.tx.main = tx.0;
        Self {
            env,
            tx,
            layer: MemLayer::default(),
            exec_from: ExecFrom::Top,
            tex: TexLedger::default(),
            gas: 1 << 30,
            vm_params: STUB_VM_PARAMS,
            ext: None,
            vm: None,
            vm_active: false,
        }
    }

    pub fn charge(&mut self, gas: i64) -> Rerr {
        self.gas -= gas;
        if self.gas < 0 {
            return errf!("test ctx out of gas");
        }
        Ok(())
    }
}

impl Context for TestCtx {
    fn services(&self) -> Arc<dyn ExecutionServices> {
        Arc::new(StubServices::new(self.vm_params))
    }
    fn env(&self) -> &Env {
        &self.env
    }
    fn tx(&self) -> &dyn Transaction {
        &self.tx
    }
    fn exec_from(&self) -> ExecFrom {
        self.exec_from
    }
    fn exec_from_set(&mut self, from: ExecFrom) {
        self.exec_from = from;
    }
    fn check_sign(&mut self, _adr: &Address) -> Rerr {
        Ok(())
    }
    fn layer(&mut self) -> &mut dyn StateLayer {
        &mut self.layer
    }
    fn emit_log(&mut self, _entry: LogEntry) {}
    fn gas_remaining(&self) -> i64 {
        self.gas
    }
    fn gas_charge(&mut self, gas: i64) -> Rerr {
        self.charge(gas)
    }
    fn gas_rebate(&mut self, gas: i64) -> Rerr {
        self.gas += gas;
        Ok(())
    }
    fn gas_initialize(&mut self, _budget: i64) -> Rerr {
        Ok(())
    }
    fn gas_refund(&mut self) -> Rerr {
        Ok(())
    }
    fn snapshot_volatile(&self) -> Box<dyn std::any::Any> {
        Box::new(())
    }
    fn restore_volatile(&mut self, _snap: Box<dyn std::any::Any>) {}
    fn action_call(&mut self, _kind: u16, _body: Vec<u8>) -> Ret<ActOut> {
        errf!("stub ctx: action_call")
    }
    fn vm_take(&mut self) -> Option<Box<dyn Vm>> {
        if self.vm_active {
            return None;
        }
        self.vm_active = true;
        self.vm.take()
    }
    fn vm_put(&mut self, vm: Box<dyn Vm>) {
        self.vm = Some(vm);
        self.vm_active = false;
    }
    fn vm_peek(&mut self) -> Option<&mut (dyn Vm + 'static)> {
        if self.vm_active {
            return None;
        }
        self.vm.as_deref_mut()
    }
    fn as_context_mut(&mut self) -> &mut dyn Context {
        self
    }
    fn tex_ledger(&self) -> &TexLedger {
        &self.tex
    }
    fn p2sh_set(&mut self, _addr: Address, _p2sh: Box<dyn P2sh>) -> Rerr {
        Ok(())
    }

    // TESTRT §3.3.3: Context-seam override — orchestration-harness shape.
    // `ext == None` mirrors the production defaults exactly (no bindings,
    // no claimed libs, "no external lib"), so a TestCtx without a book is
    // indistinguishable from a chain context that never overrides the seam.
    fn has_external_bindings(&self) -> bool {
        self.ext.is_some()
    }
    fn is_external_lib(&self, lib: u8) -> bool {
        self.ext.as_ref().is_some_and(|b| b.libs.contains(&lib))
    }
    fn external_call(
        &mut self,
        lib: u8,
        selector: &[u8],
        effect: u8,
        param: Box<dyn std::any::Any>,
    ) -> Ret<Box<dyn std::any::Any>> {
        let Some(book) = self.ext.as_mut() else {
            return errf!("no external lib");
        };
        let selector: [u8; 4] = selector
            .try_into()
            .expect("external selector width must be FN_SIGN_WIDTH");
        let param = *param.downcast::<Value>().expect("param must be a vm Value");
        book.calls.push((lib, selector, effect, param));
        if let Some(msg) = &book.err {
            return errf!("{}", msg);
        }
        Ok(Box::new(book.ret.clone()))
    }
}
