use base::{Context, LogEntry, TransferRouting, VmHostActionDef, VmHostCallKind};
use field::{Address, Encode};
use sys::Ret;

use crate::contract::{ContractEdition, ContractSto};
use crate::rt::{
    EffectMode, FnSign, FrameBindings, GasExtra, ItrErr, ItrErrCode, SpaceCap, VmrtErr, VmrtRes,
    map_native_action_code,
};
use crate::state::{VMState, VmLog};
use crate::value::{ContractAddress, Value};

pub trait VmHost {
    fn height(&self) -> u64;
    fn main_entry_bindings(&self) -> FrameBindings;
    fn gas_remaining(&self) -> i64;
    fn gas_charge(&mut self, gas: i64) -> VmrtErr;
    fn gas_rebate(&mut self, gas: i64) -> VmrtErr;
    fn contract_edition(&mut self, addr: &ContractAddress) -> VmrtRes<Option<ContractEdition>>;
    fn contract(&mut self, addr: &ContractAddress) -> VmrtRes<Option<ContractSto>>;
    /// Host capability metadata from Registry (action / env / view).
    fn vm_host_def(&self, kind: VmHostCallKind, id: u8) -> Option<VmHostActionDef>;
    fn action_call(&mut self, kind: u16, body: Vec<u8>) -> Ret<(u32, Vec<u8>)>;

    /// Resolve transfer-hook routing for a runtime-dispatched action (`kind`||`body`) via
    /// `base::resolve_transfer_routing`: `Some` = needs VM hooks, `None` = not (Call-path recurses on it).
    fn action_transfer_routing(&self, kind: u16, body: &[u8]) -> Ret<Option<TransferRouting>> {
        let _ = (kind, body);
        Ok(None)
    }

    fn log_push(&mut self, addr: &Address, items: Vec<Value>) -> VmrtErr;

    fn sget_gas(&mut self, gas: &GasExtra, value: &Value) -> i64 {
        VMState::status_get_gas(gas, value)
    }

    fn sput_gas(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        key: &Value,
        value: &Value,
    ) -> VmrtRes<i64> {
        VMState::status_put_gas(gas, cap, key, value)
    }

    fn sget(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: &Value,
    ) -> VmrtRes<Value>;

    fn sput(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: Value,
        value: Value,
    ) -> VmrtErr;

    fn sstat(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: &Value,
    ) -> VmrtRes<Value>;

    fn sload(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: &Value,
    ) -> VmrtRes<Value>;

    fn sdel(&mut self, gas: &GasExtra, cap: &SpaceCap, addr: &Address, key: Value) -> VmrtRes<i64>;

    fn snew(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: Value,
        value: Value,
        period: Value,
    ) -> VmrtRes<i64>;

    fn sedit(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: Value,
        value: Value,
    ) -> VmrtRes<(i64, i64)>;

    fn spatch(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: Value,
        expected: Value,
        patch_set: Value,
    ) -> VmrtRes<(Value, i64, i64, usize)>;

    fn srent(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: Value,
        period: Value,
    ) -> VmrtRes<i64>;

    fn srecv(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: Value,
        period: Value,
    ) -> VmrtRes<i64>;

    /// TESTRT §3.3: external-lib redirection seam. The interpreter consults
    /// these before resolving a lib call through the lib_table (see
    /// `frame/call.rs`); the blanket impl below forwards to the Context-level
    /// defaults. Production hosts keep the defaults — no external bindings,
    /// so the redirect gate cached per `start_call` stays `false` and none of
    /// these is ever consulted on chain.
    fn has_external_bindings(&self) -> bool {
        false
    }
    fn is_external_lib(&self, lib: u8) -> bool {
        let _ = lib;
        false
    }
    /// Host-side dispatch of one redirected lib call (argv arrives packed
    /// as one Value; multi-value results are a `Value::Tuple` receipt).
    /// `Err` here is a host-internal fault; domain failures return a
    /// receipt Value (`r.0 == false`, error text in `r.1`).
    fn external_call(
        &mut self,
        lib: u8,
        _selector: FnSign,
        _effect: EffectMode,
        _param: Value,
    ) -> VmrtRes<Value> {
        itr_err_fmt!(ItrErrCode::CallNotExist, "no external lib {}", lib)
    }
}

impl<T: Context + ?Sized> VmHost for T {
    fn height(&self) -> u64 {
        self.env().block.height
    }

    fn main_entry_bindings(&self) -> FrameBindings {
        FrameBindings::root(self.tx().main(), self.env().tx.addrs.clone().into())
    }

    fn gas_remaining(&self) -> i64 {
        Context::gas_remaining(self)
    }

    fn gas_charge(&mut self, gas: i64) -> VmrtErr {
        Context::gas_charge(self, gas)
            .map_err(|e| ItrErr::new(ItrErrCode::OutOfGas, &e.to_string()))
    }

    fn gas_rebate(&mut self, gas: i64) -> VmrtErr {
        Context::gas_rebate(self, gas)
            .map_err(|e| ItrErr::new(ItrErrCode::GasError, &e.to_string()))
    }

    fn contract_edition(&mut self, addr: &ContractAddress) -> VmrtRes<Option<ContractEdition>> {
        VMState::wrap(self.layer()).contract_edition(addr)
    }

    fn contract(&mut self, addr: &ContractAddress) -> VmrtRes<Option<ContractSto>> {
        VMState::wrap(self.layer()).contract(addr)
    }

    fn vm_host_def(&self, kind: VmHostCallKind, id: u8) -> Option<VmHostActionDef> {
        self.services().vm_host_def(kind, id).cloned()
    }

    fn action_call(&mut self, kind: u16, body: Vec<u8>) -> Ret<(u32, Vec<u8>)> {
        Context::action_call(self, kind, body)
    }

    fn action_transfer_routing(&self, kind: u16, body: &[u8]) -> Ret<Option<TransferRouting>> {
        // Rebuild (kind || body), decode, and resolve via the same `base::resolve_transfer_routing`
        // used by the Top/Ast dispatch tail, so gating is identical.
        let mut buf = Vec::with_capacity(2 + body.len());
        buf.extend_from_slice(&kind.to_be_bytes());
        buf.extend_from_slice(body);
        let reg = self.services();
        let (action, used) = reg.decode_action(&buf)?;
        if used != buf.len() {
            return sys::errf!(
                "action parse length mismatch: consumed {} but body length is {}",
                used,
                buf.len()
            );
        }
        base::resolve_transfer_routing_on(action.as_ref(), self)
    }

    fn log_push(&mut self, addr: &Address, items: Vec<Value>) -> VmrtErr {
        // T7: one branch — simulation debug runs (default-off Context flag)
        // may carry a complex value in the data slot; the `vm` log wire is
        // scalar-only, so the complex value rides a `vm-debug` text entry
        // instead. Production hosts keep the scalar check: a complex value
        // still traps, on chain and in release runs alike.
        if Context::vm_log_relaxed(self)
            && let Some(entry) = VmLog::debug_text_entry(addr, &items)
        {
            self.emit_log(entry);
            return Ok(());
        }
        let log = VmLog::new(*addr, items)?;
        self.emit_log(LogEntry {
            topic: "vm".to_owned(),
            data: log.encode(),
        });
        Ok(())
    }

    fn sget(
        &mut self,
        _gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: &Value,
    ) -> VmrtRes<Value> {
        VMState::wrap(self.layer()).sget(cap, addr, key)
    }

    fn sput(
        &mut self,
        _gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: Value,
        value: Value,
    ) -> VmrtErr {
        VMState::wrap(self.layer()).sput(cap, addr, key, value)
    }

    fn sstat(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: &Value,
    ) -> VmrtRes<Value> {
        let height = self.env().block.height;
        VMState::wrap(self.layer()).sstat(gas, cap, height, addr, key)
    }

    fn sload(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: &Value,
    ) -> VmrtRes<Value> {
        let height = self.env().block.height;
        VMState::wrap(self.layer()).sload(gas, cap, height, addr, key)
    }

    fn sdel(&mut self, gas: &GasExtra, cap: &SpaceCap, addr: &Address, key: Value) -> VmrtRes<i64> {
        let height = self.env().block.height;
        VMState::wrap(self.layer()).sdel(gas, cap, height, addr, key)
    }

    fn snew(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: Value,
        value: Value,
        period: Value,
    ) -> VmrtRes<i64> {
        let height = self.env().block.height;
        VMState::wrap(self.layer()).snew(gas, cap, height, addr, key, value, period)
    }

    fn sedit(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: Value,
        value: Value,
    ) -> VmrtRes<(i64, i64)> {
        let height = self.env().block.height;
        VMState::wrap(self.layer()).sedit(gas, cap, height, addr, key, value)
    }

    fn spatch(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: Value,
        expected: Value,
        patch_set: Value,
    ) -> VmrtRes<(Value, i64, i64, usize)> {
        let height = self.env().block.height;
        VMState::wrap(self.layer()).spatch(gas, cap, height, addr, key, expected, patch_set)
    }

    fn srent(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: Value,
        period: Value,
    ) -> VmrtRes<i64> {
        let height = self.env().block.height;
        VMState::wrap(self.layer()).srent(gas, cap, height, addr, key, period)
    }

    fn srecv(
        &mut self,
        gas: &GasExtra,
        cap: &SpaceCap,
        addr: &Address,
        key: Value,
        period: Value,
    ) -> VmrtRes<i64> {
        let height = self.env().block.height;
        VMState::wrap(self.layer()).srecv(gas, cap, height, addr, key, period)
    }

    // TESTRT §3.3.3: same-name forwarding into the Context seam. Overriding
    // this blanket impl per type is forbidden by coherence, so harness hosts
    // override the Context methods instead.
    fn has_external_bindings(&self) -> bool {
        Context::has_external_bindings(self)
    }

    fn is_external_lib(&self, lib: u8) -> bool {
        Context::is_external_lib(self, lib)
    }

    fn external_call(
        &mut self,
        lib: u8,
        selector: FnSign,
        effect: EffectMode,
        param: Value,
    ) -> VmrtRes<Value> {
        let ret = Context::external_call(
            self,
            lib,
            &selector,
            external_effect_code(effect),
            Box::new(param),
        )
        .map_err(|e| {
            // Same dichotomy as the ACTION dispatch tail
            // (interpreter/execute.rs): a revert-class host error stays
            // revert, everything else is a fault.
            ItrErr::new(
                if e.is_revert() {
                    ItrErrCode::ActCallRevert
                } else {
                    map_native_action_code(&e)
                },
                e.as_str(),
            )
        })?;
        match ret.downcast::<Value>() {
            Ok(v) => Ok(*v),
            Err(_) => itr_err_fmt!(
                ItrErrCode::ContractError,
                "external call {} return value type mismatch",
                lib
            ),
        }
    }
}

/// EffectMode discriminant crossing the base Context seam (0 = Edit,
/// 1 = View, 2 = Pure; kept explicit so the wire stays pinned even if the
/// enum gains variants).
fn external_effect_code(effect: EffectMode) -> u8 {
    match effect {
        EffectMode::Edit => 0,
        EffectMode::View => 1,
        EffectMode::Pure => 2,
    }
}
