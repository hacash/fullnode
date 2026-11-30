use std::any::Any;
use std::sync::Arc;

use field::{Address, Hash, Sign};
use sys::{Rerr, Ret, errf};

use crate::iface::action::ActOut;
use crate::iface::transaction::Transaction;
use crate::iface::vm::{P2sh, Vm, VmEntry};
use crate::ledger::TexLedger;
use crate::registry::ExecutionServices;
use crate::runtime::{AddrOrPtr, Env, ExecFrom, GasBuckets};
use crate::state::{LogEntry, StateChunkRef, StateLayer};

/// Real verification of one standalone (bundle-style) signature: the
/// address derived from the public key must match the signer address and
/// the ECDSA must verify over the message bytes.
pub fn verify_standalone_sign(msg: &Hash, addr: &Address, sign: &Sign) -> Rerr {
    let got = Address::from(sys::Account::get_address_by_public_key(
        sign.publickey.into_array(),
    ));
    if got != *addr {
        return errf!(
            "address {} signature verification failed",
            addr.to_readable()
        );
    }
    if !sys::Account::verify_signature(&msg.0, &sign.publickey, &sign.signature) {
        return errf!(
            "address {} signature verification failed",
            addr.to_readable()
        );
    }
    Ok(())
}

pub trait Context {
    // Inputs: immutable services, execution environment, and transaction.
    fn services(&self) -> Arc<dyn ExecutionServices>;
    fn env(&self) -> &Env;
    fn tx(&self) -> &dyn Transaction;

    // Execution state and signature contract. Dispatchers restore `exec_from`
    // after each call; implementations must retain that state exactly.
    fn exec_from(&self) -> ExecFrom;
    fn exec_from_set(&mut self, from: ExecFrom);
    /// Admission gating: reject-only, never feeds state, so fast sync may
    /// answer `Ok` without verifying.
    fn check_sign(&mut self, adr: &Address) -> Rerr;
    /// Consensus-visible query whose result feeds state computation (the
    /// `CheckSignature`/`Sigset*` actions). Must return the same answer in
    /// every execution mode: a mode-dependent value would write different
    /// state for one block under strict execution vs fast-sync replay.
    fn check_sign_data(&mut self, adr: &Address) -> Rerr {
        self.check_sign(adr)
    }

    /// Verify a standalone (bundle-style) signature: one whose message bytes
    /// are independent of the carrying transaction — a `TexCellExecute`
    /// signs `addr + cells`, so the same signed bundle can repeat N times
    /// inside one transaction and replay across many. Fast sync trusts the
    /// synced chain (PoW) and skips, mirroring `check_sign` (the tx envelope
    /// skips there too). A failure reverts the whole transaction and the
    /// result never feeds consensus-visible state, so skipping cannot change
    /// replayed state. Implementations should cache results per transaction:
    /// replaying one bundle N times must not run N ECDSA verifications.
    fn check_bundle_sign(&mut self, msg: &Hash, addr: &Address, sign: &Sign) -> Rerr {
        if self.env().chain.fast_sync {
            return Ok(());
        }
        verify_standalone_sign(msg, addr, sign)
    }

    // Address, state, and execution-log access.
    fn addr(&self, ptr: &AddrOrPtr) -> Ret<Address> {
        ptr.real(&self.env().tx.addrs)
    }
    fn layer(&mut self) -> &mut dyn StateLayer;
    fn emit_log(&mut self, entry: LogEntry);

    /// T7: relaxed log values for contract debug output (`print`): when on,
    /// the host `log_push` accepts a complex value (Tuple / Compo) in the
    /// data slot of a `vm` log. Default off — production log_push keeps the
    /// scalar check and complex values trap, on chain and in release runs
    /// alike. Only simulation harnesses flip this (`fitshc test --debug`).
    fn vm_log_relaxed(&self) -> bool {
        false
    }
    /// T7: turn the relaxation on/off. Default: a no-op (production contexts
    /// stay strict no matter what calls this).
    fn set_vm_log_relaxed(&mut self, on: bool) {
        let _ = on;
    }

    /// TESTRT §3.3.3 (WP-V): external-lib redirection seam. The test
    /// orchestration VM redirects lib-idx calls (all four call keywords,
    /// `Ext`/`Use` targets) to a host-side registry through these hooks.
    /// Production contexts keep all three defaults: no external bindings
    /// (the interpreter's cached fast-path gate stays `false` and
    /// `external_call` is unreachable), so production behavior is inert.
    /// Only the fitshc test harness overrides them.
    fn has_external_bindings(&self) -> bool {
        false
    }
    /// Whether lib idx `lib` routes to the host registry (`true` = redirect,
    /// `false` = fall through to the normal lib-table resolution).
    fn is_external_lib(&self, lib: u8) -> bool {
        let _ = lib;
        false
    }
    /// One redirected external lib call. `selector` is the 4-byte function
    /// sign; `effect` is the EffectMode discriminant (0 = Edit, 1 = View,
    /// 2 = Pure); `param` and the returned box carry the vm `Value` (base
    /// cannot name vm types, so they ride `Box<dyn Any>` under the same
    /// erasure law as `vm_call`'s return value). Domain failures come back
    /// as an ordinary value (a receipt tuple); an `Err` is a host-internal
    /// fault and aborts the orchestration run.
    fn external_call(
        &mut self,
        lib: u8,
        selector: &[u8],
        effect: u8,
        param: Box<dyn Any>,
    ) -> Ret<Box<dyn Any>> {
        let _ = (lib, selector, effect, param);
        errf!("no external lib")
    }

    // Gas and rollback. Volatile snapshots must preserve the implementation's
    // rollback law (currently charged gas remains while rebates roll back).
    fn gas_remaining(&self) -> i64;
    fn gas_charge(&mut self, gas: i64) -> Rerr;
    fn gas_rebate(&mut self, gas: i64) -> Rerr;
    fn gas_initialize(&mut self, budget: i64) -> Rerr;
    fn gas_refund(&mut self) -> Rerr;

    fn snapshot_volatile(&self) -> Box<dyn Any>;
    fn restore_volatile(&mut self, snap: Box<dyn Any>);

    // Action dispatch and child execution. A context without child layers may
    // explicitly report unsupported child execution through the default.
    fn action_call(&mut self, kind: u16, body: Vec<u8>) -> Ret<ActOut>;
    fn exec_ast_child(
        &mut self,
        _run: &mut dyn FnMut(&mut dyn Context) -> Ret<ActOut>,
    ) -> Ret<ActOut> {
        sys::errf!("AST child execution not supported by this context")
    }

    // VM slot. `vm_take` / `vm_put` are required so VM ownership is never
    // silently replaced by an `EmptyVm`; `None` means the VM is already active.
    fn vm_take(&mut self) -> Option<Box<dyn Vm>>;
    fn vm_put(&mut self, vm: Box<dyn Vm>);

    fn vm_call(&mut self, entry: VmEntry) -> Ret<(GasBuckets, Box<dyn Any>)> {
        const TYPE3: u8 = 3;
        if self.env().tx.ty < TYPE3 {
            return sys::errf!(
                "current transaction type {} too low for vm entry, requires at least {}",
                self.env().tx.ty,
                TYPE3
            );
        }
        let Some(mut vm) = self.vm_take() else {
            return sys::errf!("vm re-entered via ctx while on machine (forbidden by slot law)");
        };
        let res = vm.call(self.as_context_mut(), entry);
        self.vm_put(vm);
        res
    }
    fn as_context_mut(&mut self) -> &mut dyn Context;

    fn release_chunk(self: Box<Self>) -> Ret<StateChunkRef> {
        sys::errf!("context does not support releasing its state chunk")
    }

    fn run_deferred_phase(&mut self) -> Rerr {
        let Some(mut vm) = self.vm_take() else {
            return sys::errf!(
                "deferred phase entered while vm on machine (forbidden by slot law)"
            );
        };
        let res = vm.drain_deferred(self.as_context_mut());
        self.vm_put(vm);
        res
    }

    fn vm_peek(&mut self) -> Option<&mut (dyn Vm + 'static)> {
        None
    }

    // Settlement, transaction effects, and P2SH witnesses. P2SH lookup is an
    // optional capability; writes are required to avoid silently dropping proof.
    fn tex_ledger(&self) -> &TexLedger;
    fn tex_ledger_mut_top(&mut self) -> Ret<&mut TexLedger> {
        sys::errf!("tex ledger write only allowed in TOP context")
    }

    fn p2sh(&self, _addr: &Address) -> Ret<&dyn P2sh> {
        sys::errf!("p2sh not found")
    }
    fn p2sh_count(&self) -> usize {
        0
    }
    fn p2sh_set(&mut self, addr: Address, p2sh: Box<dyn P2sh>) -> Rerr;
}
