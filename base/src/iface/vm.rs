#[cfg(feature = "execute")]
use std::any::Any;

#[cfg(feature = "execute")]
use field::Address;
#[cfg(feature = "execute")]
use sys::{Rerr, Ret};

#[cfg(feature = "execute")]
use crate::iface::action::TransferAsset;
#[cfg(feature = "execute")]
use crate::iface::context::Context;
#[cfg(feature = "execute")]
use crate::runtime::GasBuckets;

pub trait P2sh: Send + Sync {
    fn code_conf(&self) -> u8 {
        0
    }
    fn code_stuff(&self) -> &[u8];
    fn witness(&self) -> &[u8];
}

// ================================ Vm ================================

#[cfg(feature = "execute")]
pub enum VmEntry {
    TransferAuthorize {
        owner: Address,
        to: Address,
        action_kind: u16,
        payload: TransferAsset,
    },
    TransferReceive {
        from: Address,
        to: Address,
        action_kind: u16,
        payload: TransferAsset,
    },
    Raw(Box<dyn Any>),
}

/// Diagnostic level: a VM instance property, default Off; set once after creation and before the first entry.
/// It only decides what is collected on failure and never changes execution behavior (plan §4.2/§4.7, orchestration decision D14).
///
/// D14 two-tier convergence: collection happens only once on the entry failure path; the happy path does only one level check,
/// and the former Exit tier has no performance difference from Full and no users (plan §9), so it converges to the `Off | Full`
/// two-tier model, keeping the `Full` name to avoid caller-side churn.
#[cfg(feature = "execute")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VmDiagLevel {
    /// Off (default): consensus paths such as block execution, tx verification, and fast sync always use this tier,
    /// with zero collection and behavior item-for-item identical to before the refactor.
    #[default]
    Off,
    /// Full (the only enabled tier): full collection on failure — exit observation (§4.3) + entry-level failure chain (§4.4)
    /// + function-level call stack with fnsign (§4.5 + D13).
    Full,
}

#[cfg(feature = "execute")]
pub struct EmptyVm;

#[cfg(feature = "execute")]
impl Vm for EmptyVm {
    fn call(&mut self, _ctx: &mut dyn Context, _entry: VmEntry) -> Ret<(GasBuckets, Box<dyn Any>)> {
        sys::errf!("vm not supported by this chain (no vm assigner registered)")
    }
}

/// VM extension contract owned by `base`, consumed via `Context` and the action dispatcher;
/// the standard implementation lives in `vm/src`. Defaults = optional capabilities (no-op hooks).
#[cfg(feature = "execute")]
pub trait Vm {
    fn call(&mut self, ctx: &mut dyn Context, entry: VmEntry) -> Ret<(GasBuckets, Box<dyn Any>)>;

    /// Optional cooperative execution deadline: normal consensus execution leaves it unset;
    /// untrusted sandbox calls set it so long-running bytecode aborts at instruction boundaries.
    fn set_deadline(&mut self, _deadline: Option<std::time::Instant>) {}

    /// Set the diagnostic level. Default Off and a no-op: consensus paths never call it.
    /// It can only be set once after creation and before the first entry; changing it at runtime is unsupported.
    fn set_diag_level(&mut self, _level: VmDiagLevel) {}

    /// Consuming read: the structured observation of the most recent outermost entry failure (plan §4.6).
    /// It can be read only once; the concrete type is the `vm` crate's `ExitObservation` (orchestration contract §1.2),
    /// and since the base layer has no vm dependency, it is handed over as `Box<dyn Any>` following the repo's existing precedent (`runtime_config`),
    /// downcast by vm-dependent consumers (simcore/fitshc). Default None.
    fn take_exit_observation(&mut self) -> Option<Box<dyn Any>> {
        None
    }

    fn snapshot_volatile(&mut self) -> Box<dyn Any> {
        Box::new(())
    }
    fn restore_volatile(&mut self, _snap: Box<dyn Any>) {}
    fn rollback_volatile_preserve_warm_and_gas(&mut self) {}
    fn invalidate_contract_cache(&mut self, _addr: &Address) {}
    fn runtime_config(&mut self) -> Option<Box<dyn Any>> {
        None
    }
    fn drain_deferred(&mut self, _ctx: &mut dyn Context) -> Rerr {
        Ok(())
    }
}
