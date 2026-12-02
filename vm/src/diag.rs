//! Structured exit observation for failed VM entries
//! (plan `docs.loc/HVM-EXIT-OBSERVATION-PLAN.md` §4.3–§4.6, orchestration contract §1.2).
//!
//! The diagnosis state is a per-instance property: the level is set once after creation
//! (default `Off`, mirroring the `set_deadline` precedent) and is never consulted by
//! consensus paths — the VM only writes, external tools read via
//! `base::Vm::take_exit_observation` (G6 / I3 / I7 / invariant 5).
//!
//! Capture model:
//! - traps are recorded at their four production sites in `execute_code_in_frame`
//!   (`kind` must be instruction-level, plan §9) into a pending slot;
//! - the pending slot is committed only when the failing step survives gas settlement,
//!   so an out-of-gas death on the very trap instruction degrades to "no trap" (I8);
//! - the outermost entry finalizes one [`ExitObservation`] on failure and clears the
//!   scratch on begin; records are consumed once and describe only the most recent
//!   failed outermost entry.
//!
//! Capture code faces untrusted input: no `unwrap`/`expect`/indexing (I8); every
//! anomaly degrades to a missing field. At level `Off` each capture site performs a
//! single level check and does not allocate, clone, or write (I9).

use base::{GasBuckets, VmDiagLevel};
use field::Address;

use crate::rt::{EntryKind, FnSign, FrameBindings, ItrErrCode};
use crate::value::{ContractAddress, Value};

/// Sentinel in `ExitObservation.code` / `EntryHop.code`: the failure carries no
/// numeric VM error code (settle faults and zero-return rejections are textual
/// `sys::Error`s; `ItrErrCode` never produces 0).
pub const DIAG_CODE_NONE: u16 = 0;

/// Instruction-level trap kind (`require`/`throw`/`abort`/`assert`). Recorded at the
/// production point: after `CallFrame::start_call` merges ABT/AST into
/// `ThrowAbort(151)` the two are indistinguishable (plan §3.1/§9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapKind {
    /// `require <errorValue>, <condition>` with a false condition (REQ).
    Require,
    /// `throw <value>` (ERR).
    Throw,
    /// `abort` (ABT).
    Abort,
    /// `assert <condition>` with a false condition (AST).
    Assert,
}

/// Final classification of the outermost entry, aligned with `sys::ErrorKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitKind {
    /// Non-zero return rejected, or `ActCallRevert` at the outermost level.
    Revert,
    /// Fault: traps, VM errors, nested-failure carriers (`ActCallError(95)`), OOG.
    Fault,
    /// Fatal abort (state-layer failures).
    Abort,
}

impl ExitKind {
    pub(crate) fn of_sys(kind: sys::ErrorKind) -> Self {
        match kind {
            sys::ErrorKind::Revert => Self::Revert,
            sys::ErrorKind::Abort => Self::Abort,
            // Entry failures are never `Normal`; degrade to Fault rather than guess (I8).
            _ => Self::Fault,
        }
    }
}

/// Root-cause trap of a failed entry (plan §4.3 `trap.*`).
#[derive(Clone, Debug, PartialEq)]
pub struct TrapObservation {
    pub kind: TrapKind,
    /// 150 (`require`) or 151 (`throw`/`abort`/`assert`).
    pub code: u16,
    /// `require`'s errorValue / `throw`'s value (validated scalar); `None` for
    /// `abort`/`assert` (contract §1.2: their merged text carries `nil`).
    pub value: Option<Value>,
    /// Entry depth where the trap was born; 0 = the outermost entry itself.
    pub depth: u32,
    /// Contract owning the executing code; `None` when the frame runs non-contract code.
    pub contract: Option<Address>,
    /// SHA3-256 (`sys::calculate_hash`) of the actually executing bytecode of the
    /// trapping frame (`Frame.codes`: the compiled product for IR-typed code, plan §9).
    pub code_id: [u8; 32],
    /// Position of the trapping instruction inside that code segment.
    pub pc: u32,
}

/// One function frame of a failed entry, top (deepest) first (plan §4.5, D13).
#[derive(Clone, Debug, PartialEq)]
pub struct FrameSite {
    /// Contract owning the frame's code; `None` when non-contract.
    pub contract: Option<Address>,
    /// SHA3-256 of the frame's actually executing bytecode (`Frame.codes`).
    pub code_id: [u8; 32],
    /// The frame's execution cursor (`Frame.pc`): the resume position, i.e. just
    /// after the last consumed byte — for the failing frame the byte after the
    /// failing instruction, for callers the resume point after the call's params.
    pub pc: u32,
    /// The frame's function selector under the Full tier (`FnSign = [u8; 4]`, D13);
    /// None for main call bodies / Abst hook bodies such as deploy Construct / P2sh / test-root bodies.
    pub sign: Option<FnSign>,
}

/// One VM-entry hop on the failure unwind path, innermost first (plan §4.4).
#[derive(Clone, Debug, PartialEq)]
pub struct EntryHop {
    /// Entry depth of this hop; 0 = the outermost entry.
    pub depth: u32,
    /// Entry kind, aligned with `run_entry` (Main / P2sh / Abst).
    pub entry: EntryKind,
    /// Entry target: the called contract for Abst entries, the script address for
    /// P2sh; `None` for Main entries.
    pub contract: Option<Address>,
    /// This hop's own final classification (innermost = its own error, outer
    /// hops carry the carrier classification such as `ActCallError(95)`).
    pub exit_kind: ExitKind,
    /// This hop's own numeric error code (`DIAG_CODE_NONE` when textual).
    pub code: u16,
    /// Function-level call stack of this entry, top first (recorded at Full level,
    /// the sole enabled level under D14).
    pub frames: Vec<FrameSite>,
}

/// Structured observation of the most recent failed outermost entry (plan §4.3).
#[derive(Clone, Debug, PartialEq)]
pub struct ExitObservation {
    /// Final classification of the outermost entry (merged settle errors upgrade).
    pub kind: ExitKind,
    /// The outermost entry's own numeric error code; the carrier code (e.g. 95)
    /// when the failure rode up from a nested entry (I4). `DIAG_CODE_NONE` when
    /// the failure is textual (settle fault, zero-return rejection).
    pub code: u16,
    /// Root-cause trap; `None` for OOG, arithmetic and other non-trap failures.
    pub trap: Option<TrapObservation>,
    /// The original return value rejected by the zero-value rule.
    pub returned: Option<Value>,
    /// The settled gas buckets of the outermost entry; `None` when settlement
    /// itself failed.
    pub gas: Option<GasBuckets>,
    /// Entry-level failure chain, innermost first; only recorded at the Full level.
    pub chain: Vec<EntryHop>,
}

/// Per-instance diagnosis state, owned by `NativeVm` next to `deadline`.
#[derive(Default)]
pub(crate) struct DiagState {
    level: VmDiagLevel,
    /// Trap staged at a production site, not yet committed. Gas settlement failing
    /// on the very same instruction drops it: the entry's real cause is the gas
    /// error, so OOG stays trap-free (plan §6 O1 "OOG has no trap").
    pending: Option<TrapObservation>,
    /// Root-cause trap of the current failing entry attempt; keep-first: the first
    /// committed trap is the root cause (I2: at most one trap per entry).
    trap: Option<TrapObservation>,
    /// Frame stack staged by a failed `do_call`, consumed by the next hop push.
    staged_frames: Option<Vec<FrameSite>>,
    /// Failure hops collected inner-out on the unwind path (Full level only).
    chain: Vec<EntryHop>,
    /// Finalized record, consumed once via `take_exit_observation`.
    exit: Option<ExitObservation>,
}

impl DiagState {
    pub(crate) fn set_level(&mut self, level: VmDiagLevel) {
        self.level = level;
    }

    /// One level check per capture site at Off; no allocation below it (I9).
    pub(crate) fn on(&self) -> bool {
        self.level != VmDiagLevel::Off
    }

    /// Full level (sole enabled level under D14: `!= Off`).
    pub(crate) fn full(&self) -> bool {
        self.level != VmDiagLevel::Off
    }

    /// Outermost entry begin: any leftover record (finalized, mid-capture, or
    /// stale from an earlier failure) describes a previous entry and is dropped
    /// (plan §4.6 cleared / "swallowed intermediate failures vanish when the next entry starts").
    pub(crate) fn scratch_reset(&mut self) {
        self.pending = None;
        self.trap = None;
        self.staged_frames = None;
        self.chain.clear();
        self.exit = None;
    }

    fn trap_observation(
        kind: TrapKind,
        code: u16,
        value: Option<Value>,
        depth: u32,
        pc: usize,
        codes: &[u8],
        bindings: &FrameBindings,
    ) -> TrapObservation {
        TrapObservation {
            kind,
            code,
            value,
            depth,
            contract: bindings
                .code_contract
                .as_ref()
                .map(ContractAddress::to_addr),
            code_id: sys::calculate_hash(codes),
            pc: u32::try_from(pc.saturating_sub(1)).unwrap_or(u32::MAX),
        }
    }

    // -- trap production sites (called only after the site's single level check) --

    pub(crate) fn stage_require(
        &mut self,
        value: &Value,
        pc: usize,
        codes: &[u8],
        bindings: &FrameBindings,
        depth: u32,
    ) {
        self.pending = Some(Self::trap_observation(
            TrapKind::Require,
            ItrErrCode::UserAbort as u16,
            Some(value.clone()),
            depth,
            pc,
            codes,
            bindings,
        ));
    }

    pub(crate) fn stage_throw(
        &mut self,
        value: &Value,
        pc: usize,
        codes: &[u8],
        bindings: &FrameBindings,
        depth: u32,
    ) {
        self.pending = Some(Self::trap_observation(
            TrapKind::Throw,
            ItrErrCode::ThrowAbort as u16,
            Some(value.clone()),
            depth,
            pc,
            codes,
            bindings,
        ));
    }

    pub(crate) fn stage_abort(
        &mut self,
        pc: usize,
        codes: &[u8],
        bindings: &FrameBindings,
        depth: u32,
    ) {
        self.pending = Some(Self::trap_observation(
            TrapKind::Abort,
            ItrErrCode::ThrowAbort as u16,
            None,
            depth,
            pc,
            codes,
            bindings,
        ));
    }

    pub(crate) fn stage_assert(
        &mut self,
        pc: usize,
        codes: &[u8],
        bindings: &FrameBindings,
        depth: u32,
    ) {
        self.pending = Some(Self::trap_observation(
            TrapKind::Assert,
            ItrErrCode::ThrowAbort as u16,
            None,
            depth,
            pc,
            codes,
            bindings,
        ));
    }

    /// Commit the staged trap after the failing step survived gas settlement.
    /// Keep-first: a later stage can never override the root cause (I2).
    pub(crate) fn commit_pending(&mut self) {
        if !self.on() {
            return;
        }
        if self.trap.is_none() {
            self.trap = self.pending.take();
        } else {
            self.pending = None;
        }
    }

    /// A failing entry end (any depth). At the Full level (the sole enabled
    /// level under D14) the hop joins the chain (innermost first — the unwind
    /// order is exactly the call order of these ends); the frames staged by this
    /// entry's failed `do_call` ride on the hop. The outermost end additionally
    /// finalizes the record.
    pub(crate) fn close_failed_entry(
        &mut self,
        mut hop: EntryHop,
        outermost: bool,
        returned: Option<Value>,
        gas: Option<GasBuckets>,
    ) {
        if !self.on() {
            return;
        }
        // `staged_frames` is always this entry's own tree (staged at its failed
        // `do_call`, consumed here); a hop whose entry never reached `do_call`
        // degrades to no frames (I8).
        let exit_kind = hop.exit_kind;
        let code = hop.code;
        hop.frames = self.staged_frames.take().unwrap_or_default();
        self.chain.push(hop);
        if outermost {
            self.finalize_outermost_failure(exit_kind, code, returned, gas);
        }
    }

    /// Stage the failing call tree's frames (deepest first); consumed by the
    /// next hop push, cleared with the scratch at the next outermost begin.
    pub(crate) fn stage_frames(&mut self, frames: Vec<FrameSite>) {
        self.staged_frames = Some(frames);
    }

    /// Finalize the consumable record. Called only for a failed outermost entry.
    fn finalize_outermost_failure(
        &mut self,
        kind: ExitKind,
        code: u16,
        returned: Option<Value>,
        gas: Option<GasBuckets>,
    ) {
        // I1 (debug): a born trap always fails its entry as Fault or Abort — the
        // protocol layer never swallows anything but Revert, and Revert carries no
        // trap, so a trap under a Revert outermost classification is a capture bug.
        debug_assert!(
            self.trap.is_none() || !matches!(kind, ExitKind::Revert),
            "diag I1 violation: committed trap under a Revert outermost entry"
        );
        self.exit = Some(ExitObservation {
            kind,
            code,
            trap: self.trap.take(),
            returned,
            gas,
            chain: std::mem::take(&mut self.chain),
        });
    }

    /// Consuming read (once). The concrete type is handed to `base::Vm`
    /// consumers as `Box<dyn Any>` (orchestration contract §1.1).
    pub(crate) fn take_exit(&mut self) -> Option<ExitObservation> {
        self.exit.take()
    }
}
