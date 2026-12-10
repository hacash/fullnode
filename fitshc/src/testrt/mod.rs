//! TESTRT WP-H2: the new test-paradigm **run backend** for `fitshc test
//! *.test.fitsh` (TESTRT-PLAN §3.4.3–3.4.8). The frontend driver (H1,
//! `crate::testrt_front`) parses, names, resolves roles, composes the
//! compilation units and prepares the ordered prelude; this module owns
//! everything past `PreparedFile`:
//!
//! - **setup / fork** (§3.4.3 as revised by BTP T2/T6): the ordered prelude
//!   (deploy transactions, `.code` loads, balance / storage / advance
//!   writes — source order, one shared executor with `call`/`gas`) executes
//!   against the state.json base, then every test root forks its own chain
//!   (tests never see each other; parallel-safe, lock sorted). Height base
//!   (BUILD-TEST-PLAN §10.4): H = state.json height, k = the blocks the
//!   prelude consumes (deploy transactions + advance blocks; a `.code` load
//!   is a silent env write and occupies no block), the world is written at
//!   B = H.saturating_sub(k + 1); prelude activity lands at H−k ..= H−1,
//!   the first test block executes AT H (monotonic — no fork rewind), and
//!   `test.height()` starts at H−1. The lock header's `height` stays H;
//! - **the orchestration VM** (§3.4.4): the root bytecode runs through the
//!   public `vm::main_call` sandbox entry against [`TestRtHost`], a
//!   harness-side `base::Context` whose three external-seam overrides route
//!   `test.*` calls into the hook dispatcher (D-H2-1, the D-S0-1 ruling);
//! - **the run submitter** (§3.2.6, probe P6; BTP T4 removed folding): ONE
//!   materialization path — the runtime burns the argv onto the stack top
//!   in front of the template's param prelude; zero-parameter templates
//!   submit their codes as-is (D-H2-3);
//! - **the hook table** (§3.4.6 as revised by REFACTOR §1): deploy /
//!   advance / advance_to / new_tx / by / signers / gas / fee / message /
//!   blob / set_hac / set_sat / set_asset / set_diamonds / set_storage /
//!   storage / balance_hac / balance_sat / balance_fungible /
//!   balance_diamonds / view / view_raw / height / log / expect_log /
//!   submit — selector = `calc_func_sign`
//!   of the method name, argv ABI
//!   0=Nil / 1=Raw / ≥2=Tuple, receipt six-tuple `(ok, error, require_code,
//!   gas_c, gas_r, gas_s)`, arity checks host-side.
//!   F8.10 (`submit`, the inline envelope primitive) and FIX WP10
//!   (`update` contract update, F10.1; the raw-payload `update_payload`
//!   form is retired, GP-T456 T5;
//!   `attach_transfer[_sat|_asset][_post]` same-tx transfers, F10.2) add
//!   rows without touching the historic surface.
//!   BTP T5: `view` resolves its fn argument ALWAYS as a UTF-8 name (a
//!   4-byte name no longer doubles as a raw selector); `view_raw` takes the
//!   exact 4-byte selector. `expect_log` accepts a leading receipt tuple
//!   (first item Bool, ≥6 items) and then matches only within THAT
//!   receipt's logs — the receipt is looked up by value against the root's
//!   submission history (`receipt_history`). `fee` takes an Amount value
//!   (same input law as `set_hac`); the legacy text form is a directed
//!   error.
//!   T12: `storage` joins — the persistent-KV READ symmetric to
//!   `set_storage` (`test.storage(target, key)` reads the settled fork disk:
//!   absent → Nil, live → the stored value, recoverable → the directed
//!   `StorageNotActive` fault, exactly the contract-side `storage.get`
//!   law). A pure read: no segment, no setting, no receipt. THE
//!   observability boundary axiom: the host-facing surface is the
//!   PERSISTENT layer + receipts/logs/returns — the execution-machine
//!   transients (global / memory) die with the execution and are NOT
//!   host-observable; white-box checks of transient internals go through
//!   `test.view` calling a getter.
//!   The `run` hook is RETIRED: maincall submits ride the injected `main`
//!   lib slot (REFACTOR §1.A; plan §domain-table slots: `test` 254, `main` 255,
//!   redirect-answered before any lib_table lookup) — `external_call`
//!   routes by lib slot (test slot → hook table; main slot → selector
//!   reverse-lookup → `submit_run`),
//!   which structurally settles the hook-name/maincall-name collision class;
//! - **envelope draft state machine** (§3.4.5 as revised by REFACTOR §1.B):
//!   by / gas / fee / signers / message / blob form ONE persistent draft —
//!   submits (main / test.deploy) and advance PURELY READ it (the
//!   take/consume mechanism is deleted), `test.new_tx()` resets every field,
//!   default by = first declared account (fallback `caller`), gas 17,
//!   fee = the file default (1:240), force-cleared at block end;
//!   F10.2's attached transfers join the same draft (cleared by
//!   `test.new_tx()`, packed by every main submit);
//! - **locking v2** (§3.4.7; BTP T7, §10.9): segments = main submits/deploy
//!   (revert misses included) + advance; `set_*` settings fold into the
//!   first segment (or a settings-only entry); `#N` from 1 when ≥2 segments;
//!   setup deploys never enter per-test locks; `<file-full-name>.lock`. The
//!   header compare ignores `fitshc_version` (it still renders) while
//!   `params_hash` / `height` / `kernels` compare as before. `--bless` never
//!   writes a failed root's entry — the old lock entry survives, the report
//!   counts it in `not_blessed` and the plain-text summary appends
//!   `, N not blessed` (exit stays nonzero); `--prune` drops those old
//!   entries instead. `--locked` rejects new tests;
//! - **guards** (§3.4.8): sandbox gas budget, message/blob size caps, and
//!   the dispatch cap counting every hook dispatch (run/deploy included —
//!   the transaction-count backstop). Configurable, error-not-truncate.
//!
//! Negative runs submit for real — SimChain discards failed transactions
//! whole (`exec_tx_on_draft` draft-discard: zero fee / nonce / state);
//! there is no submit-then-rollback path (P8).
//!
//! D-H2-2: chain-read natives fault through the [`FaultLayer`] ("no chain
//! state view", `StateReadFailed` code — the state_get mapping, not S0's
//! hand-written CallInvalid; same fault, same message). Write natives are
//! unreachable from the FitSH statement surface. A non-external CALLEXT
//! from an orchestration body faults the same way (§3.3.5 isolation
//! matrix). D-H2-4: the `view` hook runs a CALLEXTVIEW over the settled
//! disk through a frozen read root plus a write overlay (BUILD-TEST-PLAN
//! T7: no full-disk copy, no disk write) — no transaction, no segment.

mod argv_abi;
mod backend;
#[cfg(test)]
mod characterization_exit_receipts;
mod dispatch;
#[cfg(test)]
mod domtbl_tests;
#[cfg(test)]
mod exit_obs_tests;
#[cfg(test)]
mod fail_hooks;
mod fault;
#[cfg(test)]
mod fn_trace_tests;
mod hooks;
#[cfg(test)]
mod testharness;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use base::{Env, ExecFrom, ExecutionServices, TexLedger, Vm};
use field::{Address, Amount};
use vm::Value;
use vm::action::P2SHScriptProve;

use crate::lockfile::LockEntry;
use crate::runner::{ChangeRecord, LogRecord};
use crate::simexec::SimExec;
use crate::testrt_front::{DeployCounters, PreparedSection};
use crate::txbuild::{self, Names};

// Public surface — the paths the pre-split file exposed stay identical
// (`bin/fitshc.rs`, `testrt_front.rs` and the docs link through here).
pub use argv_abi::unpack_argv;
pub(crate) use backend::compile_fitsh_tests_cached;
pub use backend::{
    FileReport, RootReport, TestRtOptions, name_or_addr_merged, render_receipt_call_path,
    run_test_file,
};
pub use dispatch::receipt_value;
pub use fault::{FaultLayer, GuardConfig, SandboxTx, ViewLayer};
pub(crate) use hooks::HOOK_NAMES;

// Module glue: the struct's field types from the submodules (the `tests`
// module imports its names explicitly from the same places).
use hooks::HookSigns;

/// The envelope DRAFT state (§3.4.5 as revised by REFACTOR §1.B): the five
/// fields by / gas / fee / signers / message / blob form ONE persistent draft
/// per test root. Submits (main / test.deploy) and `advance` PURELY READ it —
/// nothing is consumed anymore; `test.new_tx()` is the only reset (every
/// field back to system defaults). Unset fields resolve at the consumption
/// point: `by` → the default-by table (first declared account, fallback
/// caller), `gas` → 17, `fee` → the file default (`1:240`),
/// signers/message/blob → empty. message/blob keep append semantics (one tx
/// may carry several entries). The `fee` field is FIX-PLAN WP9b F9.1 (N4).
///
/// FIX WP10 F10.2: `transfers_before` / `transfers_after` join the same draft
/// with the same law — `test.attach_transfer*(..)` accumulates in declaration
/// order, every main submit packs them on the declared side of the main call,
/// and `test.new_tx()` clears them (no implicit consumption).
#[derive(Default, Clone)]
struct Modifiers {
    by: Option<String>,
    gas: Option<u8>,
    fee: Option<Amount>,
    signers: Vec<String>,
    messages: Vec<Vec<u8>>,
    blobs: Vec<Vec<u8>>,
    transfers_before: Vec<txbuild::TransferSpec>,
    transfers_after: Vec<txbuild::TransferSpec>,
    /// P2SH unlock proofs prepended on the next submit (kind 46, TOP).
    p2sh_proves: Vec<(Address, P2SHScriptProve)>,
}

/// FIX WP10 F10.1: the payload source of a `test.update` submission.
/// (GP-T456 T5: the raw `update_payload` form is retired — the source-stem
/// form covers every real scenario.)
enum UpdatePayload {
    /// `test.update(contract, "stem")` — a deploy-source stem resolved like
    /// `test.deploy` (sibling `<stem>.fitsh`, else `<stem>.code`).
    Source(String),
}

// ---------------------------------------------------------------------------
// The orchestration host: external container + run submitter (§3.4)
// ---------------------------------------------------------------------------

/// One entry of the root's [`TestRtHost::receipt_history`] (BTP T5; O3 B7
/// added `obs`). The lookup key stays the six canonical status `items`
/// (`expect_log` matches by value, last equal wins; since C7 the receipt
/// VALUE is a map — these are the values its keys carry in
/// [`super::dispatch::RECEIPT_KEYS`] order, the retired positional tuple's
/// item order); `logs` feeds the scoped log match; `obs` is the receipt's
/// structured exit observation (plan §4.7 — failed transactions of non-Off
/// VMs only; success never carries one). The lock never renders any of
/// this (plan §8: structured fields stay out of lock comparison).
pub(super) struct ReceiptRecord {
    pub items: Vec<Value>,
    pub logs: Vec<LogRecord>,
    /// Raw error text of the failed receipt (`None` on success), used by the failure report to append a header line for the receipt call chain.
    pub error: Option<String>,
    // O4: the `test.fail_kind/fail_code/fail_value` hooks read this.
    pub obs: Option<vm::diag::ExitObservation>,
}

/// One buffered receipt-failure hint (WP3 F3.6; FnTrace-fs adds `obs` to defer call-chain rendering).
pub(super) struct RevertedNote {
    pub text: String,
    pub obs: Option<vm::diag::ExitObservation>,
}

/// The orchestration host owns the per-test fork, every hook, the modifier
/// state machine, the guards and the lock segments. One instance per test
/// root; `Context` (with the three seam overrides) is the only VM-facing
/// surface (D-H2-1).
pub struct TestRtHost<'a> {
    chain: SimExec,
    services: Arc<dyn ExecutionServices>,
    vm: Option<Box<dyn Vm>>,
    env: Env,
    tx_stub: SandboxTx,
    exec_from: ExecFrom,
    layer: FaultLayer,
    tex: TexLedger,
    names: &'a Names,
    section: &'a PreparedSection,
    /// V11: **sole** deploy-address seed (BTP T3 / the one address law).
    /// Seeded from the prepared section's post-prelude counters for EVERY
    /// root (fork isolation); chain-side account nonces only sequence
    /// transactions — they never mint deploy addresses. Consumed in
    /// execution order so a root's `test.deploy` addresses are identical
    /// alone or in a full pass.
    deploy_nonces: DeployCounters,
    /// Contracts deployed at runtime earlier in this root (successful
    /// `test.deploy` or `.code` loads), name → address. Participates at rung 1
    /// ("this-run deploy") of the unified address-resolution chain so an
    /// in-root deploy beats CLI `--addr`, `state.json`, `[addr]`, and fresh
    /// counters in subsequent `test.deploy` / `test.update` backfills.
    runtime_deploys: BTreeMap<String, Address>,
    /// C9 wire-B (plan task 10): the recorded binding tables by contract
    /// name — seeded from the prepared section's deploys (the effective
    /// table each unit compiled with: folded chain + braces) and extended by
    /// runtime `test.deploy`s. A `test.update` of one name recompiles its
    /// source against THIS table ("the bindings recorded for contract-upgrade reuse") instead of the
    /// bare section chain.
    recorded_bindings: BTreeMap<String, Vec<(String, vm::fitshc::ConstOverride)>>,
    hooks: HookSigns,
    mods: Modifiers,
    default_by: String,
    fee: Amount,
    guards: GuardConfig,
    dispatch_count: u64,
    gas_left: i64,
    debug_mode: bool,
    verbose: bool,
    debug_logs: bool,
    /// BUILD-TEST-PLAN T1: `--json` mode — the live output surface (test.log,
    /// print, root logs, `[ext]`) writes to stderr so stdout carries only the
    /// report document. Default off (plain mode prints to stdout).
    json_out: bool,
    file: String,
    test_id: String,
    segments: Vec<LockEntry>,
    pending_settings: Vec<String>,
    pending_advance_changes: Vec<ChangeRecord>,
    height_base: u64,
    /// WP3 F3.6: failed-receipt notes buffered per root. A green run's
    /// negative tests intentionally fail receipts — their `[testrt] reverted:`
    /// lines stay silent there; the buffer flushes to stderr only when the
    /// root ultimately fails. Under `--verbose` the lines print live instead.
    reverted_notes: Vec<RevertedNote>,
    /// Source-file path compiled by a runtime `test.deploy` / `test.update` (used to build the sourcemap on failure).
    runtime_sources: Vec<PathBuf>,
    /// WP9b F9.2 (K14): every receipt log of this root so far, including the
    /// logs of FAILED transactions (SimChain captures `block_logs()` before
    /// discarding the child draft). `test.expect_log` asserts against this
    /// growing set; it never alters `test.log` or the lock rendering.
    seen_logs: Vec<LogRecord>,
    /// BTP T5: the root's receipt history — the submitted receipt VALUE (the
    /// six-tuple `(ok, error, require_code, gas_c, gas_r, gas_s)` exactly as
    /// `main.*()` / `test.update*()` return it) paired with that receipt's
    /// logs, oldest first. `test.expect_log` with a leading receipt argument
    /// looks the LAST equal value up here and matches only within those logs.
    receipt_history: Vec<ReceiptRecord>,
    /// BTP T4: the codes of the most recent submit_tx (main / envelope-only
    /// / update). Test-only observation point — the rewritten two-level
    /// materialization pins assert constant-argument and variable-argument
    /// calls submit byte-identical codes through the one path.
    last_submitted_codes: Vec<u8>,
}

impl<'a> TestRtHost<'a> {
    /// BTP T4: the codes of the most recent submit (empty until the first).
    pub fn last_submitted_codes(&self) -> &[u8] {
        &self.last_submitted_codes
    }
}
