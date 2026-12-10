//! Shared test-support harness for the testrt test suites — the dedupe of
//! the per-file copies (`characterization_exit_receipts`, `exit_obs_tests`,
//! `fn_trace_tests`, `fail_hooks`, `tests/backend_tests` carried byte-equal
//! bodies; the code itself used to note "same shape as tests.rs, copied").
//! Test-only (`#[cfg(test)]`); production code never links this module.
//!
//! What stays per-suite ON PURPOSE: `scratch_dir` (the temp-path prefix and
//! the clean-or-keep law are per-suite: the suites run in parallel and
//! `prepare_file` reads the entry back from disk) and `prepare_in` (each
//! suite writes its own fixture set).

use std::path::Path;

use vm::Value;

use crate::runner::{ExecChain, Receipt};
use crate::simexec::SimExec;
use crate::testrt_front;
use crate::txbuild;

use super::TestRtHost;
use super::backend::burn_prologue;
use super::fault::GuardConfig;

/// The driver's T2 height base (`run_test_file`, GP-B1 T2 k = deploy
/// count): the state.json world is written at `H.saturating_sub(k + 1)`
/// (H = state.json height, k = the deploy transactions the prelude
/// submits), so the caller's prelude activity lands at H−k..H−1 and the
/// per-root fork's first block is H.
pub(super) fn test_base_exec(
    state_height: u64,
    sec: &testrt_front::PreparedSection,
    state_text: &str,
) -> SimExec {
    let k = sec
        .prelude_steps
        .iter()
        .fold(0u64, |acc, d| acc + (d.code.is_none() as u64));
    SimExec::from_state_json_at(
        Some(state_text),
        &sec.state_names,
        state_height.saturating_sub(k + 1),
    )
    .expect("base chain")
}

/// The per-root [`TestRtHost`] on a fresh fork of `exec` — the standard
/// driver-less construction used by the receipt/exit-observation/fn-trace
/// suites (guards at defaults, plain mode, `sec::<root>` test id).
pub(super) fn new_host<'a>(
    entry: &'a Path,
    prepared: &'a testrt_front::PreparedFile,
    exec: SimExec,
    root: &str,
) -> TestRtHost<'a> {
    let sec = &prepared.sections[0];
    TestRtHost::new(
        exec.fork(),
        &sec.names,
        sec,
        sec.deploy_nonces.clone(),
        sec.default_by.clone(),
        prepared.fee.clone(),
        GuardConfig::default(),
        false,
        false,
        format!("sec::{root}"),
        entry.display().to_string(),
    )
    .expect("host")
}

/// Execute a maincall's codes directly through `SimExec::execute_tx` (the
/// `Receipt` struct face, including the `reverted` flag).
pub(super) fn direct_receipt(
    prepared: &testrt_front::PreparedFile,
    exec: &mut SimExec,
    ts: u64,
    name: &str,
    arg: u64,
) -> Receipt {
    let sec = &prepared.sections[0];
    let tmpl = &sec.maincalls[name];
    let alice = sec.names.addr_of("alice").expect("alice addr");
    let mut addrlist = vec![alice];
    for addr in &tmpl.contracts {
        if !addrlist.contains(addr) {
            addrlist.push(*addr);
        }
    }
    // Same materialization as submit_run_with: the argv burn rides IN FRONT
    // of the template body (burn_prologue emits only the prologue).
    let codes = if tmpl.params.is_empty() {
        tmpl.codes.clone()
    } else {
        let mut prologue = burn_prologue(&[Value::U64(arg)], &tmpl.params).expect("argv burn");
        prologue.extend_from_slice(&tmpl.codes);
        prologue
    };
    let tx = txbuild::build_call_tx(
        &sec.names,
        "alice",
        &[],
        17,
        &prepared.fee,
        &[],
        &[],
        &[],
        &[],
        &[],
        codes,
        addrlist,
        ts,
    )
    .expect("call tx builds");
    exec.execute_tx(tx)
}
