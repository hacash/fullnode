//! The run backend: `TestRtHost` construction and the run submitter (the
//! two-level materialization), `run_test_file` / `run_root`, the report and
//! option types, the selector parsing and the compile memoization.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use base::{Env, ExecFrom, TexLedger, VmDiagLevel};
use field::{Address, Amount, Decode};
use sys::{Ret, errf};
use vm::action::P2SHScriptProve;
use vm::ir as vir;
use vm::{Bytecode, IRNode, Value};

use crate::lockfile::{LockEntry, LockFile, LockHeader};
use crate::plan::{DEFAULT_BASE_TIMESTAMP, DEFAULT_GAS_MAX};
use crate::runner::{
    ChangeRecord, ExecChain, Receipt, TestOutcome, print_receipt_logs, render_receipt_error_obs,
};
use crate::simexec::SimExec;
use crate::testrt_front::{
    self, BackfillScope, DeployCounters, MAIN_LIB_SLOT, PreparedSection, PreparedStep,
    TEST_LIB_SLOT, compile_deploy_source, resolve_deploy_source, resolve_deploy_source_in,
};
use crate::txbuild::{self, Names};

use super::dispatch::{deploy_receipt_value, receipt_items, receipt_value};
use super::fault::{FaultLayer, GuardConfig, StubTx};
use super::hooks::HookSigns;
use super::{Modifiers, ReceiptRecord, RevertedNote, TestRtHost, UpdatePayload};

// ---------------------------------------------------------------------------
// WP-R4 lock rendering (REFACTOR-LIST §4.5 case B) — the new track's own
// lock-rendering path (the retired runner::record_change it once contrasted
// with was removed by FIX WP1; the same change-record line shapes live here):
// the rendered name of an address = the FIRST hit in merge order
// (`PreparedSection.render_names`: caller → world JSON order → declaration
// source order; same-address multi-name is legal). The frozen track's lock
// rendering keeps byte-identical behavior — old-track 34 runs are the gate.
// ---------------------------------------------------------------------------

pub fn name_or_addr_merged(addr: &Address, render_names: &[(String, Address)]) -> String {
    for (name, candidate) in render_names {
        if candidate == addr {
            return name.clone();
        }
    }
    addr.to_readable()
}

/// The retired step-DSL runner's change-record line shapes, kept byte-identical
/// here with lookup by merge order.
fn record_change_merged(
    change: &ChangeRecord,
    entry: &mut LockEntry,
    render_names: &[(String, Address)],
) {
    match change {
        ChangeRecord::Hac { who, from, to } => entry.change(
            "hac",
            &name_or_addr_merged(who, render_names),
            &crate::runner::render_amount(from),
            &crate::runner::render_amount(to),
        ),
        ChangeRecord::Sat { who, from, to } => entry.change(
            "sat",
            &name_or_addr_merged(who, render_names),
            &from.to_string(),
            &to.to_string(),
        ),
        ChangeRecord::Hacd { who, from, to } => entry.change(
            "hacd",
            &name_or_addr_merged(who, render_names),
            &format!("[{}]", from.join(", ")),
            &format!("[{}]", to.join(", ")),
        ),
        ChangeRecord::Asset {
            who,
            serial,
            from,
            to,
        } => entry.change_asset(
            &name_or_addr_merged(who, render_names),
            &serial.to_string(),
            &crate::runner::render_amount(from),
            &crate::runner::render_amount(to),
        ),
        ChangeRecord::Storage {
            contract,
            key,
            from,
            to,
        } => entry.change_storage(
            &name_or_addr_merged(contract, render_names),
            &crate::runner::render_key(key),
            &crate::runner::render_value(from),
            &crate::runner::render_value(to),
        ),
        ChangeRecord::Edition { contract, from, to } => entry.change(
            "edition",
            &name_or_addr_merged(contract, render_names),
            &from.to_string(),
            &to.to_string(),
        ),
    }
}

// ---------------------------------------------------------------------------
// Level-2 burn-in: runtime Value → bytecode prologue (the argv single value
// lands on the stack top; the template's param prelude consumes it)
// ---------------------------------------------------------------------------

pub(super) fn value_ir_nodes(v: &Value, out: &mut Vec<Box<dyn IRNode>>) -> Ret<()> {
    match v {
        Value::Nil => out.push(vir::push_nil()),
        Value::Bool(b) => out.push(vir::push_inst(if *b {
            Bytecode::PTRUE
        } else {
            Bytecode::PFALSE
        })),
        Value::U8(n) => out.push(vir::push_num(*n as u128)),
        Value::U16(n) => out.push(vir::push_num(*n as u128)),
        Value::U32(n) => out.push(vir::push_num(*n as u128)),
        Value::U64(n) => out.push(vir::push_num(*n as u128)),
        Value::U128(n) => out.push(vir::push_num(*n)),
        Value::Bytes(b) => out.push(vir::push_bytes(b)?),
        Value::Address(a) => out.push(vir::push_addr(*a)),
        Value::Tuple(t) => {
            for item in t.to_vec() {
                value_ir_nodes(&item, out)?;
            }
            out.push(vir::push_num(t.len() as u128));
            out.push(vir::push_inst(Bytecode::PACKTUPLE));
        }
        Value::Compo(c) if c.is_list() => {
            let list = c.list_ref()?;
            if list.is_empty() {
                // The frontend's `[]` law: NEWLIST (PACKLIST rejects count 0).
                out.push(vir::push_inst(Bytecode::NEWLIST));
            } else {
                for item in list.iter() {
                    value_ir_nodes(item, out)?;
                }
                out.push(vir::push_num(list.len() as u128));
                out.push(vir::push_inst(Bytecode::PACKLIST));
            }
        }
        Value::Compo(c) if c.is_map() => {
            let map = c.map_ref()?;
            for (k, val) in map.iter() {
                value_ir_nodes(&Value::Bytes(k.clone()), out)?;
                value_ir_nodes(val, out)?;
            }
            // PACKMAP's count is the total item count (k and v separately).
            out.push(vir::push_num((map.len() * 2) as u128));
            out.push(vir::push_inst(Bytecode::PACKMAP));
        }
        Value::Handle(..) => return errf!("cannot burn a handle value into a maincall payload"),
        Value::Compo(_) => return errf!("cannot burn a non-list compo value"),
    }
    Ok(())
}

pub(super) fn codegen_nodes(nodes: &[Box<dyn IRNode>]) -> Ret<Vec<u8>> {
    let mut buf = Vec::new();
    for n in nodes {
        n.codegen_into(&mut buf)?;
    }
    Ok(buf)
}

/// The submit-time burn-in prologue (§3.2.6): the packed argv (0 = Nil /
/// 1 = Raw / ≥2 = Tuple, the §3.3.1 ABI) as a bytecode prefix. The
/// template's param prelude consumes exactly this one stack value.
///
/// Each argument is cast to its declared parameter type (the old bodies'
/// `50 as u64` law — a literal's natural width must not leak into the
/// action encodings through an untyped burn).
pub(super) fn burn_prologue(args: &[Value], params: &[(String, vm::ValueTy)]) -> Ret<Vec<u8>> {
    let mut nodes: Vec<Box<dyn IRNode>> = Vec::new();
    match args.len() {
        0 => nodes.push(vir::push_nil()),
        1 => {
            value_ir_nodes(&args[0], &mut nodes)?;
            if let Some((_, ty)) = params.first() {
                emit_declared_cast(&mut nodes, *ty);
            }
        }
        n => {
            for (i, a) in args.iter().enumerate() {
                value_ir_nodes(a, &mut nodes)?;
                if let Some((_, ty)) = params.get(i) {
                    emit_declared_cast(&mut nodes, *ty);
                }
            }
            nodes.push(vir::push_num(n as u128));
            nodes.push(vir::push_inst(Bytecode::PACKTUPLE));
        }
    }
    codegen_nodes(&nodes)
}

/// Wrap the last emitted node in the cast to the declared parameter type
/// (scalars only; list/map/tuple/nil/bool declarations pass through).
fn emit_declared_cast(out: &mut Vec<Box<dyn IRNode>>, ty: vm::ValueTy) {
    use vm::ValueTy::*;
    let Some(last) = out.pop() else { return };
    let casted = match ty {
        U8 => vir::push_single(Bytecode::CU8, last),
        U16 => vir::push_single(Bytecode::CU16, last),
        U32 => vir::push_single(Bytecode::CU32, last),
        U64 => vir::push_single(Bytecode::CU64, last),
        U128 => vir::push_single(Bytecode::CU128, last),
        Bytes => vir::push_single(Bytecode::CBYTES, last),
        Address => vir::push_single_p1_hr(true, Bytecode::CTO, vm::ValueTy::Address as u8, last),
        _ => last,
    };
    out.push(casted);
}

impl<'a> TestRtHost<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain: SimExec,
        names: &'a Names,
        section: &'a PreparedSection,
        lib_table: Vec<Address>,
        deploy_nonces: DeployCounters,
        default_by: String,
        fee: Amount,
        timestamp: u64,
        guards: GuardConfig,
        debug_mode: bool,
        verbose: bool,
        test_id: String,
        file: String,
    ) -> Result<Self, String> {
        let services = chain.chain.services();
        let height = chain.height();
        let mut vm = chain
            .chain
            .assign_vm(height)
            .ok_or("assigning the orchestration VM failed")?;
        // O3 (plan §6 O3, spec B1): the orchestration VM rides `SimChain::
        // assign_vm` — the un-metered source registry, NOT the metered
        // assigner that sets the diag level — so its level must be set here,
        // after creation and before the first entry (plan §4.2). Full: the
        // root's failure report carries the call path (§4.4/§4.5).
        vm.set_diag_level(VmDiagLevel::Full);
        let mut env = Env::default();
        env.tx.ty = 3;
        env.tx.main = Address::default();
        env.tx.addrs = lib_table;
        env.block.height = height;
        let gas_left = guards.gas_budget;
        Ok(TestRtHost {
            chain,
            services,
            vm: Some(vm),
            env,
            tx_stub: StubTx(Address::default()),
            exec_from: ExecFrom::Top,
            layer: FaultLayer,
            tex: TexLedger::default(),
            names,
            section,
            deploy_nonces,
            runtime_deploys: std::collections::BTreeMap::new(),
            // C9 wire-B (task 10): the prepared deploys' effective binding
            // tables seed the reuse map (`test.update` reads it).
            recorded_bindings: section
                .deploy_steps()
                .map(|d| (d.name.clone(), d.bindings.clone()))
                .collect(),
            hooks: HookSigns::new(),
            mods: Modifiers::default(),
            default_by,
            fee,
            timestamp,
            guards,
            dispatch_count: 0,
            gas_left,
            debug_mode,
            verbose,
            debug_logs: debug_mode,
            json_out: false,
            file,
            test_id,
            segments: Vec::new(),
            pending_settings: Vec::new(),
            pending_advance_changes: Vec::new(),
            height_base: height,
            reverted_notes: Vec::new(),
            runtime_sources: Vec::new(),
            seen_logs: Vec::new(),
            receipt_history: Vec::new(),
            last_submitted_codes: Vec::new(),
        })
    }

    fn record_runtime_source(&mut self, path: PathBuf) {
        if !self.runtime_sources.contains(&path) {
            self.runtime_sources.push(path);
        }
    }

    pub fn height_base(&self) -> u64 {
        self.height_base
    }

    /// O3 (spec B6/§2.4): the orchestration VM's consuming read — the most
    /// recent failed outermost entry of the test ROOT itself (the root body
    /// runs on the host's own VM through `vm::main_call`, whose SandboxMain
    /// entry skips the zero-value check but still traps). Must be read after
    /// `run_root` returned and before the next outermost entry (plan §4.6);
    /// each root owns a fresh host + VM, so there is no cross-root race.
    /// `None` = the root never failed an entry, or the read already happened
    /// (consume-once). A downcast miss degrades to `None` (I8 — the frozen
    /// text paths never depend on the structure).
    pub(super) fn take_root_exit_obs(&mut self) -> Option<vm::diag::ExitObservation> {
        self.vm
            .as_mut()
            .and_then(|vm| vm.take_exit_observation())
            .and_then(|any| any.downcast::<vm::diag::ExitObservation>().ok().map(|b| *b))
    }

    /// BUILD-TEST-PLAN T1: route the live output surface to stderr
    /// (`--json`: stdout carries only the report document).
    pub fn set_json_out(&mut self, on: bool) {
        self.json_out = on;
    }

    /// The live output surface: stdout in plain mode, stderr under `--json`.
    pub(super) fn live_print(&self, line: &str) {
        if self.json_out {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    }

    /// Take the raw failed-receipt record from this root's buffer (so `run_test_file` reuses the same sourcemap rendering).
    fn drain_reverted_note_records(&mut self) -> Vec<RevertedNote> {
        std::mem::take(&mut self.reverted_notes)
    }

    /// WP3 F3.6: the root's buffered `[testrt] reverted:` notes (empty
    /// unless a receipt failed and the run is not in debug mode). When a
    /// receipt carries a structured exit observation, the rendered call path
    /// appends after the verbatim header line.
    pub fn drain_reverted_notes(&mut self) -> Vec<String> {
        let notes = self.drain_reverted_note_records();
        if notes.is_empty() {
            return Vec::new();
        }
        let obs_refs: Vec<&vm::diag::ExitObservation> =
            notes.iter().filter_map(|n| n.obs.as_ref()).collect();
        let fn_names = if obs_refs.is_empty() {
            FnNameIndex::default()
        } else {
            build_fn_name_index(
                self.section,
                &self.file,
                &self.runtime_sources,
                &obs_refs,
                &|addr| {
                    vm::ContractAddress::from_addr(*addr)
                        .ok()
                        .and_then(|c| self.chain.chain.contract_sto(&c).ok().flatten())
                },
            )
        };
        notes
            .iter()
            .map(|n| render_reverted_note(n, &self.section.render_names, &fn_names))
            .collect()
    }

    pub(super) fn fault(&self, msg: &str) -> sys::Error {
        sys::Error::fault(format!("{}: {msg}", self.test_id))
    }

    /// Address → account name (prelude accounts + caller only; WP-R4: plus
    /// world-layer passless anchors — the name resolves, the signing-time
    /// fault then fires at submission via `txbuild::Names::account`, decision 5).
    pub(super) fn account_name_of_addr(&self, addr: &Address) -> Result<String, String> {
        for (name, acc) in &self.names.accounts {
            if Address::from(*acc.address()) == *addr {
                return Ok(name.clone());
            }
        }
        for (name, a) in &self.names.passless {
            if a == addr {
                return Ok(name.clone());
            }
        }
        Err(format!(
            "address {} is not a declared account (test.by/signers take prelude \
             account addresses)",
            addr.to_readable()
        ))
    }

    /// Force-clear the draft (§3.4.5 / REFACTOR §1.B.6: every test starts
    /// from a blank draft — the host is per-test — and the test tail keeps
    /// the explicit clear; `test.new_tx()` is the in-test face of the same
    /// reset).
    pub fn clear_modifiers(&mut self) {
        self.mods = Modifiers::default();
    }

    // ---- segments & lock bookkeeping (§3.4.7) ----

    /// Append one segment entry; the FIRST segment absorbs the pending
    /// pre-segment settings and advance reward changes (old setup law).
    fn push_segment(&mut self) {
        let is_first = self.segments.is_empty();
        let mut fold_settings = Vec::new();
        let mut fold_changes = Vec::new();
        if is_first {
            fold_settings = std::mem::take(&mut self.pending_settings);
            fold_changes = std::mem::take(&mut self.pending_advance_changes);
        }
        self.segments.push(LockEntry::new(self.test_id.clone()));
        let render_names = &self.section.render_names;
        let entry = self.segments.last_mut().unwrap();
        for line in fold_settings {
            entry.push(line);
        }
        for change in &fold_changes {
            record_change_merged(change, entry, render_names);
        }
    }

    pub(super) fn push_setting_line(&mut self, line: String) {
        if let Some(entry) = self.segments.first_mut() {
            entry.push(line);
        } else {
            self.pending_settings.push(line);
        }
    }

    fn record_receipt(&mut self, receipt: &Receipt) {
        // WP4 / C-3: a failed submission's receipt text is locked too — it is
        // exactly what the test observes as `r[1]`. `None` on a passing
        // receipt, so positive segments never grow a `revert` line.
        let revert_text = if receipt.ok {
            None
        } else {
            Some(receipt.error.clone().unwrap_or_default())
        };
        if let Some(text) = &revert_text {
            // Failed submits are expected (negative tests assert r["ok"]); the
            // neutral error text is buffered per root (WP3 F3.6): a green
            // run's stderr stays clean, the buffer flushes only when the
            // root ultimately fails. `--verbose` prints live (observational
            // surface). Wording and print point shared by main submits and
            // test.deploy (REFACTOR §1 landing point 2).
            let note = RevertedNote {
                text: text.clone(),
                obs: receipt.exit_obs.clone(),
            };
            if self.verbose {
                let fn_names = match &note.obs {
                    Some(obs) => build_fn_name_index(
                        self.section,
                        &self.file,
                        &self.runtime_sources,
                        &[obs],
                        &|addr| {
                            vm::ContractAddress::from_addr(*addr)
                                .ok()
                                .and_then(|c| self.chain.chain.contract_sto(&c).ok().flatten())
                        },
                    ),
                    None => FnNameIndex::default(),
                };
                eprintln!(
                    "{}",
                    render_reverted_note(&note, &self.section.render_names, &fn_names)
                );
            } else {
                self.reverted_notes.push(note);
            }
        }
        if self.verbose {
            print_receipt_logs(receipt, self.names);
        }
        // F9.2: keep raw logs (failed-tx logs included) for expect_log.
        self.seen_logs.extend(receipt.logs.iter().cloned());
        // BTP T5: pair the receipt's RETURN VALUE (the status map the root
        // observed from `main.*()` / `test.update*()` — C7) with its logs.
        // Deploy receipts add the new address under the map's `address` key
        // (`pack_deploy_receipt`), so receipt-scoped `test.expect_log`
        // matches a deploy receipt by its six status items.
        let items = receipt_items(receipt);
        // O3 (B7): pair the items with the logs AND the structured exit
        // observation (failed txs of non-Off VMs only; `Receipt.exit_obs` is
        // already success-dropped by `convert_receipt`). Lock rendering above
        // is untouched — `exit_obs` has no path into `LockEntry::lines`.
        self.receipt_history.push(ReceiptRecord {
            items,
            logs: receipt.logs.clone(),
            error: revert_text.clone(),
            obs: receipt.exit_obs.clone(),
        });
        let log_lines: Vec<String> = receipt
            .logs
            .iter()
            .map(|log| {
                format!(
                    "log {} {}",
                    name_or_addr_merged(&log.emitter, &self.section.render_names),
                    log.parts.join(" ")
                )
            })
            .collect();
        self.push_segment();
        let render_names = &self.section.render_names;
        let entry = self.segments.last_mut().unwrap();
        entry.gas(
            receipt.gas_compute,
            receipt.gas_resource,
            receipt.gas_storage,
        );
        // WP4 / C-3 (lock v2): `revert = <receipt error text>` right after the
        // gas line, failed submissions only. `result = ok` on the entry still
        // means "the root's assertions passed" — the negative test expected
        // the failure.
        if let Some(text) = &revert_text {
            entry.revert(text);
        }
        for line in &log_lines {
            entry.push(line.clone());
        }
        for change in &receipt.changes {
            record_change_merged(change, entry, render_names);
        }
    }

    /// Record one deploy segment: the receipt lines plus the execution
    /// height — the frozen track's deploy-step law (DEF-TESTRT-2,
    /// `execute_deploy_step`: `entry.height(chain.height())` last, revert
    /// failures included). Call/run segments carry no height line; advance
    /// records its own.
    fn record_deploy_receipt(&mut self, receipt: &Receipt) {
        self.record_receipt(receipt);
        let h = self.chain.height();
        if let Some(entry) = self.segments.last_mut() {
            entry.push(format!("height {h}"));
        }
    }

    // ---- the run submitter (§3.4.4, two-level materialization) ----

    /// Submit one maincall transaction through the `main` slot (REFACTOR
    /// §1.A.4): the dispatch reverse-looks the selector up in the section's
    /// maincall set and lands here. The envelope is a PURE READ of the
    /// draft (§1.B): by = draft `by` or the default-by table, gas = draft
    /// gas or 17, signers/message/blob as accumulated.
    pub(super) fn submit_run(&mut self, name: &str, args: Vec<Value>) -> Result<Value, sys::Error> {
        // The draft form's law: a pure READ of the envelope draft (§1.B).
        let mods = self.mods.clone();
        self.submit_run_with(name, args, &mods)
    }

    /// [`Self::submit_run`] with an explicit envelope — the F8.10 inline
    /// `test.submit` primitive passes its own (draft-fallback) envelope here,
    /// the draft form passes the live draft. Behavior is shared: the draft
    /// form is exactly this function with `mods = &self.mods.clone()`.
    pub(super) fn submit_run_with(
        &mut self,
        name: &str,
        args: Vec<Value>,
        mods: &Modifiers,
    ) -> Result<Value, sys::Error> {
        let template = match self.section.maincalls.get(name) {
            Some(t) => t,
            None => return Err(self.fault(&format!("main.{name}: not a maincall of this section"))),
        };
        if args.len() != template.params.len() {
            return Err(self.fault(&format!(
                "main.{name}(..): {} arguments but the maincall declares {}",
                args.len(),
                template.params.len()
            )));
        }
        // BTP T4 (one materialization path): a parameterized template always
        // burns the argv in front of its param prelude — constant and
        // variable arguments take the SAME path and submit the SAME bytes.
        // Zero-parameter templates carry no prelude — their codes submit
        // as-is.
        let codes = if template.params.is_empty() {
            template.codes.clone()
        } else {
            match burn_prologue(&args, &template.params) {
                Ok(mut prologue) => {
                    prologue.extend_from_slice(&template.codes);
                    prologue
                }
                Err(e) => return Err(self.fault(&format!("main.{name}: {e}"))),
            }
        };
        self.submit_tx(&format!("main.{name}"), codes, &template.contracts, mods)
    }

    /// Envelope-only submit: prove + transfers, no user-written maincall.
    /// The builder still needs a maincall slot, so an empty `END` is inserted.
    pub(super) fn submit_envelope_only(&mut self) -> Result<Value, sys::Error> {
        let mods = self.mods.clone();
        self.submit_tx("submit()", vec![Bytecode::END as u8], &[], &mods)
    }

    fn submit_tx(
        &mut self,
        label: &str,
        codes: Vec<u8>,
        contracts: &[Address],
        mods: &Modifiers,
    ) -> Result<Value, sys::Error> {
        self.last_submitted_codes = codes.clone();
        let by = mods.by.clone().unwrap_or_else(|| self.default_by.clone());
        // addrlist law: [by, contracts..., signers..., scriptmh, from/to]
        // — plan §domain-table: the template's resolved `contracts` vec is EXACTLY
        // the referenced callable contracts (slot 0 = the signer, slots
        // 1.. = first-use order, dedup by address), so the compile-time
        // CALLEXT slots align with this list exactly (no injected slot
        // entry ever rides in front).
        let mut addrs = vec![match self.names.addr_of(&by) {
            Some(a) => a,
            None => return Err(self.fault(&format!("{label}: unknown account '{by}'"))),
        }];
        for addr in contracts {
            if !addrs.contains(addr) {
                addrs.push(*addr);
            }
        }
        for s in &mods.signers {
            let Some(addr) = self.names.addr_of(s) else {
                return Err(self.fault(&format!("{label}: unknown signer '{s}'")));
            };
            if !addrs.contains(&addr) {
                addrs.push(addr);
            }
        }
        for (scriptmh, _) in &mods.p2sh_proves {
            if !addrs.contains(scriptmh) {
                addrs.push(*scriptmh);
            }
        }
        for spec in mods
            .transfers_before
            .iter()
            .chain(mods.transfers_after.iter())
        {
            if let Some(from) = spec.from_addr()
                && !addrs.contains(from)
            {
                addrs.push(*from);
            }
            let to = spec.to();
            if !addrs.contains(to) {
                addrs.push(*to);
            }
        }
        let t = self.timestamp;
        self.timestamp += 1;
        let fee = mods.fee.clone().unwrap_or_else(|| self.fee.clone());
        let proves: Vec<P2SHScriptProve> =
            mods.p2sh_proves.iter().map(|(_, p)| p.clone()).collect();
        let tx = match txbuild::build_call_tx(
            self.names,
            &by,
            &mods.signers,
            mods.gas.unwrap_or(DEFAULT_GAS_MAX),
            &fee,
            &mods.messages,
            &mods.blobs,
            &proves,
            &mods.transfers_before,
            &mods.transfers_after,
            codes,
            addrs,
            t,
        ) {
            Ok(tx) => tx,
            Err(e) => return Err(self.fault(&format!("{label}: {e}"))),
        };
        let receipt = self.chain.execute_tx(tx);
        self.record_receipt(&receipt);
        Ok(receipt_value(&receipt))
    }
}

impl<'a> TestRtHost<'a> {
    /// `test.deploy`: submit one contract deploy (the behavior-side sibling
    /// of the prelude production; by-name source resolution). REFACTOR
    /// §1.B.7: a PURE READ of the envelope draft — same standing as a main
    /// submit, nothing consumed.
    ///
    /// BTP T3 (the one address law): the nonce/address is drawn from this
    /// root's counter stream AT SUBMIT TIME, in execution order — the
    /// stream seeds from the section's post-prelude counters, so in-test
    /// deploys continue the prelude sequence deterministically and every
    /// root starts from the same seed (fork isolation). Receipt = the
    /// status map + the new address under `address` (C7).
    pub(super) fn submit_deploy(
        &mut self,
        name: &str,
        construct: &[u8],
    ) -> Result<Value, sys::Error> {
        let by = self
            .mods
            .by
            .clone()
            .unwrap_or_else(|| self.default_by.clone());
        let by_addr = match self.names.addr_of(&by) {
            Some(a) => a,
            None => return Err(self.fault(&format!("test.deploy: unknown account '{by}'"))),
        };
        let dir = Path::new(&self.file)
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        // F8.11: same-file deploy — the entry file's own contract blocks
        // resolve to the entry file (before the sibling by-name fallback).
        let entry = Path::new(&self.file);
        let path = match resolve_deploy_source_in(name, &dir, entry, &self.section.entry_contracts)
        {
            Ok(p) => p,
            Err(e) => return Err(self.fault(&format!("test.deploy: {e}"))),
        };
        let same_file = path == entry;
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_string())
            .unwrap_or_default();
        // `.code` source: a silent load (no transaction, no Construct — the
        // frozen track's `DeployTarget::Code` law), synthetic empty receipt.
        if ext == "code" {
            let bytes = match std::fs::read(&path) {
                Ok(b) => b,
                Err(e) => {
                    return Err(
                        self.fault(&format!("test.deploy: reading {}: {e}", path.display()))
                    );
                }
            };
            let addr = self.deploy_nonces.next_deploy_addr(&by_addr);
            if let Err(e) = self.chain.load_code(&addr, &bytes) {
                return Err(self.fault(&format!("test.deploy '{name}': {e}")));
            }
            self.runtime_deploys.insert(name.to_string(), addr);
            let receipt = Receipt {
                tx_hash: Default::default(),
                ok: true,
                error: None,
                reverted: false,
                gas_compute: 0,
                gas_resource: 0,
                gas_storage: 0,
                logs: vec![],
                changes: vec![],
                exit_obs: None,
            };
            return Ok(self.pack_deploy_receipt(&receipt, addr));
        }
        self.record_runtime_source(path.clone());
        // C9 wire-B (task 10): a runtime deploy carries no brace layer — it
        // reuses any earlier recorded table for the name and records its own
        // effective table for a later `test.update` reuse.
        let recorded = self
            .recorded_bindings
            .get(name)
            .cloned()
            .unwrap_or_default();
        let sto = {
            let scope = BackfillScope {
                prelude_bound: &self.section.runtime_bound,
                names: self.names,
                runtime_deploys: &self.runtime_deploys,
                addr_cli: &self.section.addr_cli,
                world_forms: &self.section.world_forms,
            };
            let counters = &mut self.deploy_nonces;
            match compile_deploy_source(
                &path,
                &by_addr,
                counters,
                &scope,
                self.debug_mode,
                same_file.then_some(name),
                self.section.assert_lines,
                self.section.require_as_assert,
                self.section.guard_level,
                self.section.const_overrides.clone(),
                recorded.clone(),
            ) {
                Ok(s) => s,
                Err(e) => return Err(self.fault(&format!("test.deploy: {e}"))),
            }
        };
        let addr = self.deploy_nonces.next_deploy_addr(&by_addr);
        let nonce_val = self.deploy_nonces.nonce_value(&by_addr);
        // F9.1: the draft `fee` applies to test.deploy as well (one draft
        // law for every submit); unset falls back to the file default.
        let fee = self.mods.fee.clone().unwrap_or_else(|| self.fee.clone());
        let protocol_cost = crate::plan::estimate_deploy_cost(&sto, &fee, nonce_val, construct);
        let t = self.timestamp;
        self.timestamp += 1;
        let tx = match txbuild::build_deploy_tx(
            self.names,
            &by,
            self.mods
                .gas
                .map(u64::from)
                .unwrap_or(u64::from(DEFAULT_GAS_MAX)),
            &fee,
            protocol_cost,
            nonce_val as u32,
            construct.to_vec(),
            sto,
            t,
        ) {
            Ok(tx) => tx,
            Err(e) => return Err(self.fault(&format!("test.deploy '{name}': {e}"))),
        };
        let receipt = self.chain.execute_tx(tx);
        if receipt.ok {
            self.runtime_deploys.insert(name.to_string(), addr);
            // C9 wire-B (task 10): the deployed name's effective binding
            // table rides the reuse map (merge_bindings lives in the front).
            self.recorded_bindings.insert(
                name.to_string(),
                testrt_front::merge_bindings(&self.section.const_overrides, &recorded),
            );
        }
        self.record_deploy_receipt(&receipt);
        Ok(self.pack_deploy_receipt(&receipt, addr))
    }

    /// FIX WP10 F10.1 (N1): submit one `ContractUpdate` (kind 41).
    ///
    /// The target must be a live contract on this root's fork — its stored
    /// `ContractSto` is the diff base (and the revision source). The payload
    /// source compiles the sibling `<stem>.fitsh` / loads `<stem>.code`
    /// exactly like `test.deploy`, then derives the wire delta against the
    /// stored contract ([`txbuild::build_update_payload`]). The build product
    /// is the **full new contract object**; the payload on the wire is the
    /// diff, which is what makes Change-vs-Append classification observable.
    ///
    /// The transaction carries exactly one top action: update scope is
    /// `TOP_ONLY_CAN_WITH_GUARD`, so no transfer or second top action may
    /// ride along. The receipt is the standard status map; the edition change
    /// lands in the lock segment as `edition <name> <old> -> <new>`.
    pub(super) fn submit_update(
        &mut self,
        name: &str,
        target: Address,
        payload: UpdatePayload,
    ) -> Result<Value, sys::Error> {
        let caddr = vm::ContractAddress::from_addr(target)
            .map_err(|e| self.fault(&format!("test.update '{name}': {e}")))?;
        let by = self
            .mods
            .by
            .clone()
            .unwrap_or_else(|| self.default_by.clone());
        let by_addr = match self.names.addr_of(&by) {
            Some(a) => a,
            None => return Err(self.fault(&format!("test.update: unknown account '{by}'"))),
        };
        let old_sto = match self.chain.chain.contract_sto(&caddr) {
            Ok(Some(sto)) => sto,
            Ok(None) => {
                return Err(self.fault(&format!(
                    "test.update '{name}': no contract at {}",
                    target.to_readable()
                )));
            }
            Err(e) => {
                return Err(self.fault(&format!(
                    "test.update '{name}': reading the stored contract: {e}"
                )));
            }
        };
        let next_rev = match old_sto.metas.revision.uint().checked_add(1) {
            Some(r) => r,
            None => {
                return Err(
                    self.fault(&format!("test.update '{name}': contract revision overflow"))
                );
            }
        };
        let edit = match payload {
            UpdatePayload::Source(stem) => {
                let new_sto = self.compile_update_source(name, &stem, &by_addr)?;
                match txbuild::build_update_payload(&old_sto, &new_sto, next_rev) {
                    Ok(edit) => edit,
                    Err(e) => {
                        return Err(self.fault(&format!("test.update '{name}' from '{stem}': {e}")));
                    }
                }
            }
        };
        let protocol_cost = crate::plan::estimate_update_cost(&edit, target, &self.fee);
        let t = self.timestamp;
        self.timestamp += 1;
        let tx = match txbuild::build_update_tx(
            self.names,
            &by,
            self.mods.gas.unwrap_or(DEFAULT_GAS_MAX),
            &self.fee,
            protocol_cost,
            target,
            edit,
            t,
        ) {
            Ok(tx) => tx,
            Err(e) => return Err(self.fault(&format!("test.update '{name}': {e}"))),
        };
        let receipt = self.chain.execute_tx(tx);
        self.record_receipt(&receipt);
        Ok(receipt_value(&receipt))
    }

    /// The new contract object behind a `test.update` source stem — exactly
    /// the `test.deploy` source law (`.fitsh` compile through the pass-2
    /// backfill, `.code` decode), so the delta base and the new object are
    /// both real wire objects.
    fn compile_update_source(
        &mut self,
        // C9 wire-B (task 10): the contract NAME the update targets — the
        // recorded-binding reuse key.
        name: &str,
        stem: &str,
        by_addr: &Address,
    ) -> Result<vm::contract::ContractSto, sys::Error> {
        let dir = Path::new(&self.file)
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let path = match resolve_deploy_source(stem, &dir) {
            Ok(p) => p,
            Err(e) => return Err(self.fault(&format!("test.update: {e}"))),
        };
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_string())
            .unwrap_or_default();
        if ext == "code" {
            let bytes = match std::fs::read(&path) {
                Ok(b) => b,
                Err(e) => {
                    return Err(
                        self.fault(&format!("test.update: reading {}: {e}", path.display()))
                    );
                }
            };
            return match vm::contract::ContractSto::decode(&bytes) {
                Ok((sto, used)) if used == bytes.len() => Ok(sto),
                Ok(_) => Err(self.fault(&format!(
                    "test.update: {} has trailing bytes",
                    path.display()
                ))),
                Err(e) => Err(self.fault(&format!(
                    "test.update: {} is not a ContractSto: {e}",
                    path.display()
                ))),
            };
        }
        self.record_runtime_source(path.clone());
        let scope = BackfillScope {
            prelude_bound: &self.section.runtime_bound,
            names: self.names,
            runtime_deploys: &self.runtime_deploys,
            addr_cli: &self.section.addr_cli,
            world_forms: &self.section.world_forms,
        };
        let debug_mode = self.debug_mode;
        let assert_lines = self.section.assert_lines;
        let counters = &mut self.deploy_nonces;
        // F8.11 × WP10 merge: the update source is never the entry file's
        // named contract block — `None` keeps the legacy single-contract
        // output. `assert_lines` follows the section (WP5 C-2).
        // C9 wire-B (task 10): the update reuses the target name's recorded
        // binding table (prepare braces or an earlier runtime deploy) on top
        // of the section chain — a recorded binding survives the revision.
        let recorded = self
            .recorded_bindings
            .get(name)
            .cloned()
            .unwrap_or_default();
        match compile_deploy_source(
            &path,
            by_addr,
            counters,
            &scope,
            debug_mode,
            None,
            assert_lines,
            self.section.require_as_assert,
            self.section.guard_level,
            self.section.const_overrides.clone(),
            recorded,
        ) {
            Ok(sto) => Ok(sto),
            Err(e) => Err(self.fault(&format!("test.update: {e}"))),
        }
    }

    /// The deploy receipt shape (C7): the status map plus the new address
    /// under the `address` key (the retired positional seventh item, `r[6]`).
    fn pack_deploy_receipt(&self, receipt: &Receipt, addr: Address) -> Value {
        deploy_receipt_value(receipt, addr)
    }

    /// `test.advance` (§3.4.6 as revised by REFACTOR §1.B.5): push n empty
    /// blocks. The block author is the draft `by` only when explicitly set;
    /// otherwise the sim's fixed author (`by.unwrap_or(self.author)` — NOT
    /// the default-by table). The draft is PURELY READ — `by` survives the
    /// advance and every other field stays untouched (the old consume-`by`
    /// behavior is retired). Occupies a lock segment (height + coinbase
    /// rewards), unless no segment exists yet (pre-first-segment advances
    /// fold their reward changes into the first segment, the old setup law).
    pub(super) fn submit_advance(&mut self, blocks: u64, what: &str) -> Result<(), sys::Error> {
        // IA-TESTRT-02: the same block-count cap as the prelude advance
        // parse (guard-not-truncation, §3.4.8). The hook surface used to
        // take any n > 0 up to u64::MAX — a gigantic empty-block loop with
        // no backstop (huge `with_capacity` / hours of coinbase blocks).
        // Covers `test.advance` and the `test.advance_to` delta alike.
        if blocks > testrt_front::ADVANCE_BLOCKS_MAX {
            return Err(self.fault(&format!(
                "{what}: {blocks} blocks exceeds the advance cap \
                 {} (guard, not truncation)",
                testrt_front::ADVANCE_BLOCKS_MAX
            )));
        }
        let by_addr = self.mods.by.as_ref().and_then(|n| self.names.addr_of(n));
        match self.chain.advance(by_addr, blocks) {
            Ok((new_height, changes)) => {
                if self.segments.is_empty() {
                    self.pending_advance_changes.extend(changes);
                } else {
                    self.push_segment();
                    let render_names = &self.section.render_names;
                    let entry = self.segments.last_mut().unwrap();
                    entry.height(new_height);
                    for change in &changes {
                        record_change_merged(change, entry, render_names);
                    }
                }
                self.env.block.height = self.chain.height();
                Ok(())
            }
            Err(e) => Err(self.fault(&format!("{what}: {e}"))),
        }
    }
}

// ---------------------------------------------------------------------------
// Deploy-source helpers: resolution/compile live in testrt_front (the
// prelude planner and the runtime hook share one law); the hook imports
// them from there.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Run driver
// ---------------------------------------------------------------------------

pub struct TestRtOptions {
    pub state: Option<PathBuf>,
    pub bless: bool,
    pub locked: bool,
    pub debug_mode: bool,
    pub guards: GuardConfig,
    /// WP3 F3.1: root selectors — `section::root` items and `[a::b, c::d]`
    /// lists (positional arguments / list payloads, parsed by
    /// [`parse_selectors`]). Empty = run every root. The new-track law: each
    /// selected root runs on its own world fork (the retired list mode's
    /// shared-fork semantics is NOT resurrected).
    pub selectors: Vec<String>,
    /// BUILD-TEST-PLAN T1: `--json` routes the run's live output (test.log,
    /// print, root logs, `[ext]`) to stderr — stdout carries only the report
    /// document, which `cmd_test` renders once for the whole run.
    pub json: bool,
    /// WP3 F3.3: `--bless --prune` — the old whole-write law (the lock holds
    /// exactly this run's output). Without `--prune`, a selector-scoped
    /// bless merges: the previous lock's unselected entries survive byte for
    /// byte.
    pub prune: bool,
    /// WP5 (C-2): compile deployed contracts with `--assert-lines` — their
    /// `assert`/`abort` failures then report `require failed: <source line>`.
    /// Default off (contract artifacts byte-identical); the CLI resolves it
    /// from `--assert-lines` and fitsh.toml `[test] assert_lines`.
    pub assert_lines: bool,
    /// CHANGES C4 (ruling IV-3): the guard level the deployed artifacts are
    /// compiled at AND the lock header pins. C7 wired the flag: `fitshc
    /// test --guard-level` (CLI) > fitsh.toml `[test] guard_level` >
    /// compiler default L2. Levels are policy — the same source at
    /// different levels compiles to different artifacts (the corpus-level
    /// L0–L3 matrix pack lives on that law).
    pub guard_level: vm::lang::syntax::GuardLevel,
    /// CLI `--require-as-assert` > fitsh.toml `[build] require_as_assert` > false.
    pub require_as_assert: bool,
    /// Live print of log()/reverted receipts (`--verbose`).
    pub verbose: bool,
    /// PLAN §value level 4: CLI `--addr` / `--const` (the highest override
    /// layer; state.json is level 3, the layered fitsh.toml level 2).
    pub cli: crate::testrt_front::RunOverrides,
}

/// BUILD-TEST-PLAN T1 (§10.3): one test root as it appears in a
/// [`FileReport`].
#[derive(Debug)]
pub struct RootReport {
    /// `section::root` (the lock id's base form).
    pub id: String,
    pub ok: bool,
    /// Failure text; `None` = passed.
    pub failure: Option<String>,
    /// Wall-clock duration in milliseconds.
    pub time_ms: u128,
}

/// BUILD-TEST-PLAN T1 (§10.3): one file's run report — the unit `cmd_test`
/// renders (plain text / JSON / JUnit) and derives the exit code from.
/// `run_test_file` returns this instead of a `Result` and prints no summary:
/// the whole run's output is rendered once, in one place.
#[derive(Debug)]
pub struct FileReport {
    /// The entry file as given.
    pub file: String,
    /// Per-root outcomes in execution order.
    pub roots: Vec<RootReport>,
    pub passed: usize,
    pub failed: usize,
    /// Lock mismatch detail lines (one string per `lockfile::compare`
    /// problem).
    pub lock_mismatches: Vec<String>,
    /// File-level error: the run never produced comparable results (state
    /// read, prepare, selector, prelude deploy, lock IO). `Some` = the file
    /// failed as a whole — a report-level `<error>` case, never a silent
    /// skip.
    pub error: Option<String>,
    /// The flavor-scoped lock file this run compares against (or wrote).
    pub lock_path: PathBuf,
    /// `--bless` wrote the lock file.
    pub lock_written: bool,
    /// BUILD-TEST-PLAN T7 (§10.9): on a bless, the number of FAILED roots
    /// whose entries were withheld (a failed root never blesses; the old
    /// lock's entries for those bases survive unless `--prune`). The plain
    /// summary notes the count; the exit code stays non-zero via the root
    /// failures themselves. Zero on every non-bless run.
    pub not_blessed: usize,
    /// Whole-file wall clock in milliseconds (plain `finished in` line,
    /// JUnit suite time).
    pub elapsed_ms: u128,
}

impl FileReport {
    /// T1 exit-code rule: any root failure, lock mismatch or file-level
    /// error fails the file.
    pub fn ok(&self) -> bool {
        self.error.is_none() && self.failed == 0 && self.lock_mismatches.is_empty()
    }
}

/// One parsed selector: `(section, root)`.
type Selector = (String, String);

/// WP3 F3.1 — parse the positional selector arguments. Supported forms:
/// `section::root` and `[a::b, c::d]` (whitespace-tolerant, brackets strip
/// the whole item). Anything else is an explicit error — an unrecognized
/// selector never silently degrades to a full run.
pub(super) fn parse_selectors(raw: &[String]) -> Result<Vec<Selector>, String> {
    let mut out: Vec<Selector> = Vec::new();
    for r in raw {
        let spec = r.trim();
        let items: Vec<&str> = match (spec.starts_with('['), spec.ends_with(']')) {
            (true, true) => spec[1..spec.len() - 1].split(',').collect(),
            // Bracket imbalance is an explicit error, never a literal name.
            (true, false) | (false, true) => {
                return Err(format!(
                    "selector '{spec}' is not supported — write `section::root` or a \
                     `[a::b, c::d]` list (a selector never silently runs everything)"
                ));
            }
            (false, false) => vec![spec],
        };
        for item in items {
            let one = item.trim();
            let (sec, root) = one.split_once("::").ok_or_else(|| {
                format!(
                    "selector '{one}' is not supported — write `section::root` or a \
                     `[a::b, c::d]` list (a selector never silently runs everything)"
                )
            })?;
            if sec.is_empty() || root.is_empty() || root.contains("::") {
                return Err(format!(
                    "selector '{one}' is not supported — write `section::root`"
                ));
            }
            if !out.iter().any(|(s, n)| s == sec && n == root) {
                out.push((sec.to_string(), root.to_string()));
            }
        }
    }
    Ok(out)
}

/// The base id of a lock entry: `section::root` from `section::root#3`.
pub(super) fn entry_base_id(id: &str) -> &str {
    id.rsplit_once('#').map(|(b, _)| b).unwrap_or(id)
}

// ---------------------------------------------------------------------------
// BUILD-TEST-PLAN T7 (§10.9): compile memoization — a bypass cache over
// `compile_fitsh_tests_with_calcs` for the test runtime's compile points
// (`prepare_file_in_flavor`, `collect_sections`, the deploy planners and
// the runtime deploy hook). Independent wrapper layer: callers swap the
// callee, signatures stay stable.
// ---------------------------------------------------------------------------

/// Cache key: (path, source hash, `assert_lines`, `require_as_assert`,
/// address overrides, `const_overrides`, `addr_overrides` of the config) —
/// the plan's (path, debug_mode, assert_lines, require_as_assert, address
/// overrides) with proven-adjusted details:
///
/// - `debug_flavor` is deliberately absent. Every call site compiles in
///   TESTS mode (`addr_overrides = Some`), and there the compiler runs BOTH
///   flavors regardless of the flag (`compile_fitsh_calcs_inner` picks
///   `flavor = None` when overrides are present, fitshc/src/lib.rs) — the
///   flag cannot change the result.
/// - The source hash rides along as a correctness guard: a test that
///   rewrites the same scratch path with different content must not be
///   served a stale compile.
/// - PLAN §value (B2): the EFFECTIVE `const_overrides` and the config's
///   `addr_overrides` are part of the key. Before the CLI/state override
///   layers these were pure functions of the file's directory (covered by
///   the path component); with `--const` / `--addr` / state.json entries
///   they vary per RUN, so two `--state` (or flag) variants of one source
///   must not share a cache entry.
///
/// - C9 wire-B (plan task 8): the key SPLITS into the template face and the
///   instance face. A TEMPLATE key carries `const_overrides == []` and
///   `placeholder_missing_consts == true` — every binding set of one source
///   shares that one cached template compile, and the burn wiring applies
///   each binding set to it (the instance never enters this cache: burning
///   is a pure byte patch over the template). An INSTANCE face (the
///   recompile fallback) carries the real `const_overrides` with the flag
///   off — exactly the pre-split key shape. The flag is what keeps the two
///   faces from ever crossing: a template compile bakes placeholder consts,
///   an instance compile bakes real values, and the bytes differ.
#[derive(PartialEq, Eq, Hash)]
struct CompileKey {
    path: PathBuf,
    source: u64,
    assert_lines: bool,
    require_as_assert: bool,
    /// CHANGES C4 / C7: levels are policy — the same source at different
    /// levels compiles to different artifacts, so two runs on one thread
    /// (`--guard-level` variants) must never share a cache entry.
    guard_level: vm::lang::syntax::GuardLevel,
    overrides: Vec<(String, Vec<u8>)>,
    const_overrides: Vec<(String, Vec<u8>)>,
    addr_overrides: Vec<(String, Vec<u8>)>,
    /// C9 wire-B (plan task 8): the template-compile switch — see the split
    /// doc above.
    placeholder_missing_consts: bool,
    /// fsr/c9d review D3: the placeholder-address face — a sim (template)
    /// compile bakes placeholder library addresses, a non-sim compile
    /// resolves them; the bytes differ, so the faces must not share a key.
    sim_addrlist: bool,
}

thread_local! {
    /// Compiles finished in this thread. `cmd_test` runs files serially;
    /// parallel test binaries each have their own thread — the compile is
    /// pure, so a per-thread cache is correctness-neutral, only sharing.
    static COMPILE_CACHE: std::cell::RefCell<
        std::collections::HashMap<CompileKey, Arc<crate::TestsCompile>>,
    > = std::cell::RefCell::new(std::collections::HashMap::new());
}

/// Memoized `crate::compile_fitsh_tests_with_calcs`: the same (path, source,
/// flags, overrides) compiles once per thread. The compile is pure
/// (`emit_artifacts = false`, warnings ride the result, nothing is printed),
/// so serving a cached result changes no output byte. Errors are not cached
/// — a failing compile retries and reports identically.
pub(crate) fn compile_fitsh_tests_cached(
    source: &str,
    fitsh_path: &Path,
    cfg: &crate::BuildConfig,
    addr_overrides: &[(String, Address)],
) -> Result<Arc<crate::TestsCompile>, String> {
    use std::hash::Hasher;
    let key = CompileKey {
        path: fitsh_path.to_path_buf(),
        source: {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            h.write(source.as_bytes());
            h.finish()
        },
        assert_lines: cfg.assert_lines,
        require_as_assert: cfg.require_as_assert,
        guard_level: cfg.guard_level,
        overrides: addr_overrides
            .iter()
            .map(|(n, a)| (n.clone(), a.as_bytes().to_vec()))
            .collect(),
        const_overrides: cfg
            .const_overrides
            .iter()
            .map(|(n, o)| (n.clone(), o.key_bytes()))
            .collect(),
        addr_overrides: cfg
            .addr_overrides
            .iter()
            .map(|(n, a)| (n.clone(), a.as_bytes().to_vec()))
            .collect(),
        placeholder_missing_consts: cfg.placeholder_missing_consts,
        sim_addrlist: cfg.sim_addrlist,
    };
    if let Some(hit) = COMPILE_CACHE.with(|c| c.borrow_mut().get(&key).cloned()) {
        return Ok(hit);
    }
    // P1 exception: the value never crosses threads (thread_local cache,
    // single-threaded test runner); Arc is used only for its cheap clone
    // semantics — switching to Rc would change the return type and ripple
    // through callers.
    #[allow(clippy::arc_with_non_send_sync)]
    let compiled = Arc::new(crate::compile_fitsh_tests_with_calcs(
        source,
        fitsh_path,
        cfg,
        addr_overrides,
    )?);
    COMPILE_CACHE.with(|c| {
        c.borrow_mut().insert(key, compiled.clone());
    });
    Ok(compiled)
}

/// One file-run's preparation phase: the state.json read, the flavor-scoped
/// file prepare, the selector resolution and the lint surface. `Err` = the
/// file-level error text for the report.
struct PreparedRun {
    /// The entry file as given (the report's `file` field).
    file: String,
    prepared: testrt_front::PreparedFile,
    /// `Some(bases)` = selector-scoped run (the `section::root` ids).
    selected_bases: Option<std::collections::BTreeSet<String>>,
}

fn prepare_run(entry: &Path, opts: &TestRtOptions) -> Result<PreparedRun, String> {
    let file = entry.display().to_string();
    let state_text = match &opts.state {
        Some(p) => match std::fs::read_to_string(p) {
            Ok(text) => text,
            Err(e) => return Err(format!("reading {}: {e}", p.display())),
        },
        None => "{}".to_string(),
    };
    // C9 wire-B (plan task 9): the unmatched-binding sweep brackets the file
    // (begin clears; report runs after the roots, in `run_test_file`).
    testrt_front::binding_sweep_begin();
    // WP3 F3.5 (C-12): the run's flavor follows --debug — deployed contracts
    // carry the debug artifact (debug function halves) there.
    let prepared = match testrt_front::prepare_file_in_flavor(
        entry,
        &state_text,
        opts.debug_mode,
        opts.assert_lines,
        opts.require_as_assert,
        // CHANGES C4 / C7: the run's guard level — the entry file, every
        // deployed source and the runtime deploys compile at it; the lock
        // header pins the same value.
        opts.guard_level,
        &opts.cli,
    ) {
        Ok(p) => p,
        Err(e) => return Err(e),
    };

    // WP3 F3.1: selectors name `section::root` pairs. Unknown roots are an
    // explicit error; a non-empty selection runs only the named roots (each
    // on its own fork, the new-track per-root world law).
    let selection = match parse_selectors(&opts.selectors) {
        Ok(s) => s,
        Err(e) => return Err(e),
    };
    let selected_bases: Option<std::collections::BTreeSet<String>> = if selection.is_empty() {
        None
    } else {
        let mut known = std::collections::BTreeSet::new();
        for sec in &prepared.sections {
            for root in &sec.roots {
                known.insert(format!("{}::{}", sec.section, root.name));
            }
        }
        for (s, n) in &selection {
            let id = format!("{s}::{n}");
            if !known.contains(&id) {
                let all: Vec<&String> = known.iter().collect();
                return Err(format!(
                    "selector '{id}': no such root in this file (available: {})",
                    all.iter()
                        .map(|r| r.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        Some(selection.iter().map(|(s, n)| format!("{s}::{n}")).collect())
    };

    // Lint surface: cross-old-step splice reports (never gate).
    for sec in &prepared.sections {
        for lint in &sec.lints {
            eprintln!(
                "[lint] {}: root '{}' — {}",
                sec.section, lint.root, lint.message
            );
        }
    }

    Ok(PreparedRun {
        file,
        prepared,
        selected_bases,
    })
}

/// The per-section execution phase: for every section with selected roots —
/// build the section's base executor at the T2 height base, execute the
/// ordered prelude, then run each selected root on its own fork. Returns
/// the per-root outcomes parallel to their wall-clock timings. `Err` = a
/// file-level failure (base build / prelude execution).
fn run_sections(
    run: &PreparedRun,
    opts: &TestRtOptions,
) -> Result<(Vec<TestOutcome>, Vec<u128>), String> {
    let mut all_outcomes: Vec<TestOutcome> = Vec::new();
    // F8.2: per-root elapsed milliseconds, parallel to `all_outcomes`.
    let mut all_timings_ms: Vec<u128> = Vec::new();

    for sec in run.prepared.sections.iter() {
        // WP3 F3.1: restrict the section to the selected roots; a section
        // with no selection runs nothing (its prelude never executes).
        let roots_to_run: Vec<&testrt_front::PreparedRoot> = sec
            .roots
            .iter()
            .filter(|r| match &run.selected_bases {
                None => true,
                Some(bases) => bases.contains(&format!("{}::{}", sec.section, r.name)),
            })
            .collect();
        if roots_to_run.is_empty() {
            continue;
        }
        // Prelude (§3.4.3): state.json world + the ordered prelude steps as
        // real transactions/writes (BTP T6: deploys, `.code` loads,
        // balances, storages and advances IN SOURCE ORDER through the
        // shared executor). Setup effects never enter per-test locks
        // (§3.4.7 — old-track law: their effect is absorbed in the first
        // step's starting balances).
        //
        // PLAN T2 (BUILD-TEST-PLAN §10.4, GP-B1 T2 k = deploy count): height
        // base. H = state.json height, k = the blocks the prelude consumes —
        // now just its deploy TRANSACTIONS (a `.code` load is a silent env
        // write and occupies no block; the declaration-area advance retired,
        // so `test.advance` inside a root consumes blocks at ROOT time, not
        // in k). The world is written at B = H.saturating_sub(k + 1); the
        // prelude activity lands at B+1 ..= B+k == H−k ..= H−1; every root's
        // fork continues from H−1, so the first test block executes AT H
        // (monotonic heights, no fork rewind) and `test.height()` starts at
        // H−1. H < k+1 gives B = 0 (no state.json is the same shape with
        // H = 0). The lock header's `height` stays H.
        let state_height = run.prepared.state.height;
        // IA-TESTRT-02: the fold and `k + 1` stay saturating (arithmetic
        // backstop; a huge k would overflow the `k + 1` add in debug).
        let k = sec
            .prelude_steps
            .iter()
            .fold(0u64, |acc, d| acc.saturating_add(d.code.is_none() as u64));
        let base_height = state_height.saturating_sub(k.saturating_add(1));
        let mut exec = match SimExec::from_state_json_at(
            Some(&run.prepared.state_text),
            &sec.state_names,
            base_height,
        ) {
            Ok(e) => e,
            Err(e) => return Err(e),
        };
        if opts.debug_mode {
            exec.set_debug_logs(true);
        }
        let mut ts = run.prepared.base_timestamp;
        {
            if let Err(e) = testrt_front::execute_prelude(
                &mut exec,
                &sec.prelude_steps,
                &sec.names,
                &run.prepared.fee,
                &mut ts,
                false,
            ) {
                return Err(format!("{}: {e}", run.file));
            }
        }

        for root in roots_to_run {
            let (outcome, root_ms) = match run_one_root(run, sec, root, &exec, opts) {
                Ok(x) => x,
                Err(e) => return Err(e),
            };
            all_outcomes.push(outcome);
            all_timings_ms.push(root_ms);
        }
    }

    Ok((all_outcomes, all_timings_ms))
}

/// One selected root, end to end (the inner loop of [`run_sections`]):
/// fork the section executor, construct the root's [`TestRtHost`], run the
/// orchestration body, assemble the lock entries (settings-only absorption,
/// the `#N` law) and the report outcome. Returns the outcome paired with
/// its wall-clock milliseconds. `Err` = a file-level failure (host
/// construction).
fn run_one_root(
    run: &PreparedRun,
    sec: &testrt_front::PreparedSection,
    root: &testrt_front::PreparedRoot,
    exec: &SimExec,
    opts: &TestRtOptions,
) -> Result<(TestOutcome, u128), String> {
    let file = &run.file;
    let fork = exec.fork();
    // The lib table of this unit (plan §domain-table): slot 0 is the
    // addrlist dummy; the injected `test` (254) / `main` (255)
    // slots answer through the host redirect BEFORE any lib_table
    // lookup, so they carry no entry here — the injected slots
    // never enter an addr table (a call to any other slot is the
    // VM's deterministic `CallLibIdxOverflow`, never an OOB read).
    let lib_table = vec![Address::default(); 1];
    debug_assert!(
        root.libs.iter().all(|(name, slot)| matches!(
            (name.as_str(), *slot),
            ("__main__", 0) | ("test", TEST_LIB_SLOT) | ("main", MAIN_LIB_SLOT)
        )),
        "root lib projection carries only the dummy + the injected pair: {:?}",
        root.libs
    );
    let host = TestRtHost::new(
        fork,
        &sec.names,
        sec,
        lib_table,
        // BTP T3: every root seeds a fresh stream from the
        // post-prelude counters (fork isolation — root addresses
        // identical alone or in a full pass).
        sec.deploy_nonces.clone(),
        // REFACTOR-LIST §3.5: default `by` = the three-level fallback's
        // terminal value (first in-section key-carrying binding → world
        // layer's first passphrase entry → caller).
        sec.default_by.clone(),
        run.prepared.fee.clone(),
        DEFAULT_BASE_TIMESTAMP,
        opts.guards.clone(),
        opts.debug_mode,
        opts.verbose,
        format!("{}::{}", sec.section, root.name),
        file.clone(),
    );
    let mut host = match host {
        Ok(h) => h,
        Err(e) => return Err(crate::testrt_front::with_prefix(file, e)),
    };
    // BUILD-TEST-PLAN T1: under `--json` the live surface (test.log,
    // print, root logs, `[ext]`) writes to stderr.
    host.set_json_out(opts.json);
    let codes = Arc::from(root.codes.clone());
    let root_start = std::time::Instant::now();
    let outcome_res = run_root(&mut host, codes);
    let root_ms = root_start.elapsed().as_millis();
    // O3 (B6/§2.4): the consuming read of the root VM's observation,
    // right after the root entry returned and before the host is
    // dismantled (§4.6: once; a successful root's read is skipped —
    // its stale record dies with the VM). O3 proves the path; O4
    // renders the failure report's call path from it. The lock text
    // below stays the raw error (plan §8).
    let root_exit_obs = if outcome_res.is_err() {
        host.take_root_exit_obs()
    } else {
        None
    };
    // FnTrace-fs: build the sourcemap + code_id two-tier index once only when the root fails,
    // reused by the root-failure report, related failed-receipt call chains, and the buffered `[testrt] reverted:` hint;
    // passing roots pay zero extra cost.
    let (fn_names, failed_reverted_notes) = if outcome_res.is_err() {
        let reverted_notes = host.drain_reverted_note_records();
        let mut obs_refs: Vec<&vm::diag::ExitObservation> = Vec::new();
        if let Some(obs) = &root_exit_obs {
            obs_refs.push(obs);
        }
        for note in &reverted_notes {
            if let Some(obs) = &note.obs {
                obs_refs.push(obs);
            }
        }
        for rec in &host.receipt_history {
            if let Some(obs) = &rec.obs {
                obs_refs.push(obs);
            }
        }
        let index = if obs_refs.is_empty() {
            FnNameIndex::default()
        } else {
            build_fn_name_index(sec, &root.file, &host.runtime_sources, &obs_refs, &|addr| {
                vm::ContractAddress::from_addr(*addr)
                    .ok()
                    .and_then(|c| host.chain.chain.contract_sto(&c).ok().flatten())
            })
        };
        (index, reverted_notes)
    } else {
        host.drain_reverted_note_records();
        (FnNameIndex::default(), Vec::new())
    };
    // WP3 F3.6: the root's buffered `[testrt] reverted:` notes flush
    // to stderr only when the root failed; a green run's negative
    // tests keep their receipt noise silent. `--verbose` prints live.
    if !opts.verbose && outcome_res.is_err() {
        for note in &failed_reverted_notes {
            eprintln!(
                "{}",
                render_reverted_note(note, &sec.render_names, &fn_names)
            );
        }
    }
    let mut entries = host.segments;
    // Settings-only test: one entry recording the settings (the old
    // settings-only-test law).
    if entries.is_empty() {
        if host.pending_settings.is_empty() && host.pending_advance_changes.is_empty() {
            // A root that produced no segments and no settings ran
            // only orchestration logic — still one ok entry, the
            // old empty-test shape.
        }
        let mut entry = LockEntry::new(host.test_id.clone());
        for line in &host.pending_settings {
            entry.push(line.clone());
        }
        // WP2 F2.10: advance-only roots fold their advance changes
        // into the settings-only entry too — the same absorption the
        // first segment gets in `push_segment` (a root whose only
        // statement is `test.advance(..)` used to lose the advance
        // reward/author changes and its entry showed nothing).
        let render_names = &sec.render_names;
        for change in std::mem::take(&mut host.pending_advance_changes) {
            record_change_merged(&change, &mut entry, render_names);
        }
        entries.push(entry);
    }
    // #N law (§3.4.7 / old runner: ≥2 segments → #N, else plain id):
    // re-key after the run knows its segment count.
    if entries.len() >= 2 {
        for (idx, entry) in entries.iter_mut().enumerate() {
            entry.id = format!("{}#{}", entry.id, idx + 1);
        }
    }
    let outcome = match outcome_res {
        Ok(()) => {
            for entry in entries.iter_mut() {
                entry.result_ok();
            }
            TestOutcome {
                id: format!("{}::{}", sec.section, root.name),
                ok: true,
                failure: None,
                entries,
            }
        }
        Err(err) => {
            // require fault = failure; keep the raw text in the lock
            // entry, rewrite for the report (old pinned semantics).
            // O4 (spec §2.5/§2.7) + FnTrace-fs (D13): assert location stays
            // structure-first and verbatim, then the root call path is appended; if this root has a
            // failed-tx receipt with exit_obs (e.g. a tx in a positive test unexpectedly reverts, causing the assertion
            // to fail), append the full call path of the most recent failed receipt. The lock's
            // `result = ` and `revert = ` keep their original text; call paths never enter the lock.
            let raw = err.clone();
            let last_failed_receipt = host
                .receipt_history
                .iter()
                .rev()
                .find(|rec| rec.obs.is_some());
            let report = render_root_failure_report(
                &raw,
                &root.assert_lines,
                &root.file,
                root_exit_obs.as_ref(),
                last_failed_receipt,
                &sec.render_names,
                &fn_names,
            );
            if let Some(entry) = entries.last_mut() {
                entry.result_err(&raw);
            }
            TestOutcome {
                id: format!("{}::{}", sec.section, root.name),
                ok: false,
                failure: Some(report),
                entries,
            }
        }
    };
    Ok((outcome, root_ms))
}

/// The lock phase: `--bless` writes the merged lock (a failed root never
/// blesses; `--prune` drops the withheld old entries), otherwise the run
/// compares against the flavor-scoped lock file (a selection compares only
/// the selected entries). Returns the mismatch detail lines and whether the
/// lock file was written. `Err` = a lock read/write/parse problem: the
/// comparison (or the bless write) never happened.
fn compare_or_bless_lock(
    current: &LockFile,
    lock_path: &Path,
    opts: &TestRtOptions,
    selected_bases: Option<&std::collections::BTreeSet<String>>,
    failed_bases: &std::collections::BTreeSet<String>,
) -> Result<(Vec<String>, bool), String> {
    let mut problems = Vec::new();
    let mut lock_written = false;
    let lock_outcome = if opts.bless {
        // WP3 F3.3 (generalized by T7): the merged bless — unselected old
        // entries survive byte for byte, a failed root never blesses (its
        // old entry is kept unless `--prune` drops it), everything that ran
        // and passed comes from this run. No selection = the full run
        // sweeps the old bases the run re-ran (the whole-write law, now
        // minus the failed bases).
        let text = match std::fs::read_to_string(lock_path) {
            Ok(old_text) => match LockFile::parse(&old_text) {
                Ok(old) => Ok(crate::lockfile::merge_selected(
                    current,
                    &old,
                    selected_bases,
                    failed_bases,
                    opts.prune,
                )
                .render()),
                // A corrupt old lock now fails the whole bless in every
                // shape (T7 must read the old lock to keep failed entries;
                // consistent with the selector-scoped law that always
                // parsed). A green full-run bless of a corrupt lock used to
                // silently overwrite — see docs.loc/BTP-PROGRESS/T7.md.
                Err(e) => Err(format!("{}: {e}", lock_path.display())),
            },
            // No merge base: write this run's output (minus failed roots —
            // there is no old entry to keep for them).
            Err(_) => Ok(crate::lockfile::merge_selected(
                current,
                &LockFile::new(current.header.clone()),
                selected_bases,
                failed_bases,
                opts.prune,
            )
            .render()),
        };
        match text {
            Ok(text) => std::fs::write(lock_path, text)
                .map(|_| {
                    lock_written = true;
                })
                .map_err(|e| format!("write {}: {e}", lock_path.display())),
            Err(e) => Err(e),
        }
    } else {
        match std::fs::read_to_string(lock_path) {
            Ok(text) => match LockFile::parse(&text) {
                Ok(mut locked) => {
                    // WP3 F3.1: a selection compares only the selected entries —
                    // the unselected ones stay in the lock file untouched (the
                    // old track's selector law), so they leave the compare set
                    // entirely (no stale-entry complaints, no line checks).
                    if let Some(bases) = selected_bases {
                        locked
                            .entries
                            .retain(|e| bases.contains(entry_base_id(&e.id)));
                    }
                    problems = crate::lockfile::compare(current, &locked, opts.locked);
                    Ok(())
                }
                Err(e) => Err(format!("{}: {e}", lock_path.display())),
            },
            Err(_) => {
                problems.push(format!(
                    "no lock file at {} — run with --bless to create it",
                    lock_path.display()
                ));
                Ok(())
            }
        }
    };
    lock_outcome.map(|_| (problems, lock_written))
}

/// Run ONE prepared test file: prepare (phase 1), execute the selected
/// roots (phase 2), compare-or-bless the flavor-scoped lock (phase 3) and
/// assemble the [`FileReport`]. Never panics on a bad file — every failure
/// shape lands in `FileReport::error` or a root's `failure` text, and the
/// caller (`cmd_test`) renders the report and derives the exit code.
pub fn run_test_file(entry: &Path, opts: TestRtOptions) -> FileReport {
    // F8.2: wall-clock timing — per root and whole file (the plain `finished
    // in` line, the JUnit suite time).
    let run_start = std::time::Instant::now();
    // The flavor-scoped lock path is known before any run work, so early
    // failures still report where the lock would live.
    let lock_path = {
        let mut name = entry.file_name().unwrap_or_default().to_os_string();
        if opts.debug_mode {
            name.push(".lock");
        } else {
            name.push(".release.lock");
        }
        entry.with_file_name(name)
    };
    // BUILD-TEST-PLAN T1: a preparation failure is a file-level error in the
    // report (never a silent skip — the caller renders it and fails the run).
    let failed = |error: String| FileReport {
        file: entry.display().to_string(),
        roots: Vec::new(),
        passed: 0,
        failed: 0,
        lock_mismatches: Vec::new(),
        error: Some(error),
        lock_path: lock_path.clone(),
        lock_written: false,
        not_blessed: 0,
        elapsed_ms: run_start.elapsed().as_millis(),
    };
    let run = match prepare_run(entry, &opts) {
        Ok(r) => r,
        Err(e) => return failed(e),
    };
    let (all_outcomes, all_timings_ms) = match run_sections(&run, &opts) {
        Ok(x) => x,
        Err(e) => return failed(e),
    };

    // C9 wire-B (plan task 9): the unmatched-binding sweep — every chain
    // binding name that matched no unit of this file (prepare or runtime)
    // warns once. Stderr only: the lock pins observable behavior, and a
    // zero-binding run prints nothing (zero drift for existing corpora).
    let chain_names: Vec<String> = run
        .prepared
        .sections
        .iter()
        .flat_map(|s| s.const_overrides.iter().map(|(n, _)| n.clone()))
        .collect();
    for name in testrt_front::binding_sweep_report(&chain_names) {
        eprintln!(
            "fitshc: warning: binding '{name}' matched no unit of this run (its value \
             compiled in nowhere) — check the spelling or remove it"
        );
    }
    // C9 wire-B (plan task 10): the run's burn records ride the lock header.
    let burn_lines: Vec<String> = testrt_front::burn_records_drain()
        .iter()
        .map(|r| r.lock_line())
        .collect();

    // Lock file is flavor-scoped: `<file>.lock` (debug, default) or
    // `<file>.release.lock` (`fitshc test --release`) — the path was computed
    // before the run so early failures could report it.
    let mut current = LockFile::new(LockHeader {
        fitshc_version: env!("CARGO_PKG_VERSION").to_string(),
        params_hash: crate::params_digest(),
        height: run.prepared.state.height,
        kernels: run.prepared.kernel_ids.clone(),
        guard_level: opts.guard_level,
        burn: burn_lines,
    });
    for o in &all_outcomes {
        current.entries.extend(o.entries.iter().cloned());
    }
    current.sort();

    // T1: counts travel in the report; the plain `id ... ok (Nms)` lines and
    // the `--- N passed...` summary render in `cmd_test` (once, one place).
    let mut pass = 0;
    let mut fail = 0;
    for o in &all_outcomes {
        if o.ok {
            pass += 1;
        } else {
            fail += 1;
        }
    }

    // BUILD-TEST-PLAN T7 (§10.9): a failed root never blesses. Its fresh
    // entries are withheld from the write; the old lock's entries for that
    // base survive (unless `--prune` drops them). `not_blessed` travels in
    // the report (the summary notes it; the exit code stays non-zero via the
    // root failures themselves).
    // BTP-T9: "not blessed" only MEANS something on a bless — a plain or
    // `--locked` run writes no lock at all, so the count is 0 there (the
    // report used to leak `N not blessed` into every red `--locked` summary
    // and JSON document).
    let failed_bases: std::collections::BTreeSet<String> = all_outcomes
        .iter()
        .filter(|o| !o.ok)
        .map(|o| o.id.clone())
        .collect();
    let not_blessed = if opts.bless { failed_bases.len() } else { 0 };

    let (problems, lock_written) = match compare_or_bless_lock(
        &current,
        &lock_path,
        &opts,
        run.selected_bases.as_ref(),
        &failed_bases,
    ) {
        Ok(x) => x,
        Err(e) => return failed(e),
    };

    FileReport {
        file: run.file,
        roots: all_outcomes
            .into_iter()
            .enumerate()
            .map(|(idx, o)| RootReport {
                id: o.id,
                ok: o.ok,
                failure: o.failure,
                time_ms: all_timings_ms.get(idx).copied().unwrap_or(0),
            })
            .collect(),
        passed: pass,
        failed: fail,
        lock_mismatches: problems,
        error: None,
        lock_path,
        lock_written,
        not_blessed,
        elapsed_ms: run_start.elapsed().as_millis(),
    }
}

pub(super) fn run_root(host: &mut TestRtHost<'_>, codes: Arc<[u8]>) -> Result<(), String> {
    // Block-end forced modifier clear (§3.4.5): the host is per-test so the
    // drop covers it; the explicit clear keeps the intent visible.
    let res = vm::main_call(host, vm::CodeType::Bytecode, codes);
    host.clear_modifiers();
    res.map(|_| ()).map_err(|e| {
        // The VM entry wraps ItrErr as `Code(N): message`; the runner-facing
        // text keeps the bare receipt form (`require failed: ..`) — the same
        // carrier strip the SimExec adapter applies.
        crate::simexec::normalize_error_text(&e.to_string())
    })
}

// ---------------------------------------------------------------------------
// O4 (plan §6 O4, spec §2.7) + FnTrace-fs (D13): the failure report's call
// path — contract, selector/code identity, instruction position per frame;
// function names resolved on the TEST side via a two-tier index
// (`sign → name` > `code_id → name` > `code 0x…`, the VM provides positions
// and selectors only — plan §2.8, D13).
// ---------------------------------------------------------------------------

/// Selector collision records: when different function names hash to the same 4-byte `FnSign`, keep the first and record
/// (graceful degradation, no panic, in the spirit of the contract).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SignCollision {
    pub(super) sign: [u8; 4],
    pub(super) kept: String,
    pub(super) skipped: String,
}

/// Test-side two-tier function-name index (sourcemap + code_id):
/// - `by_sign`: the 4-byte selector computed from a declared function name via `vm::calc_func_sign` → function name (tier-1 lookup);
/// - `by_code_id`: bytecode SHA3-256 of a deployed Bytecode function → function name (tier-2 fallback);
/// - `collisions`: selector collision records (keep the first, skip later same-selector/different-name items).
#[derive(Default, Debug, Clone)]
pub(super) struct FnNameIndex {
    pub(super) by_sign: std::collections::HashMap<[u8; 4], String>,
    pub(super) by_code_id: std::collections::HashMap<[u8; 32], String>,
    pub(super) collisions: Vec<SignCollision>,
}

impl FnNameIndex {
    /// Register a `selector → function name` mapping; when the same selector hits a different function name, keep the first and record a collision.
    pub(super) fn register_sign(&mut self, sign: [u8; 4], name: String) {
        match self.by_sign.entry(sign) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(name);
            }
            std::collections::hash_map::Entry::Occupied(existing) => {
                if existing.get() != &name {
                    let already = self
                        .collisions
                        .iter()
                        .any(|c| c.sign == sign && c.skipped == name);
                    if !already {
                        self.collisions.push(SignCollision {
                            sign,
                            kept: existing.get().clone(),
                            skipped: name,
                        });
                    }
                }
            }
        }
    }

    /// Compute `calc_func_sign(name)` from the declared function name and write it into the sourcemap.
    pub(super) fn register_name(&mut self, name: String) {
        let sign = vm::calc_func_sign(&name);
        self.register_sign(sign, name);
    }

    /// Two-tier name lookup: `sign` (tier 1) > `code_id` (tier 2).
    pub(super) fn resolve(&self, sign: Option<[u8; 4]>, code_id: &[u8; 32]) -> Option<&str> {
        sign.and_then(|s| self.by_sign.get(&s))
            .or_else(|| self.by_code_id.get(code_id))
            .map(String::as_str)
    }

    /// Collect all `function` declarations from a FitSH source text and register them into `by_sign`.
    pub(super) fn harvest_source(&mut self, text: &str) {
        if let Ok(decls) = vm::fitshc::collect_func_decls(text) {
            for decl in decls {
                self.register_name(decl.name);
            }
        }
    }

    /// Collect the `code_id → function name` mapping of Bytecode functions from a deployed contract's `ContractSto`.
    pub(super) fn index_sto(&mut self, sto: &vm::contract::ContractSto) {
        for func in sto.userfuncs.iter() {
            let Ok(pkg) = vm::CodePkg::try_from(&func.code_stuff) else {
                continue;
            };
            let Ok(ctype) = pkg.code_type() else {
                continue;
            };
            if ctype != vm::CodeType::Bytecode {
                continue;
            }
            let code_id = sys::calculate_hash(&pkg.data);
            if let Some(name) = self.by_sign.get(&func.sign.0) {
                self.by_code_id
                    .entry(code_id)
                    .or_insert_with(|| name.clone());
            }
        }
    }
}

/// One located line of the path, the plan §1.1 shape with a two-space
/// indent: `  <keyword><pad><site><pad>pc <n>` (keyword field 13, site
/// field 17, with at least one space before `pc` when `site` is 17+ chars).
/// A site without a position (a degraded hop, see `render_call_path`) renders
/// `pc ?`.
fn push_path_line(out: &mut String, keyword: &str, site: &str, pc: Option<u32>) {
    out.push_str("  ");
    out.push_str(&format!("{keyword:<13}"));
    if site.len() >= 17 {
        out.push_str(site);
        out.push(' ');
    } else {
        out.push_str(&format!("{site:<17}"));
    }
    match pc {
        Some(pc) => out.push_str(&format!("pc {pc}")),
        None => out.push_str("pc ?"),
    }
    out.push('\n');
}

/// The label of one located site, three-tier fallback (D13):
/// 1. `sign → name` (`Contract.function`), covering both IR and Bytecode frames;
/// 2. `code_id → name` (`Contract.function`), fallback for sign-less Bytecode frames;
/// 3. `Contract code 0x<16 hex>` when neither resolves.
/// Non-contract frames (submitting body / orchestration root) stay `main call body`.
pub(super) fn path_site_label(
    contract: Option<Address>,
    sign: Option<[u8; 4]>,
    code_id: [u8; 32],
    render_names: &[(String, Address)],
    fn_names: &FnNameIndex,
) -> String {
    let base = contract.map(|a| name_or_addr_merged(&a, render_names));
    match (base, fn_names.resolve(sign, &code_id)) {
        (Some(name), Some(fname)) => format!("{name}.{fname}"),
        (Some(name), None) => format!("{name} code 0x{}", &hex::encode(code_id)[..16]),
        (None, _) => "main call body".to_string(),
    }
}

/// The `via` label of an outer failure-chain hop: the entry kind plus, for
/// contract entries, the target. `EntryKind` is not re-exported from `vm`
/// (W1-C product — import-only for W2 agents), so the derived Debug form
/// (the stable variant spelling) drives the label; an unknown future
/// variant degrades to a bare `entry`. For `Abst`, the first frame's `sign`
/// is tried before falling back to `code_id` (D13).
pub(super) fn path_hop_label(
    hop: &vm::diag::EntryHop,
    render_names: &[(String, Address)],
    fn_names: &FnNameIndex,
) -> String {
    match format!("{:?}", hop.entry).as_str() {
        "Main" => "main call body".to_string(),
        "P2sh" => "p2sh entry".to_string(),
        "Abst" => {
            let target = hop
                .contract
                .map(|a| name_or_addr_merged(&a, render_names))
                .unwrap_or_else(|| "?".to_string());
            match hop
                .frames
                .first()
                .and_then(|f| fn_names.resolve(f.sign, &f.code_id))
            {
                Some(fname) => format!("call {target}.{fname}"),
                None => format!("call {target}"),
            }
        }
        _ => "entry".to_string(),
    }
}

/// Render the call path of a failed VM entry (plan §1.1 result 3):
///
/// ```text
///   at           Inner.need       pc 21
///   called from  main call body   pc 58
/// ```
///
/// Layout over the observation (plan §4.3–§4.5): `at` = the trap's own
/// instruction position (`trap.pc`); when no trap exists (OOG / arithmetic
/// / rejected return), the deepest recorded frame takes the `at` slot.
/// Within the innermost hop, the trap's own frame is skipped (the trap line
/// already carries it — borrowing that frame's `sign` for the `at` label,
/// while the frame's pc is the resume cursor one byte past the same
/// instruction) and the remaining frames render `called from` (top first).
/// Outer hops render their deepest frame as `via` and any deeper frames as
/// `called from`. A hop without frames (a rejected-return entry records no
/// frames — W1-C implementation note 5) renders as a bare `via <entry>`
/// line without a pc. An empty observation (no trap, no chain) renders
/// nothing.
pub(super) fn render_call_path(
    obs: &vm::diag::ExitObservation,
    render_names: &[(String, Address)],
    fn_names: &FnNameIndex,
) -> String {
    let site = |contract: Option<Address>, sign: Option<[u8; 4]>, code_id: [u8; 32]| {
        path_site_label(contract, sign, code_id, render_names, fn_names)
    };
    let mut out = String::new();
    // `at`: the trap's own instruction position; a trap-free failure (OOG /
    // arithmetic / rejected return) puts the innermost hop's deepest frame
    // in the slot instead.
    if let Some(trap) = &obs.trap {
        // TrapObservation itself carries no sign (D13 only extends FrameSite); under the Full tier
        // the innermost skip-first frame is the same frame as the trap, so borrow its sign for the tier-1 `sign → name` resolution.
        let trap_sign = obs
            .chain
            .first()
            .and_then(|h| h.frames.first())
            .filter(|f| f.code_id == trap.code_id && f.contract == trap.contract)
            .and_then(|f| f.sign);
        push_path_line(
            &mut out,
            "at",
            &site(trap.contract, trap_sign, trap.code_id),
            Some(trap.pc),
        );
    }
    for (idx, hop) in obs.chain.iter().enumerate() {
        let mut skip = 0usize;
        if idx == 0 {
            if let Some(trap) = &obs.trap {
                // The innermost hop's deepest frame duplicates the trap site
                // (same frame; its pc is the resume cursor one byte past the
                // same instruction) — skip it there, keep it everywhere else.
                if hop
                    .frames
                    .first()
                    .is_some_and(|f| f.code_id == trap.code_id && f.contract == trap.contract)
                {
                    skip = 1;
                }
            } else if let Some(first) = hop.frames.first() {
                push_path_line(
                    &mut out,
                    "at",
                    &site(first.contract, first.sign, first.code_id),
                    Some(first.pc),
                );
                skip = 1;
            }
        }
        for (fi, frame) in hop.frames.iter().enumerate().skip(skip) {
            let keyword = if idx > 0 && fi == 0 {
                "via"
            } else {
                "called from"
            };
            push_path_line(
                &mut out,
                keyword,
                &site(frame.contract, frame.sign, frame.code_id),
                Some(frame.pc),
            );
        }
        // A degraded hop (a rejected-return entry records no frames — W1-C
        // implementation note 5) renders as a bare `via <entry>` line
        // without a pc; an innermost hop without frames contributes nothing
        // (the report text is the whole story).
        if idx > 0 && hop.frames.is_empty() {
            let label = path_hop_label(hop, render_names, fn_names);
            push_path_line(&mut out, "via", &label, None);
        }
    }
    out
}

/// Append a non-empty call path to the end of the error report with a single newline (avoiding a double blank line or a trailing extra newline).
fn append_rendered_path(out: &mut String, path: &str) {
    let trimmed = path.trim_end_matches('\n');
    if trimmed.is_empty() {
        return;
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(trimmed);
}

/// Render one `[testrt] reverted:` receipt-failure hint: the first line stays verbatim,
/// and if the receipt carries `ExitObservation` and the call path is non-empty, append it on a new line.
pub(super) fn render_reverted_note(
    note: &RevertedNote,
    render_names: &[(String, Address)],
    fn_names: &FnNameIndex,
) -> String {
    let mut out = format!("  [testrt] reverted: {}", note.text);
    if let Some(obs) = &note.obs {
        let path = render_call_path(obs, render_names, fn_names);
        append_rendered_path(&mut out, &path);
    }
    out
}

/// Render a test-root failure report (used by `RootReport.failure`, JSON, and JUnit; never enters the lock):
/// 1. the assert location line (file/line/assert text) or the original error text stays verbatim;
/// 2. if the root VM carries `ExitObservation`, append the root call path;
/// 3. if during the test there is a failed-tx receipt carrying `ExitObservation` (e.g. a tx in a positive test unexpectedly reverts
///    and makes `assert r["ok"]` fail), append the error and full call path of the most recent failed receipt, in the same shape as the root report.
pub(super) fn render_root_failure_report(
    raw_err: &str,
    assert_lines: &std::collections::BTreeMap<u32, crate::runner::AssertSite>,
    file: &str,
    root_obs: Option<&vm::diag::ExitObservation>,
    failed_receipt: Option<&ReceiptRecord>,
    render_names: &[(String, Address)],
    fn_names: &FnNameIndex,
) -> String {
    let mut report = render_receipt_error_obs(raw_err, assert_lines, file, root_obs);
    if let Some(obs) = root_obs {
        let path = render_call_path(obs, render_names, fn_names);
        append_rendered_path(&mut report, &path);
    }
    if let Some(rec) = failed_receipt
        && let Some(obs) = &rec.obs
    {
        let path = render_call_path(obs, render_names, fn_names);
        let trimmed = path.trim_end_matches('\n');
        if !trimmed.is_empty() {
            if !report.ends_with('\n') {
                report.push('\n');
            }
            match rec.error.as_deref() {
                Some(text) if !text.is_empty() => {
                    report.push_str(&format!("receipt failed: {text}\n"));
                }
                _ => {
                    report.push_str("receipt failed:\n");
                }
            }
            report.push_str(trimmed);
        }
    }
    report
}

/// Render the call path for a single failed-tx receipt (reused by `fitshc call`/`gas` and prelude deploy failures).
/// Return an empty string when there is no observation or the call path is empty.
pub fn render_receipt_call_path(
    obs: &vm::diag::ExitObservation,
    entry_file: Option<&str>,
    steps: &[PreparedStep],
    names: &Names,
    sto_of: &dyn Fn(&Address) -> Option<vm::contract::ContractSto>,
) -> String {
    let fn_names = build_fn_name_index_for_steps(entry_file, steps, &[obs], sto_of);
    let mut render_names: Vec<(String, Address)> = Vec::new();
    for (name, addr) in &names.contracts {
        render_names.push((name.clone(), *addr));
    }
    for (name, acc) in &names.accounts {
        render_names.push((name.clone(), Address::from(*acc.address())));
    }
    render_call_path(obs, &render_names, &fn_names)
        .trim_end_matches('\n')
        .to_string()
}

/// The TEST-side two-tier function-name index (`by_sign` + `by_code_id`).
/// Built lazily — only when a root fails or a verbose receipt fails — in one
/// pass over the test-side sources (the VM provides positions/selectors, no
/// names — plan §2.8, D13):
///
/// 1. selector → name (`by_sign`): the entry file's own `function`
///    declarations plus every prelude/runtime deploy's resolved source text
///    (`vm::fitshc::collect_func_decls`), hashed with `calc_func_sign`;
///    selector collisions keep the first name and record the collision;
/// 2. code identity → name (`by_code_id`): the deployed contracts' stored
///    objects (prelude deploys + fork `ContractSto` for runtime deploys),
///    Bytecode-typed functions only, as the tier-2 fallback for sign-less
///    frames.
pub(super) fn build_fn_name_index(
    sec: &crate::testrt_front::PreparedSection,
    file: &str,
    runtime_sources: &[PathBuf],
    observations: &[&vm::diag::ExitObservation],
    sto_of: &dyn Fn(&Address) -> Option<vm::contract::ContractSto>,
) -> FnNameIndex {
    let mut index = FnNameIndex::default();
    let mut seen_paths: Vec<PathBuf> = Vec::new();
    let mut harvest_path = |path: &Path| {
        if seen_paths.iter().any(|p| p == path) {
            return;
        }
        seen_paths.push(path.to_path_buf());
        if let Ok(text) = std::fs::read_to_string(path) {
            index.harvest_source(&text);
        }
    };
    let entry = Path::new(file);
    harvest_path(entry);
    let dir = entry
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    for dep in sec.deploy_steps() {
        // `.code` loads have no source text (binary artifacts — no names).
        if dep.code.is_some() {
            continue;
        }
        if let Some(path) = &dep.source_path {
            harvest_path(path);
        } else if let Ok(path) = crate::testrt_front::resolve_deploy_source_in(
            &dep.name,
            &dir,
            entry,
            &sec.entry_contracts,
        ) {
            harvest_path(&path);
        }
    }
    for path in runtime_sources {
        harvest_path(path);
    }
    for dep in sec.deploy_steps() {
        if let Some(sto) = dep.sto() {
            index.index_sto(sto);
        }
    }
    // Runtime deploys (`test.deploy` / `.code` loads): reached through the
    // contract addresses the observations actually name — one fork lookup
    // per address, never a whole-disk scan.
    let mut seen_addrs: Vec<Address> = Vec::new();
    for obs in observations {
        for addr in observation_contracts(obs) {
            if seen_addrs.contains(&addr) {
                continue;
            }
            seen_addrs.push(addr);
            if let Some(sto) = sto_of(&addr) {
                index.index_sto(&sto);
            }
        }
    }
    index
}

/// Two-tier function-name index construction for non-`PreparedSection` scenarios (`fitshc call`/`gas` and prelude deploy failures),
/// on the same basis as `build_fn_name_index`.
fn build_fn_name_index_for_steps(
    entry_file: Option<&str>,
    steps: &[PreparedStep],
    observations: &[&vm::diag::ExitObservation],
    sto_of: &dyn Fn(&Address) -> Option<vm::contract::ContractSto>,
) -> FnNameIndex {
    let mut index = FnNameIndex::default();
    let mut seen_paths: Vec<PathBuf> = Vec::new();
    let mut harvest_path = |path: &Path| {
        if seen_paths.iter().any(|p| p == path) {
            return;
        }
        seen_paths.push(path.to_path_buf());
        if let Ok(text) = std::fs::read_to_string(path) {
            index.harvest_source(&text);
        }
    };
    if let Some(file) = entry_file {
        harvest_path(Path::new(file));
    }
    for dep in steps {
        if dep.code.is_some() {
            continue;
        }
        if let Some(path) = &dep.source_path {
            harvest_path(path);
        }
    }
    for dep in steps {
        if let Some(sto) = dep.sto() {
            index.index_sto(sto);
        }
    }
    let mut seen_addrs: Vec<Address> = Vec::new();
    for obs in observations {
        for addr in observation_contracts(obs) {
            if seen_addrs.contains(&addr) {
                continue;
            }
            seen_addrs.push(addr);
            if let Some(sto) = sto_of(&addr) {
                index.index_sto(&sto);
            }
        }
    }
    index
}

/// Collect every contract address the observation names (trap site, hop
/// targets, frame contracts) — the lookup universe for the runtime-deploy
/// index pass.
fn observation_contracts(obs: &vm::diag::ExitObservation) -> Vec<Address> {
    let mut out: Vec<Address> = Vec::new();
    let mut push = |a: Option<Address>| {
        if let Some(a) = a
            && !out.contains(&a)
        {
            out.push(a);
        }
    };
    if let Some(trap) = &obs.trap {
        push(trap.contract);
    }
    for hop in &obs.chain {
        push(hop.contract);
        for frame in &hop.frames {
            push(frame.contract);
        }
    }
    out
}
